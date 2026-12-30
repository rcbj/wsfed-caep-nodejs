// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A Shared Signals receiver for a server-side application (OpenID SSF 1.0, RFC 8936 poll delivery):
// the application's ONE stream at the transmitter carries CAEP and RISC events about every person who
// uses it, and each event is turned into the application's own sessions to end.
//
//   start()       finds the transmitter (/.well-known/ssf-configuration), finds the application's stream
//                 or creates it (poll delivery), and polls it;
//   track()       after a sign-in: this local session belongs to this person and this IdP session;
//   untrack()     after a sign-out;
//   onEndSessions the application's callback: these local sessions must end now;
//   on(type)      the application's handler for an event type, for everything else.
//
// AUTHENTICATION is the application's choice of headers or TLS client certificate (`auth`); with the
// relying party's own key pair as a TLS client certificate no secret is needed at all. Every SET is
// verified — signature against the transmitter's JWKS, `iss`, `aud`, `typ` — before anything acts on
// it, and acknowledged only once it has been handled.
//
// The poll loop is this module's own timer: it is the receiver, and polling is what an RFC 8936
// receiver does. stop() ends it.
//
// CONCURRENCY. One receiver is shared by every request of the process. Node runs it on one thread, but
// its operations interleave at every await, so:
//   - start() is re-entrant: concurrent calls share one start, and a stop() during a start wins;
//   - every start() and stop() begins a new generation, and a poll loop of an older generation never
//     arms another timer, so stop() then start() while a poll is in flight leaves one loop;
//   - Add Subject and Remove Subject for one subject are serialised, and each call decides at its turn
//     from the session index as it is then, so the last call for a person matches whether they still
//     have a session here;
//   - a session tracked while the receiver is not running is remembered, and start() adds its subject.

import { slotKey } from '../cache-crypto.ts';
import { WsFedError } from '../errors.ts';
import { send, type BackChannelOptions } from '../http.ts';
import { pemThumbprint, POLICIES_CHANGED_EVENT, wantsEvents, type EventStreamState, type PolicyPep } from '../pep.ts';
import type { WsFedLogin } from '../token.ts';
import { DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, subjectOf, type SubjectRef } from './events.ts';
import { verifyCompactJws, type Jwk } from './jws.ts';
import { MemorySessionIndex, trackedFrom, type SessionField, type SessionIndex, type SessionLookup, type TrackedSession, type UnreadableRow } from './session-index.ts';

/**
 * `s` without its trailing slashes. A loop, not `replace(/\/+$/, '')`: that regex is retried at every
 * slash of a run that is not at the end, so a long run followed by any other character is quadratic.
 */
export function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end--;
  return s.slice(0, end);
}

const POLL_METHOD = 'urn:ietf:rfc:8936';
/** At most this many sessions are held for Add Subject while the receiver is not running. */
const MAX_HELD = 10_000;
/** How many applied SET ids a receiver remembers, to apply a redelivered one once. */
const MAX_APPLIED = 10_000;
/** How many SETs left for redelivery a receiver remembers the first failure of, by default. */
export const DEFAULT_FAILURE_TRACK_SIZE = 10_000;
/** At most this many retry-list entries, or this long, per poll. */
const RETRY_BUDGET_ENTRIES = 100;
const RETRY_BUDGET_MS = 2000;
/** How long a SET whose sessions could not be ended is left for redelivery: 15 minutes. */
export const DEFAULT_RETRY_WINDOW_MS = 900_000;
/** How many events past that window the receiver keeps, to apply again at every poll. */
export const DEFAULT_RETRY_LIST_SIZE = 10_000;
/** How far after a listed event's `iat` a session may have been created and still be ended by it: 60 s. */
export const DEFAULT_RETRY_CLOCK_SKEW_MS = 60_000;
const LEFT_FOR_REDELIVERY = 'ssf: a SET was left for redelivery: the session index could not be read or changed';
const REFUSED_FOR_RETRY = 'the session index could not be read or changed';
const RETRY_LIST_FULL = 'ssf: the retry list is full; the oldest events on it are dropped, and the sessions they name are not ended';
const RETRY_DEADLINE = 'ssf: events past their retry deadline were dropped from the retry list; the sessions they name are not ended';
/** When the index's absolute lifetime is off, or unknown, a retry deadline counts 30 days instead. */
const RETRY_DEADLINE_LIFETIME_MS = 30 * 24 * 3600_000;
const RETRY_BUDGET_SPENT = 'ssf: the retry list is longer than one poll applies; the rest wait for the next polls';
const UNTRACK_KEY = 'ssf: a sign-out could not reach the session index (its key is not to hand); the entry ends with its lifetime';
const CALLBACK_FAILED = 'ssf: onEndSessions threw; the sessions were removed from the session index and the SET is acknowledged';

/** The session index failed while acting on a valid SET: leave the SET for redelivery. */
class Redeliver extends Error {
  /** The SET's events not yet applied, when the error leaves `#handle`. */
  remaining: RetryItem[] = [];
  /**
   * The event that failed, and the rows its lookup matched and could not open: undefined when the
   * lookup itself failed, so the person's sessions could not be listed at all.
   */
  failedType?: string | undefined;
  unreadable?: UnreadableRow[] | undefined;

  constructor(message: string) {
    super(message);
    this.name = 'Redeliver';
  }
}

/** One event of a verified SET, kept to be applied again. */
interface RetryItem {
  jti: string;
  type: string;
  payload: Record<string, unknown>;
  subject: SubjectRef;
  iat?: number | undefined;
  txn?: string | undefined;
  /**
   * Set when the event goes on the retry list: only sessions created at or before this (milliseconds:
   * the earlier of the SET's `iat` and its first failure here, plus `retryClockSkewMs`) are ended when
   * it is applied again, so a later sign-in is not ended by an old event.
   */
  createdBy?: number | undefined;
  /**
   * Set when the event goes on the retry list: the rows its lookup could not open when the SET first
   * failed. A re-apply deletes only these, and only while each still carries the same sign-in marker.
   */
  captured?: Capture | undefined;
  /**
   * Set when the event goes on the retry list: past this time (milliseconds) it is dropped, unapplied.
   * The SET's first failure here, plus `retryWindowMs`, plus the index's absolute lifetime (30 days
   * when it is off or unknown), plus 60 seconds.
   */
  deadline?: number | undefined;
}

/**
 * What the first failure of an event listed: the rows it could not open (an empty list when there were
 * none), or `missing` when the person's sessions could not be listed at all.
 */
type Capture = UnreadableRow[] | 'missing';

/**
 * Runs one session-index step for a SET. Any failure (the store's, the key provider's, a row under a
 * key this process does not hold) becomes `Redeliver`, with a fixed message: never the store's own.
 */
async function indexStep<T>(step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (err) {
    throw new Redeliver(err instanceof WsFedError && err.code === 'cache_key_unavailable'
      ? 'the session index\'s key is not to hand'
      : 'the session index failed');
  }
}

/** One verified event, as handed to the application. */
export interface SignalEvent {
  /** The event type URI. */
  type: string;
  /** The event's own members (`initiating_entity`, `reason_admin`, `credential_type`, ...). */
  payload: Record<string, unknown>;
  /** Who and what it is about. */
  subject: SubjectRef;
  /** The SET's `jti`, `iat`, `txn`. */
  jti: string;
  iat?: number | undefined;
  txn?: string | undefined;
  /** The local sessions it names, whether or not they were ended. */
  sessions: string[];
  /** Whether the receiver ended them (the type is in `endOn`). */
  ended: boolean;
}

export interface SignalsReceiverOptions {
  /** The transmitter's issuer, e.g. `https://idp.example.com`; its configuration is read from `/.well-known/ssf-configuration` there. */
  transmitter: string;
  /** TLS for every call to the transmitter: `ca` to trust, and `cert` + `key` to present (mutual TLS). */
  tls?: BackChannelOptions;
  /** Extra headers for every call (e.g. an `authorization` header), for a transmitter that wants one. */
  headers?: () => Record<string, string> | Promise<Record<string, string>>;
  /** The event types to ask for. Default: CAEP's session and credential events and RISC's account events. */
  eventsRequested?: readonly string[];
  /**
   * The event types that END the matching local sessions. Default `DEFAULT_ENDING_EVENTS`:
   * session-revoked, account-disabled, account-purged, credential-compromise, sessions-revoked.
   * `MORE_ENDING_EVENTS` (credential-change, token-claims-change, identifier-changed) is opt-in.
   */
  endOn?: readonly string[];
  /**
   * Called with the local sessions an event ends, after the receiver removed them from its index. End
   * them in the application's session store. One that throws is logged, and the SET still acknowledged.
   */
  onEndSessions: (localIds: string[], event: SignalEvent) => void | Promise<void>;
  /** The session index; default a `MemorySessionIndex` (one process's memory, sealed under a random key). */
  sessionIndex?: SessionIndex;
  /** The assertion attribute (claim) holding the person's subject. Default iya-sts's (and AD FS's) `nameidentifier` claim. */
  subjectAttribute?: string;
  /** A description of the stream, shown at the transmitter. */
  description?: string;
  /** How long to wait between polls when nothing was waiting, in milliseconds. Default 5000. */
  pollIntervalMs?: number;
  /** At most this many SETs per poll. Default 50. */
  maxEvents?: number;
  /** Where the receiver logs. Default console. */
  log?: Pick<Console, 'info' | 'warn' | 'error'>;
  /**
   * Add Subject at sign-in and Remove Subject at the person's last sign-out. Default true.
   * The demo reads `ssf.addSubjects`. The application's own opaque subject, added when the PEP
   * wants policy events, is never removed.
   */
  addSubjects?: boolean;
  /** The relying party's embedded PEP. Undefined when there is none. */
  pep?: PolicyPep;
  /**
   * How long a valid SET whose sessions could not be ended (the session index's store or key failed)
   * is left unacknowledged for the transmitter to deliver again, from its first failure, in
   * milliseconds; a SET whose `iat` is already older than this is past it at its first failure. Past it the SET is reported in `setErrs` and its events go on the retry list, which
   * is applied again at the start of every poll. Default 15 minutes.
   */
  retryWindowMs?: number;
  /** At most this many events on the retry list; when full the oldest is dropped (and logged). Default 10,000. */
  retryListSize?: number;
  /**
   * At most this many SETs left for redelivery have their first failure remembered; when full the
   * oldest is forgotten, and a forgotten SET that fails again is treated as past `retryWindowMs`
   * (reported and retry-listed), never given a new window. Default 10,000.
   */
  failureTrackSize?: number;
  /**
   * An event applied again from the retry list ends only the sessions created at or before its SET's
   * `iat` plus this, in milliseconds. The transmitter's clock and this one can differ, and signing a
   * fresh sign-in out once more is the safer error than missing a revocation. Default 60 s; 0 is off.
   */
  retryClockSkewMs?: number;
  /** The clock for `retryWindowMs`, in milliseconds. Default `Date.now`. */
  now?: () => number;
}

/** What Add Subject and Remove Subject have done since the receiver was made. */
export interface SubjectsHealth {
  added: number;
  removed: number;
  refused: number;
  failed: number;
  lastError: string;
}

interface Configuration {
  issuer: string;
  jwks_uri: string;
  configuration_endpoint: string;
  delivery_methods_supported?: string[];
  [k: string]: unknown;
}

interface StreamConfig {
  stream_id: string;
  aud?: string | string[];
  delivery?: { method?: string; endpoint_url?: string };
  events_delivered?: string[];
  events_requested?: string[];
  [k: string]: unknown;
}

export class SignalsReceiver {
  readonly #o: Required<Omit<SignalsReceiverOptions, 'headers' | 'tls' | 'subjectAttribute' | 'description' | 'pep' | 'addSubjects' | 'retryWindowMs' | 'retryListSize' | 'retryClockSkewMs' | 'failureTrackSize' | 'now'>> & SignalsReceiverOptions;
  readonly #retryWindow: number;
  readonly #retryListSize: number;
  readonly #retrySkew: number;
  readonly #failureTrackSize: number;
  /** SETs forgotten from `#failing` while still in their window, with their first failure: past it now. */
  readonly #pastWindow = new Map<string, number>();
  /** A retry pass ran out of budget, and that has been logged; ends at a pass that reached every entry. */
  #budgetSpent = false;
  readonly #now: () => number;
  /**
   * The SETs left for redelivery, by jti, oldest first: when each first failed, and which of its event
   * types have been applied (a redelivery does not apply them, or run their handlers, again).
   */
  readonly #failing = new Map<string, { first: number; done: Set<string>; captured: Map<string, Capture> }>();
  /** Events past the retry window, applied again at the start of every poll; oldest first. */
  #retry: RetryItem[] = [];
  /** A run of drops from the full retry list has been logged; ends when the list has room. */
  #retryDropping = false;
  readonly #index: SessionIndex;
  readonly #addSubjects: boolean;
  /** The PEP whose policy events this stream carries. Undefined unless it wants them. */
  readonly #pep: PolicyPep | undefined;
  /** `requested` or `excluded`, once start knows. A later `down` does not replace it. */
  #pepStream: EventStreamState | undefined;
  #config: Configuration | undefined;
  #stream: StreamConfig | undefined;
  #keys: Jwk[] = [];
  #keysAt = 0;
  #timer: NodeJS.Timeout | undefined;
  #running = false;
  /** The start in progress, shared by concurrent start() calls. */
  #starting: Promise<void> | undefined;
  /** Bumped by every start() and stop(): a loop or a start of an older generation stands down. */
  #generation = 0;
  /** The tail of each subject's Add/Remove calls, so the calls for one subject run one at a time. */
  readonly #subjectTails = new Map<string, Promise<void>>();
  /**
   * Sessions tracked while the receiver was not running: their subjects are added at start(). Keyed,
   * and their localId replaced, by the SHA-256 slot hash: only the person and email are needed.
   */
  readonly #beforeStart = new Map<string, TrackedSession>();
  /** The SETs applied here, by jti, most recent last; a redelivery of one is applied once. */
  readonly #applied = new Set<string>();
  #ack: string[] = [];
  #errs: Record<string, { err: string; description: string }> = {};
  readonly #handlers = new Map<string, Array<(e: SignalEvent) => void | Promise<void>>>();
  readonly #subjects: SubjectsHealth = { added: 0, removed: 0, refused: 0, failed: 0, lastError: '' };

  constructor(options: SignalsReceiverOptions) {
    if (!options || typeof options.onEndSessions !== 'function') throw new WsFedError('config', 'onEndSessions is required');
    if (!/^https?:\/\//.test(options.transmitter ?? '')) throw new WsFedError('config', 'transmitter must be an http(s) URL');
    if (options.addSubjects !== undefined && typeof options.addSubjects !== 'boolean') {
      throw new WsFedError('config', 'addSubjects must be true or false');
    }
    const requested = [...(options.eventsRequested ?? DEFAULT_EVENTS_REQUESTED)];
    let kept: PolicyPep | undefined;
    if (options.pep) {
      const client = options.tls?.key ? pemThumbprint(options.tls.key) : undefined;
      const pepKey = options.pep.keyThumbprint();
      if (client && pepKey && client === pepKey) {
        throw new WsFedError('config', 'the receiver\'s TLS client key is pep.assertionKey; the PEP needs a key of its own');
      }
      if (wantsEvents(options.pep)) {
        kept = options.pep;
        if (!requested.includes(POLICIES_CHANGED_EVENT)) requested.push(POLICIES_CHANGED_EVENT);
        const list = this.#handlers.get(POLICIES_CHANGED_EVENT) ?? [];
        list.push((event) => {
          try {
            kept!.onPolicyEvent(event.payload);
          } catch (err) {
            const line = `ssf: the PEP refused a policy event: ${(err as Error).message}`;
            if (options.log) options.log.warn(line);
            else console.warn(line);
          }
        });
        this.#handlers.set(POLICIES_CHANGED_EVENT, list);
      }
    }
    this.#o = {
      endOn: DEFAULT_ENDING_EVENTS,
      sessionIndex: options.sessionIndex ?? new MemorySessionIndex(),
      pollIntervalMs: 5000,
      maxEvents: 50,
      log: console,
      ...options,
      eventsRequested: requested,
      transmitter: trimTrailingSlashes(options.transmitter),
    } as never;
    this.#index = this.#o.sessionIndex;
    this.#retryWindow = count(options.retryWindowMs, DEFAULT_RETRY_WINDOW_MS, 'retryWindowMs', 0);
    this.#retryListSize = count(options.retryListSize, DEFAULT_RETRY_LIST_SIZE, 'retryListSize', 1);
    this.#failureTrackSize = count(options.failureTrackSize, DEFAULT_FAILURE_TRACK_SIZE, 'failureTrackSize', 1);
    this.#retrySkew = count(options.retryClockSkewMs, DEFAULT_RETRY_CLOCK_SKEW_MS, 'retryClockSkewMs', 0);
    this.#now = options.now ?? Date.now;
    this.#addSubjects = options.addSubjects !== false;
    this.#pep = kept;
  }

  /** The event types this receiver asks its stream for. */
  eventsRequested(): readonly string[] {
    return this.#o.eventsRequested;
  }

  /** Tracked, not untracked, not past its expiry, and not ended by an event. */
  async isTracked(localId: string): Promise<boolean> {
    return !!(await this.#index.has(localId));
  }

  /** What Add Subject and Remove Subject have done. */
  subjectsHealth(): SubjectsHealth {
    return { ...this.#subjects };
  }

  /** The stream the receiver is polling, once started. */
  get stream(): Readonly<StreamConfig> | undefined {
    return this.#stream;
  }

  /**
   * Remembers a local session's person and identity provider session, after a sign-in, and when
   * `addSubjects` is on and the receiver is running asks the transmitter to send events about that
   * person. The call never fails the sign-in.
   */
  async track(localId: string, login: WsFedLogin, expiresAt?: Date): Promise<void> {
    const session = trackedFrom(localId, login, {
      ...(this.#o.subjectAttribute ? { subjectAttribute: this.#o.subjectAttribute } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    });
    await this.#index.add(session);
    await this.#subjectCall(true, session);
  }

  /**
   * Forgets a local session, after a sign-out, and removes the subject when it was the last one. A
   * sign-out never fails on a key problem: a row this process cannot open is deleted without opening
   * it, and no Remove Subject is sent for it (the row named nobody this process could read). When even
   * the row cannot be found (the index key is not to hand), that is logged and the entry ends with its
   * lifetime.
   */
  async untrack(localId: string): Promise<void> {
    try {
      await this.#forget(localId);
    } catch (err) {
      if (!isKeyError(err)) throw err;
      try {
        await this.#index.remove(localId);
      } catch (again) {
        if (!isKeyError(again)) throw again;
        this.#o.log.warn(UNTRACK_KEY);
      }
    }
  }

  /** Adds a handler for one event type (`EVENT.*`), or `*` for every event. */
  on(type: string, handler: (event: SignalEvent) => void | Promise<void>): this {
    const list = this.#handlers.get(type) ?? [];
    list.push(handler);
    this.#handlers.set(type, list);
    return this;
  }

  async #call(method: string, url: string, body?: unknown): Promise<{ status: number; json: unknown }> {
    const headers: Record<string, string> = { accept: 'application/json', ...(await this.#o.headers?.()) };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const answer = await send(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }, this.#o.tls ?? {}, 'ssf');
    let json: unknown = undefined;
    if (answer.body) {
      try {
        json = JSON.parse(answer.body);
      } catch {
        json = answer.body;
      }
    }
    return { status: answer.status, json };
  }

  async #discover(): Promise<Configuration> {
    const url = `${this.#o.transmitter}/.well-known/ssf-configuration`;
    const r = await this.#call('GET', url);
    const c = r.json as Configuration;
    if (r.status !== 200 || !c || typeof c !== 'object' || !c.configuration_endpoint || !c.jwks_uri) {
      throw new WsFedError('ssf', `${url} answered ${r.status} without a usable transmitter configuration`);
    }
    if (c.delivery_methods_supported && !c.delivery_methods_supported.includes(POLL_METHOD)) {
      throw new WsFedError('ssf', 'the transmitter does not offer poll delivery (RFC 8936)');
    }
    return c;
  }

  async #jwks(force = false): Promise<Jwk[]> {
    if (!force && this.#keys.length && Date.now() - this.#keysAt < 3600_000) return this.#keys;
    const r = await this.#call('GET', this.#config!.jwks_uri);
    const keys = (r.json as { keys?: Jwk[] })?.keys;
    if (r.status !== 200 || !Array.isArray(keys)) throw new WsFedError('ssf', `the transmitter's JWKS answered ${r.status}`);
    this.#keys = keys;
    this.#keysAt = Date.now();
    return keys;
  }

  /** Finds this receiver's poll stream at the transmitter, or creates it. */
  async #ensureStream(): Promise<StreamConfig> {
    const endpoint = this.#config!.configuration_endpoint;
    const listed = await this.#call('GET', endpoint);
    if (listed.status === 200) {
      const all = Array.isArray(listed.json) ? listed.json as StreamConfig[] : listed.json ? [listed.json as StreamConfig] : [];
      const mine = all.find((s) => s?.delivery?.method === POLL_METHOD && s.stream_id);
      if (mine) return await this.#withRequestedEvents(mine, endpoint);
    } else if (listed.status !== 404) {
      throw new WsFedError('ssf', `listing the streams at ${endpoint} answered ${listed.status}: ${errorName(listed.json)}`);
    }
    const created = await this.#call('POST', endpoint, {
      delivery: { method: POLL_METHOD },
      events_requested: this.#o.eventsRequested,
      ...(this.#o.description ? { description: this.#o.description } : {}),
    });
    const s = created.json as StreamConfig;
    if (created.status !== 200 && created.status !== 201 || !s?.stream_id) {
      throw new WsFedError('ssf', `creating a stream at ${endpoint} answered ${created.status}: ${errorName(created.json)}`);
    }
    return s;
  }

  /**
   * A stream found rather than created can predate an event type this receiver asks for now.
   * PATCH merges the missing types in. A transmitter that refuses leaves the stream as it was;
   * the receiver still starts. Neither list present is treated as already requested.
   */
  async #withRequestedEvents(found: StreamConfig, endpoint: string): Promise<StreamConfig> {
    const requested = eventNames(found.events_requested) ?? eventNames(found.events_delivered);
    if (!requested) return found;
    const missing = this.#o.eventsRequested.filter((event) => !requested.includes(event));
    if (!missing.length) return found;
    const merged = [...requested, ...missing];
    try {
      const updated = await this.#call('PATCH', endpoint, { stream_id: found.stream_id, events_requested: merged });
      const next = updated.json as StreamConfig;
      if (updated.status === 200 && next?.stream_id === found.stream_id) {
        if (!next.delivery && found.delivery) next.delivery = found.delivery;
        return next;
      }
      this.#o.log.error(`ssf: adding ${missing.join(', ')} to stream ${found.stream_id} answered ${updated.status}: ${errorName(updated.json)}`);
    } catch (err) {
      this.#o.log.error(`ssf: adding ${missing.join(', ')} to stream ${found.stream_id} failed: ${(err as Error).message}`);
    }
    return found;
  }

  /**
   * Finds the transmitter and the stream, then polls until stop(). Concurrent calls share one start; a
   * call while running returns at once. A stop() before the start finishes wins: the receiver stays
   * stopped.
   */
  start(): Promise<void> {
    if (this.#running) return Promise.resolve();
    this.#starting ??= this.#startNow(++this.#generation).finally(() => {
      this.#starting = undefined;
    });
    return this.#starting;
  }

  async #startNow(generation: number): Promise<void> {
    const config = await this.#discover();
    if (generation !== this.#generation) return;
    this.#config = config;
    await this.#jwks(true);
    if (generation !== this.#generation) return;
    const stream = await this.#ensureStream();
    if (generation !== this.#generation) return;
    this.#stream = stream;
    if (!this.#stream.delivery?.endpoint_url) throw new WsFedError('ssf', 'the stream has no poll endpoint_url');
    if (this.#pep) {
      const state = this.#streamState(this.#stream);
      this.#pep.setEventStream(state);
      this.#pepStream = state;
    }
    this.#running = true;
    this.#o.log.info(`ssf: polling stream ${this.#stream.stream_id} at ${this.#stream.delivery.endpoint_url}, delivering ${(this.#stream.events_delivered ?? []).length} event type(s)`);
    // pep-policies-changed is about the application. Once people are added, a stream that names
    // subjects would drop it unless the application is named too, and that subject is never removed.
    if (this.#addSubjects && this.#pep) {
      const application = this.#pep.config()?.application;
      if (application) await this.#sendSubject(true, { format: 'opaque', id: application });
    }
    // The people who signed in before the receiver was running: their Add Subject was held back.
    const held = [...this.#beforeStart.values()];
    this.#beforeStart.clear();
    for (const session of held) await this.#subjectCall(true, session);
    if (generation !== this.#generation) return;
    void this.#loop(generation);
  }

  /**
   * Stops polling, and cancels a start in progress. A stopped receiver hears nothing: the PEP is told
   * the stream is down.
   */
  stop(): void {
    this.#generation += 1;
    this.#running = false;
    this.#reportPepStream('down');
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = undefined;
  }

  async #loop(generation: number): Promise<void> {
    if (!this.#running || generation !== this.#generation) return;
    let delay = this.#o.pollIntervalMs;
    try {
      const more = await this.pollOnce();
      if (more) delay = 0;
    } catch (err) {
      this.#o.log.warn(`ssf: poll failed: ${(err as Error).message}`);
      delay = Math.min(this.#o.pollIntervalMs * 4, 60_000);
    }
    // A stop(), or a stop() and start(), while that poll was in flight began another generation: this
    // loop stands down rather than arm a second timer beside the new loop's.
    if (this.#running && generation === this.#generation) this.#timer = setTimeout(() => void this.#loop(generation), delay);
  }

  #inflight: Promise<boolean> | undefined;

  /**
   * One poll: acknowledges what was handled since the last, handles what arrives. Answers whether more
   * is waiting. A call while a poll is in flight joins it rather than starting a second one: two
   * overlapping polls are both handed every SET not yet acknowledged, and would handle each twice.
   */
  pollOnce(): Promise<boolean> {
    this.#inflight ??= this.#pollNow().finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  async #pollNow(): Promise<boolean> {
    try {
      const more = await this.#pollBody();
      this.#reportPepStream(this.#pepStream);
      return more;
    } catch (err) {
      this.#reportPepStream('down');
      throw err;
    }
  }

  async #pollBody(): Promise<boolean> {
    await this.#applyRetryList();
    const url = this.#stream!.delivery!.endpoint_url!;
    const ack = this.#ack.splice(0);
    const setErrs = this.#errs;
    this.#errs = {};
    const r = await this.#call('POST', url, {
      maxEvents: this.#o.maxEvents,
      returnImmediately: true,
      ...(ack.length ? { ack } : {}),
      ...(Object.keys(setErrs).length ? { setErrs } : {}),
    });
    if (r.status !== 200) {
      this.#ack.unshift(...ack);
      Object.assign(this.#errs, setErrs);
      throw new WsFedError('ssf', `the poll answered ${r.status}: ${errorName(r.json)}`);
    }
    const body = (r.json ?? {}) as { sets?: Record<string, string>; moreAvailable?: boolean };
    for (const [jti, token] of Object.entries(body.sets ?? {})) {
      try {
        await this.#handle(jti, token);
        this.#ack.push(jti);
      } catch (err) {
        // The SET is valid, and the session index could not be read or changed (its store failed,
        // its key provider failed, or a row is under a key this process does not hold). Never
        // acknowledged. Within the retry window it is not reported either, so the transmitter delivers
        // it again: reporting it would make the transmitter drop a revocation (RFC 8936 section 2.4).
        // Past the window it is reported, and its events are kept here and applied at every poll.
        if (err instanceof Redeliver) {
          this.#leftForRedelivery(jti, err.remaining, err.failedType, err.unreadable ?? 'missing');
          continue;
        }
        // RFC 8936 section 2.4: a SET the receiver could not accept is reported, not acknowledged.
        const description = (err as Error).message;
        this.#o.log.warn(`ssf: SET ${jti} refused: ${description}`);
        this.#errs[jti] = { err: err instanceof WsFedError && err.code === 'signature' ? 'invalid_key' : 'invalid_request', description };
      }
    }
    return !!body.moreAvailable;
  }

  async #handle(jti: string, token: string): Promise<void> {
    let verified;
    try {
      verified = await verifyCompactJws(token, await this.#jwks());
    } catch (err) {
      // A key the receiver has not seen yet: read the JWKS again, once, and retry.
      if (!(err instanceof WsFedError) || !/publishes no|does not verify/.test(err.message)) throw err;
      verified = await verifyCompactJws(token, await this.#jwks(true));
    }
    const { header, payload } = verified;
    if (header.typ !== undefined && String(header.typ).toLowerCase() !== 'secevent+jwt') throw new WsFedError('validation', `the SET's typ is ${String(header.typ)}`);
    if (payload.iss !== this.#config!.issuer) throw new WsFedError('validation', `the SET was issued by ${String(payload.iss)}, not ${this.#config!.issuer}`);
    const want = ([] as string[]).concat(this.#stream!.aud ?? []);
    const aud = ([] as unknown[]).concat(payload.aud ?? []).map(String);
    if (want.length && !aud.some((a) => want.includes(a))) throw new WsFedError('validation', `the SET is for ${aud.join(', ')}, not this stream`);
    if (payload.jti !== undefined && payload.jti !== jti) throw new WsFedError('validation', 'the SET\'s jti is not the one it was delivered under');
    const events = payload.events as Record<string, Record<string, unknown>> | undefined;
    if (!events || typeof events !== 'object' || !Object.keys(events).length) throw new WsFedError('validation', 'the SET carries no events');

    // A redelivery of a SET already applied here, or whose events are on the retry list: acknowledged
    // again, applied once.
    if (this.#applied.has(jti) || this.#retry.some((item) => item.jti === jti)) return;
    const items: RetryItem[] = Object.entries(events).map(([type, body]) => ({
      jti, type, payload: body ?? {},
      subject: subjectOf(payload.sub_id ?? (body as Record<string, unknown>)?.subject, this.#config!.issuer),
      iat: typeof payload.iat === 'number' ? payload.iat : undefined,
      txn: typeof payload.txn === 'string' ? payload.txn : undefined,
    }));
    const failing = this.#failing.get(jti);
    const done = failing?.done ?? new Set<string>();
    // A redelivery of a SET that already failed here is bounded like a re-apply from the retry list:
    // only sessions created by the earlier of its iat and its first failure, plus the tolerance.
    const first = failing?.first ?? this.#pastWindow.get(jti);
    if (first !== undefined) for (const item of items) item.createdBy = this.#cutoff(item.iat, first);
    for (const item of items) {
      if (done.has(item.type)) continue;
      try {
        await this.#apply(item);
      } catch (err) {
        if (err instanceof Redeliver) {
          err.remaining = items.filter((i) => !done.has(i.type));
          err.failedType = item.type;
          this.#remember(jti, done, item.type, err.unreadable ?? 'missing');
        }
        throw err;
      }
      done.add(item.type);
    }
    this.#failing.delete(jti);
    this.#markApplied(jti);
  }

  /**
   * Applies one event: removes the sessions it names from the index and then tells the application,
   * when its type is in `endOn`, then runs its handlers. Throws `Redeliver` when the session index could
   * not be read or changed; the sessions it could read and remove are still handed to the application
   * first, and its handlers run only once every session it names was removed.
   */
  async #apply(item: RetryItem): Promise<void> {
    const { type, subject, jti } = item;
    const found = await indexStep(() => this.#sessionsFor(type, subject, item.createdBy));
    const ends = this.#o.endOn.includes(type) && found.ids.length > 0;
    let sessions = found.ids;
    let failed: Redeliver | undefined;
    if (ends) {
      // The library's own removals first: the application's callback cannot leave a session the event
      // ended in the index, and a removal that fails leaves the event for redelivery.
      const removed: string[] = [];
      for (const id of found.ids) {
        try {
          await indexStep(() => this.#forget(id));
          removed.push(id);
        } catch (err) {
          if (!(err instanceof Redeliver)) throw err;
          failed = err;
        }
      }
      sessions = removed;
    }
    const event: SignalEvent = {
      type, payload: item.payload, subject, jti, sessions, ended: ends && sessions.length > 0, iat: item.iat, txn: item.txn,
    };
    if (event.ended) {
      try {
        await this.#o.onEndSessions(sessions, event);
      } catch {
        // The SET was valid and the index no longer holds these sessions; the APPLICATION failed to end
        // its own. Logged, and the SET still acknowledged: reporting it would tell the transmitter a
        // valid SET was invalid, and redelivering it would find nothing left to end.
        this.#o.log.error(CALLBACK_FAILED);
        event.ended = false;
      }
    }
    if (failed) {
      // The sessions were listed; a removal failed.
      failed.unreadable = found.unreadable ?? [];
      throw failed;
    }
    // A row this process could not open matched: the sessions it could read are ended, and the event is
    // left for redelivery so that the rest are too.
    if (found.missed) {
      // Past the redelivery bound (an event from the retry list): the rows captured at its first
      // failure are deleted, each only while it still carries its sign-in marker; any other row this
      // process cannot open is a newer sign-in and is kept, and is no failure. When the first failure
      // could not list the person's sessions at all, this first listing becomes the capture, and the
      // event stays on the list: the captured rows are deleted at the next retry.
      if (item.captured === 'missing' && this.#index.discardUnreadable) {
        item.captured = found.unreadable ?? [];
        throw new Redeliver('the session index\'s key is not to hand');
      } else if (Array.isArray(item.captured) && this.#index.discardUnreadable) {
        const slots = new Set((found.unreadable ?? []).map((r) => r.slot));
        const mine = item.captured.filter((r) => slots.has(r.slot));
        if (mine.length) await indexStep(async () => this.#index.discardUnreadable!(mine));
      } else {
        const redeliver = new Redeliver('the session index\'s key is not to hand');
        redeliver.unreadable = found.unreadable;
        throw redeliver;
      }
    }
    // A handler's failure is the APPLICATION's, not the SET's: it is logged, the other handlers still
    // run, and the SET is still acknowledged. Reporting it in setErrs would tell the transmitter a valid
    // SET was invalid, and the transmitter drops what it is told is invalid.
    for (const h of [...(this.#handlers.get(type) ?? []), ...(this.#handlers.get('*') ?? [])]) {
      try {
        await h(event);
      } catch (err) {
        this.#o.log.error(`ssf: a handler for ${type} threw (SET ${jti} is still acknowledged): ${(err as Error).message}`);
      }
    }
  }

  #markApplied(jti: string): void {
    if (this.#applied.size >= MAX_APPLIED) this.#applied.delete(this.#applied.values().next().value!);
    this.#applied.add(jti);
  }

  /** Records a SET's first failure (once, with one fixed log line) and the event types already applied. */
  #remember(jti: string, done: Set<string>, type: string, unreadable: Capture): void {
    const known = this.#failing.get(jti);
    if (known) {
      known.done = done;
      // The rows are captured at the first failure that could list them: one written since is a newer
      // sign-in. A failure that could not list them leaves the capture missing.
      const had = known.captured.get(type);
      if (had === undefined || had === 'missing') known.captured.set(type, unreadable);
      return;
    }
    // Forgotten while in its window: it is past the window now, and was logged when it first failed.
    if (this.#pastWindow.has(jti)) return;
    if (this.#failing.size >= this.#failureTrackSize) {
      const [oldest, record] = this.#failing.entries().next().value!;
      this.#failing.delete(oldest);
      if (this.#pastWindow.size >= this.#failureTrackSize) this.#pastWindow.delete(this.#pastWindow.keys().next().value!);
      this.#pastWindow.set(oldest, record.first);
    }
    this.#failing.set(jti, { first: this.#now(), done, captured: new Map([[type, unreadable]]) });
    this.#o.log.warn(LEFT_FOR_REDELIVERY);
  }

  /** The earliest of a SET's iat and its first failure here, plus the clock tolerance (milliseconds). */
  #cutoff(iat: number | undefined, first: number): number {
    return (iat === undefined ? first : Math.min(iat * 1000, first)) + this.#retrySkew;
  }

  /**
   * A valid SET whose sessions could not all be ended: never acknowledged. Within the retry window of
   * its first failure it is not reported either, and the transmitter delivers it again. Past the window
   * it is reported in `setErrs` and its remaining events go on the retry list.
   */
  #leftForRedelivery(jti: string, remaining: RetryItem[], failedType: string | undefined, unreadable: Capture): void {
    const failing = this.#failing.get(jti);
    const forgotten = this.#pastWindow.get(jti);
    const first = failing?.first ?? forgotten ?? this.#now();
    // A SET forgotten from the first-failure map is past the window, whatever its age; so is one whose
    // iat is older than the window, though this receiver has never seen it fail before.
    const iat = remaining.find((item) => item.iat !== undefined)?.iat;
    const old = iat !== undefined && this.#now() - iat * 1000 > this.#retryWindow;
    if (forgotten === undefined && !old && this.#now() - first < this.#retryWindow) return;
    this.#failing.delete(jti);
    this.#pastWindow.delete(jti);
    this.#errs[jti] = { err: 'invalid_request', description: REFUSED_FOR_RETRY };
    for (const listed of remaining) {
      // The earlier of the SET's iat and its first failure here: an iat that is skewed late, or missing,
      // cannot widen what a late re-apply ends.
      // The rows captured at its first failure here; for a SET this receiver no longer remembers, the
      // rows of this failure, which is the first it knows of. An event not yet looked up has listed
      // nothing: its capture is missing.
      const captured = failing?.captured.get(listed.type) ?? (listed.type === failedType ? unreadable : 'missing');
      const life = this.#index.absoluteLifetime;
      const deadline = first + this.#retryWindow + (life && life > 0 ? life : RETRY_DEADLINE_LIFETIME_MS) + 60_000;
      const item = { ...listed, createdBy: this.#cutoff(listed.iat, first), captured, deadline };
      if (this.#retry.length >= this.#retryListSize) {
        this.#retry.shift();
        if (!this.#retryDropping) this.#o.log.error(RETRY_LIST_FULL);
        this.#retryDropping = true;
      }
      this.#retry.push(item);
    }
  }

  /**
   * Applies the retry list again, within a budget per poll: at most 100 entries or 2 seconds, from the
   * front. One that succeeds leaves the list; one that fails goes to the back, so the next poll starts
   * with the entries this one did not reach. Running out of budget is logged once per run of polls.
   */
  async #applyRetryList(): Promise<void> {
    if (!this.#retry.length) return;
    // An event past its deadline is dropped before anything is applied: every session it could name
    // has ended by then. One line per pass that drops any.
    const now = this.#now();
    const live = this.#retry.filter((item) => item.deadline === undefined || item.deadline >= now);
    if (live.length < this.#retry.length) {
      this.#retry = live;
      this.#o.log.warn(RETRY_DEADLINE);
      if (!live.length) return;
    }
    const started = this.#now();
    const waiting = this.#retry.length;
    const budget = Math.min(waiting, RETRY_BUDGET_ENTRIES);
    let tried = 0;
    while (tried < budget && this.#now() - started < RETRY_BUDGET_MS) {
      const item = this.#retry.shift()!;
      tried += 1;
      try {
        await this.#apply(item);
      } catch (err) {
        if (!(err instanceof Redeliver)) this.#o.log.error('ssf: applying a listed event again failed');
        this.#retry.push(item);
        continue;
      }
      if (!this.#retry.some((i) => i.jti === item.jti)) this.#markApplied(item.jti);
    }
    if (tried < waiting) {
      if (!this.#budgetSpent) this.#o.log.warn(RETRY_BUDGET_SPENT);
      this.#budgetSpent = true;
    } else {
      this.#budgetSpent = false;
    }
    if (this.#retry.length < this.#retryListSize) this.#retryDropping = false;
  }

  /** The events on the retry list, applied again at every poll. */
  get retryListLength(): number {
    return this.#retry.length;
  }

  /**
   * The local sessions an event names. A CAEP session-revoked with an IdP session names only the local
   * sessions started from it. Every other event names every local session of the person (by subject,
   * then email), whatever session a complex subject also names: an account event is about the account.
   * An account event whose subject names only a session is about the person who owns that session:
   * it names every local session of each owner the index knows, and only the session's own local
   * sessions when it knows none (or the index has no `lookup`, which answers owners).
   */
  async #sessionsFor(type: string, subject: SubjectRef, createdBy?: number): Promise<SessionLookup> {
    if (type === EVENT.verification || type === EVENT.streamUpdated) return { ids: [], missed: false };
    if (type === EVENT.sessionRevoked && subject.idpSession) return this.#lookup('idpSession', subject.idpSession, createdBy);
    if (subject.person) return this.#lookup('person', subject.person, createdBy);
    if (subject.email) return this.#lookup('email', subject.email, createdBy);
    if (subject.idpSession) return this.#ownersOf(subject.idpSession, createdBy);
    return { ids: [], missed: false };
  }

  /** Every local session of the people who own this IdP session's local sessions; just those when none is known. */
  async #ownersOf(idpSession: string, createdBy?: number): Promise<SessionLookup> {
    const named = await this.#lookup('idpSession', idpSession, createdBy);
    const ids = new Set(named.ids);
    let missed = named.missed;
    const unreadable = [...(named.unreadable ?? [])];
    const seen = new Set<string>();
    for (const owner of named.owners ?? []) {
      const [field, value]: [SessionField, string] | [undefined, undefined] = owner.person !== undefined
        ? ['person', owner.person] : owner.email !== undefined ? ['email', owner.email] : [undefined, undefined];
      if (!field || seen.has(`${field}\u0000${value}`)) continue;
      seen.add(`${field}\u0000${value}`);
      const all = await this.#lookup(field, value, createdBy);
      for (const id of all.ids) ids.add(id);
      missed ||= all.missed;
      for (const row of all.unreadable ?? []) if (!unreadable.some((r) => r.slot === row.slot)) unreadable.push(row);
    }
    // A session row this process cannot open still names its owner by the clear hash of their subject
    // (else their email): followed without opening it, to the owner's other sessions.
    if (this.#index.lookupHashed) {
      for (const row of named.unreadable ?? []) {
        const [field, hash]: ['person' | 'email', string] | [undefined, undefined] = row.personHash !== undefined
          ? ['person', row.personHash] : row.emailHash !== undefined ? ['email', row.emailHash] : [undefined, undefined];
        if (!field || seen.has(`#${field}\u0000${hash}`)) continue;
        seen.add(`#${field}\u0000${hash}`);
        const all = await this.#index.lookupHashed(field, hash, createdBy === undefined ? undefined : { createdBy });
        for (const id of all.ids) ids.add(id);
        missed ||= all.missed;
        for (const r of all.unreadable ?? []) if (!unreadable.some((u) => u.slot === r.slot)) unreadable.push(r);
      }
    }
    return { ids: [...ids], missed, unreadable };
  }

  /**
   * The index's `lookup` when it has one; otherwise its three lookups, where a miss throws. Those know
   * nothing of when a session was created, so `createdBy` needs an index with `lookup`.
   */
  async #lookup(field: SessionField, value: string, createdBy?: number): Promise<SessionLookup> {
    if (this.#index.lookup) return await this.#index.lookup(field, value, createdBy === undefined ? undefined : { createdBy });
    const ids = field === 'person' ? await this.#index.byPerson(value)
      : field === 'email' ? await this.#index.byEmail(value)
        : await this.#index.byIdpSession(value);
    return { ids, missed: false };
  }

  async #forget(localId: string): Promise<void> {
    this.#beforeStart.delete(slotKey(undefined, localId));
    const session = await this.#index.take(localId);
    if (!session) return;
    await this.#subjectCall(false, session);
  }

  /**
   * The live sessions the index still holds for this session's person (by subject, else email). The
   * lookups answer ended entries too, for revocations; one that has ended is no reason to keep the
   * subject on the stream.
   */
  async #othersOf(session: TrackedSession): Promise<string[]> {
    const ids = session.person ? await this.#index.byPerson(session.person)
      : session.email ? await this.#index.byEmail(session.email) : [];
    const live: string[] = [];
    for (const id of ids) if (await this.#index.has(id)) live.push(id);
    return live;
  }

  /**
   * Add Subject or Remove Subject for a tracked person. Never retried, never an error to the caller.
   * The calls for one subject run one at a time, and each decides when its turn comes: an Add only while
   * the person still has a session here, a Remove only when they have none. Without that, a sign-out and
   * a sign-in of the same person at once could send Remove after Add (or decide Remove from a stale
   * read), and leave the stream without a person who is signed in.
   */
  async #subjectCall(add: boolean, session: TrackedSession): Promise<void> {
    if (!this.#addSubjects) return;
    if (!this.#running) {
      // Held for start(), which adds it. A Remove needs nothing: the subject was never added.
      if (add) {
        const held = slotKey(undefined, session.localId);
        if (this.#beforeStart.size >= MAX_HELD && !this.#beforeStart.has(held)) {
          this.#beforeStart.delete(this.#beforeStart.keys().next().value!);
        }
        this.#beforeStart.set(held, { ...session, localId: held });
      }
      return;
    }
    const issuer = this.#config?.issuer ?? '';
    const subject = subjectForSession(session, issuer);
    if (!subject) return;
    const key = JSON.stringify(subject);
    const previous = this.#subjectTails.get(key) ?? Promise.resolve();
    const mine = previous.then(async () => {
      const present = (await this.#othersOf(session)).length > 0;
      if (add === present) await this.#sendSubject(add, subject);
    }).catch((err: unknown) => {
      this.#o.log.error(`ssf: a subject call failed: ${(err as Error).message}`);
    });
    this.#subjectTails.set(key, mine);
    try {
      await mine;
    } finally {
      if (this.#subjectTails.get(key) === mine) this.#subjectTails.delete(key);
    }
  }

  /** Add Subject or Remove Subject for `subject` on this stream, once. Counted, never thrown. */
  async #sendSubject(add: boolean, subject: Record<string, string>): Promise<void> {
    const name = add ? 'add_subject_endpoint' : 'remove_subject_endpoint';
    const endpoint = typeof this.#config?.[name] === 'string' ? this.#config[name] : '';
    const streamId = this.#stream?.stream_id ?? '';
    if (!endpoint || !streamId) return;
    const body: Record<string, unknown> = { stream_id: streamId, subject };
    if (add) body.verified = true;
    const what = add ? 'adding' : 'removing';
    try {
      const outcome = await this.#call('POST', endpoint, body);
      if (outcome.status >= 200 && outcome.status < 300) {
        if (add) this.#subjects.added += 1;
        else this.#subjects.removed += 1;
        return;
      }
      const line = `ssf: ${what} a subject (${subject.format}) on stream ${streamId} answered ${outcome.status}: ${errorName(outcome.json)}`;
      if (outcome.status >= 400 && outcome.status < 500) this.#subjects.refused += 1;
      else this.#subjects.failed += 1;
      this.#subjects.lastError = line;
      if (outcome.status === 403) this.#o.log.warn(line);
      else this.#o.log.error(line);
    } catch (err) {
      const line = `ssf: ${what} a subject (${subject.format}) on stream ${streamId} failed: ${(err as Error).message}`;
      this.#subjects.failed += 1;
      this.#subjects.lastError = line;
      this.#o.log.error(line);
    }
  }

  #reportPepStream(state: EventStreamState | undefined): void {
    if (this.#pep && state) this.#pep.setEventStream(state);
  }

  /** `events_delivered` if it is a list, else `events_requested`, else requested (neither list is present). */
  #streamState(stream: StreamConfig): EventStreamState {
    const delivered = eventNames(stream.events_delivered);
    if (delivered) return delivered.includes(POLICIES_CHANGED_EVENT) ? 'requested' : 'excluded';
    const requested = eventNames(stream.events_requested);
    if (requested) return requested.includes(POLICIES_CHANGED_EVENT) ? 'requested' : 'excluded';
    return 'requested';
  }

  /** Asks the transmitter to send a verification event (SSF 1.0 section 8.1.4.2), to prove the stream end to end. */
  async verify(state?: string): Promise<void> {
    const endpoint = this.#config?.verification_endpoint;
    if (typeof endpoint !== 'string') throw new WsFedError('ssf', 'the transmitter publishes no verification_endpoint');
    const r = await this.#call('POST', endpoint, { stream_id: this.#stream!.stream_id, ...(state ? { state } : {}) });
    if (r.status !== 200 && r.status !== 204) throw new WsFedError('ssf', `verification answered ${r.status}`);
  }
}

/** A failure of the session index's key provider, or a row under a key this process does not hold. */
function isKeyError(err: unknown): boolean {
  return err instanceof WsFedError && err.code === 'cache_key_unavailable';
}

/** A whole number option at least `min`, or the default. */
function count(v: number | undefined, fallback: number, name: string, min: number): number {
  if (v === undefined) return fallback;
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min) throw new WsFedError('config', `${name} must be a whole number, at least ${min}`);
  return v;
}

function eventNames(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.filter((item) => item !== undefined && item !== null).map(String);
}

/**
 * What an error answer says, for a message or a log line: its `err` or `error` code when that is a
 * short token, else nothing. Never the body itself, which may echo a credential or a subject.
 */
function errorName(json: unknown): string {
  const o = json && typeof json === 'object' ? json as Record<string, unknown> : {};
  const code = typeof o.err === 'string' ? o.err : typeof o.error === 'string' ? o.error : '';
  return /^[A-Za-z0-9_.-]{1,64}$/.test(code) ? code : '(no error code)';
}

/** The subject identifier events about this session's person carry: `iss_sub`, else `email`. */
function subjectForSession(session: TrackedSession, issuer: string): Record<string, string> | undefined {
  if (session.person && issuer) return { format: 'iss_sub', iss: issuer, sub: session.person };
  if (session.email) return { format: 'email', email: session.email };
  return undefined;
}
