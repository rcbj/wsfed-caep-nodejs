// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Which of the application's own sessions belong to which person, and to which identity provider
// session. A Shared Signals event names the identity provider's view of things — a person by their
// subject, a session by the identity provider's session id (the assertion's SessionIndex) — and this is the
// table that turns that into the application's sessions to end.

import { randomBytes } from 'node:crypto';
import { open, RandomCacheKeyProvider, redacted, seal, slotKey, type CacheKeyProvider } from '../cache-crypto.ts';
import { WsFedError } from '../errors.ts';
import type { WsFedLogin } from '../token.ts';

/** What one of the application's sessions is known by, read from the WS-Federation sign-in that started it. */
export interface TrackedSession {
  /** The application's own session id (its cookie's session, its database row). */
  localId: string;
  /** The person's subject at the identity provider (e.g. `urn:uuid:…`), or undefined if the assertion did not carry it. */
  person?: string | undefined;
  /** The person's email address, for events whose subject is an `email`. Compared without case. */
  email?: string | undefined;
  /** The identity provider's session id: the assertion's SessionIndex. */
  idpSession?: string | undefined;
  /** When the application's session ends anyway; the index forgets it then. */
  expiresAt?: Date | undefined;
}

/**
 * Where the receiver looks up sessions. The default is one process's memory; an application that runs
 * several processes gives every one of them the same index (a database table, Redis), so that an event
 * one process receives ends a session another process created.
 */
export interface SessionIndex {
  add(session: TrackedSession): void | Promise<void>;
  remove(localId: string): void | Promise<void>;
  byPerson(person: string): string[] | Promise<string[]>;
  byEmail(email: string): string[] | Promise<string[]>;
  byIdpSession(idpSession: string): string[] | Promise<string[]>;
  /** Tracked, not expired. The receiver's `isTracked` and `decideSession` read this. */
  has(localId: string): boolean | Promise<boolean>;
  /** Removes the session and returns it, or undefined when it was not tracked or had expired. */
  take(localId: string): TrackedSession | undefined | Promise<TrackedSession | undefined>;
  /**
   * Optional: the sessions whose `field` is `value`, like `byPerson`, `byEmail` and `byIdpSession`, and
   * whether a row matched that this process could not open (`missed`) instead of throwing for it. The
   * receiver ends the sessions it could read, and leaves the event for redelivery when `missed`. Without
   * it the receiver uses the three lookups, and one unreadable row stops the whole lookup.
   */
  lookup?(field: SessionField, value: string, options?: LookupOptions): SessionLookup | Promise<SessionLookup>;
  /**
   * Optional: deletes rows this process cannot open, each only while it still carries the sign-in
   * marker it was captured with (or, for a row written without one, the same version), by
   * compare-and-delete. The receiver calls it for an event past its redelivery bound, with the rows it
   * captured when the event first failed. Answers how many it deleted.
   */
  discardUnreadable?(rows: UnreadableRow[]): number | Promise<number>;
  /**
   * Optional: like `lookup`, by the hash a row carries in its clear `person` or `email` column (an
   * `UnreadableRow`'s `personHash` or `emailHash`), so the owner of a row this process cannot open can
   * still be followed to their other sessions. A row whose entry contradicts its column carries no
   * `personHash` or `emailHash`, so it is never followed.
   */
  lookupHashed?(field: 'person' | 'email', hash: string, options?: LookupOptions): SessionLookup | Promise<SessionLookup>;
  /** Optional: the index's absolute lifetime in milliseconds (0 is off); the receiver's retry deadline reads it. */
  readonly absoluteLifetime?: number | undefined;
}

/**
 * A row a lookup matched and could not open, as it can be known without opening it: its slot, its
 * version, and the write-once marker of the sign-in that created it.
 */
export interface UnreadableRow {
  slot: string;
  version: number;
  marker?: string | undefined;
  /**
   * The row's clear `person` and `email` columns: hashes, never the values. Only for a row that could
   * not be opened; a row that opened and whose entry contradicts the column it was found by carries
   * neither, since those columns are not to be trusted.
   */
  personHash?: string | undefined;
  emailHash?: string | undefined;
}

/** What `SessionIndex.lookup` is asked. */
export interface LookupOptions {
  /**
   * Only sessions created at or before this time (milliseconds; a session's creation time is taken in
   * whole seconds, as a SET's `iat` is): an old event never ends a later sign-in.
   */
  createdBy?: number | undefined;
}

/** What `SessionIndex.lookup` answers. */
export interface SessionLookup {
  /** The local sessions that matched and opened. */
  ids: string[];
  /** A matching row is under a key this process does not hold (it is kept). */
  missed: boolean;
  /**
   * Optional: who owns the matching sessions, as each entry recorded them (the person's subject, else
   * their email). The receiver reads it to turn an account event that names only a session into every
   * session of that session's owner.
   */
  owners?: Array<{ person?: string | undefined; email?: string | undefined }> | undefined;
  /** Optional: the matching rows this process could not open (`missed`), for `discardUnreadable`. */
  unreadable?: UnreadableRow[] | undefined;
}

/** Which secondary index a lookup reads. */
export type SessionField = 'person' | 'email' | 'idpSession';

/**
 * One row of a session store. `data` is the entry: sealed (`{ v: 1, kid, nonce, ct }`) when the index
 * has a key provider, plain JSON otherwise. `slot` and the three index members are hashes, never the
 * raw values. `notAfter` (milliseconds) is the earliest of the entry's ends (assertion, absolute
 * lifetime, idle timeout as of its last write), plain and identifier-free, so a store's size bound can
 * evict ended rows first without opening any. `marker` is a random id written once, when a sign-in
 * creates the row, and kept by every later write of it (an idle-time write-back, a re-seal under a new
 * key), so a row this process cannot open can still be told from a newer sign-in in the same slot.
 * A store keeps it as a plain column; a row written before it existed has none.
 */
export interface SessionRow {
  slot: string;
  version: number;
  data: string;
  person?: string | undefined;
  email?: string | undefined;
  idpSession?: string | undefined;
  notAfter?: number | undefined;
  marker?: string | undefined;
}

/** A row as it is written; the store gives it its version. */
export type SessionRowInput = Omit<SessionRow, 'version'>;

/**
 * Where a `StoredSessionIndex` keeps its rows: a table, Redis, or `MemorySessionStore`. Every process
 * that should see an event's effect uses the same store (and the same `cacheKeyProvider`).
 */
export interface SessionStore {
  get(slot: string): SessionRow | undefined | Promise<SessionRow | undefined>;
  /**
   * Inserts or replaces the row, with a version never given before for that slot, even after a delete
   * (a sequence, or a random generation mixed into it), so a compare-and-set that read an old entry
   * fails on its successor.
   */
  put(row: SessionRowInput): void | Promise<void>;
  /** Removes the row (only while its version is `expectedVersion`, when that is given). True when it removed it. */
  delete(slot: string, expectedVersion?: number): boolean | Promise<boolean>;
  /** The rows whose `field` holds this hash. */
  find(field: SessionField, hash: string): SessionRow[] | Promise<SessionRow[]>;
  /**
   * Optional: replaces the row only while its version is `expectedVersion`, giving it
   * a greater version. Without it the index falls back to read, compare, write.
   */
  compareAndSet?(slot: string, expectedVersion: number, next: SessionRowInput): boolean | Promise<boolean>;
}

/** What `MemorySessionStore` does at its bound when every row is live. */
export type WhenFull = 'drop-oldest' | 'refuse';

/** Options of `MemorySessionStore`. */
export interface MemorySessionStoreOptions {
  /** At most this many rows. Default 100,000. */
  max?: number | undefined;
  /**
   * At the bound with every row live: `drop-oldest` (the default, as before) drops the oldest row, and
   * a revocation then misses that session; `refuse` (opt-in) throws and keeps every row.
   */
  whenFull?: WhenFull | undefined;
  /** Where the one warning per run of drops goes. Default console. */
  log?: Pick<Console, 'warn'> | undefined;
}

const DROP_WARNING = 'wsfed-caep-nodejs: the session index is full of live sessions; the oldest are dropped, and isTracked() answers false for them, and a revocation will not reach them. Raise max, or set whenFull: \'refuse\'';

/**
 * The built-in store: one process's memory, at most `max` rows. An insert that would pass the bound
 * evicts rows past their `notAfter` first, earliest first (a heap, O(log n) each, opening no entry).
 * When every row is live, `whenFull` decides: drop the oldest row by insertion order (the default, with
 * one warning per run of drops), or refuse the insert. It makes its own random cache key when it is
 * built, so several `MemorySessionIndex` instances over one store share it without configuration.
 */
export class MemorySessionStore implements SessionStore {
  readonly #rows = new Map<string, SessionRow>();
  readonly #by: Record<SessionField, Map<string, Set<string>>> = { person: new Map(), email: new Map(), idpSession: new Map() };
  readonly #max: number;
  /** Min-heap of [notAfter, slot, version]; an item whose row has changed or gone is skipped. */
  #ends: Array<[number, string, number]> = [];
  readonly #key = new RandomCacheKeyProvider();
  /**
   * One sequence for every write, starting at a random point, so a version is never given twice: not
   * after a delete (a compare-and-set that read the old entry cannot land on its successor), and not by
   * another store instance.
   */
  #version = randomBytes(4).readUInt32BE() * 2 ** 20;
  readonly #whenFull: WhenFull;
  readonly #log: Pick<Console, 'warn'>;
  /** A run of drops is under way, and has been warned about; ends at an insert that found room. */
  #dropping = false;

  constructor(options: number | MemorySessionStoreOptions = {}) {
    const o = typeof options === 'number' ? { max: options } : options;
    this.#max = o.max ?? 100_000;
    if (o.whenFull !== undefined && o.whenFull !== 'drop-oldest' && o.whenFull !== 'refuse') {
      throw new TypeError("whenFull must be 'drop-oldest' or 'refuse'");
    }
    this.#whenFull = o.whenFull ?? 'drop-oldest';
    this.#log = o.log ?? console;
    redacted(this, 'MemorySessionStore');
  }

  /** The random key entries in this store are sealed with by default. */
  get defaultKeyProvider(): CacheKeyProvider {
    return this.#key;
  }

  get size(): number {
    return this.#rows.size;
  }

  /** The bound this store was made with. */
  get max(): number {
    return this.#max;
  }

  /** What this store does at its bound when every row is live. */
  get whenFull(): WhenFull {
    return this.#whenFull;
  }

  get(slot: string): SessionRow | undefined {
    const row = this.#rows.get(slot);
    return row && { ...row };
  }

  put(row: SessionRowInput): void {
    if (!this.#rows.has(row.slot)) {
      if (this.#rows.size >= this.#max) this.#evictEnded(Date.now());
      if (this.#rows.size < this.#max) {
        this.#dropping = false;
      } else if (this.#whenFull === 'refuse') {
        throw new Error(`the session index holds ${this.#max} live sessions and cannot record another`);
      } else {
        if (!this.#dropping) this.#log.warn(DROP_WARNING);
        this.#dropping = true;
        while (this.#rows.size >= this.#max) this.#drop(this.#rows.keys().next().value!);
      }
    }
    this.#drop(row.slot);
    this.#write({ ...row, version: ++this.#version });
  }

  delete(slot: string, expectedVersion?: number): boolean {
    const row = this.#rows.get(slot);
    if (!row || (expectedVersion !== undefined && row.version !== expectedVersion)) return false;
    this.#drop(slot);
    return true;
  }

  compareAndSet(slot: string, expectedVersion: number, next: SessionRowInput): boolean {
    const row = this.#rows.get(slot);
    if (!row || row.version !== expectedVersion) return false;
    this.#drop(slot);
    this.#write({ ...next, slot, version: Math.max(expectedVersion + 1, ++this.#version) });
    return true;
  }

  find(field: SessionField, hash: string): SessionRow[] {
    return [...(this.#by[field].get(hash) ?? [])].map((s) => ({ ...this.#rows.get(s)! }));
  }

  /** Drops rows whose notAfter has passed, earliest first, until there is room. */
  #evictEnded(now: number): void {
    while (this.#rows.size >= this.#max && this.#ends.length) {
      const [at, slot, version] = this.#ends[0]!;
      const row = this.#rows.get(slot);
      if (row && row.version === version && row.notAfter === at) {
        if (at > now) return;
        this.#drop(slot);
      }
      this.#pop();
    }
  }

  #push(item: [number, string, number]): void {
    const h = this.#ends;
    h.push(item);
    let i = h.length - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (h[p]![0] <= h[i]![0]) break;
      [h[p], h[i]] = [h[i]!, h[p]!];
      i = p;
    }
  }

  #pop(): void {
    const h = this.#ends;
    const last = h.pop()!;
    if (!h.length) return;
    h[0] = last;
    let i = 0;
    for (;;) {
      const l = 2 * i + 1;
      const r = l + 1;
      let m = i;
      if (l < h.length && h[l]![0] < h[m]![0]) m = l;
      if (r < h.length && h[r]![0] < h[m]![0]) m = r;
      if (m === i) return;
      [h[m], h[i]] = [h[i]!, h[m]!];
      i = m;
    }
  }

  #write(row: SessionRow): void {
    this.#rows.set(row.slot, row);
    if (row.notAfter !== undefined) {
      // Items of rewritten rows are stale: rebuild once they outnumber the rows.
      if (this.#ends.length > 2 * this.#rows.size + 1024) {
        const live = this.#ends.filter(([at, slot, version]) => {
          const r = this.#rows.get(slot);
          return r && r.version === version && r.notAfter === at;
        });
        this.#ends = [];
        for (const item of live) this.#push(item);
      }
      this.#push([row.notAfter, row.slot, row.version]);
    }
    for (const f of ['person', 'email', 'idpSession'] as const) {
      const h = row[f];
      if (h === undefined) continue;
      const set = this.#by[f].get(h) ?? new Set<string>();
      set.add(row.slot);
      this.#by[f].set(h, set);
    }
  }

  #drop(slot: string): void {
    const row = this.#rows.get(slot);
    if (!row) return;
    this.#rows.delete(slot);
    for (const f of ['person', 'email', 'idpSession'] as const) {
      const h = row[f];
      if (h === undefined) continue;
      const set = this.#by[f].get(h);
      set?.delete(slot);
      if (set && !set.size) this.#by[f].delete(h);
    }
  }
}

/** Options of `StoredSessionIndex` and `MemorySessionIndex`. */
export interface SessionIndexOptions {
  /**
   * The keys entries are sealed and slots hashed with. Default: for the built-in `MemorySessionStore`,
   * its own random key; for any other store, none (entries plain JSON, slots SHA-256, one warning).
   */
  cacheKeyProvider?: CacheKeyProvider | undefined;
  /** Opt-in: an entry not read by `has()` for this long is no session (milliseconds). Default 0, off. */
  idleTimeout?: number | undefined;
  /** An entry older than this is no session (milliseconds). Default 30 days; 0 is off. */
  absoluteLifetime?: number | undefined;
  /** Bound into every hash and every entry's authenticated data. Default `wsfed-caep-nodejs/sessions`. */
  namespace?: string | undefined;
  /** Where the one warning goes. Default console. */
  log?: Pick<Console, 'warn'> | undefined;
  /** The clock, in milliseconds. Default `Date.now`. */
  now?: (() => number) | undefined;
}

/** Off: an index entry has no idle timeout unless `idleTimeout` sets one. */
export const DEFAULT_IDLE_TIMEOUT = 0;
export const DEFAULT_ABSOLUTE_LIFETIME = 30 * 24 * 3600_000;
/** `lastUsedAt` is written back at most this often. */
const TOUCH_MS = 60_000;

type Maybe<T> = T | Promise<T>;

function then<T, U>(v: Maybe<T>, f: (t: T) => Maybe<U>): Maybe<U> {
  return v instanceof Promise ? v.then(f) : f(v);
}

function quietly(v: Maybe<unknown>): void {
  if (v instanceof Promise) v.catch(() => {});
}

interface Entry {
  localId: string;
  person?: string | undefined;
  email?: string | undefined;
  idpSession?: string | undefined;
  expiresAt?: number | undefined;
  createdAt: number;
  lastUsedAt: number;
}

/** The index over a store: synchronous when the store is, asynchronous when it is not. */
class IndexCore {
  readonly #store: SessionStore;
  readonly #key: CacheKeyProvider | undefined;
  readonly #ns: string;
  readonly #idle: number;
  readonly #absolute: number;
  readonly #now: () => number;

  constructor(store: SessionStore, options: SessionIndexOptions) {
    this.#store = store;
    this.#key = options.cacheKeyProvider ?? (store instanceof MemorySessionStore ? store.defaultKeyProvider : undefined);
    this.#ns = options.namespace ?? 'wsfed-caep-nodejs/sessions';
    this.#idle = lifetime(options.idleTimeout, DEFAULT_IDLE_TIMEOUT, 'idleTimeout');
    this.#absolute = lifetime(options.absoluteLifetime, DEFAULT_ABSOLUTE_LIFETIME, 'absoluteLifetime');
    this.#now = options.now ?? Date.now;
    if (!this.#key) {
      (options.log ?? console).warn('wsfed-caep-nodejs: the session index\'s store has no cacheKeyProvider, so its entries are stored unencrypted; set cacheKeyProvider to seal them');
    }
  }

  #hash(what: string, value: string | undefined): string | undefined {
    return value === undefined ? undefined : slotKey(this.#key, `${this.#ns}\u0000${what}\u0000${value}`);
  }

  #slot(localId: string): string {
    return this.#hash('session', localId)!;
  }

  #row(slot: string, e: Entry, marker: string | undefined): SessionRowInput {
    const text = JSON.stringify(e);
    const ends = [
      e.expiresAt,
      this.#absolute ? e.createdAt + this.#absolute : undefined,
      this.#idle ? e.lastUsedAt + this.#idle : undefined,
    ].filter((x): x is number => x !== undefined);
    return {
      slot,
      data: this.#key ? seal(this.#key, this.#ns, slot, text) : text,
      person: this.#hash('person', e.person),
      email: this.#hash('email', e.email),
      idpSession: this.#hash('idpSession', e.idpSession),
      notAfter: ends.length ? Math.min(...ends) : undefined,
      ...(marker === undefined ? {} : { marker }),
    };
  }

  /** Whether an entry has passed any of its ends. */
  #ended(e: Entry, now: number): boolean {
    return (e.expiresAt !== undefined && e.expiresAt <= now)
      || (this.#absolute !== 0 && e.createdAt + this.#absolute <= now)
      || (this.#idle !== 0 && e.lastUsedAt + this.#idle <= now);
  }

  /** The entry, or throws when its key is not to hand (the row stays); `bad` for a worthless row. */
  #opened(row: SessionRow): Entry | 'bad' {
    const d = this.#decode(row);
    if (d === 'miss') throw new WsFedError('cache_key_unavailable', 'an index entry is sealed under a key this process does not hold');
    return d;
  }

  #decode(row: SessionRow): Entry | 'bad' | 'miss' {
    let text = row.data;
    if (this.#key) {
      const opened = open(this.#key, this.#ns, row.slot, row.data);
      if (opened === 'bad' || opened === 'miss') return opened;
      text = opened.text;
    }
    let e: Partial<Entry> & { v?: unknown; ct?: unknown };
    try {
      e = JSON.parse(text);
    } catch {
      return 'bad';
    }
    if (!e || typeof e.localId !== 'string' || typeof e.createdAt !== 'number' || typeof e.lastUsedAt !== 'number') return 'bad';
    if (this.#slot(e.localId) !== row.slot) return 'bad';
    return e as Entry;
  }

  add(session: TrackedSession): Maybe<void> {
    const now = this.#now();
    const slot = this.#slot(session.localId);
    return this.#store.put(this.#row(slot, {
      localId: session.localId,
      person: session.person,
      email: session.email?.toLowerCase(),
      idpSession: session.idpSession,
      expiresAt: session.expiresAt?.getTime(),
      createdAt: now,
      lastUsedAt: now,
    }, randomBytes(16).toString('base64url')));
  }

  /**
   * Deletes the session's row WITHOUT opening it, so a sign-out never fails on a row under a key this
   * process does not hold: by the version read, again if a write-back changed it, and after three
   * changes unconditionally.
   */
  remove(localId: string, attempt = 0): Maybe<void> {
    const slot = this.#slot(localId);
    return then(this.#store.get(slot), (row): Maybe<void> => {
      if (!row) return undefined;
      return then(this.#store.delete(slot, row.version), (removed): Maybe<void> => {
        if (removed) return undefined;
        if (attempt < 3) return this.remove(localId, attempt + 1);
        return then(this.#store.delete(slot), () => undefined);
      });
    });
  }

  /**
   * Whether the session is tracked and live. An entry that is worthless or has ended is deleted and is
   * no session; one under a key this process does not hold (a rolling rotation) is no session for this
   * read and is kept.
   */
  has(localId: string): Maybe<boolean> {
    const slot = this.#slot(localId);
    return then(this.#store.get(slot), (row) => {
      if (!row) return false;
      const now = this.#now();
      const d = this.#decode(row);
      if (d === 'miss') return false;
      if (d === 'bad' || this.#ended(d, now)) {
        quietly(this.#store.delete(row.slot, row.version));
        return false;
      }
      const e = d;
      if (this.#idle && now - e.lastUsedAt >= TOUCH_MS) quietly(this.#touch(row, { ...e, lastUsedAt: now }));
      return true;
    });
  }

  /** Writes `lastUsedAt` back by compare-and-set against the version read; a lost race changes nothing. */
  #touch(row: SessionRow, e: Entry): Maybe<boolean> {
    // The sign-in's marker is kept: this is the same sign-in, written again.
    const next = this.#row(row.slot, e, row.marker);
    if (this.#store.compareAndSet) return this.#store.compareAndSet(row.slot, row.version, next);
    return then(this.#store.get(row.slot), (again) => {
      if (!again || again.version !== row.version) return false;
      return then(this.#store.put(next), () => true);
    });
  }

  take(localId: string, attempt = 0): Maybe<TrackedSession | undefined> {
    const slot = this.#slot(localId);
    return then(this.#store.get(slot), (row) => {
      if (!row) return undefined;
      // Opened before the delete: a key provider that fails, or a key this process does not hold,
      // throws here and the row stays. An entry is returned whatever its age, so a revocation that
      // found it removes it whole.
      const opened = this.#opened(row);
      const e = opened === 'bad' ? undefined : opened;
      return then(this.#store.delete(slot, row.version), (removed): Maybe<TrackedSession | undefined> => {
        // Another writer changed the row between the read and the delete (a lastUsedAt write-back):
        // read it again. Gone altogether means someone else took it, and only one taker gets it. A row
        // that kept changing is not taken, and that is an error, never "not tracked": the session would
        // otherwise outlive a revocation that found it.
        if (!removed) {
          if (attempt < 3) return this.take(localId, attempt + 1);
          throw new Error('the session index entry kept changing while it was taken; try again');
        }
        if (!e) return undefined;
        return {
          localId: e.localId, person: e.person, email: e.email, idpSession: e.idpSession,
          expiresAt: e.expiresAt === undefined ? undefined : new Date(e.expiresAt),
        };
      });
    });
  }

  /**
   * The sessions whose `field` is `value`, for an event: an entry past its lifetimes is STILL returned
   * (the application's own session may outlive it, and a revocation must reach it); the receiver removes
   * it after `onEndSessions`. A worthless row is deleted. A row under a key this process does not hold
   * is kept and sets `missed`, and the rows that open are still answered, so the receiver ends those
   * and leaves the event for redelivery rather than report that nobody matched. A key provider that
   * fails throws `cache_key_unavailable`.
   */
  lookup(field: SessionField, value: string, options: LookupOptions = {}): Maybe<SessionLookup> {
    return this.#lookupBy(field, this.#hash(field, value)!, value, options);
  }

  /** `lookup` by a row's clear hash column; the value itself is not known, so only the hash is matched. */
  lookupHashed(field: 'person' | 'email', hash: string, options: LookupOptions = {}): Maybe<SessionLookup> {
    return this.#lookupBy(field, hash, undefined, options);
  }

  get absoluteLifetime(): number {
    return this.#absolute;
  }

  #lookupBy(field: SessionField, hash: string, value: string | undefined, options: LookupOptions): Maybe<SessionLookup> {
    return then(this.#store.find(field, hash), (rows) => {
      const ids: string[] = [];
      const owners: Array<{ person?: string | undefined; email?: string | undefined }> = [];
      const unreadable: UnreadableRow[] = [];
      let missed = false;
      // `withOwner`: a row that only cannot be opened still names its owner by its clear columns. A row
      // whose entry contradicts its column does not: those columns are not to be trusted, and following
      // them could reach another person's sessions.
      const cannotRead = (row: SessionRow, withOwner: boolean): void => {
        missed = true;
        unreadable.push({
          slot: row.slot, version: row.version,
          ...(row.marker === undefined ? {} : { marker: row.marker }),
          ...(withOwner && row.person !== undefined ? { personHash: row.person } : {}),
          ...(withOwner && row.email !== undefined ? { emailHash: row.email } : {}),
        });
      };
      for (const row of rows) {
        const e = this.#decode(row);
        if (e === 'miss') {
          cannotRead(row, true);
          continue;
        }
        if (e === 'bad') {
          quietly(this.#store.delete(row.slot, row.version));
          continue;
        }
        // The entry must carry what the row is filed under: its value, hashed, is the hash looked up.
        // A row filed under one hash whose entry holds another value is no match. It is counted as a
        // row this process cannot read (kept, and the event left for redelivery), not deleted: its
        // clear column is what disagrees, and the entry itself authenticated.
        if (this.#hash(field, e[field]) !== hash || (value !== undefined && e[field] !== value)) {
          cannotRead(row, false);
          continue;
        }
        // createdAt in whole seconds, as an `iat` is: a session made later within the iat's own second
        // is not spared by the fraction.
        if (options.createdBy !== undefined && Math.floor(e.createdAt / 1000) * 1000 > options.createdBy) continue;
        ids.push(e.localId);
        if (e.person !== undefined || e.email !== undefined) owners.push({ person: e.person, email: e.email });
      }
      return { ids, missed, owners, unreadable };
    });
  }

  /**
   * Deletes each captured row while it still carries the captured marker (a row with none: the
   * captured version), by compare-and-delete: a row that changed between the read and the delete is
   * read again and checked again, never deleted blindly. A newer sign-in in the slot is kept.
   */
  discardUnreadable(rows: UnreadableRow[]): Maybe<number> {
    let deleted = 0;
    let stuck = 0;
    const one = (c: UnreadableRow, attempt: number): Maybe<void> => then(this.#store.get(c.slot), (row): Maybe<void> => {
      if (!row) return undefined;
      const same = c.marker !== undefined ? row.marker === c.marker : row.marker === undefined && row.version === c.version;
      if (!same) return undefined;
      return then(this.#store.delete(c.slot, row.version), (removed): Maybe<void> => {
        if (removed) {
          deleted += 1;
          return undefined;
        }
        if (attempt < 3) return one(c, attempt + 1);
        // Changed under every attempt, and still the same sign-in: not handled. The others are still
        // tried, and the call then fails, so the event stays pending.
        stuck += 1;
        return undefined;
      });
    });
    let chain: Maybe<void> = undefined;
    for (const c of rows) chain = then(chain, () => one(c, 0));
    return then(chain, () => {
      if (stuck) throw new Error('a session index row kept changing while it was deleted; try again');
      return deleted;
    });
  }

  /** `lookup`, throwing `cache_key_unavailable` when a row did not open. */
  find(field: SessionField, value: string): Maybe<string[]> {
    return then(this.lookup(field, value), (found) => {
      if (found.missed) throw new WsFedError('cache_key_unavailable', 'an index entry is sealed under a key this process does not hold');
      return found.ids;
    });
  }
}

function lifetime(v: number | undefined, fallback: number, name: string): number {
  if (v === undefined) return fallback;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new TypeError(`${name} must be a number of milliseconds, 0 for off`);
  return v;
}

/**
 * The session index over any `SessionStore`: entries sealed under `cacheKeyProvider`, every slot and
 * secondary index hashed, lifetimes checked at the read. For a store several processes share.
 */
export class StoredSessionIndex implements SessionIndex {
  readonly #core: IndexCore;

  constructor(options: SessionIndexOptions & { store: SessionStore }) {
    this.#core = new IndexCore(options.store, options);
    redacted(this, 'StoredSessionIndex');
  }

  async add(session: TrackedSession): Promise<void> {
    await this.#core.add(session);
  }

  async remove(localId: string): Promise<void> {
    await this.#core.remove(localId);
  }

  async has(localId: string): Promise<boolean> {
    return this.#core.has(localId);
  }

  async take(localId: string): Promise<TrackedSession | undefined> {
    return this.#core.take(localId);
  }

  async byPerson(person: string): Promise<string[]> {
    return this.#core.find('person', person);
  }

  async byEmail(email: string): Promise<string[]> {
    return this.#core.find('email', email.toLowerCase());
  }

  async byIdpSession(idpSession: string): Promise<string[]> {
    return this.#core.find('idpSession', idpSession);
  }

  async lookup(field: SessionField, value: string, options?: LookupOptions): Promise<SessionLookup> {
    return this.#core.lookup(field, field === 'email' ? value.toLowerCase() : value, options);
  }

  async discardUnreadable(rows: UnreadableRow[]): Promise<number> {
    return this.#core.discardUnreadable(rows);
  }

  async lookupHashed(field: 'person' | 'email', hash: string, options?: LookupOptions): Promise<SessionLookup> {
    return this.#core.lookupHashed(field, hash, options);
  }

  get absoluteLifetime(): number {
    return this.#core.absoluteLifetime;
  }
}

/**
 * The default: one process's memory (a `MemorySessionStore` of `max` rows, or the one given, which
 * several instances may share), sealed under the store's random key unless `cacheKeyProvider` says
 * otherwise. Synchronous. With a store given, `max` and `whenFull` may be given too and must be the
 * store's own: a store is bounded once, where it is made, and a different value is a TypeError rather
 * than ignored.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #core: IndexCore;

  constructor(options: number | (SessionIndexOptions & { max?: number; whenFull?: WhenFull; store?: MemorySessionStore }) = {}) {
    const o = typeof options === 'number' ? { max: options } : options;
    if (o.store) {
      if (o.max !== undefined && o.max !== o.store.max) {
        throw new TypeError(`max is ${o.max} and the store given is bounded at ${o.store.max}; bound the store where it is made`);
      }
      if (o.whenFull !== undefined && o.whenFull !== o.store.whenFull) {
        throw new TypeError(`whenFull is '${o.whenFull}' and the store given is '${o.store.whenFull}'; set it where the store is made`);
      }
    }
    this.#core = new IndexCore(o.store ?? new MemorySessionStore({ max: o.max, whenFull: o.whenFull, log: o.log }), o);
    redacted(this, 'MemorySessionIndex');
  }

  add(session: TrackedSession): void {
    this.#core.add(session) as void;
  }

  remove(localId: string): void {
    this.#core.remove(localId) as void;
  }

  has(localId: string): boolean {
    return this.#core.has(localId) as boolean;
  }

  take(localId: string): TrackedSession | undefined {
    return this.#core.take(localId) as TrackedSession | undefined;
  }

  byPerson(person: string): string[] {
    return this.#core.find('person', person) as string[];
  }

  byEmail(email: string): string[] {
    return this.#core.find('email', email.toLowerCase()) as string[];
  }

  byIdpSession(idpSession: string): string[] {
    return this.#core.find('idpSession', idpSession) as string[];
  }

  lookup(field: SessionField, value: string, options?: LookupOptions): SessionLookup {
    return this.#core.lookup(field, field === 'email' ? value.toLowerCase() : value, options) as SessionLookup;
  }

  discardUnreadable(rows: UnreadableRow[]): number {
    return this.#core.discardUnreadable(rows) as number;
  }

  lookupHashed(field: 'person' | 'email', hash: string, options?: LookupOptions): SessionLookup {
    return this.#core.lookupHashed(field, hash, options) as SessionLookup;
  }

  get absoluteLifetime(): number {
    return this.#core.absoluteLifetime;
  }
}

/** The attribute iya-sts (and AD FS) carry the person's subject in by default. */
export const DEFAULT_SUBJECT_ATTRIBUTE = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier';
const MAIL_ATTRIBUTES = ['urn:oid:0.9.2342.19200300.100.1.3', 'mail', 'email', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'];

/** What a sign-in says about the session, for the index. */
export function trackedFrom(localId: string, login: WsFedLogin, options: { subjectAttribute?: string; expiresAt?: Date } = {}): TrackedSession {
  const attr = options.subjectAttribute ?? DEFAULT_SUBJECT_ATTRIBUTE;
  const person = login.attributes[attr]?.[0];
  const email = MAIL_ATTRIBUTES.map((n) => login.attributes[n]?.[0]).find(Boolean)
    ?? (login.nameIdFormat === 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ? login.nameId : undefined);
  return {
    localId,
    person,
    email,
    idpSession: login.sessionIndex,
    expiresAt: options.expiresAt ?? login.sessionNotOnOrAfter,
  };
}
