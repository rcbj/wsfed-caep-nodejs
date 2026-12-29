// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Which of the application's own sessions belong to which person, and to which identity provider
// session. A Shared Signals event names the identity provider's view of things — a person by their
// subject, a session by the identity provider's session id (the assertion's SessionIndex) — and this is the
// table that turns that into the application's sessions to end.

import { randomBytes } from 'node:crypto';
import { open, RandomCacheKeyProvider, redacted, seal, slotKey, type CacheKeyProvider } from '../cache-crypto.ts';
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
}

/** Which secondary index a lookup reads. */
export type SessionField = 'person' | 'email' | 'idpSession';

/**
 * One row of a session store. `data` is the entry: sealed (`{ v: 1, kid, nonce, ct }`) when the index
 * has a key provider, plain JSON otherwise. `slot` and the three index members are hashes, never the
 * raw values. `notAfter` (milliseconds) is when the entry ends whatever happens, for a store's size
 * bound only.
 */
export interface SessionRow {
  slot: string;
  version: number;
  data: string;
  person?: string | undefined;
  email?: string | undefined;
  idpSession?: string | undefined;
  notAfter?: number | undefined;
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

/**
 * The built-in store: one process's memory, at most `max` rows. An insert that would pass the bound
 * evicts the oldest rows, by insertion order, in O(1) each, reading no entry. It makes its own random cache key when it is
 * built, so several `MemorySessionIndex` instances over one store share it without configuration.
 */
export class MemorySessionStore implements SessionStore {
  readonly #rows = new Map<string, SessionRow>();
  readonly #by: Record<SessionField, Map<string, Set<string>>> = { person: new Map(), email: new Map(), idpSession: new Map() };
  readonly #max: number;
  readonly #key = new RandomCacheKeyProvider();
  /**
   * One sequence for every write, starting at a random point, so a version is never given twice: not
   * after a delete (a compare-and-set that read the old entry cannot land on its successor), and not by
   * another store instance.
   */
  #version = randomBytes(4).readUInt32BE() * 2 ** 20;

  constructor(max = 100_000) {
    this.#max = max;
    redacted(this, 'MemorySessionStore');
  }

  /** The random key entries in this store are sealed with by default. */
  get defaultKeyProvider(): CacheKeyProvider {
    return this.#key;
  }

  get size(): number {
    return this.#rows.size;
  }

  get(slot: string): SessionRow | undefined {
    const row = this.#rows.get(slot);
    return row && { ...row };
  }

  put(row: SessionRowInput): void {
    if (!this.#rows.has(row.slot)) {
      while (this.#rows.size >= this.#max) this.#drop(this.#rows.keys().next().value!);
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

  #write(row: SessionRow): void {
    this.#rows.set(row.slot, row);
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

  #row(slot: string, e: Entry): SessionRowInput {
    const text = JSON.stringify(e);
    const ends = [e.expiresAt, this.#absolute ? e.createdAt + this.#absolute : undefined].filter((x): x is number => x !== undefined);
    return {
      slot,
      data: this.#key ? seal(this.#key, this.#ns, slot, text) : text,
      person: this.#hash('person', e.person),
      email: this.#hash('email', e.email),
      idpSession: this.#hash('idpSession', e.idpSession),
      notAfter: ends.length ? Math.min(...ends) : undefined,
    };
  }

  /**
   * The live entry in a row, or undefined: the row is deleted when it is worthless (malformed, does not
   * authenticate, or has ended), and kept on a miss (its key is not to hand for this read).
   */
  #read(row: SessionRow, now: number, drop = true): Entry | undefined {
    const d = this.#decode(row);
    if (d === 'miss') return undefined;
    const e = d === 'bad' ? undefined : d;
    const live = e && !(e.expiresAt !== undefined && e.expiresAt <= now)
      && !(this.#absolute && e.createdAt + this.#absolute <= now)
      && !(this.#idle && e.lastUsedAt + this.#idle <= now);
    if (live) return e;
    if (drop) quietly(this.#store.delete(row.slot, row.version));
    return undefined;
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
    }));
  }

  remove(localId: string): Maybe<void> {
    return then(this.#store.delete(this.#slot(localId)), () => undefined);
  }

  has(localId: string): Maybe<boolean> {
    const slot = this.#slot(localId);
    return then(this.#store.get(slot), (row) => {
      if (!row) return false;
      const now = this.#now();
      const e = this.#read(row, now);
      if (!e) return false;
      if (this.#idle && now - e.lastUsedAt >= TOUCH_MS) quietly(this.#touch(row, { ...e, lastUsedAt: now }));
      return true;
    });
  }

  /** Writes `lastUsedAt` back by compare-and-set against the version read; a lost race changes nothing. */
  #touch(row: SessionRow, e: Entry): Maybe<boolean> {
    const next = this.#row(row.slot, e);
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
      // Opened before the delete: a key provider that fails throws here and the row stays.
      const e = this.#read(row, this.#now(), false);
      return then(this.#store.delete(slot, row.version), (removed): Maybe<TrackedSession | undefined> => {
        // Another writer changed the row between the read and the delete (a lastUsedAt write-back):
        // read it again. Gone altogether means someone else took it, and only one taker gets it.
        if (!removed) return attempt < 3 ? this.take(localId, attempt + 1) : undefined;
        if (!e) return undefined;
        return {
          localId: e.localId, person: e.person, email: e.email, idpSession: e.idpSession,
          expiresAt: e.expiresAt === undefined ? undefined : new Date(e.expiresAt),
        };
      });
    });
  }

  /** The live sessions whose `field` is `value`. An ended entry, or one that does not open, is deleted. */
  find(field: SessionField, value: string): Maybe<string[]> {
    const hash = this.#hash(field, value)!;
    return then(this.#store.find(field, hash), (rows) => {
      const now = this.#now();
      const out: string[] = [];
      for (const row of rows) {
        const e = this.#read(row, now);
        if (e && e[field] === value) out.push(e.localId);
      }
      return out;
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
}

/**
 * The default: one process's memory (a `MemorySessionStore` of `max` rows, or the one given, which
 * several instances may share), sealed under the store's random key unless `cacheKeyProvider` says
 * otherwise. Synchronous.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #core: IndexCore;

  constructor(options: number | (SessionIndexOptions & { max?: number; store?: MemorySessionStore }) = {}) {
    const o = typeof options === 'number' ? { max: options } : options;
    this.#core = new IndexCore(o.store ?? new MemorySessionStore(o.max), o);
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
