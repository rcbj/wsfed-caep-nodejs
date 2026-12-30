// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The session state the library keeps (docs/token-cache.md): sealed entries, hashed slots and secondary
// indexes, key rotation, legacy and tampered entries, lifetimes checked at the read, compare-and-set
// write-back, two indexes over one store, the replay cache's hashed ids and bound, and redaction. Each
// opt-in option also has a test that the default path works with it off.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, it } from 'node:test';
import {
  MemoryReplayCache, MemorySessionIndex, MemorySessionStore, RandomCacheKeyProvider, RelyingParty, StaticCacheKeyProvider,
  StoredSessionIndex, WsFedError, resolveConfig, type ReplayCache, type SessionField, type SessionRow, type SessionRowInput,
  type SessionStore, type TrackedSession,
} from '../src/index.ts';
import { slotKey } from '../src/cache-crypto.ts';
import { REALM, REPLY, RP_CERT, RP_KEY, idpMetadata, wresult } from './stub-idp.ts';

const quiet = { warn() {} };

/** A store an application might write (a table), over a Map the tests can read; CAS optional. */
class TableStore implements SessionStore {
  readonly rows: Map<string, SessionRow>;
  readonly counter: { version: number };
  cas = 0;
  constructor(rows = new Map<string, SessionRow>(), withCas = true, counter = { version: 0 }) {
    this.rows = rows;
    this.counter = counter;
    if (!withCas) (this as { compareAndSet?: unknown }).compareAndSet = undefined;
  }
  get version(): number { return this.counter.version; }
  async get(slot: string) { await Promise.resolve(); const r = this.rows.get(slot); return r && { ...r }; }
  async put(row: SessionRowInput) { await Promise.resolve(); this.rows.set(row.slot, { ...row, version: ++this.counter.version }); }
  async delete(slot: string, expected?: number) {
    await Promise.resolve();
    const r = this.rows.get(slot);
    if (!r || (expected !== undefined && r.version !== expected)) return false;
    this.rows.delete(slot);
    return true;
  }
  async find(field: SessionField, hash: string) { await Promise.resolve(); return [...this.rows.values()].filter((r) => r[field] === hash).map((r) => ({ ...r })); }
  async compareAndSet(slot: string, expected: number, next: SessionRowInput) {
    await Promise.resolve();
    this.cas += 1;
    const r = this.rows.get(slot);
    if (!r || r.version !== expected) return false;
    this.rows.set(slot, { ...next, version: ++this.counter.version });
    return true;
  }
}

const key = () => randomBytes(32);
const session = (i: string, extra: Partial<TrackedSession> = {}): TrackedSession => ({
  localId: `local-${i}`, person: `urn:uuid:person-${i}`, email: `Person-${i}@Example.com`, idpSession: `idp-${i}`, ...extra,
});

/** Releases every task together, as a barrier does. */
async function together<T>(n: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  const all = Array.from({ length: n }, (_, i) => gate.then(() => task(i)));
  open();
  return Promise.allSettled(all);
}

describe('token cache: sealed entries and hashed slots', () => {
  it('stores no raw id, person, email or IdP session, and every entry is a v1 AES-GCM envelope', async () => {
    const store = new TableStore();
    const provider = new StaticCacheKeyProvider({ k1: key() }, 'k1', key());
    const index = new StoredSessionIndex({ store, cacheKeyProvider: provider });
    await index.add(session('a'));
    const dump = JSON.stringify([...store.rows.values()]);
    for (const raw of ['local-a', 'person-a', 'person-a@example.com', 'Person-a', 'idp-a']) assert.ok(!dump.includes(raw), raw);
    const [row] = [...store.rows.values()];
    const env = JSON.parse(row!.data);
    assert.deepEqual(Object.keys(env).sort(), ['ct', 'kid', 'nonce', 'v']);
    assert.equal(env.v, 1);
    assert.equal(env.kid, 'k1');
    assert.equal(Buffer.from(env.nonce, 'base64url').length, 12);
    assert.ok(await index.has('local-a'));
    assert.deepEqual(await index.byPerson('urn:uuid:person-a'), ['local-a']);
    assert.deepEqual(await index.byEmail('PERSON-A@example.com'), ['local-a']);
    assert.deepEqual(await index.byIdpSession('idp-a'), ['local-a']);
  });

  it('writes a fresh nonce every time', async () => {
    const store = new TableStore();
    const index = new StoredSessionIndex({ store, cacheKeyProvider: new RandomCacheKeyProvider() });
    const nonces = new Set<string>();
    for (let i = 0; i < 50; i++) {
      await index.add(session('n'));
      nonces.add(JSON.parse([...store.rows.values()][0]!.data).nonce);
    }
    assert.equal(nonces.size, 50);
  });

  it('treats a tampered, moved or legacy plaintext entry as no session and deletes it; an unknown-key entry is no session and is kept', async () => {
    const store = new TableStore();
    const provider = new StaticCacheKeyProvider({ k1: key() }, 'k1', key());
    const index = new StoredSessionIndex({ store, cacheKeyProvider: provider });
    for (const s of ['t', 'm', 'u', 'l']) await index.add(session(s));
    const rows = [...store.rows.values()];
    // Tampered: flip a byte of the ciphertext.
    const t = rows[0]!;
    const env = JSON.parse(t.data);
    const ct = Buffer.from(env.ct, 'base64url');
    ct[0] = ct[0]! ^ 1;
    store.rows.set(t.slot, { ...t, data: JSON.stringify({ ...env, ct: ct.toString('base64url') }) });
    // Moved: session m's sealed entry copied into session u's slot.
    const m = rows[1]!;
    const u = rows[2]!;
    store.rows.set(u.slot, { ...u, data: m.data });
    // Legacy plaintext in l's slot.
    const l = rows[3]!;
    store.rows.set(l.slot, { ...l, data: JSON.stringify({ localId: 'local-l', createdAt: Date.now(), lastUsedAt: Date.now() }) });
    assert.equal(await index.has('local-t'), false);
    assert.equal(await index.has('local-u'), false);
    assert.equal(await index.has('local-l'), false);
    assert.equal(await index.has('local-m'), true, 'the untouched one still opens');
    assert.equal(store.rows.size, 1, 'the three that did not open are deleted');
    // Unknown key: another provider cannot read it.
    const stranger = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k9: key() }, 'k9', provider.indexKey()) });
    assert.equal(await stranger.has('local-m'), false);
    assert.equal(store.rows.size, 1, 'kept for the process that holds its key');
  });

  it('reads an entry by its kid after a rotation, and writes new entries under the current key', async () => {
    const store = new TableStore();
    const k1 = key();
    const index = key();
    const before = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
    await before.add(session('old'));
    const after = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: key() }, 'k2', index) });
    assert.equal(await after.has('local-old'), true);
    await after.add(session('new'));
    const kids = [...store.rows.values()].map((r) => JSON.parse(r.data).kid).sort();
    assert.deepEqual(kids, ['k1', 'k2']);
  });

  it('an application store with no cacheKeyProvider works as before, in plain JSON under SHA-256 slots, with one warning', async () => {
    const warnings: string[] = [];
    const store = new TableStore();
    const index = new StoredSessionIndex({ store, log: { warn: (m: string) => { warnings.push(m); } } });
    await index.add(session('p'));
    await index.add(session('q'));
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /cacheKeyProvider/);
    assert.ok(await index.has('local-p'));
    assert.deepEqual(await index.byPerson('urn:uuid:person-q'), ['local-q']);
    const row = [...store.rows.values()][0]!;
    assert.equal(JSON.parse(row.data).localId, 'local-p');
    const sha = createHash('sha256').update('wsfed-caep-nodejs/sessions\u0000session\u0000local-p').digest('base64url');
    assert.equal(row.slot, sha);
  });

  it('the default MemorySessionIndex needs no option, logs nothing, and seals under its store\'s random key', () => {
    const warnings: string[] = [];
    const orig = console.warn;
    console.warn = (m: string) => { warnings.push(m); };
    try {
      const index = new MemorySessionIndex();
      index.add(session('d'));
      assert.equal(index.has('local-d'), true);
      assert.deepEqual(index.byPerson('urn:uuid:person-d'), ['local-d']);
      assert.equal(index.take('local-d')?.idpSession, 'idp-d');
      assert.equal(index.has('local-d'), false);
      const legacy = new MemorySessionIndex(10);
      legacy.add(session('e'));
      assert.equal(legacy.has('local-e'), true);
    } finally {
      console.warn = orig;
    }
    assert.deepEqual(warnings, []);
  });

  it('two MemorySessionIndex instances over one MemorySessionStore see each other\'s sessions', () => {
    const store = new MemorySessionStore();
    const a = new MemorySessionIndex({ store });
    const b = new MemorySessionIndex({ store });
    a.add(session('s'));
    assert.equal(b.has('local-s'), true);
    assert.deepEqual(b.byEmail('person-s@example.com'), ['local-s']);
    assert.equal(b.take('local-s')?.localId, 'local-s');
    assert.equal(a.has('local-s'), false);
  });

  it('keeps the size bound at the insert, and eviction reads no entry (C5)', () => {
    let opened = 0;
    const inner = new RandomCacheKeyProvider();
    const counting = { current: () => inner.current(), indexKey: () => inner.indexKey(), byId: (kid: string) => { opened += 1; return inner.byId(kid); } };
    const store = new MemorySessionStore(3);
    const index = new MemorySessionIndex({ store, cacheKeyProvider: counting });
    for (let i = 1; i <= 500; i++) index.add(session(String(i), { expiresAt: new Date(Date.now() - 1) }));
    assert.equal(opened, 0, 'no entry was opened to evict');
    assert.equal(store.size, 3);
  });

  it('a key provider that fails throws cache_key_unavailable, deletes nothing, and the entry is found once it recovers (C1)', async () => {
    const store = new TableStore();
    const real = new StaticCacheKeyProvider({ k1: key() }, 'k1', key());
    const down = { byId: false, indexKey: false, current: false };
    const flaky = {
      current: () => { if (down.current) throw new Error('kms: secret-detail'); return real.current(); },
      indexKey: () => { if (down.indexKey) throw new Error('kms: secret-detail'); return real.indexKey(); },
      byId: (kid: string) => { if (down.byId) throw new Error('kms: secret-detail'); return real.byId(kid); },
    };
    const index = new StoredSessionIndex({ store, cacheKeyProvider: flaky });
    await index.add(session('k'));
    const unavailable = (err: unknown) => {
      assert.ok(err instanceof WsFedError && err.code === 'cache_key_unavailable', String(err));
      assert.ok(!(err as Error).message.includes('secret-detail') && !inspect(err).includes('secret-detail'));
      return true;
    };
    for (const which of ['byId', 'indexKey'] as const) {
      down[which] = true;
      await assert.rejects(index.has('local-k'), unavailable);
      await assert.rejects(index.byPerson('urn:uuid:person-k'), unavailable);
      await assert.rejects(index.take('local-k'), unavailable);
      down[which] = false;
      assert.equal(store.rows.size, 1, `${which}: nothing deleted`);
      assert.equal(await index.has('local-k'), true, `${which}: found once the provider recovers`);
    }
    down.current = true;
    await assert.rejects(index.add(session('w')), unavailable);
    down.current = false;
    // A Promise from a provider (a synchronous interface) is unavailable too.
    const promising = { ...flaky, byId: () => Promise.reject(new Error('late')) as unknown as Buffer };
    await assert.rejects(new StoredSessionIndex({ store, cacheKeyProvider: promising }).has('local-k'), unavailable);
    assert.equal(store.rows.size, 1);
    // The synchronous memory index throws the same way.
    const mstore = new MemorySessionStore();
    const mindex = new MemorySessionIndex({ store: mstore, cacheKeyProvider: flaky });
    mindex.add(session('m'));
    down.byId = true;
    assert.throws(() => mindex.has('local-m'), unavailable);
    down.byId = false;
    assert.equal(mindex.has('local-m'), true);
  });

  it('a tag failure or a malformed envelope still deletes the entry', async () => {
    const store = new TableStore();
    const provider = new StaticCacheKeyProvider({ k1: key() }, 'k1', key());
    const index = new StoredSessionIndex({ store, cacheKeyProvider: provider });
    await index.add(session('tag'));
    await index.add(session('junk'));
    const [tag, junk] = [...store.rows.values()];
    const env = JSON.parse(tag!.data);
    const ct = Buffer.from(env.ct, 'base64url');
    ct[ct.length - 1] = ct[ct.length - 1]! ^ 1;
    store.rows.set(tag!.slot, { ...tag!, data: JSON.stringify({ ...env, ct: ct.toString('base64url') }) });
    store.rows.set(junk!.slot, { ...junk!, data: '{"v":1,"kid":"k1"' });
    assert.equal(await index.has('local-tag'), false);
    assert.deepEqual(await index.byPerson('urn:uuid:person-junk'), []);
    assert.equal(store.rows.size, 0);
  });

  it('an unknown kid keeps the entry, during a rolling rotation (C2)', async () => {
    const store = new TableStore();
    const k1 = key();
    const k2 = key();
    const ik = key();
    const a = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) });
    const b = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await a.add(session('rot'));
    assert.equal(await b.has('local-rot'), false, 'B does not know k2 yet');
    await assert.rejects(b.byPerson('urn:uuid:person-rot'), (e: unknown) => e instanceof WsFedError && e.code === 'cache_key_unavailable', 'an event lookup reports the miss');
    assert.equal(store.rows.size, 1, 'the entry survives');
    assert.equal(await a.has('local-rot'), true, 'A still reads it');
  });

  it('a compare-and-set that read an entry before a delete and re-create fails on the new one (C3)', () => {
    for (const store of [new MemorySessionStore(), new MemorySessionStore()]) {
      const index = new MemorySessionIndex({ store });
      const slot = slotKey(store.defaultKeyProvider, 'wsfed-caep-nodejs/sessions\u0000session\u0000local-v');
      index.add(session('v', { person: 'urn:uuid:old' }));
      const read = store.get(slot)!;
      assert.equal(index.take('local-v')?.person, 'urn:uuid:old', 'signed out');
      index.add(session('v', { person: 'urn:uuid:new' }));
      const fresh = store.get(slot)!;
      assert.notEqual(fresh.version, read.version);
      assert.equal(store.compareAndSet(slot, read.version, { ...read }), false, 'the stale write-back fails');
      assert.deepEqual(store.get(slot), fresh, 'the new entry is untouched');
      assert.deepEqual(index.byPerson('urn:uuid:new'), ['local-v']);
    }
    const versions = [new MemorySessionStore(), new MemorySessionStore()].map((st) => {
      st.put({ slot: 's', data: '{}' });
      return st.get('s')!.version;
    });
    assert.notEqual(versions[0], versions[1], 'each store starts its sequence at a random point');
  });

  it('two relying parties over one MemoryReplayCache, and two indexes over one MemorySessionStore, share its key (C4)', async () => {
    const cache = new MemoryReplayCache();
    const config = { realm: REALM, replyUrl: REPLY, privateKey: RP_KEY, certificate: RP_CERT, idpMetadata: idpMetadata(), allowUnsolicited: true };
    const one = await RelyingParty.create(config, { replayCache: cache });
    const two = await RelyingParty.create(config, { replayCache: cache });
    const result = wresult();
    await one.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: result } }, {});
    await assert.rejects(two.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: result } }, {}), /accepted before/);
    const store = new MemorySessionStore();
    new MemorySessionIndex({ store }).add(session('c4'));
    assert.equal(new MemorySessionIndex({ store }).has('local-c4'), true);
  });
});

describe('token cache: lifetimes at the read', () => {
  it('idleTimeout and absoluteLifetime end an entry, delete it, and 0 turns each off', async () => {
    let now = 1_000_000;
    const store = new TableStore();
    const provider = new RandomCacheKeyProvider();
    const index = new StoredSessionIndex({ store, cacheKeyProvider: provider, idleTimeout: 10 * 60_000, absoluteLifetime: 60 * 60_000, now: () => now });
    await index.add(session('i'));
    now += 9 * 60_000;
    assert.equal(await index.has('local-i'), true, 'used within the idle time');
    now += 9 * 60_000;
    assert.equal(await index.has('local-i'), true, 'the read above moved lastUsedAt');
    now += 11 * 60_000;
    assert.equal(await index.has('local-i'), false, 'idle too long');
    assert.equal(store.rows.size, 0);

    await index.add(session('a'));
    for (let i = 0; i < 7; i++) {
      now += 9 * 60_000;
      await index.has('local-a');
    }
    assert.equal(await index.has('local-a'), false, 'past the absolute lifetime though never idle');
    assert.deepEqual(await index.byPerson('urn:uuid:person-a'), []);

    const off = new StoredSessionIndex({ store, cacheKeyProvider: provider, idleTimeout: 0, absoluteLifetime: 0, now: () => now });
    await off.add(session('o'));
    now += 365 * 24 * 3600_000;
    assert.equal(await off.has('local-o'), true);
  });

  it('defaults to no idle timeout and a 30-day absolute lifetime', () => {
    let now = 0;
    const index = new MemorySessionIndex({ now: () => now });
    index.add(session('x'));
    now += 30 * 24 * 3600_000 - 1;
    assert.equal(index.has('local-x'), true, 'never read for 30 days, still there');
    now += 1;
    assert.equal(index.has('local-x'), false);
  });

  it('the memory index answers synchronously, never with a Promise', () => {
    const index = new MemorySessionIndex();
    const results = [index.add(session('s')), index.has('local-s'), index.byPerson('urn:uuid:person-s'), index.byEmail('person-s@example.com'), index.byIdpSession('idp-s'), index.take('local-s'), index.remove('local-s')];
    for (const r of results) assert.ok(!(r instanceof Promise));
    assert.equal(results[1], true);
    assert.equal(index.has('local-s'), false);
  });

  it('an assertion\'s own end still ends the entry', () => {
    const index = new MemorySessionIndex();
    index.add(session('z', { expiresAt: new Date(Date.now() - 1) }));
    assert.equal(index.has('local-z'), false);
    assert.equal(index.take('local-z'), undefined);
  });

  it('writes lastUsedAt back at most once a minute, by compare-and-set', async () => {
    let now = 5_000_000;
    const store = new TableStore();
    const index = new StoredSessionIndex({ store, cacheKeyProvider: new RandomCacheKeyProvider(), idleTimeout: 3600_000, now: () => now });
    await index.add(session('w'));
    for (let i = 0; i < 100; i++) {
      now += 1000;
      await index.has('local-w');
    }
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(store.cas >= 1 && store.cas <= 2, `write-backs: ${store.cas}`);
  });

  it('falls back to read, compare, write for a store without compareAndSet', async () => {
    let now = 0;
    const store = new TableStore(new Map(), false);
    const index = new StoredSessionIndex({ store, cacheKeyProvider: new RandomCacheKeyProvider(), idleTimeout: 120_000, now: () => now });
    await index.add(session('f'));
    const v0 = [...store.rows.values()][0]!.version;
    now += 90_000;
    assert.equal(await index.has('local-f'), true);
    await new Promise((r) => setTimeout(r, 10));
    assert.ok([...store.rows.values()][0]!.version > v0, 'written back');
    now += 90_000;
    assert.equal(await index.has('local-f'), true, 'alive because of the write-back');
  });
});

describe('token cache: concurrency', () => {
  it('two indexes over one store: concurrent add, has, take and find across many rounds; each session is taken once', async () => {
    // Two store clients over one table (rows and version sequence), as two processes have.
    const shared = new Map<string, SessionRow>();
    const counter = { version: 0 };
    const provider = new StaticCacheKeyProvider({ k1: key() }, 'k1', key());
    const x = new StoredSessionIndex({ store: new TableStore(shared, true, counter), cacheKeyProvider: provider });
    const y = new StoredSessionIndex({ store: new TableStore(shared, true, counter), cacheKeyProvider: provider });
    for (let round = 0; round < 30; round++) {
      const id = `r${round}`;
      await x.add(session(id));
      const taken = await together(16, async (i) => (i % 2 ? x : y).take(`local-${id}`));
      const winners = taken.filter((t) => t.status === 'fulfilled' && t.value?.localId === `local-${id}`);
      assert.equal(winners.length, 1, `round ${round}`);
      assert.equal(await x.has(`local-${id}`), false);
      assert.equal(await y.has(`local-${id}`), false);
      const added = await together(10, async (i) => { await (i % 2 ? x : y).add(session(`${id}-${i}`, { person: 'urn:uuid:many' })); });
      assert.ok(added.every((r) => r.status === 'fulfilled'));
      assert.equal((await x.byPerson('urn:uuid:many')).length, 10 * (round + 1));
    }
  });

  it('sign-out racing a lastUsedAt write-back still removes the session', async () => {
    let now = 0;
    const store = new TableStore();
    const index = new StoredSessionIndex({ store, cacheKeyProvider: new RandomCacheKeyProvider(), idleTimeout: 3600_000, now: () => now });
    for (let round = 0; round < 40; round++) {
      await index.add(session(`race${round}`));
      now += 120_000;
      const out = await together(8, async (i) => (i === 0 ? index.take(`local-race${round}`) : index.has(`local-race${round}`)));
      assert.ok(out.every((o) => o.status === 'fulfilled'));
      await new Promise((r) => setImmediate(r));
      assert.equal(await index.has(`local-race${round}`), false, `round ${round}`);
    }
  });
});

describe('token cache: the replay cache', () => {
  it('holds ids only as hashes, refuses a second use, and keeps its bound at the insert', () => {
    const cache = new MemoryReplayCache(2);
    const until = new Date(Date.now() + 60_000);
    assert.equal(cache.checkAndRecord('_assertion-1', until), false);
    assert.equal(cache.checkAndRecord('_assertion-1', until), true);
    assert.equal(cache.checkAndRecord('_assertion-2', until), false);
    assert.throws(() => cache.checkAndRecord('_assertion-3', until), /cannot record another/);
    assert.ok(!inspect(cache, { showHidden: true, depth: 5 }).includes('_assertion'));
    const withKey = new MemoryReplayCache({ cacheKeyProvider: new RandomCacheKeyProvider() });
    assert.equal(withKey.checkAndRecord('x', until), false);
    assert.equal(withKey.checkAndRecord('x', until), true);
  });

  it('the relying party gives an application replay cache a SHA-256 by default, an HMAC with cacheKeyProvider', async () => {
    const seen: string[] = [];
    const cache: ReplayCache = { checkAndRecord: (id) => { seen.push(id); return false; } };
    const config = { realm: REALM, replyUrl: REPLY, privateKey: RP_KEY, certificate: RP_CERT, idpMetadata: idpMetadata(), allowUnsolicited: true };
    const rp = await RelyingParty.create(config, { replayCache: cache, legacyReplayKeys: false });
    const who = await rp.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: wresult() } }, {});
    assert.equal(seen.length, 1);
    assert.ok(!seen[0]!.includes(who.assertionId));
    assert.equal(seen[0], createHash('sha256').update(`${who.issuer} ${who.assertionId}`).digest('base64url'));
    const keyed = await RelyingParty.create(config, { replayCache: cache, cacheKeyProvider: new RandomCacheKeyProvider(), legacyReplayKeys: false });
    const again = await keyed.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: wresult() } }, {});
    assert.notEqual(seen[1], createHash('sha256').update(`${again.issuer} ${again.assertionId}`).digest('base64url'));
  });
});

describe('token cache: the replay cache fails closed', () => {
  const config = { realm: REALM, replyUrl: REPLY, privateKey: RP_KEY, certificate: RP_CERT, idpMetadata: idpMetadata(), allowUnsolicited: true };
  const reply = (rp: RelyingParty, result: string) => rp.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: result } }, {});
  const flaky = () => {
    const real = new RandomCacheKeyProvider();
    const state = { down: false };
    const provider = {
      current: () => real.current(), byId: (k: string) => real.byId(k),
      indexKey: () => { if (state.down) throw new Error('kms down'); return real.indexKey(); },
    };
    return { provider, state };
  };
  const unavailable = (err: unknown) => err instanceof WsFedError && err.code === 'cache_key_unavailable';

  it('MemoryReplayCache: a provider error refuses a new and a seen assertion; once it recovers the seen one is a replay', async () => {
    const { provider, state } = flaky();
    const rp = await RelyingParty.create(config, { replayCache: new MemoryReplayCache({ cacheKeyProvider: provider }) });
    const seen = wresult();
    await reply(rp, seen);
    state.down = true;
    await assert.rejects(reply(rp, seen), unavailable);
    await assert.rejects(reply(rp, wresult()), unavailable, 'a new assertion is refused, not accepted');
    state.down = false;
    await assert.rejects(reply(rp, seen), (e: unknown) => e instanceof WsFedError && e.code === 'replay');
  });

  it('the HMAC id given to an application replayCache: a provider error refuses, and the cache is never asked', async () => {
    const { provider, state } = flaky();
    const ids = new Set<string>();
    let asked = 0;
    const cache: ReplayCache = { checkAndRecord: (id) => { asked += 1; const had = ids.has(id); ids.add(id); return had; } };
    const rp = await RelyingParty.create(config, { replayCache: cache, cacheKeyProvider: provider, legacyReplayKeys: false });
    const seen = wresult();
    await reply(rp, seen);
    state.down = true;
    await assert.rejects(reply(rp, seen), unavailable);
    await assert.rejects(reply(rp, wresult()), unavailable);
    assert.equal(asked, 1);
    state.down = false;
    await assert.rejects(reply(rp, seen), (e: unknown) => e instanceof WsFedError && e.code === 'replay');
  });
});

describe('token cache: redaction and wiping', () => {
  it('no key, entry or client key shows in util.inspect, JSON or String()', () => {
    const k = key();
    const ik = key();
    const providers = [new RandomCacheKeyProvider(), new StaticCacheKeyProvider({ k1: k }, 'k1', ik)];
    const store = new MemorySessionStore();
    const index = new MemorySessionIndex({ store });
    index.add(session('secret'));
    const things: object[] = [...providers, store, index, new StoredSessionIndex({ store, log: quiet }), new MemoryReplayCache()];
    const secrets = [k.toString('hex'), k.toString('base64'), k.toString('base64url'), ik.toString('base64url'), 'local-secret', 'person-secret'];
    for (const t of things) {
      for (const shown of [inspect(t, { showHidden: true, depth: 8 }), JSON.stringify(t), String(t)]) {
        for (const s of secrets) assert.ok(!shown.includes(s), `${shown} shows a secret`);
      }
    }
    const pem = RP_KEY;
    const config = resolveConfig({ realm: REALM, replyUrl: REPLY, idpMetadata: idpMetadata(), ssf: { clientCertificate: RP_CERT, clientKey: pem } });
    assert.equal(config.ssfClientKey, pem.trim());
    for (const shown of [inspect(config, { depth: 8 }), JSON.stringify(config), String(config)]) {
      assert.ok(!shown.includes('PRIVATE KEY'), 'the client key is redacted');
    }
    assert.match(inspect(config), /ssfClientKey: '\[redacted\]'/);
  });

  it('destroy() zeroes a provider\'s keys', () => {
    const p = new RandomCacheKeyProvider();
    const { key: k } = p.current();
    const ik = p.indexKey();
    p.destroy();
    assert.ok(k.every((b) => b === 0) && ik.every((b) => b === 0));
    const s = new StaticCacheKeyProvider({ a: key() }, 'a', key());
    const sk = s.current().key;
    s.destroy();
    assert.ok(sk.every((b) => b === 0));
  });

  it('refuses a key that is not 32 bytes', () => {
    assert.throws(() => new StaticCacheKeyProvider({ a: randomBytes(16) }, 'a', key()), /32 bytes/);
    assert.throws(() => new StaticCacheKeyProvider({ a: key() }, 'b', key()), /no cache key named b/);
    assert.throws(() => new MemorySessionIndex({ idleTimeout: -1 }), /idleTimeout/);
  });
});

describe('token cache: error messages', () => {
  it('a refusal from the transmitter names its status and error code, never its body', async () => {
    const http = await import('node:http');
    const { SignalsReceiver, WsFedError } = await import('../src/index.ts');
    let base = '';
    const server = http.createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/.well-known/ssf-configuration') {
        res.end(JSON.stringify({ issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`, delivery_methods_supported: ['urn:ietf:rfc:8936'] }));
        return;
      }
      if (req.url === '/jwks') {
        res.end(JSON.stringify({ keys: [] }));
        return;
      }
      res.statusCode = 403;
      res.end(JSON.stringify({ err: 'access_denied', description: 'token Bearer S3CRET-IN-BODY refused for alice@example.com' }));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${(server.address() as import('node:net').AddressInfo).port}`;
    const logged: string[] = [];
    const log = { info: (m: string) => { logged.push(m); }, warn: (m: string) => { logged.push(m); }, error: (m: string) => { logged.push(m); } };
    const r = new SignalsReceiver({ transmitter: base, onEndSessions: () => {}, log, pollIntervalMs: 60_000 });
    try {
      const err = await r.start().then(() => undefined, (e: unknown) => e);
      const shown = [String(err), (err as Error | undefined)?.message ?? '', inspect(err), ...logged].join('\n');
      assert.ok(err instanceof WsFedError, String(err));
      assert.match((err as Error).message, /403: access_denied/);
      assert.ok(!shown.includes('S3CRET') && !shown.includes('alice@'), shown);
      assert.ok(!Object.keys(err as object).includes('response') && !Object.keys(err as object).includes('body'));
    } finally {
      r.stop();
      await new Promise<void>((done) => server.close(() => done()));
    }
  });
});
