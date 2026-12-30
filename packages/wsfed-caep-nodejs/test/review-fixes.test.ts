// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The session index and replay cache, after review: eviction takes ended rows first, and a full store
// of live rows drops the oldest (or refuses, opt-in); base64url is read strictly; take() keeps a row it
// cannot open, and throws for one that keeps changing; legacy replay keys during a rolling upgrade.

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  MemorySessionIndex, MemorySessionStore, RandomCacheKeyProvider, RelyingParty, StaticCacheKeyProvider, StoredSessionIndex, WsFedError,
  type ReplayCache, type SessionRow, type SessionStore, type TrackedSession,
} from '../src/index.ts';
import { slotKey } from '../src/cache-crypto.ts';
import { IDP_ENTITY, REALM, REPLY, RP_CERT, RP_KEY, idpMetadata, wresult } from './stub-idp.ts';

const session = (i: string, extra: Partial<TrackedSession> = {}): TrackedSession => ({
  localId: `local-${i}`, person: `urn:uuid:person-${i}`, email: `person-${i}@example.com`, idpSession: `idp-${i}`, ...extra,
});

describe('review: the size bound', () => {
  it('evicts an ended row before a live one, though it is not the oldest, and reads no entry', () => {
    let opened = 0;
    const inner = new RandomCacheKeyProvider();
    const counting = { current: () => inner.current(), indexKey: () => inner.indexKey(), byId: (kid: string) => { opened += 1; return inner.byId(kid); } };
    const store = new MemorySessionStore(3);
    const index = new MemorySessionIndex({ store, cacheKeyProvider: counting });
    index.add(session('live-1'));
    index.add(session('ended-2', { expiresAt: new Date(Date.now() - 1) }));
    index.add(session('live-3'));
    index.add(session('live-4'));
    assert.equal(opened, 0, 'no entry was opened to evict');
    assert.equal(store.size, 3);
    for (const id of ['live-1', 'live-3', 'live-4']) assert.equal(index.has(`local-${id}`), true, id);
  });

  it('by default a full store of live rows accepts the new session, drops the oldest live one, and warns once per burst', () => {
    const warnings: string[] = [];
    const log = { warn: (m: string) => { warnings.push(m); } };
    const store = new MemorySessionStore({ max: 2, log });
    const index = new MemorySessionIndex({ store });
    index.add(session('a'));
    index.add(session('b'));
    index.add(session('c'));
    index.add(session('d'));
    assert.equal(store.size, 2);
    assert.equal(index.has('local-a'), false, 'the oldest went');
    assert.equal(index.has('local-b'), false);
    assert.equal(index.has('local-c'), true);
    assert.equal(index.has('local-d'), true);
    assert.equal(warnings.length, 1, 'one warning for the burst');
    assert.match(warnings[0]!, /revocation/);
    assert.ok(!/local-|person-|idp-/.test(warnings[0]!), 'no identifiers');
    index.remove('local-c');
    index.add(session('e'));
    index.add(session('f'));
    assert.equal(warnings.length, 2, 'a new burst after the store had room');
    assert.equal(warnings[1], warnings[0], 'a fixed message');
  });

  it("whenFull: 'refuse' throws and keeps every row", () => {
    const store = new MemorySessionStore({ max: 2, whenFull: 'refuse' });
    const index = new MemorySessionIndex({ store });
    index.add(session('a'));
    index.add(session('b'));
    assert.throws(() => index.add(session('c')), /cannot record another/);
    assert.equal(store.size, 2);
    assert.equal(index.has('local-a'), true);
    assert.equal(index.has('local-b'), true);
    index.add(session('a', { person: 'urn:uuid:again' }));
    assert.deepEqual(index.byPerson('urn:uuid:again'), ['local-a'], 'replacing a row needs no room');
    assert.throws(() => new MemorySessionStore({ whenFull: 'sometimes' as never }), /whenFull/);
  });
});

const slotOf = (store: MemorySessionStore, localId: string) => slotKey(store.defaultKeyProvider, `wsfed-caep-nodejs/sessions\u0000session\u0000${localId}`);

/** The same bytes under a different base64url text: the last character's unused bits changed. */
function nonCanonical(text: string): string {
  const bytes = Buffer.from(text, 'base64url');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  for (const c of alphabet) {
    const other = text.slice(0, -1) + c;
    if (other !== text && Buffer.from(other, 'base64url').equals(bytes)) return other;
  }
  throw new Error('no slack in this length');
}

describe('review: strict base64url', () => {
  it('an envelope whose base64url is not canonical, or holds other characters, is malformed and deleted', () => {
    for (const spoil of [(ct: string) => nonCanonical(ct), (ct: string) => `${ct}=`, (ct: string) => `+${ct.slice(1)}`]) {
      const store = new MemorySessionStore();
      const index = new MemorySessionIndex({ store });
      // 17 bytes of entry text leave slack in the last base64url character of nonce+ct.
      let id = 'b';
      for (;;) {
        index.add(session(id));
        const row = store.get(slotOf(store, `local-${id}`))!;
        const env = JSON.parse(row.data);
        if (Buffer.from(env.ct, 'base64url').length % 3 !== 0) {
          store.compareAndSet(row.slot, row.version, { ...row, data: JSON.stringify({ ...env, ct: spoil(env.ct) }) });
          break;
        }
        index.remove(`local-${id}`);
        id += 'x';
      }
      assert.equal(index.has(`local-${id}`), false);
      assert.equal(store.size, 0, 'deleted');
    }
  });
});

describe('review: take() opens before it deletes', () => {
  it('a row under a key this process does not hold is kept, and take() throws', () => {
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const store = new MemorySessionStore();
    const writer = new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) });
    const reader = new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    writer.add(session('t'));
    assert.throws(() => reader.take('local-t'), (e: unknown) => e instanceof WsFedError && e.code === 'cache_key_unavailable');
    assert.equal(store.size, 1, 'kept');
    assert.equal(writer.take('local-t')?.localId, 'local-t');
  });
});

describe('review: replay keys across a rolling upgrade', () => {
  const config = { realm: REALM, replyUrl: REPLY, privateKey: RP_KEY, certificate: RP_CERT, idpMetadata: idpMetadata(), allowUnsolicited: true };
  const reply = (rp: RelyingParty, result: string) => rp.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: result } }, {});
  const shared = () => {
    const ids = new Set<string>();
    const cache: ReplayCache = { checkAndRecord: (id) => { const had = ids.has(id); ids.add(id); return had; } };
    return { ids, cache };
  };
  const issuerOf = (_xml: string) => IDP_ENTITY;
  const assertionIdOf = (xml: string) => /Assertion[^>]*ID="([^"]+)"/.exec(xml)![1]!;

  it('by default reads both keys: an id an earlier version recorded raw is a replay, and the raw id is recorded too', async () => {
    const { ids, cache } = shared();
    const rp = await RelyingParty.create(config, { replayCache: cache });
    const old = wresult();
    ids.add(`${issuerOf(old)} ${assertionIdOf(old)}`);
    await assert.rejects(reply(rp, old), (e: unknown) => e instanceof WsFedError && e.code === 'replay');
    const fresh = wresult();
    await reply(rp, fresh);
    assert.ok(ids.has(`${issuerOf(fresh)} ${assertionIdOf(fresh)}`), 'an earlier version sees it as used');
  });

  it('legacyReplayKeys: false reads and records the hash only', async () => {
    const { ids, cache } = shared();
    const rp = await RelyingParty.create(config, { replayCache: cache, legacyReplayKeys: false });
    const old = wresult();
    ids.add(`${issuerOf(old)} ${assertionIdOf(old)}`);
    await reply(rp, old);
    assert.equal(ids.size, 2, 'the raw id and one hash');
  });
});

describe('review: the nits', () => {
  it('take() throws, rather than answer "not tracked", for a row that keeps changing under it', async () => {
    const rows = new Map<string, SessionRow>();
    let version = 0;
    const store: SessionStore = {
      get: (slot) => rows.get(slot),
      put: (row) => { rows.set(row.slot, { ...row, version: ++version }); },
      // Another writer always gets in first: every delete finds a newer version.
      delete: (slot) => { const row = rows.get(slot); if (row) rows.set(slot, { ...row, version: ++version }); return false; },
      find: () => [],
    };
    const index = new StoredSessionIndex({ store, cacheKeyProvider: new RandomCacheKeyProvider() });
    await index.add(session('busy'));
    await assert.rejects(index.take('local-busy'), /kept changing/);
    assert.equal(rows.size, 1);
  });

  it('a MemorySessionIndex over a given store accepts its max and whenFull, and refuses different ones', () => {
    const store = new MemorySessionStore({ max: 5, whenFull: 'refuse' });
    assert.doesNotThrow(() => new MemorySessionIndex({ store, max: 5, whenFull: 'refuse' }));
    assert.throws(() => new MemorySessionIndex({ store, max: 6 }), TypeError);
    assert.throws(() => new MemorySessionIndex({ store, whenFull: 'drop-oldest' }), TypeError);
  });
});

describe('review: a lookup checks the entry against the hash it was found by', () => {
  it('a row filed under one person\'s hash whose entry holds another person is no match, and counts as unreadable', () => {
    const store = new MemorySessionStore();
    const index = new MemorySessionIndex({ store });
    index.add(session('h1', { person: 'urn:uuid:filed-a' }));
    index.add(session('h2', { person: 'urn:uuid:filed-b' }));
    const a = store.get(slotOf(store, 'local-h1'))!;
    const b = store.get(slotOf(store, 'local-h2'))!;
    // b's entry still decrypts to filed-b; its clear column now says filed-a.
    store.compareAndSet(b.slot, b.version, { ...b, person: a.person });
    const byValue = index.lookup('person', 'urn:uuid:filed-a');
    assert.deepEqual(byValue.ids, ['local-h1']);
    assert.equal(byValue.missed, true, 'the mis-filed row is counted as unreadable');
    assert.deepEqual(byValue.unreadable?.map((r) => r.slot), [b.slot]);
    const byHash = index.lookupHashed('person', a.person!);
    assert.deepEqual(byHash.ids, ['local-h1'], 'also when looked up by the hash alone');
    assert.equal(byHash.missed, true);
    assert.equal(store.size, 2, 'and nothing is deleted');
  });
});
