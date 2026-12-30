// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The Shared Signals receiver against a stub transmitter: discovery, a poll stream created once and
// found again, SETs verified and routed to the right local sessions, acknowledgements, and refusals.
// The stub signs with its own key through node:crypto, independently of the receiver's verifier.

import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { CAEP_EVENTS, DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, MORE_ENDING_EVENTS, MemorySessionIndex, MemorySessionStore, RandomCacheKeyProvider, RISC_EVENTS, StaticCacheKeyProvider, type TrackedSession, StoredSessionIndex, type SessionRow, type SessionStore, type SessionField, type LookupOptions, type UnreadableRow, WsFedError, SignalsReceiver, subjectOf, type WsFedLogin, type SignalEvent } from '../src/index.ts';
import { randomBytes } from 'node:crypto';
import { verifyCompactJws } from '../src/ssf/jws.ts';
import { slotKey } from '../src/cache-crypto.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kty: 'RSA', kid: 'k1', alg: 'RS256', use: 'sig' };

function jws(payload: object, key = privateKey, header: object = { alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
}

interface Stub { url: string; queue: Map<string, string>; acked: string[]; errs: Record<string, unknown>; created: number; close(): Promise<void> }

async function startTransmitter(): Promise<Stub> {
  const queue = new Map<string, string>();
  const acked: string[] = [];
  const errs: Record<string, unknown> = {};
  const streams: Record<string, unknown>[] = [];
  let created = 0;
  let base = '';
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => {
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      if (url.pathname === '/.well-known/ssf-configuration') {
        return out(200, { issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`, verification_endpoint: `${base}/ssf/verify`, delivery_methods_supported: ['urn:ietf:rfc:8936'] });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        const body = JSON.parse(text);
        created += 1;
        const s = { stream_id: `s${created}`, iss: base, aud: 'my-app', delivery: { method: body.delivery.method, endpoint_url: `${base}/ssf/poll/s${created}` }, events_requested: body.events_requested, events_delivered: body.events_requested };
        streams.push(s);
        return out(201, s);
      }
      if (url.pathname.startsWith('/ssf/poll/')) {
        const body = JSON.parse(text || '{}');
        for (const jti of body.ack ?? []) { acked.push(jti); queue.delete(jti); }
        Object.assign(errs, body.setErrs ?? {});
        for (const jti of Object.keys(body.setErrs ?? {})) queue.delete(jti);
        return out(200, { sets: Object.fromEntries(queue), moreAvailable: false });
      }
      return out(404, { err: 'not found' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { url: base, queue, acked, errs, get created() { return created; }, close: () => new Promise((r) => server.close(() => r())) } as Stub;
}

function set(stub: Stub, type: string, subId: object, extra: object = {}, opts: { key?: typeof privateKey; aud?: string; iss?: string; iat?: number } = {}): string {
  const jti = randomUUID();
  stub.queue.set(jti, jws({ iss: opts.iss ?? stub.url, aud: opts.aud ?? 'my-app', jti, iat: opts.iat ?? Math.floor(Date.now() / 1000), sub_id: subId, events: { [type]: { event_timestamp: 1, ...extra } } }, opts.key));
  return jti;
}

const login = (person: string, sessionIndex: string): WsFedLogin => ({
  nameId: person, authnInstant: new Date(), issuer: 'x', realm: 'https://rp.test/', trustVersion: '2005/02', encrypted: false,
  assertionId: randomUUID(), notOnOrAfter: new Date(Date.now() + 300_000),
  attributes: { 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier': [`urn:uuid:${person}`], 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': [`${person}@example.com`] },
  attributeFriendlyNames: {}, sessionIndex,
});

/** A MemorySessionIndex whose take() and lookup() run a hook first (to fail on demand). */
function hooked(inner: MemorySessionIndex, hooks: { take?: (id: string) => void; lookup?: (value: string) => void; byPerson?: (p: string) => void }) {
  return {
    add: (x: TrackedSession) => inner.add(x), remove: (id: string) => inner.remove(id), has: (id: string) => inner.has(id),
    byPerson: (p: string) => { hooks.byPerson?.(p); return inner.byPerson(p); }, byEmail: (e: string) => inner.byEmail(e), byIdpSession: (x: string) => inner.byIdpSession(x),
    take: async (id: string) => { hooks.take?.(id); return inner.take(id); },
    lookup: async (f: SessionField, v: string, o?: LookupOptions) => { hooks.lookup?.(v); return inner.lookup(f, v, o); },
    discardUnreadable: (rows: UnreadableRow[]) => inner.discardUnreadable(rows),
    absoluteLifetime: inner.absoluteLifetime,
  };
}

describe('the Shared Signals receiver', () => {
  let stub: Stub;
  before(async () => { stub = await startTransmitter(); });
  after(async () => { await stub.close(); });

  it('verifies a SET against the JWKS, and refuses another key, a missing kid and none', async () => {
    const token = jws({ a: 1 });
    assert.deepEqual((await verifyCompactJws(token, [jwk])).payload, { a: 1 });
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, other.privateKey), [jwk]), /does not verify/);
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'RS256', kid: 'nope' }), [jwk]), /no RSA signing key with kid nope/);
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'none' }), [jwk]), /does not verify/);
    await assert.rejects(verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'HS256', kid: 'k1' }), [jwk]), /does not verify/);
  });

  it('reads complex, iss_sub and email subjects', () => {
    assert.deepEqual(subjectOf({ format: 'complex', user: { format: 'iss_sub', iss: 'https://i', sub: 'urn:uuid:a' }, session: { format: 'opaque', id: 'S1' } }, 'https://i'), { person: 'urn:uuid:a', idpSession: 'S1' });
    assert.deepEqual(subjectOf({ format: 'iss_sub', iss: 'https://other', sub: 'urn:uuid:a' }, 'https://i'), {}, 'another issuer names nobody here');
    assert.deepEqual(subjectOf({ format: 'email', email: 'A@x.com' }, 'https://i'), { email: 'A@x.com' });
  });

  it('creates its poll stream once, ends exactly the sessions an event names, and acknowledges', async () => {
    const ended: string[][] = [];
    const seen: SignalEvent[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: (ids) => { ended.push(ids); }, pollIntervalMs: 60_000, log: { info() {}, warn() {}, error() {} } });
    r.on('*', (e) => { seen.push(e); });
    await r.start();
    r.stop();
    assert.equal(stub.created, 1);
    assert.equal(r.stream?.stream_id, 's1');

    // alice has two local sessions from two IdP sessions; bob one.
    await r.track('L-a1', login('alice', 'IDP-A1'));
    await r.track('L-a2', login('alice', 'IDP-A2'));
    await r.track('L-b1', login('bob', 'IDP-B1'));

    // CAEP session-revoked naming alice's first IdP session ends only L-a1.
    const j1 = set(stub, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:alice' }, session: { format: 'opaque', id: 'IDP-A1' } });
    // CAEP credential-change about bob ends nothing; it is handed to the handler.
    const j2 = set(stub, EVENT.credentialChange, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:bob' } }, { credential_type: 'password', change_type: 'update' });
    await r.pollOnce();
    assert.deepEqual(ended, [['L-a1']]);
    assert.equal(seen.find((e) => e.jti === j2)?.ended, false);
    assert.deepEqual(seen.find((e) => e.jti === j2)?.sessions, ['L-b1']);

    // RISC account-disabled about alice (iss_sub) ends her remaining session; the earlier two are acknowledged.
    const j3 = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:alice' });
    await r.pollOnce();
    assert.deepEqual(ended, [['L-a1'], ['L-a2']]);
    assert.ok([j1, j2].every((j) => stub.acked.includes(j)));

    // A RISC event by email reaches bob.
    set(stub, EVENT.credentialCompromise, { format: 'email', email: 'BOB@example.com' }, { credential_type: 'password' });
    await r.pollOnce();
    assert.deepEqual(ended[2], ['L-b1']);
    await r.pollOnce();
    assert.ok(stub.acked.includes(j3));

    // A second receiver finds the stream rather than creating another.
    const again = new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} } });
    await again.start();
    again.stop();
    assert.equal(stub.created, 1);
    assert.equal(again.stream?.stream_id, 's1');
  });

  it('refuses a forged, misaddressed or foreign SET without acting on it, and reports it in setErrs', async () => {
    const ended: string[][] = [];
    const index = new MemorySessionIndex();
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(ids); }, log: { info() {}, warn() {}, error() {} } });
    await r.start();
    r.stop();
    await r.track('L-c1', login('carol', 'IDP-C1'));
    const subject = { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:carol' }, session: { format: 'opaque', id: 'IDP-C1' } };
    const forged = set(stub, EVENT.sessionRevoked, subject, {}, { key: other.privateKey });
    const misaddressed = set(stub, EVENT.sessionRevoked, subject, {}, { aud: 'someone-else' });
    const foreign = set(stub, EVENT.sessionRevoked, subject, {}, { iss: 'https://evil.example' });
    await r.pollOnce();
    assert.deepEqual(ended, []);
    assert.deepEqual(index.byPerson('urn:uuid:carol'), ['L-c1']);
    await r.pollOnce();
    for (const j of [forged, misaddressed, foreign]) assert.ok(j in stub.errs, `${j} reported`);
  });

  it('the default ending and requested events are exactly the earlier ones; three more are opt-in', () => {
    assert.deepEqual([...DEFAULT_ENDING_EVENTS], [EVENT.sessionRevoked, EVENT.accountDisabled, EVENT.accountPurged, EVENT.credentialCompromise, EVENT.sessionsRevoked]);
    assert.deepEqual([...DEFAULT_EVENTS_REQUESTED], [
      EVENT.sessionRevoked, EVENT.credentialChange, EVENT.assuranceLevelChange, EVENT.tokenClaimsChange,
      EVENT.accountDisabled, EVENT.accountEnabled, EVENT.accountPurged, EVENT.credentialCompromise,
      EVENT.sessionsRevoked, EVENT.accountCredentialChangeRequired,
    ]);
    assert.deepEqual([...MORE_ENDING_EVENTS], [EVENT.credentialChange, EVENT.tokenClaimsChange, EVENT.identifierChanged]);
  });

  it('each revoking event removes exactly the named sessions, seen through a second index over the same store', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const user = (who: string) => ({ format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${who}` } });
    const cases: Array<{ type: string; subject: (who: string) => object; ends: (who: string) => string[]; more?: boolean }> = [
      { type: EVENT.sessionRevoked, subject: (w) => ({ ...user(w), session: { format: 'opaque', id: `IDP-${w}-1` } }), ends: (w) => [`L-${w}-1`] },
      { type: EVENT.sessionRevoked, subject: (w) => user(w), ends: (w) => [`L-${w}-1`, `L-${w}-2`] },
      { type: EVENT.credentialChange, subject: (w) => user(w), ends: () => [] },
      { type: EVENT.tokenClaimsChange, subject: (w) => user(w), ends: () => [] },
      { type: EVENT.identifierChanged, subject: (w) => ({ format: 'email', email: `${w}@example.com` }), ends: () => [] },
      { type: EVENT.credentialChange, subject: (w) => user(w), ends: (w) => [`L-${w}-1`, `L-${w}-2`], more: true },
      { type: EVENT.tokenClaimsChange, subject: (w) => user(w), ends: (w) => [`L-${w}-1`, `L-${w}-2`], more: true },
      { type: EVENT.identifierChanged, subject: (w) => ({ format: 'email', email: `${w}@example.com` }), ends: (w) => [`L-${w}-1`, `L-${w}-2`], more: true },
      { type: EVENT.sessionsRevoked, subject: (w) => ({ format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${w}` }), ends: (w) => [`L-${w}-1`, `L-${w}-2`] },
      { type: EVENT.accountDisabled, subject: (w) => ({ format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${w}` }), ends: (w) => [`L-${w}-1`, `L-${w}-2`] },
      { type: EVENT.accountPurged, subject: (w) => ({ format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${w}` }), ends: (w) => [`L-${w}-1`, `L-${w}-2`] },
      { type: EVENT.credentialCompromise, subject: (w) => ({ format: 'email', email: `${w.toUpperCase()}@example.com` }), ends: (w) => [`L-${w}-1`, `L-${w}-2`] },
      { type: EVENT.assuranceLevelChange, subject: (w) => user(w), ends: () => [] },
    ];
    for (const c of cases) if (!c.more) assert.equal(DEFAULT_ENDING_EVENTS.includes(c.type), c.ends('x').length > 0, c.type);
    let n = 0;
    for (const c of cases) {
      n += 1;
      const store = new MemorySessionStore();
      const here = new MemorySessionIndex({ store });
      const there = new MemorySessionIndex({ store });
      const ended: string[] = [];
      const r = new SignalsReceiver({
        transmitter: stub.url, sessionIndex: here, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet,
        ...(c.more ? { endOn: [...DEFAULT_ENDING_EVENTS, ...MORE_ENDING_EVENTS] } : {}),
      });
      await r.start();
      r.stop();
      const who = `p${n}`;
      const bystander = `q${n}`;
      for (const w of [who, bystander]) {
        await r.track(`L-${w}-1`, login(w, `IDP-${w}-1`));
        await r.track(`L-${w}-2`, login(w, `IDP-${w}-2`));
      }
      set(stub, c.type, c.subject(who));
      await r.pollOnce();
      await r.pollOnce();
      assert.deepEqual(ended.sort(), c.ends(who).sort(), c.type);
      for (const w of [who, bystander]) {
        for (const id of [`L-${w}-1`, `L-${w}-2`]) {
          assert.equal(there.has(id), !c.ends(who).includes(id), `${c.type}: ${id} as the other index sees it`);
        }
      }
    }
  });

  it('a SET met with a failing key provider is neither acknowledged nor reported, and ends the session once the provider is back', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const real = new RandomCacheKeyProvider();
    let down = false;
    const provider = { current: () => real.current(), byId: (k: string) => real.byId(k), indexKey: () => { if (down) throw new Error('kms'); return real.indexKey(); } };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ cacheKeyProvider: provider }), onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-kms', login('kms', 'IDP-kms'));
    down = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:kms' });
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'left for redelivery');
    assert.deepEqual(ended, []);
    down = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-kms']);
    assert.ok(stub.acked.includes(jti));
  });

  it('review S1: a process that cannot open an index row does not acknowledge; one that can, does', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const store = new MemorySessionStore();
    const endedA: string[] = [];
    const endedB: string[] = [];
    const a = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) }), onEndSessions: (ids) => { endedA.push(...ids); }, log: quiet });
    const b = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) }), onEndSessions: (ids) => { endedB.push(...ids); }, log: quiet });
    for (const r of [a, b]) { await r.start(); r.stop(); }
    await a.track('L-k2', login('rotated', 'IDP-k2'));
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:rotated' });
    await b.pollOnce();
    await b.pollOnce();
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'B neither acknowledges nor reports it');
    assert.deepEqual(endedB, []);
    await a.pollOnce();
    await a.pollOnce();
    assert.deepEqual(endedA, ['L-k2']);
    assert.ok(stub.acked.includes(jti));
  });

  it('review S1: a store error leaves the SET for redelivery, and a redelivered SET already applied runs nothing again', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let broken = true;
    const inner = new MemorySessionIndex();
    const index = {
      add: (s: TrackedSession) => inner.add(s), remove: (id: string) => inner.remove(id), has: (id: string) => inner.has(id),
      take: (id: string) => inner.take(id), byEmail: (e: string) => inner.byEmail(e), byIdpSession: (s: string) => inner.byIdpSession(s),
      byPerson: async (p: string) => { if (broken) throw new Error('database down'); return inner.byPerson(p); },
    };
    const ended: string[] = [];
    let handled = 0;
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    r.on(EVENT.accountDisabled, () => { handled += 1; });
    await r.start();
    r.stop();
    broken = false;
    await r.track('L-db', login('db', 'IDP-db'));
    broken = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:db' });
    const token = stub.queue.get(jti)!;
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'left for redelivery');
    broken = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-db']);
    assert.equal(handled, 1);
    stub.queue.set(jti, token);
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(handled, 1, 'the redelivery ran no handler again');
    assert.ok(!stub.queue.has(jti), 'and was acknowledged');
  });

  it('review S2: an account event with a complex subject ends every session of the person, not only the named one', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex(), onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-cx-1', login('cx', 'IDP-cx-1'));
    await r.track('L-cx-2', login('cx', 'IDP-cx-2'));
    set(stub, EVENT.accountDisabled, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:cx' }, session: { format: 'opaque', id: 'IDP-cx-1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-cx-1', 'L-cx-2']);
  });

  it('review: an event still finds and removes a session older than the absolute lifetime; isTracked says no session', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let now = Date.now();
    const store = new MemorySessionStore();
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, now: () => now }), onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-aged', login('aged', 'IDP-aged'));
    await r.track('L-asked', login('asked', 'IDP-asked'));
    now += 31 * 24 * 3600_000;
    assert.equal(await r.isTracked('L-asked'), false);
    for (let i = 0; i < 2; i++) set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:aged' });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-aged'], 'reached once');
    assert.equal(store.size, 0, 'removed');
  });

  it('a sign-out racing a revoking event for the same sessions: each session is ended once, and none is left', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    for (let round = 0; round < 20; round++) {
      const store = new MemorySessionStore();
      const ended: string[] = [];
      const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store }), onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
      await r.start();
      r.stop();
      const who = `race${round}`;
      for (let i = 0; i < 6; i++) await r.track(`L-${who}-${i}`, login(who, `IDP-${who}-${i}`));
      set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${who}` });
      await Promise.all([r.pollOnce(), ...Array.from({ length: 6 }, (_, i) => r.untrack(`L-${who}-${i}`))]);
      await r.pollOnce();
      const other = new MemorySessionIndex({ store });
      for (let i = 0; i < 6; i++) assert.equal(other.has(`L-${who}-${i}`), false);
      assert.equal(new Set(ended).size, ended.length, 'no session ended twice');
    }
  });

  it('bounded redelivery: unacknowledged through the window whatever the number of deliveries, then refused and retry-listed, and applied again on recovery', async () => {
    const warns: string[] = [];
    let t = Date.now();
    let broken = false;
    const inner = new MemorySessionIndex();
    const index = {
      add: (s: TrackedSession) => inner.add(s), remove: (id: string) => inner.remove(id), has: (id: string) => inner.has(id),
      take: (id: string) => inner.take(id), byEmail: (e: string) => inner.byEmail(e), byIdpSession: (s: string) => inner.byIdpSession(s),
      byPerson: async (p: string) => { if (broken) throw new Error('database down'); return inner.byPerson(p); },
    };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, now: () => t, onEndSessions: (ids) => { ended.push(...ids); }, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.start();
    r.stop();
    await r.track('L-bound', login('bound', 'IDP-bound'));
    broken = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:bound' });
    for (let i = 0; i < 8; i++) {
      await r.pollOnce();
      t += 60_000;
      assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), `delivery ${i + 1}: neither acknowledged nor reported`);
    }
    assert.deepEqual(ended, []);
    t += 15 * 60_000;
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(jti in stub.errs && !stub.acked.includes(jti), 'past the window: reported, never acknowledged');
    assert.equal(r.retryListLength, 1);
    await r.pollOnce();
    assert.equal(r.retryListLength, 1, 'still listed while the index fails');
    broken = false;
    await r.pollOnce();
    assert.deepEqual(ended, ['L-bound'], 'applied again at the start of a poll');
    assert.equal(r.retryListLength, 0);
    assert.equal(await r.isTracked('L-bound'), false);
    assert.equal(warns.filter((m) => /left for redelivery/.test(m)).length, 1, 'one log line for the SET');
    assert.ok(warns.every((m) => !m.includes(jti)), 'and it names nothing');
  });

  it('bounded redelivery: the retry list is bounded, drops the oldest, and logs that once', async () => {
    const errors: string[] = [];
    const real = new RandomCacheKeyProvider();
    let down = false;
    const provider = { current: () => real.current(), byId: (k: string) => real.byId(k), indexKey: () => { if (down) throw new Error('kms'); return real.indexKey(); } };
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ cacheKeyProvider: provider }), retryWindowMs: 0, retryListSize: 2, onEndSessions: () => {}, log: { info() {}, warn() {}, error: (m: string) => { errors.push(m); } } });
    await r.start();
    r.stop();
    down = true;
    const jtis = ['a', 'b', 'c'].map((w) => set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:full-${w}` }));
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(jtis.every((j) => j in stub.errs));
    assert.equal(r.retryListLength, 2);
    assert.equal(errors.filter((m) => /retry list is full/.test(m)).length, 1);
    down = false;
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
  });

  for (const c of [
    { skew: undefined, ended: ['L-iat-0', 'L-iat-30000', 'L-iat-500'], survives: ['L-iat-90000'] },
    { skew: 0, ended: ['L-iat-0', 'L-iat-500'], survives: ['L-iat-30000', 'L-iat-90000'] },
  ]) {
    it(`a retry-listed event ends only the sessions created by its iat plus retryClockSkewMs (${c.skew ?? 'default 60 s'})`, async () => {
      const real = new RandomCacheKeyProvider();
      let down = false;
      const iat = Math.floor(Date.now() / 1000);
      let t = iat * 1000;
      const provider = { current: () => real.current(), byId: (k: string) => real.byId(k), indexKey: () => { if (down) throw new Error('kms'); return real.indexKey(); } };
      const ended: string[] = [];
      const quiet = { info() {}, warn() {}, error() {} };
      const person = `iat${c.skew ?? 'd'}`;
      const r = new SignalsReceiver({
        transmitter: stub.url, sessionIndex: new MemorySessionIndex({ cacheKeyProvider: provider, now: () => t }), retryWindowMs: 0, now: () => t,
        ...(c.skew === undefined ? {} : { retryClockSkewMs: c.skew }), onEndSessions: (ids) => { ended.push(...ids); }, log: quiet,
      });
      await r.start();
      r.stop();
      // At the iat, half a second into its second (still the iat's own second), 30 s and 90 s after it.
      for (const after of [0, 500, 30_000, 90_000]) {
        t = iat * 1000 + after;
        await r.track(`L-iat-${after}`, login(person, `IDP-iat-${after}`));
      }
      down = true;
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${person}` }, {}, { iat });
      await r.pollOnce();
      await r.pollOnce();
      assert.ok(jti in stub.errs);
      assert.equal(r.retryListLength, 1);
      down = false;
      await r.pollOnce();
      assert.deepEqual(ended.sort(), c.ended);
      for (const id of c.ended) assert.equal(await r.isTracked(id), false, id);
      for (const id of c.survives) assert.equal(await r.isTracked(id), true, `${id} survives`);
      assert.equal(r.retryListLength, 0);
    });
  }

  it('one unreadable row does not stop the lookup: the readable sessions end, and the SET is left for the process that can read the rest', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const store = new MemorySessionStore();
    const endedA: string[] = [];
    const endedB: string[] = [];
    const a = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) }), onEndSessions: (ids) => { endedA.push(...ids); }, log: quiet });
    const b = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) }), onEndSessions: (ids) => { endedB.push(...ids); }, log: quiet });
    for (const r of [a, b]) { await r.start(); r.stop(); }
    await a.track('L-mix-k2', login('mix', 'IDP-mix-2'));
    await b.track('L-mix-k1', login('mix', 'IDP-mix-1'));
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:mix' });
    await b.pollOnce();
    await b.pollOnce();
    assert.deepEqual(endedB, ['L-mix-k1'], 'the readable session ended');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'and the SET left for redelivery');
    await a.pollOnce();
    await a.pollOnce();
    assert.deepEqual(endedA, ['L-mix-k2']);
    assert.ok(stub.acked.includes(jti));
  });

  it('partial removal: the sessions removed before a removal failed are reported at once, and the redelivery reports only the rest', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let broken = false;
    const index = hooked(new MemorySessionIndex(), { take: (id) => { if (broken && id === 'L-pr-2') throw new Error('database down'); } });
    const calls: string[][] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, onEndSessions: (ids) => { calls.push([...ids]); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-pr-1', login('pr', 'IDP-pr-1'));
    await r.track('L-pr-2', login('pr', 'IDP-pr-2'));
    broken = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:pr' });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(calls, [['L-pr-1']], 'the session already removed is reported');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'and the SET is not acknowledged');
    broken = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(calls, [['L-pr-1'], ['L-pr-2']], 'the redelivery reports only the rest');
    assert.ok(stub.acked.includes(jti));
  });

  it('partial removal: a removal pass goes on past a session it cannot open, removes the rest, and fails once', async () => {
    const warns: string[] = [];
    const index = hooked(new MemorySessionIndex(), { take: (id) => { if (id === 'L-pk-1') throw new WsFedError('cache_key_unavailable', 'an index entry is sealed under a key this process does not hold'); } });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.start();
    r.stop();
    await r.track('L-pk-1', login('pk', 'IDP-pk-1'));
    await r.track('L-pk-2', login('pk', 'IDP-pk-2'));
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:pk' });
    await r.pollOnce();
    assert.deepEqual(ended, ['L-pk-2'], 'the readable session removed in the same pass');
    assert.equal(await r.isTracked('L-pk-2'), false);
    assert.equal(await r.isTracked('L-pk-1'), true, 'the other one is still there');
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs));
    assert.equal(warns.filter((m) => /left for redelivery/.test(m)).length, 1, 'the pass failed once');
    // Leave nothing queued for the tests after this one.
    stub.queue.delete(jti);
  });

  it('a retry-listed event uses the earlier of its iat and its first failure: an iat late of the failure does not widen it', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let broken = false;
    const first = Math.floor(Date.now() / 1000) * 1000;
    let t = first - 10_000;
    const index = hooked(new MemorySessionIndex({ now: () => t }), { lookup: () => { if (broken) throw new Error('database down'); } });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, retryWindowMs: 0, now: () => t, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-late-old', login('late', 'IDP-late-1'));
    broken = true;
    t = first;
    // Its iat is 10 minutes after it first failed here.
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:late' }, {}, { iat: first / 1000 + 600 });
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(jti in stub.errs);
    assert.equal(r.retryListLength, 1);
    // Between the failure (plus the 60 s tolerance) and the iat.
    t = first + 300_000;
    await r.track('L-late-new', login('late', 'IDP-late-2'));
    broken = false;
    await r.pollOnce();
    assert.deepEqual(ended, ['L-late-old']);
    assert.equal(await r.isTracked('L-late-new'), true, 'a session created between the failure and the iat survives');
    assert.equal(r.retryListLength, 0);
  });

  it('a SET forgotten from the first-failure map is past the window when it fails again, not given a new one', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const index = hooked(new MemorySessionIndex(), { lookup: () => { throw new Error('database down'); } });
    const t = Date.now();
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, failureTrackSize: 1, now: () => t, onEndSessions: () => {}, log: quiet });
    await r.start();
    r.stop();
    const a = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:evict-a' });
    await r.pollOnce();
    const b = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:evict-b' });
    // A is redelivered and still in its window; B fails and pushes A out of the map.
    await r.pollOnce();
    assert.ok(!(a in stub.errs) && !(b in stub.errs));
    // A fails again: refused and retry-listed at once, though no time has passed.
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(a in stub.errs && !stub.acked.includes(a), 'A is past the window');
    assert.ok(!(b in stub.errs), 'B is still in its window');
    assert.equal(r.retryListLength, 1);
    stub.queue.delete(b);
  });

  it('the retry list is applied within a budget of 100 entries a poll, from where the last poll stopped, logged once', async () => {
    const warns: string[] = [];
    let tried: string[] = [];
    const index = hooked(new MemorySessionIndex(), { lookup: (v) => { tried.push(v); throw new Error('database down'); } });
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, retryWindowMs: 0, onEndSessions: () => {}, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.start();
    r.stop();
    const names = Array.from({ length: 150 }, (_, i) => `urn:uuid:budget-${i}`);
    for (const sub of names) set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub });
    await r.pollOnce();
    assert.equal(r.retryListLength, 150);
    tried = [];
    await r.pollOnce();
    assert.deepEqual(tried, names.slice(0, 100), 'one poll tries exactly the budget');
    tried = [];
    await r.pollOnce();
    assert.deepEqual(tried, [...names.slice(100), ...names.slice(0, 50)], 'the next starts after them');
    assert.equal(warns.filter((m) => /longer than one poll applies/.test(m)).length, 1);
    assert.equal(r.retryListLength, 150);
  });

  it('a redelivery inside the window ends only the sessions created by its iat (or first failure) plus the tolerance', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let broken = false;
    const iat = Math.floor(Date.now() / 1000);
    let t = iat * 1000;
    const index = hooked(new MemorySessionIndex({ now: () => t }), { lookup: () => { if (broken) throw new Error('database down'); } });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, now: () => t, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-win-old', login('win', 'IDP-win-1'));
    broken = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:win' }, {}, { iat });
    await r.pollOnce();
    // Five minutes on, inside the window: a new sign-in, then the index recovers.
    t += 300_000;
    await r.track('L-win-new', login('win', 'IDP-win-2'));
    broken = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(stub.acked.includes(jti));
    assert.deepEqual(ended, ['L-win-old']);
    assert.equal(await r.isTracked('L-win-new'), true, 'the later sign-in survives the redelivery');
  });

  it('a sign-out never fails on a key problem: a row under a key this process does not hold is deleted unread, with no subject call', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const store = new MemorySessionStore();
    const looked: string[] = [];
    const a = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) }), onEndSessions: () => {}, log: quiet });
    const b = new SignalsReceiver({ transmitter: stub.url, sessionIndex: hooked(new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) }), { byPerson: (p) => { looked.push(p); } }), onEndSessions: () => {}, log: quiet });
    await a.start();
    a.stop();
    await a.track('L-fk', login('fk', 'IDP-fk'));
    await b.start();
    try {
      await b.untrack('L-fk');
    } finally {
      b.stop();
    }
    assert.equal(store.size, 0, 'the row is gone');
    assert.deepEqual(looked, [], 'and no subject call was made for it');
  });

  it('a sign-out with the index key not to hand logs once, does not throw, and leaves the entry to its lifetime', async () => {
    const warns: string[] = [];
    const real = new RandomCacheKeyProvider();
    let down = false;
    const provider = { current: () => real.current(), byId: (k: string) => real.byId(k), indexKey: () => { if (down) throw new Error('kms'); return real.indexKey(); } };
    const store = new MemorySessionStore();
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: provider }), onEndSessions: () => {}, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.track('L-nokey', login('nokey', 'IDP-nokey'));
    down = true;
    await r.untrack('L-nokey');
    assert.equal(warns.filter((m) => /sign-out could not reach the session index/.test(m)).length, 1);
    assert.equal(store.size, 1, 'the entry is left to its lifetime');
  });

  it('a sign-out deletes an unreadable row unconditionally once it has changed under three versioned deletes', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const rows = new Map<string, SessionRow>();
    let version = 0;
    // Every versioned delete loses to another writer; an unconditional one removes the row.
    const store: SessionStore = {
      get: (slot) => rows.get(slot),
      put: (row) => { rows.set(row.slot, { ...row, version: ++version }); },
      delete: (slot, expected) => {
        const row = rows.get(slot);
        if (!row) return false;
        if (expected !== undefined) {
          rows.set(slot, { ...row, version: ++version });
          return false;
        }
        rows.delete(slot);
        return true;
      },
      find: () => [],
    };
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const writer = new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) });
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: new StoredSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) }), onEndSessions: () => {}, log: quiet });
    await writer.add({ localId: 'L-busy', person: 'urn:uuid:busy' });
    await r.untrack('L-busy');
    assert.equal(rows.size, 0, 'the row is gone');
  });

  it('a SET whose iat is older than the window is refused and retry-listed at its first failure, then applied from the list', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    let broken = false;
    const t = Date.now();
    const index = hooked(new MemorySessionIndex({ now: () => t - 30 * 60_000 }), { lookup: () => { if (broken) throw new Error('database down'); } });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, now: () => t, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-oldiat', login('oldiat', 'IDP-oldiat'));
    broken = true;
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:oldiat' }, {}, { iat: Math.floor(t / 1000) - 20 * 60 });
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(jti in stub.errs && !stub.acked.includes(jti), 'refused at once, with no window of its own');
    assert.equal(r.retryListLength, 1);
    broken = false;
    await r.pollOnce();
    assert.deepEqual(ended, ['L-oldiat'], 'applied from the retry list');
    assert.equal(r.retryListLength, 0);
  });

  it('the retry pass\'s time budget runs on the injected clock', async () => {
    const warns: string[] = [];
    let t = Date.now();
    let ticking = false;
    let tried = 0;
    const index = hooked(new MemorySessionIndex(), { lookup: () => { if (ticking) { tried += 1; t += 1000; } throw new Error('database down'); } });
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, retryWindowMs: 0, now: () => t, onEndSessions: () => {}, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.start();
    r.stop();
    for (let i = 0; i < 10; i++) set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: `urn:uuid:clock-${i}` });
    await r.pollOnce();
    assert.equal(r.retryListLength, 10);
    ticking = true;
    await r.pollOnce();
    assert.equal(tried, 2, 'two seconds of the injected clock: two entries');
    assert.equal(warns.filter((m) => /longer than one poll applies/.test(m)).length, 1);
  });

  describe('unreadable rows under a person, within and past the redelivery bound', () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const NS = 'wsfed-caep-nodejs/sessions';

    /** A store whose next versioned delete of `slot` is beaten by `race()` first. */
    class RacingStore extends MemorySessionStore {
      raceSlot: string | undefined;
      race: (() => void) | undefined;

      override delete(slot: string, expectedVersion?: number): boolean {
        if (expectedVersion !== undefined && slot === this.raceSlot && this.race) {
          const race = this.race;
          this.race = undefined;
          race();
        }
        return super.delete(slot, expectedVersion);
      }
    }

    /** A writer under k2 (and, for the re-seal, k3), a reader holding only k1, over one store. */
    function setup(store: MemorySessionStore, clock: { w: number; r: number }) {
      const ik = randomBytes(32);
      const k1 = randomBytes(32);
      const k2 = randomBytes(32);
      const writerKey = new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik);
      const writer = new MemorySessionIndex({ store, cacheKeyProvider: writerKey, idleTimeout: 24 * 3600_000, now: () => clock.w });
      const resealer = new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2, k3: randomBytes(32) }, 'k3', ik), idleTimeout: 24 * 3600_000, now: () => clock.w });
      const ended: string[] = [];
      const reader = new SignalsReceiver({
        transmitter: stub.url, sessionIndex: new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik), now: () => clock.r }),
        now: () => clock.r, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet,
      });
      const slotOf = (localId: string) => slotKey(writerKey, `${NS}\u0000session\u0000${localId}`);
      const hashOf = (what: string, value: string) => slotKey(writerKey, `${NS}\u0000${what}\u0000${value}`);
      return { writer, resealer, reader, ended, slotOf, hashOf };
    }

    const who = (p: string) => ({ localId: '', person: `urn:uuid:${p}` });

    it('within the bound an unreadable row is kept, the readable ones end, and the SET is not acknowledged; past it the captured row is deleted after a touch and a re-seal', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const { writer, resealer, reader, ended, slotOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      writer.add({ ...who('ur1'), localId: 'L-ur1-foreign' });
      await reader.track('L-ur1-ok', login('ur1', 'IDP-ur1-ok'));
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ur1' });
      await reader.pollOnce();
      await reader.pollOnce();
      assert.deepEqual(ended, ['L-ur1-ok'], 'the readable session is reported');
      assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'the SET is not acknowledged');
      assert.ok(store.get(slotOf('L-ur1-foreign')), 'the unreadable row is kept inside the bound');
      // The same sign-in written again: an idle-time write-back, then a re-seal under a newer key.
      const before = store.get(slotOf('L-ur1-foreign'))!;
      clock.w += 120_000;
      assert.equal(writer.has('L-ur1-foreign'), true);
      clock.w += 120_000;
      assert.equal(resealer.has('L-ur1-foreign'), true);
      const after = store.get(slotOf('L-ur1-foreign'))!;
      assert.notEqual(after.version, before.version, 'written again');
      assert.notEqual(JSON.parse(after.data).kid, JSON.parse(before.data).kid, 're-sealed');
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      await reader.pollOnce();
      assert.ok(jti in stub.errs, 'past the bound: reported');
      await reader.pollOnce();
      assert.equal(store.get(slotOf('L-ur1-foreign')), undefined, 'the captured row is deleted by its marker');
      assert.equal(reader.retryListLength, 0);
    });

    it('past the bound a newer sign-in in the same slot, and a row not captured, are kept', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const { writer, reader, slotOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      writer.add({ ...who('ur2'), localId: 'L-ur2-captured' });
      writer.add({ ...who('ur2'), localId: 'L-ur2-again' });
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ur2' });
      await reader.pollOnce();
      assert.ok(!(jti in stub.errs));
      // After the first failure: L-ur2-again signs in again (same slot, a new sign-in), and a new one.
      writer.remove('L-ur2-again');
      writer.add({ ...who('ur2'), localId: 'L-ur2-again' });
      writer.add({ ...who('ur2'), localId: 'L-ur2-new' });
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      await reader.pollOnce();
      await reader.pollOnce();
      assert.ok(jti in stub.errs);
      assert.equal(store.get(slotOf('L-ur2-captured')), undefined, 'the captured row is deleted');
      assert.ok(store.get(slotOf('L-ur2-again')), 'the newer sign-in in the same slot is kept');
      assert.ok(store.get(slotOf('L-ur2-new')), 'a row not captured is kept');
    });

    it('past the bound, with the sessions listed at the first failure, a later unreadable row is kept and the event settles', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const { writer, reader, slotOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      await reader.track('L-ua-ok', login('ua', 'IDP-ua-ok'));
      writer.add({ ...who('ua'), localId: 'L-ua-captured' });
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ua' });
      await reader.pollOnce();
      writer.add({ ...who('ua'), localId: 'L-ua-later' });
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1);
      await reader.pollOnce();
      assert.ok(jti in stub.errs);
      assert.equal(store.get(slotOf('L-ua-captured')), undefined);
      assert.ok(store.get(slotOf('L-ua-later')), 'the later row is kept');
      assert.equal(reader.retryListLength, 0, 'and is no failure: the event settles');
    });

    it('past the bound, with the sessions not listed at the first failure, the event waits for a listing, which becomes the capture', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const ik = randomBytes(32);
      const k1 = randomBytes(32);
      const writerKey = new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik);
      const writer = new MemorySessionIndex({ store, cacheKeyProvider: writerKey, now: () => clock.w });
      let broken = true;
      const index = hooked(new MemorySessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik), now: () => clock.r }), { lookup: () => { if (broken) throw new Error('database down'); } });
      const reader = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, now: () => clock.r, onEndSessions: () => {}, log: quiet });
      const slotOf = (localId: string) => slotKey(writerKey, `${NS}\u0000session\u0000${localId}`);
      await reader.start();
      reader.stop();
      writer.add({ ...who('ub'), localId: 'L-ub-before' });
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ub' });
      await reader.pollOnce();
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1, 'retry-listed, nothing captured');
      for (let i = 0; i < 3; i++) await reader.pollOnce();
      assert.ok(jti in stub.errs);
      assert.equal(reader.retryListLength, 1, 'pending while the sessions cannot be listed');
      broken = false;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1, 'the first listing is the capture; still pending');
      assert.ok(store.get(slotOf('L-ub-before')), 'and nothing is deleted on it');
      writer.add({ ...who('ub'), localId: 'L-ub-after' });
      await reader.pollOnce();
      assert.equal(store.get(slotOf('L-ub-before')), undefined, 'the captured row is deleted by its marker');
      assert.ok(store.get(slotOf('L-ub-after')), 'a row created after the listing is kept');
      assert.equal(reader.retryListLength, 0);
    });

    it('a captured row that changes under every compare-and-delete is not counted as handled: the event stays pending', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      // Every versioned delete of the slot loses to a write of the same sign-in (its marker kept).
      class BusyStore extends MemorySessionStore {
        busySlot: string | undefined;

        override delete(slot: string, expectedVersion?: number): boolean {
          if (expectedVersion !== undefined && slot === this.busySlot) {
            const row = super.get(slot);
            if (row) super.compareAndSet(slot, row.version, { ...row });
          }
          return super.delete(slot, expectedVersion);
        }
      }
      const store = new BusyStore();
      const { writer, reader, slotOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      writer.add({ ...who('ubusy'), localId: 'L-ubusy' });
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ubusy' });
      await reader.pollOnce();
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1);
      store.busySlot = slotOf('L-ubusy');
      await reader.pollOnce();
      assert.ok(jti in stub.errs);
      assert.ok(store.get(slotOf('L-ubusy')), 'the row is still there');
      assert.equal(reader.retryListLength, 1, 'and the event is still pending');
      store.busySlot = undefined;
      await reader.pollOnce();
      assert.equal(store.get(slotOf('L-ubusy')), undefined);
      assert.equal(reader.retryListLength, 0);
    });

    it('an account event naming only a session follows an unreadable session row to its owner by the clear subject hash', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const { writer, reader, ended } = setup(store, clock);
      await reader.start();
      reader.stop();
      writer.add({ ...who('uown'), localId: 'L-uown-foreign', idpSession: 'IDP-uown-1' });
      await reader.track('L-uown-ok', login('uown', 'IDP-uown-2'));
      await reader.track('L-uown-other', login('uown-other', 'IDP-uown-3'));
      const jti = set(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-uown-1' } });
      await reader.pollOnce();
      assert.deepEqual(ended, ['L-uown-ok'], 'the owner\'s readable session is ended');
      assert.equal(await reader.isTracked('L-uown-other'), true);
      assert.ok(!stub.acked.includes(jti), 'the unreadable row leaves the SET for redelivery');
      stub.queue.delete(jti);
    });

    it('a row whose entry contradicts its column is not followed to an owner by its clear person or email column, and past the bound is deleted by its marker; a row that only cannot be opened is followed', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new MemorySessionStore();
      const { writer, reader, ended, slotOf, hashOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      // A, readable here; B, readable here, whose clear columns are forged: its sid column names a sid
      // its entry does not carry, and its person and email columns are A's hashes.
      await reader.track('L-fa-1', login('fa', 'IDP-fa-1'));
      await reader.track('L-fb-1', login('fb', 'IDP-fb-1'));
      const a = store.get(slotOf('L-fa-1'))!;
      const b = store.get(slotOf('L-fb-1'))!;
      store.compareAndSet(b.slot, b.version, { ...b, person: a.person, email: a.email, idpSession: hashOf('idpSession', 'IDP-forged') });
      assert.ok(a.person && a.email);
      const forged = set(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-forged' } });
      await reader.pollOnce();
      assert.deepEqual(ended, [], 'A\'s sessions are not reached through either forged column');
      assert.equal(await reader.isTracked('L-fa-1'), true);
      assert.ok(!stub.acked.includes(forged), 'the mis-filed row leaves the SET for redelivery');
      assert.ok(store.get(b.slot), 'and is kept inside the bound');
      // Past the bound: refused and retry-listed, then the captured row is deleted by its marker.
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1);
      assert.ok(store.get(b.slot), 'listed, not yet deleted');
      await reader.pollOnce();
      assert.ok(forged in stub.errs);
      assert.equal(store.get(b.slot), undefined, 'the mis-filed row is deleted by its marker');
      assert.equal(reader.retryListLength, 0);
      assert.deepEqual(ended, [], 'it is not reported, and A is still not reached');
      assert.equal(await reader.isTracked('L-fa-1'), true);
      // Control: a row that only cannot be opened is still followed to its owner.
      writer.add({ ...who('fc'), localId: 'L-fc-foreign', idpSession: 'IDP-fc-1' });
      await reader.track('L-fc-ok', login('fc', 'IDP-fc-2'));
      const plain = set(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-fc-1' } });
      await reader.pollOnce();
      assert.deepEqual(ended, ['L-fc-ok']);
      stub.queue.delete(plain);
    });

    it('a row that changes between the read and the delete is not deleted blindly', async () => {
      const clock = { w: Date.now(), r: Date.now() };
      const store = new RacingStore();
      const { writer, reader, slotOf } = setup(store, clock);
      await reader.start();
      reader.stop();
      writer.add({ ...who('ur3'), localId: 'L-ur3-plain' });
      writer.add({ ...who('ur3'), localId: 'L-ur3-raced' });
      const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ur3' });
      await reader.pollOnce();
      clock.r += 16 * 60_000;
      await reader.pollOnce();
      assert.equal(reader.retryListLength, 1, 'retry-listed');
      // Between the retry's read and its delete, the session signs in again.
      store.raceSlot = slotOf('L-ur3-raced');
      store.race = () => { writer.remove('L-ur3-raced'); writer.add({ ...who('ur3'), localId: 'L-ur3-raced' }); };
      await reader.pollOnce();
      assert.ok(jti in stub.errs);
      assert.equal(store.race, undefined, 'the race ran');
      assert.equal(store.get(slotOf('L-ur3-plain')), undefined, 'the unchanged captured row is deleted');
      assert.ok(store.get(slotOf('L-ur3-raced')), 'the row that changed is kept');
    });
  });

  it('a retry-list event past its deadline is dropped unapplied, with one line; one just inside it is still applied', async () => {
    const warns: string[] = [];
    let t = Date.now();
    let tried = 0;
    const index = hooked(new MemorySessionIndex({ absoluteLifetime: 60_000 }), { lookup: () => { tried += 1; throw new Error('database down'); } });
    const r = new SignalsReceiver({ transmitter: stub.url, sessionIndex: index, retryWindowMs: 0, now: () => t, onEndSessions: () => {}, log: { info() {}, warn: (m: string) => { warns.push(m); }, error() {} } });
    await r.start();
    r.stop();
    const first = t;
    set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:deadline-1' });
    set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:deadline-2' });
    await r.pollOnce();
    assert.equal(r.retryListLength, 2);
    // The deadline: the first failure, plus the window (0), plus the lifetime (60 s), plus 60 s.
    t = first + 120_000;
    tried = 0;
    await r.pollOnce();
    assert.equal(tried, 2, 'just inside: still applied');
    assert.equal(r.retryListLength, 2);
    t = first + 120_001;
    tried = 0;
    await r.pollOnce();
    assert.equal(tried, 0, 'past it: not applied');
    assert.equal(r.retryListLength, 0, 'dropped');
    assert.equal(warns.filter((m) => /past their retry deadline/.test(m)).length, 1);
  });

  it('a bare opaque subject is the subject identifier: it ends that person\'s sessions, and never a session it happens to equal', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-bo-1', login('bo', 'IDP-bo-1'));
    await r.track('L-bo-2', login('bo', 'IDP-bo-2'));
    await r.track('L-bo2-1', login('bo2', 'IDP-bo2-1'));
    await r.track('L-bs-1', login('bs', 'IDP-bs-1'));
    set(stub, EVENT.accountDisabled, { format: 'opaque', id: 'urn:uuid:bo' });
    set(stub, EVENT.accountDisabled, { format: 'opaque', id: 'IDP-bs-1' });
    set(stub, EVENT.accountDisabled, { format: 'complex', user: { format: 'opaque', id: 'urn:uuid:bo2' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-bo-1', 'L-bo-2', 'L-bo2-1']);
    assert.equal(await r.isTracked('L-bs-1'), true, 'an opaque id equal to a session id ends nothing');
  });

  it('an account event whose subject names only a session ends every session of that session\'s owner', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-so-1', login('so', 'IDP-so-1'));
    await r.track('L-so-2', login('so', 'IDP-so-2'));
    await r.track('L-so-other', login('so-other', 'IDP-so-other'));
    set(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-so-1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-so-1', 'L-so-2']);
    assert.equal(await r.isTracked('L-so-2'), false);
    assert.equal(await r.isTracked('L-so-other'), true, 'another person is untouched');
  });

  it('an account event naming only a session with no known owner ends only that session', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    // A sign-in that carried neither the person's subject nor an email address.
    const anonymous = (sessionIndex: string): WsFedLogin => ({ ...login('x', sessionIndex), nameId: 'opaque-name', attributes: {} });
    await r.track('L-anon-1', anonymous('IDP-anon-1'));
    await r.track('L-anon-2', anonymous('IDP-anon-2'));
    set(stub, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-anon-1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-anon-1']);
    assert.equal(await r.isTracked('L-anon-2'), true);
  });

  it('CAEP session-revoked naming only a session ends only that session', async () => {
    const quiet = { info() {}, warn() {}, error() {} };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: (ids) => { ended.push(...ids); }, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-sr-1', login('sr', 'IDP-sr-1'));
    await r.track('L-sr-2', login('sr', 'IDP-sr-2'));
    set(stub, EVENT.sessionRevoked, { format: 'complex', session: { format: 'opaque', id: 'IDP-sr-1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-sr-1']);
    assert.equal(await r.isTracked('L-sr-2'), true);
  });

  it('a throwing onEndSessions: the index rows are removed first, the SET is acknowledged, and one line is logged', async () => {
    const errors: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => { throw new Error('application down'); }, log: { info() {}, warn() {}, error: (m: string) => { errors.push(m); } } });
    let seenTracked: boolean | undefined;
    const r2 = r;
    await r.start();
    r.stop();
    await r.track('L-cb', login('cb', 'IDP-cb'));
    r.on(EVENT.accountDisabled, async () => { seenTracked = await r2.isTracked('L-cb'); });
    const jti = set(stub, EVENT.accountDisabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:cb' });
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(await r.isTracked('L-cb'), false, 'removed from the index');
    assert.equal(seenTracked, false, 'before the handlers ran');
    assert.ok(stub.acked.includes(jti) && !(jti in stub.errs), 'acknowledged');
    assert.equal(errors.filter((m) => /onEndSessions threw/.test(m)).length, 1);
    assert.ok(errors.every((m) => !m.includes(jti) && !m.includes('application down')));
  });

  it('names all eight CAEP and fourteen RISC event types', () => {
    assert.equal(CAEP_EVENTS.length, 8);
    assert.equal(RISC_EVENTS.length, 14);
    assert.ok(CAEP_EVENTS.includes(EVENT.riskLevelChange) && RISC_EVENTS.includes(EVENT.optOutEffective));
  });

  it('acknowledges a valid SET whose handler throws, runs the other handlers, and logs it', async () => {
    const errors: string[] = [];
    const seen: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => { throw new Error('store down'); }, log: { info() {}, warn() {}, error: (m: string) => { errors.push(m); } } });
    r.on(EVENT.credentialChange, () => { throw new Error('handler bug'); });
    r.on('*', (e) => { seen.push(e.jti); });
    await r.start();
    r.stop();
    await r.track('L-d1', login('dave', 'IDP-D1'));
    const j1 = set(stub, EVENT.credentialChange, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:dave' } }, { credential_type: 'password', change_type: 'update' });
    const j2 = set(stub, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:dave' }, session: { format: 'opaque', id: 'IDP-D1' } });
    // Three polls: the first may join the poll start() began; the SETs are handled by then, and their
    // acknowledgements ride on the poll after that.
    await r.pollOnce();
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(stub.acked.includes(j1) && stub.acked.includes(j2), 'both acknowledged');
    assert.ok(!(j1 in stub.errs) && !(j2 in stub.errs), 'neither reported as invalid');
    assert.deepEqual(seen.sort(), [j1, j2].sort(), 'the * handler still ran for both');
    assert.ok(errors.some((m) => /handler for .*credential-change threw/.test(m)) && errors.some((m) => /onEndSessions threw/.test(m)));
  });

  it('never runs two polls at once, so no SET is handled twice', async () => {
    const seen: string[] = [];
    const r = new SignalsReceiver({ transmitter: stub.url, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} } });
    r.on('*', (e) => { seen.push(e.jti); });
    await r.start();
    r.stop();
    const j = set(stub, EVENT.accountEnabled, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:erin' });
    await Promise.all([r.pollOnce(), r.pollOnce(), r.pollOnce()]);
    await r.pollOnce();
    assert.deepEqual(seen.filter((x) => x === j), [j]);
  });

  it('refuses a transmitter without poll delivery', async () => {
    const r = new SignalsReceiver({ transmitter: 'http://127.0.0.1:1', onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} } });
    await assert.rejects(r.start(), (e: unknown) => e instanceof WsFedError && e.code === 'ssf');
  });
});
