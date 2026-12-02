// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency: the library shared by many requests at once. Many people signing in together, one
// assertion presented many times at once, the stores under concurrent use, Add Subject and Remove Subject
// for one person crossing on the wire, sessions tracked before the receiver started, start() called
// concurrently, stop() and start() while a poll is in flight, and a poll racing stop().
// Node runs these on one thread; the races are interleavings at an await, which the stub transmitter's
// delays make happen every time.

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { EVENT, MemoryReplayCache, MemorySessionIndex, RelyingParty, SignalsReceiver, WsFedError, type WsFedLogin } from '../src/index.ts';
import { REALM, REPLY, RP_CERT, RP_KEY, idpMetadata, signedAssertion, wresult } from './stub-idp.ts';
import { queueSet, startTransmitter, type StubTransmitter } from './stub-transmitter.ts';

const CLAIMS = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims';
const quiet = { info() {}, warn() {}, error() {} };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const login = (person: string, sessionIndex = `IDP-${person}`): WsFedLogin => ({
  nameId: person, authnInstant: new Date(), issuer: 'x', realm: REALM, trustVersion: '2005/02', encrypted: false,
  assertionId: randomUUID(), notOnOrAfter: new Date(Date.now() + 300_000),
  attributes: { [`${CLAIMS}/nameidentifier`]: [`urn:uuid:${person}`], [`${CLAIMS}/emailaddress`]: [`${person}@example.com`] },
  attributeFriendlyNames: {}, sessionIndex,
});

/** Releases every task together, as a barrier does: each waits for the same promise before it acts. */
async function together<T>(n: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  let go!: () => void;
  const gate = new Promise<void>((r) => { go = r; });
  const all = Array.from({ length: n }, (_, i) => gate.then(() => task(i)));
  go();
  return Promise.allSettled(all);
}

async function rp(): Promise<RelyingParty> {
  return RelyingParty.create({ realm: REALM, replyUrl: REPLY, privateKey: RP_KEY, certificate: RP_CERT, idpMetadata: idpMetadata() });
}

const reply = (party: RelyingParty, result: string, requestId: string) =>
  party.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: result, wctx: `id=${requestId}` } }, { requestId });

describe('concurrency: sign-ins and one-time values', () => {
  it('concurrency: 16 people signing in at once each get their own sign-in', async () => {
    const party = await rp();
    const people = Array.from({ length: 16 }, (_, i) => `p${i}`);
    const requests = people.map(() => party.login());
    const results = await together(people.length, (i) =>
      reply(party, wresult({ token: signedAssertion({ person: `urn:uuid:${people[i]}`, nameId: people[i]! }).xml }), requests[i]!.id));
    results.forEach((r, i) => {
      assert.equal(r.status, 'fulfilled', String((r as PromiseRejectedResult).reason));
      const who = (r as PromiseFulfilledResult<WsFedLogin>).value;
      assert.equal(who.nameId, people[i]);
      assert.deepEqual(who.attributes[`${CLAIMS}/nameidentifier`], [`urn:uuid:${people[i]}`]);
      assert.equal(who.requestId, requests[i]!.id);
    });
  });

  it('concurrency: one assertion presented by 16 requests at once is accepted exactly once, every round', async () => {
    const party = await rp();
    for (let round = 0; round < 25; round++) {
      const request = party.login();
      const result = wresult();
      const outcomes = await together(16, () => reply(party, result, request.id));
      const ok = outcomes.filter((o) => o.status === 'fulfilled').length;
      assert.equal(ok, 1, `round ${round}: ${ok} accepted`);
      for (const o of outcomes) {
        if (o.status === 'rejected') assert.ok(o.reason instanceof WsFedError && o.reason.code === 'replay', String(o.reason));
      }
    }
  });

  it('concurrency: the replay cache records an id once under concurrent checkAndRecord', async () => {
    const cache = new MemoryReplayCache(1000);
    const until = new Date(Date.now() + 60_000);
    for (let round = 0; round < 50; round++) {
      const id = `a${round}`;
      const seen = await together(32, async () => { await Promise.resolve(); return cache.checkAndRecord(id, until); });
      assert.equal(seen.filter((s) => s.status === 'fulfilled' && s.value === false).length, 1);
    }
  });
});

describe('concurrency: the session index', () => {
  it('concurrency: concurrent add, remove, find, take and iterate lose nothing and throw nothing', async () => {
    const index = new MemorySessionIndex(100_000);
    const people = 20;
    const perPerson = 25;
    // Every task adds its session, reads around it, and a third of them take theirs back out.
    const outcomes = await together(people * perPerson, async (i) => {
      const person = `urn:uuid:p${i % people}`;
      const id = `L${i}`;
      await Promise.resolve();
      index.add({ localId: id, person, email: `P${i % people}@Example.com`, idpSession: `S${i}`, expiresAt: new Date(Date.now() + 60_000) });
      await Promise.resolve();
      assert.ok(index.byPerson(person).includes(id));
      assert.ok(index.byEmail(`p${i % people}@example.com`).includes(id));
      assert.deepEqual(index.byIdpSession(`S${i}`), [id]);
      if (i % 3 === 0) {
        await Promise.resolve();
        assert.equal(index.take(id)?.localId, id);
        assert.equal(index.has(id), false);
      }
      return id;
    });
    assert.ok(outcomes.every((o) => o.status === 'fulfilled'), String(outcomes.find((o) => o.status === 'rejected')));
    let total = 0;
    for (let p = 0; p < people; p++) total += index.byPerson(`urn:uuid:p${p}`).length;
    const kept = people * perPerson - Math.ceil((people * perPerson) / 3);
    assert.equal(total, kept);
  });
});

describe('concurrency: the Shared Signals receiver', () => {
  let stub: StubTransmitter;
  before(async () => { stub = await startTransmitter(); });
  after(async () => { await stub.close(); });

  const receiver = (extra: Partial<ConstructorParameters<typeof SignalsReceiver>[0]> = {}) => new SignalsReceiver({
    transmitter: stub.url, onEndSessions: () => {}, pollIntervalMs: 60_000, log: quiet, ...extra,
  });

  it('concurrency: Add Subject and Remove Subject for one person never cross, so the subscription follows the sessions', async () => {
    stub.subjectCalls.length = 0;
    const r = receiver();
    await r.start();
    try {
      // A slow Add and a fast Remove: before serialising, the Remove landed first and the late Add left a
      // person subscribed who had signed out.
      stub.subjectDelay = (add) => (add ? 60 : 0);
      await Promise.all(Array.from({ length: 10 }, async (_, i) => {
        const p = `gone${i}`;
        const t = r.track(`G${i}`, login(p));
        await sleep(5);
        await Promise.all([t, r.untrack(`G${i}`)]);
      }));
      for (let i = 0; i < 10; i++) assert.equal(stub.subscribed(`urn:uuid:gone${i}`), false, `gone${i} is still subscribed`);

      // A slow Remove and a fast Add: before serialising, the Add landed first and the late Remove dropped a
      // person who had just signed in again.
      stub.subjectDelay = (add) => (add ? 0 : 60);
      for (let i = 0; i < 10; i++) await r.track(`B${i}`, login(`back${i}`));
      await Promise.all(Array.from({ length: 10 }, async (_, i) => {
        const u = r.untrack(`B${i}`);
        await sleep(5);
        await Promise.all([u, r.track(`B${i}b`, login(`back${i}`))]);
      }));
      for (let i = 0; i < 10; i++) assert.equal(stub.subscribed(`urn:uuid:back${i}`), true, `back${i} was dropped while signed in`);
    } finally {
      stub.subjectDelay = () => 0;
      r.stop();
    }
  });

  it('concurrency: sessions tracked before start() get their Add Subject when it starts', async () => {
    stub.subjectCalls.length = 0;
    const r = receiver();
    for (let i = 0; i < 8; i++) await r.track(`E${i}`, login(`early${i}`));
    await r.untrack('E7'); // signed out before the start: never added
    await r.start();
    r.stop();
    for (let i = 0; i < 7; i++) assert.equal(stub.subscribed(`urn:uuid:early${i}`), true, `early${i} was never added`);
    assert.equal(stub.subscribed('urn:uuid:early7'), false);
  });

  it('concurrency: concurrent start() calls make one stream and one poll loop', async () => {
    const fresh = await startTransmitter();
    fresh.discoveryDelay = 20;
    const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: 200, log: quiet });
    try {
      const starts = await together(8, () => r.start());
      assert.ok(starts.every((s) => s.status === 'fulfilled'));
      assert.equal(fresh.created, 1, `${fresh.created} streams were created`);
      const from = fresh.polls;
      await sleep(1000);
      // One loop polls about five times a second at 200 ms; eight loops forty.
      assert.ok(fresh.polls - from <= 7, `${fresh.polls - from} polls in a second: more than one loop`);
    } finally {
      r.stop();
      await fresh.close();
    }
  });

  it('concurrency: stop() then start() while a poll is in flight leaves one poll loop', async () => {
    const fresh = await startTransmitter();
    // The two loops would poll in step (the second joins the first's poll), so the count of polls cannot
    // show the extra loop; its timer can. The poll interval is a value nothing else uses, and the timers
    // armed with it are counted while they are pending.
    const INTERVAL = 4321;
    const pending = new Set<unknown>();
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    globalThis.setTimeout = ((fn: (...a: unknown[]) => void, ms?: number, ...args: unknown[]) => {
      if (ms !== INTERVAL) return realSet(fn, ms, ...args);
      const t = realSet(() => { pending.delete(t); fn(...args); }, ms);
      pending.add(t);
      return t;
    }) as typeof setTimeout;
    globalThis.clearTimeout = ((t: Parameters<typeof clearTimeout>[0]) => {
      pending.delete(t);
      realClear(t);
    }) as typeof clearTimeout;
    const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: INTERVAL, log: quiet });
    try {
      fresh.pollDelay = 150;
      await r.start(); // the first poll is now in flight, for 150 ms
      await sleep(20);
      r.stop();
      await r.start(); // a second loop; the first's poll is still in flight
      await sleep(300); // the old poll lands, and both loops have had their chance to arm a timer
      assert.equal(pending.size, 1, `${pending.size} poll timers are armed`);
      r.stop();
      assert.equal(pending.size, 0, 'a poll timer survived stop()');
    } finally {
      r.stop();
      for (const t of pending) realClear(t as ReturnType<typeof setTimeout>);
      globalThis.setTimeout = realSet;
      globalThis.clearTimeout = realClear;
      await fresh.close();
    }
  });

  it('concurrency: stop() during start() wins, and a poll racing stop() arms nothing', async () => {
    const fresh = await startTransmitter();
    fresh.discoveryDelay = 30;
    const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: 20, log: quiet });
    try {
      const starting = r.start();
      r.stop();
      await starting;
      await sleep(150);
      assert.equal(fresh.polls, 0, 'a receiver stopped while starting polled anyway');

      fresh.discoveryDelay = 0;
      fresh.pollDelay = 80;
      await r.start();
      await sleep(10);
      r.stop(); // the poll is in flight
      await sleep(250);
      const settled = fresh.polls;
      await sleep(200);
      assert.equal(fresh.polls, settled, 'polling went on after stop()');
    } finally {
      r.stop();
      await fresh.close();
    }
  });

  it('concurrency: a session-revoked event about A, with A and B signed in, ends only A\'s session', async () => {
    const ended: string[] = [];
    const r = receiver({ onEndSessions: (ids) => { ended.push(...ids); } });
    await r.start();
    r.stop();
    await Promise.all([r.track('A1', login('ann', 'IDP-ANN')), r.track('B1', login('bea', 'IDP-BEA')), r.track('A2', login('ann', 'IDP-ANN'))]);
    queueSet(stub, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ann' }, session: { format: 'opaque', id: 'IDP-ANN' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['A1', 'A2']);
    assert.equal(await r.isTracked('B1'), true);
    assert.equal(await r.isTracked('A1'), false);
  });
});
