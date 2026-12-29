// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency through the demo: the real demo/server.ts, started as its own process against the stub
// identity provider and a stub Shared Signals transmitter, driven by many "browsers" (one cookie jar
// each) at once. Each person must end with their own session; one browser's sign-out leaves the others;
// two sign-ins finishing at once in a browser that has an account keep both, and in a new browser keep
// exactly one and nothing of the other; no browser joins or drops another's; a protected page decides for the
// account its URL names; a session-revoked event about A leaves B signed in, and one about nobody here
// ends nothing; the list of events /live-status shows stays bounded.

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { EVENT } from '../packages/wsfed-caep-nodejs/src/index.ts';
import { RP_CERT, RP_KEY, idpMetadata, signedAssertion, wresult } from '../packages/wsfed-caep-nodejs/test/stub-idp.ts';
import { queueSet, startTransmitter, type StubTransmitter } from '../packages/wsfed-caep-nodejs/test/stub-transmitter.ts';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

let BASE = '';
let REALM = '';
let REPLY = '';

/**
 * A browser: its own cookie jar. A cookie goes only to requests under its Path, and a CROSS-SITE request
 * (the identity provider's POST to the reply URL) carries only SameSite=None cookies, as a browser does.
 * Secure is ignored (the demo is plain http here).
 */
class Browser {
  jar = new Map<string, { value: string; path: string; sameSite: string }>();
  cookieHeader(path = '/', crossSite = false): string {
    const at = path.split('?')[0]!;
    return [...this.jar]
      .filter(([, c]) => c.path === '/' || at === c.path || at.startsWith(`${c.path}/`))
      .filter(([, c]) => !crossSite || c.sameSite === 'none')
      .map(([k, c]) => `${k}=${c.value}`).join('; ');
  }
  set(name: string, value: string, sameSite = 'lax', path = '/'): void {
    this.jar.set(name, { value, path, sameSite });
  }
  value(name: string): string | undefined {
    return this.jar.get(name)?.value;
  }
  copy(): Browser {
    const b = new Browser();
    b.jar = new Map(this.jar);
    return b;
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';');
      const eq = pair!.indexOf('=');
      const k = pair!.slice(0, eq).trim();
      const v = pair!.slice(eq + 1).trim();
      const attr = (name: string) => attributes.map((a) => a.trim()).find((a) => a.toLowerCase().startsWith(`${name}=`))?.slice(name.length + 1);
      if (/Max-Age=0/i.test(line) || v === '') this.jar.delete(k);
      else this.jar.set(k, { value: v, path: attr('path') || '/', sameSite: (attr('samesite') ?? 'lax').toLowerCase() });
    }
  }
  async request(path: string, init: { method?: string; body?: string; keep?: boolean; cookie?: string; crossSite?: boolean } = {}): Promise<Response> {
    const res = await fetch(BASE + path, {
      method: init.method ?? 'GET',
      redirect: 'manual',
      headers: { cookie: init.cookie ?? this.cookieHeader(path, init.crossSite), ...(init.body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) },
      ...(init.body ? { body: init.body } : {}),
    });
    if (init.keep !== false) this.take(res);
    return res;
  }
}

/** The request id a /login response sent the browser off with. */
const requestIdOf = (login: Response) => new URLSearchParams(new URL(login.headers.get('location')!).searchParams.get('wctx')!).get('id')!;

/** The sign-in response the identity provider would post for this person and request. */
function signInBody(name: string, requestId: string): string {
  const token = signedAssertion({ audience: REALM, recipient: REPLY, nameId: name, person: `urn:uuid:${name}`, email: `${name}@example.com`, username: name }).xml;
  return new URLSearchParams({ wa: 'wsignin1.0', wresult: wresult({ token, appliesTo: REALM }), wctx: `id=${requestId}` }).toString();
}

async function signIn(b: Browser, name: string, add = false): Promise<{ status: number; account: string }> {
  const login = await b.request(add ? '/login?add=1' : '/login');
  const cb = await b.request('/wsfed', { method: 'POST', body: signInBody(name, requestIdOf(login)), crossSite: true });
  return { status: cb.status, account: (cb.headers.get('location') ?? '').split('/')[2] ?? '' };
}

/** The identity provider's replies to these started sign-ins, all posted at once with the cookies the browser holds now. */
function replyTogether(b: Browser, started: Array<[Response, string]>): Promise<Response[]> {
  const cookie = b.cookieHeader('/wsfed', true);
  return Promise.all(started.map(([login, name]) => b.request('/wsfed', { method: 'POST', body: signInBody(name, requestIdOf(login)), keep: false, cookie })));
}

const accountIn = (res: Response) => (res.headers.get('location') ?? '').split('/')[2] ?? '';

const liveStatus = async (b: Browser) => (await (await b.request('/live-status')).json()) as { signedIn: boolean; subject: string | null; receiver: string; events: unknown[] };
const canOpen = async (b: Browser, account: string) => (await b.request(`/u/${account}/`, { keep: false })).status === 200;

function assertHomeTabs(page: string, account: string, active: 'identity' | 'events' | 'pep'): void {
  const base = `/u/${account}`;
  assert.ok(page.includes('<nav class="page-tabs" role="tablist" aria-label="Sections">'), 'tablist');
  for (const id of ['identity', 'events', 'pep'] as const) {
    const selected = id === active ? 'true' : 'false';
    assert.ok(page.includes(`href="${base}/?tab=${id}" aria-selected="${selected}"`), `${id} ${selected}`);
  }
  assert.ok(page.includes('>Identity</a>'));
  assert.ok(page.includes('CAEP &amp; RISC events <span class="count" id="signal-count">'));
  assert.ok(page.includes('>Policy enforcement</a>'));
  assert.ok(page.includes(`<div role="tabpanel" id="panel" data-base="${base}" data-tab="${active}"`), 'panel');
}

async function until(what: string, check: () => Promise<boolean>, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await check()) return;
    await sleep(25);
  }
  assert.fail(`timed out waiting for ${what}`);
}

describe('concurrency: the demo with many browsers', () => {
  let dir = '';
  let demo: ChildProcess | undefined;
  let stub: StubTransmitter;
  let log = '';

  /** Whether the receiver ever asked the transmitter to add this person. */
  const everAdded = (name: string) => stub.subjectCalls.some((c) => c.add && Object.values(c.subject).some((v) => v === `urn:uuid:${name}` || v === `${name}@example.com`));

  before(async () => {
    stub = await startTransmitter();
    const port = await freePort();
    BASE = `http://127.0.0.1:${port}`;
    REALM = `http://localhost:${port}/`;
    REPLY = `http://localhost:${port}/wsfed`;
    dir = mkdtempSync(join(tmpdir(), 'wsfed-demo-concurrency-'));
    writeFileSync(join(dir, 'rp.key'), RP_KEY);
    writeFileSync(join(dir, 'rp.crt'), RP_CERT);
    writeFileSync(join(dir, 'idp-metadata.xml'), idpMetadata());
    writeFileSync(join(dir, 'wsfed.json'), JSON.stringify({
      realm: REALM, replyUrl: REPLY, privateKey: 'rp.key', certificate: 'rp.crt', idpMetadata: 'idp-metadata.xml',
      ssf: { transmitter: stub.url, pollIntervalMs: 40 },
    }));
    demo = spawn(process.execPath, ['--import', './scripts/demo-src-hooks.mjs', 'demo/server.ts'], {
      cwd: ROOT, env: { ...process.env, PORT: String(port), WSFED_CONFIG: join(dir, 'wsfed.json') }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    demo.stdout!.on('data', (c) => { log += c; });
    demo.stderr!.on('data', (c) => { log += c; });
    await until('the demo to listen', async () => {
      try {
        return (await fetch(`${BASE}/healthz`)).ok;
      } catch {
        return false;
      }
    }, 20_000);
    // The relying party, and with it the receiver, start on first use.
    const b = new Browser();
    await b.request('/login');
    await until('the receiver to poll', async () => /^polling/.test((await liveStatus(b)).receiver));
  });

  after(async () => {
    demo?.kill();
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('the signed-in home has Identity, events, and policy tabs', async () => {
    const b = new Browser();
    const signed = await signIn(b, 'tab-ada');
    assert.equal(signed.status, 303, log);
    const home = await (await b.request(`/u/${signed.account}/`, { keep: false })).text();
    assertHomeTabs(home, signed.account, 'identity');
    const events = await (await b.request(`/u/${signed.account}/?tab=events`, { keep: false })).text();
    assertHomeTabs(events, signed.account, 'events');
    assert.match(events, /<h2>Event log<\/h2>/);
    assert.doesNotMatch(events, /verification event requested/i);
    const policy = await (await b.request(`/u/${signed.account}/?tab=pep`, { keep: false })).text();
    assertHomeTabs(policy, signed.account, 'pep');
    assert.match(policy, /<h2>Policy enforcement<\/h2>/);
    assert.match(policy, /No policy enforcement point is configured\./);
  });

  it('concurrency: 12 people in 12 browsers sign in at once, and each sees only their own session', async () => {
    const people = Array.from({ length: 12 }, (_, i) => ({ b: new Browser(), name: `user${i}` }));
    const done = await Promise.all(people.map((p) => signIn(p.b, p.name)));
    for (let i = 0; i < people.length; i++) {
      assert.equal(done[i]!.status, 303, log);
      assert.equal((await liveStatus(people[i]!.b)).subject, people[i]!.name);
      assert.equal(await canOpen(people[i]!.b, done[i]!.account), true);
      assert.equal(await canOpen(people[(i + 1) % people.length]!.b, done[i]!.account), false, 'an account opened from another browser');
    }
    // One browser signing out leaves every other one signed in.
    await people[0]!.b.request('/logout', { method: 'POST' });
    assert.equal((await liveStatus(people[0]!.b)).signedIn, false);
    for (let i = 1; i < people.length; i++) assert.equal((await liveStatus(people[i]!.b)).subject, people[i]!.name);
  });

  it('concurrency: two sign-ins finishing at once in one browser keep both accounts, whichever answer lands last', async () => {
    for (let round = 0; round < 4; round++) {
      const b = new Browser();
      const alice = await signIn(b, `alice${round}`);
      const l1 = await b.request('/login?add=1');
      const l2 = await b.request('/login?add=1');
      const [r1, r2] = await replyTogether(b, [[l1, `bob${round}`], [l2, `carol${round}`]]);
      assert.equal(r1!.status, 303, log);
      assert.equal(r2!.status, 303, log);
      const accounts = { alice: alice.account, bob: accountIn(r1!), carol: accountIn(r2!) };
      for (const [label, last] of [['bob last', [r2!, r1!]], ['carol last', [r1!, r2!]]] as const) {
        const view = b.copy();
        for (const res of last) view.take(res);
        for (const [who, account] of Object.entries(accounts)) assert.equal(await canOpen(view, account), true, `round ${round}, ${label}: ${who} was lost`);
      }
    }
  });

  it('concurrency: two sign-ins finishing at once in a new browser keep exactly one, and nothing of the other', async () => {
    for (let round = 0; round < 4; round++) {
      const b = new Browser();
      const l1 = await b.request('/login');
      const l2 = await b.request('/login');
      const names = [`dora${round}`, `ed${round}`];
      const responses = await replyTogether(b, [[l1, names[0]!], [l2, names[1]!]]);
      for (const r of responses) assert.equal(r.status, 303, log);
      const placed = responses.map((r) => r.headers.get('location') ?? '');
      const keptAt = placed.findIndex((l) => l.startsWith('/u/'));
      assert.ok(keptAt >= 0, `round ${round}: one sign-in is placed: ${placed.join(', ')}`);
      assert.equal(placed[1 - keptAt], '/?again=1', `round ${round}: the other is told to sign in again`);
      const kept = accountIn(responses[keptAt]!);
      for (const order of [[0, 1], [1, 0]]) {
        const view = b.copy();
        for (const i of order) view.take(responses[i]!);
        assert.equal(await canOpen(view, kept), true, `round ${round}: the kept account, whichever response came last`);
        assert.equal((await liveStatus(view)).subject, names[keptAt], `round ${round}: only the kept person is signed in here`);
        const page = await (await view.request(`/u/${kept}/`, { keep: false })).text();
        assertHomeTabs(page, kept, 'identity');
        assert.match(page, new RegExp(`>${names[keptAt]}<`));
        assert.doesNotMatch(page, new RegExp(`>${names[1 - keptAt]}<`), `round ${round}: the other person is not in the account list`);
      }
      await until(`${names[keptAt]} to be added to the stream`, async () => everAdded(names[keptAt]!));
      assert.equal(everAdded(names[1 - keptAt]!), false, `round ${round}: the other person was never tracked by the receiver`);
      assert.match(log, new RegExp(`sign-in of ${names[1 - keptAt]} not kept`), `round ${round}: and no session was made for them`);
    }
  });

  it('concurrency: no sign-in joins or drops another browser\'s', async () => {
    // Two new browsers finishing at the same moment are each placed, in a set of their own.
    const a = new Browser();
    const z = new Browser();
    const la = await a.request('/login');
    const lz = await z.request('/login');
    const [[ra], [rz]] = await Promise.all([replyTogether(a, [[la, 'oscar']]), replyTogether(z, [[lz, 'peggy']])]);
    a.take(ra!);
    z.take(rz!);
    assert.equal((await liveStatus(a)).subject, 'oscar', log);
    assert.equal((await liveStatus(z)).subject, 'peggy', log);
    assert.equal(await canOpen(a, accountIn(rz!)), false);
    assert.equal(await canOpen(z, accountIn(ra!)), false);

    // A set id planted before the sign-in: /login gives the set a fresh id, and the planted id reaches
    // nothing, not even through a later sign-in of the browser that planted it.
    const mallory = new Browser();
    await signIn(mallory, 'mallory');
    const planted = mallory.value('wsfed_caep_nodejs_sid')!;
    const victim = new Browser();
    victim.set('wsfed_caep_nodejs_sid', planted);
    const signedIn = await signIn(victim, 'trent');
    assert.equal(signedIn.status, 303, log);
    assert.notEqual(victim.value('wsfed_caep_nodejs_sid'), planted, 'the set has a new id');
    assert.equal(await canOpen(victim, signedIn.account), true);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'the planted id does not reach the person who signed in');
    const again = await signIn(mallory, 'mallory');
    assert.equal(again.status, 303, log);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'nor does a sign-in of the browser that planted it');
    assert.equal(await canOpen(victim, again.account), false, 'and the planter is not added to the victim\'s set');

    // Set cookies planted between /login and the reply, the cross-site one (`wsfed_caep_nodejs_cleanup`) included:
    // the reply is refused, not merged into the planted set.
    const other = new Browser();
    const started = await other.request('/login');
    other.set('wsfed_caep_nodejs_sid', mallory.value('wsfed_caep_nodejs_sid')!);
    const cleanup = mallory.jar.get('wsfed_caep_nodejs_cleanup')!;
    other.set('wsfed_caep_nodejs_cleanup', cleanup.value, cleanup.sameSite, cleanup.path);
    const [refused] = await replyTogether(other, [[started, 'victor']]);
    assert.equal(refused!.status, 400, log);
    assert.equal((await liveStatus(mallory)).subject, 'mallory', 'the planted set is unchanged');
    const page = await (await mallory.request(`/u/${again.account}/`, { keep: false })).text();
    assert.match(page, />mallory</);
    assert.doesNotMatch(page, />victor</);
    assert.equal(everAdded('victor'), false, 'and the refused person has no session to track');
  });

  it('concurrency: two tabs that started signing in finish one after the other, and both succeed', async () => {
    const b = new Browser();
    const dave = await signIn(b, 'dave');
    const m1 = await b.request('/login?add=1');
    const m2 = await b.request('/login?add=1');
    const f1 = await b.request('/wsfed', { method: 'POST', body: signInBody('erin', requestIdOf(m1)), crossSite: true });
    const f2 = await b.request('/wsfed', { method: 'POST', body: signInBody('frank', requestIdOf(m2)), crossSite: true });
    assert.equal(f1.status, 303);
    assert.equal(f2.status, 303, 'the second tab\'s sign-in was refused');
    for (const account of [dave.account, f1.headers.get('location')!.split('/')[2]!, f2.headers.get('location')!.split('/')[2]!]) {
      assert.equal(await canOpen(b, account), true);
    }
  });

  it('concurrency: a protected page decides for the account its URL names, never for the first in the browser', async () => {
    const b = new Browser();
    const gail = await signIn(b, 'gail');
    const hank = await signIn(b, 'hank', true);
    const asHank = await b.request(`/u/${hank.account}/orders/42`, { keep: false });
    assert.equal(asHank.status, 403); // no PEP configured: nothing is permitted
    const page = await asHank.text();
    assert.match(page, /class="menu-name"[^>]*>hank</);
    assert.doesNotMatch(page, /class="menu-name"[^>]*>gail</);
    assert.match(page, new RegExp(`href="/u/${hank.account}/orders/42"`));
    const asGail = await b.request(`/u/${gail.account}/attribute-protected`, { keep: false });
    assert.match(await asGail.text(), /class="menu-name"[^>]*>gail</);
    // Without an account in the URL, two accounts are a choice, not a guess.
    const unscoped = await b.request('/orders/42', { keep: false });
    assert.equal(unscoped.status, 300);
    // Another browser cannot decide as hank.
    assert.equal((await new Browser().request(`/u/${hank.account}/orders/42`, { keep: false })).status, 303);
  });

  it('concurrency: session-revoked about A ends A\'s sessions and leaves B; one about nobody here ends nothing', async () => {
    const a = new Browser();
    const b = new Browser();
    await Promise.all([signIn(a, 'ivy'), signIn(b, 'jack')]);
    // As iya-sts sends it: the person, and a sign-on session no SessionIndex here names.
    queueSet(stub, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:nobody-here' }, session: { format: 'opaque', id: 'SSO-1' } });
    await until('the first event', async () => stub.queue.size === 0);
    await sleep(100);
    assert.equal((await liveStatus(a)).signedIn, true, 'an event about nobody here signed ivy out');
    assert.equal((await liveStatus(b)).signedIn, true, 'an event about nobody here signed jack out');
    queueSet(stub, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:ivy' }, session: { format: 'opaque', id: 'SSO-2' } });
    await until('ivy to be signed out', async () => !(await liveStatus(a)).signedIn);
    assert.equal((await liveStatus(b)).subject, 'jack', 'an event about ivy signed jack out');
  });

  it('concurrency: the events /live-status lists stay bounded', async () => {
    const b = new Browser();
    await signIn(b, 'kim');
    for (let i = 0; i < 130; i++) queueSet(stub, EVENT.assuranceLevelChange, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:kim' }, { namespace: 'NIST-AAL', current_level: 'nist-aal2' });
    await until('the events to be delivered', async () => stub.queue.size === 0, 10_000);
    await sleep(100);
    const events = (await liveStatus(b)).events;
    assert.ok(events.length <= 100, `${events.length} events held`);
    assert.equal((await liveStatus(b)).signedIn, true);
  });
});
