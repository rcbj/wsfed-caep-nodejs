// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded PEP's wiring: configuration, the subject, decisions when no pep section is
// configured, a receiver that reports stream state and the application subject, and the installed
// iya-pep (a git install runs its prepare script and writes dist). The engine is not vendored.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import {
  AUTHENTICATION_METHOD_CLAIM, MemorySessionIndex, NAME_CLAIM, POLICIES_CHANGED_EVENT, RelyingParty,
  NOT_INSTALLED, SignalsReceiver, buildPep, deny, jwkThumbprint, pemThumbprint, pepSection, pepSubjectOf, permit,
  propertyName, resolveConfig, ssfTlsClient, unavailable, usernameOf, wantsEvents, type Decision, type PolicyPep, type WsFedLogin,
} from '../src/index.ts';
import { spawnSync } from 'node:child_process';
import { Decision as PackageDecision } from 'iya-pep';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => join(here, 'fixtures', name);
const base = { realm: 'https://app.example/', replyUrl: 'https://app.example/wsfed', idpMetadata: '<EntityDescriptor/>' };

const login = (over: Partial<WsFedLogin> = {}): WsFedLogin => ({
  nameId: 'ada',
  authnInstant: new Date('2026-01-02T03:04:05Z'),
  authnContextClassRef: 'urn:example:acr',
  issuer: 'https://idp.example/realm/acme',
  realm: 'https://app.example/',
  trustVersion: '1.3',
  encrypted: false,
  assertionId: 'a1',
  notOnOrAfter: new Date(Date.now() + 60_000),
  attributes: {
    [NAME_CLAIM]: ['ada'],
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier': ['urn:uuid:ada'],
    'urn:oid:1.2.3': ['dropped'],
    'http://schemas.example/role': ['one', 'two'],
    [AUTHENTICATION_METHOD_CLAIM]: ['pwd'],
  },
  attributeFriendlyNames: { 'http://schemas.example/role': 'role' },
  ...over,
});

describe('pep configuration', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wsfed-pep-'));

  it('requires an object, resolves assertionKey, and leaves the key unread', () => {
    assert.throws(() => resolveConfig({ ...base, pep: 'local' as never }), /pep must be an object/);
    assert.equal(resolveConfig({ ...base, pep: null as never }).pep, undefined);
    const resolved = resolveConfig({ ...base, pep: { name: 'pep-orders', mode: 'local', assertionKey: 'file:generated/pep-key.pem' } }, dir);
    assert.equal(resolved.pep?.assertionKey, join(dir, 'generated/pep-key.pem'));
    assert.equal(resolved.pep?.mode, 'local');
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n';
    assert.equal(resolveConfig({ ...base, pep: { assertionKey: pem } }).pep?.assertionKey, pem);
    assert.equal(Object.hasOwn(resolved, 'signals'), false);
  });

  it('fills signals and tlsCa only when the section omits them', () => {
    const idpCa = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    const config = resolveConfig({ ...base, idpCa, pep: { mode: 'central' } });
    assert.deepEqual(pepSection(config), { mode: 'central', signals: true, tlsCa: idpCa });
    const own = resolveConfig({ ...base, signals: false, idpCa, pep: { signals: true, tlsCa: 'already' } });
    assert.equal(own.signals, false);
    assert.deepEqual(pepSection(own), { signals: true, tlsCa: 'already' });
    assert.equal(pepSection(resolveConfig(base)), undefined);
  });

  it('takes ssf.clientCertificate and ssf.clientKey together, and checks they are one identity', () => {
    const cert = readFileSync(fixture('rp.crt'), 'utf8');
    const key = readFileSync(fixture('rp.key'), 'utf8');
    const other = readFileSync(fixture('idp.key'), 'utf8');
    const matched = resolveConfig({ ...base, ssf: { transmitter: 'https://idp.example', clientCertificate: cert, clientKey: key } });
    assert.equal(matched.ssfClientCertificate, cert.trim());
    assert.ok(matched.ssfClientKey?.includes('PRIVATE KEY'));
    assert.equal(ssfTlsClient(matched)?.cert, cert.trim());
    assert.throws(() => resolveConfig({ ...base, ssf: { clientCertificate: cert } }), /go together/);
    assert.throws(() => resolveConfig({ ...base, ssf: { clientCertificate: cert, clientKey: other } }), /does not match the certificate/);
    const empty = join(dir, 'empty.crt');
    writeFileSync(empty, 'not a certificate\n');
    assert.throws(() => resolveConfig({ ...base, ssf: { clientCertificate: empty, clientKey: key } }), /holds no CERTIFICATE block/);
    const paired = resolveConfig({ ...base, privateKey: fixture('rp.key'), certificate: fixture('rp.crt') });
    assert.equal(ssfTlsClient(paired)?.cert.includes('BEGIN CERTIFICATE'), true);
    assert.equal(ssfTlsClient(resolveConfig(base)), undefined);
    const prefixed = join(dir, 'rp.crt');
    writeFileSync(prefixed, cert);
    writeFileSync(join(dir, 'rp.key'), key);
    const fromFile = resolveConfig({ ...base, ssf: { clientCertificate: 'file:rp.crt', clientKey: 'file:rp.key' } }, dir);
    assert.ok(fromFile.ssfClientCertificate?.includes('BEGIN CERTIFICATE'));
  });
});

describe('the PEP subject and decisions', () => {
  it('keys attributes by FriendlyName, never uses nameidentifier as the id, and adds acr, amr and auth_time', () => {
    const subject = pepSubjectOf(login());
    assert.equal(subject.id, 'ada');
    assert.equal(subject.properties.role && Array.isArray(subject.properties.role) ? (subject.properties.role as string[]).join() : '', 'one,two');
    assert.equal(subject.properties.acr, 'urn:example:acr');
    assert.deepEqual(subject.properties.amr, ['pwd']);
    assert.equal(subject.properties.auth_time, Date.parse('2026-01-02T03:04:05Z') / 1000);
    assert.equal(subject.properties.nameidentifier, 'urn:uuid:ada');
    assert.notEqual(subject.id, subject.properties.nameidentifier);
    assert.equal(Object.hasOwn(subject.properties, '1.2.3'), false);
    assert.equal(propertyName('urn:oid:1.2.3', undefined), undefined);
    assert.equal(propertyName('http://schemas.example/emailaddress', undefined), 'emailaddress');
    const fallback = pepSubjectOf(login({ attributes: {}, attributeFriendlyNames: {} }));
    assert.equal(fallback.id, 'ada');
    assert.equal(usernameOf(login()), 'ada');
    assert.equal(usernameOf(login({
      attributes: { 'http://example/upn': ['ada@example'] },
      attributeFriendlyNames: {},
    })), 'ada@example');
  });

  it('answers with the package\'s Decision: 200 only for a Permit, and Unavailable when no pep section is configured', async () => {
    const permitted = await permit();
    assert.ok(permitted instanceof PackageDecision);
    assert.equal(permitted.kind, 'Permit');
    assert.equal(permitted.httpStatus(), 200);
    assert.equal(permitted.isPermit(), true);
    const denied = await deny('no');
    assert.ok(denied instanceof PackageDecision);
    assert.equal(denied.kind, 'Deny');
    assert.equal(denied.why, 'no');
    assert.equal(denied.httpStatus(), 403);
    assert.equal((await unavailable('down')).kind, 'Unavailable');
    assert.equal((await unavailable('down')).httpStatus(), 403);
    const rp = new RelyingParty(resolveConfig(base), undefined);
    const decision = await rp.decide(login(), { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.ok(decision instanceof PackageDecision);
    assert.equal(decision.kind, 'Unavailable');
    assert.equal(decision.why, 'no pep section is configured');
    assert.equal(decision.httpStatus(), 403);
    const ended = await rp.decideSession(undefined, 'local', login({ sessionNotOnOrAfter: new Date(Date.now() - 1000) }), { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.equal(ended.kind, 'Deny');
    assert.equal(ended.why, 'the identity provider\'s session has ended');
    const unsigned = await rp.decideSession(undefined, 'local', login({ sessionNotOnOrAfter: undefined }), { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.equal(unsigned.why, 'no signed-in session');
    assert.equal(unsigned.httpStatus(), 403);
  });

  it('passes the full AuthZEN access, properties and context, to the package', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const keyDir = mkdtempSync(join(tmpdir(), 'wsfed-pep-access-'));
    const keyPath = join(keyDir, 'pep.pem');
    writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, { mode: 0o600 });
    const pep = await buildPep(resolveConfig({ ...base, pep: { name: 'pep-orders', mode: 'central', assertionKey: keyPath } }), 'https://idp.example');
    assert.ok(pep);
    const seen: Array<{ subject: unknown; access: unknown }> = [];
    const decided = PackageDecision.permit([], []);
    pep.decide = (subject, access) => {
      seen.push({ subject, access });
      return decided;
    };
    const { ask } = await import('../src/pep.ts');
    const answer = await ask(pep, login(), {
      action: 'write', resourceType: 'order', resourceId: '42',
      actionProperties: { method: 'POST' },
      resourceProperties: { owner: 'ada', amount: 3 },
      context: { channel: 'web' },
    });
    assert.equal(answer, decided, 'the package\'s Decision is returned as it is');
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0]!.access, {
      action: 'write', resourceType: 'order', resourceId: '42',
      actionProperties: { method: 'POST' },
      resourceProperties: { owner: 'ada', amount: 3 },
      context: { channel: 'web' },
    });
    assert.deepEqual((seen[0]!.subject as { kind: string; id: string }).kind, 'user');
    assert.equal((seen[0]!.subject as { id: string }).id, 'ada');
    await ask(pep, login(), { action: 'read', resourceType: 'order', resourceId: '7' });
    assert.deepEqual(seen[1]!.access, {
      action: 'read', resourceType: 'order', resourceId: '7', actionProperties: {}, resourceProperties: {}, context: {},
    });
    pep.decide = () => ({ kind: 'Permit', isPermit: () => true, httpStatus: () => 200 }) as unknown as Decision;
    const forged = await ask(pep, login(), { action: 'read', resourceType: 'order', resourceId: '7' });
    assert.equal(forged.kind, 'Unavailable', 'only the package\'s Decision is an answer');
    assert.equal(forged.httpStatus(), 403);
  });

  it('loads and works without iya-pep, and refuses a pep section saying how to install it', () => {
    // A child process whose resolver hides iya-pep, as an install without the optional peer has it.
    const hook = 'data:text/javascript,' + encodeURIComponent(
      'export async function resolve(specifier, context, next) {' +
      '  if (specifier === "iya-pep" || specifier.startsWith("iya-pep/")) {' +
      '    const e = new Error("Cannot find package \'iya-pep\'"); e.code = "ERR_MODULE_NOT_FOUND"; throw e;' +
      '  }' +
      '  return next(specifier, context);' +
      '}');
    const index = new URL('../src/index.ts', import.meta.url).href;
    const program = [
      `import { register } from 'node:module';`,
      `register(${JSON.stringify(hook)});`,
      `const lib = await import(${JSON.stringify(index)});`,
      `const base = ${JSON.stringify(base)};`,
      `const login = { nameId: 'ada', attributes: {}, attributeFriendlyNames: {} };`,
      `const out = {};`,
      `const rp = new lib.RelyingParty(lib.resolveConfig(base), undefined);`,
      `const d = await rp.decide(login, { action: 'read', resourceType: 'order', resourceId: '42' });`,
      `out.noPep = [d.kind, d.why, d.httpStatus(), d.isPermit()];`,
      `out.deny = (await lib.deny('x')).kind;`,
      `try { await lib.buildPep(lib.resolveConfig({ ...base, pep: { name: 'p', assertionKey: '/nonexistent.pem' } }), 'https://idp.example'); out.built = true; }`,
      `catch (e) { out.refused = [e.code, e.message]; }`,
      `process.stdout.write(JSON.stringify(out));`,
    ].join('\n');
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', program], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(run.status, 0, run.stderr);
    const out = JSON.parse(run.stdout) as { noPep: unknown[]; deny: string; built?: boolean; refused?: [string, string] };
    assert.deepEqual(out.noPep, ['Unavailable', 'no pep section is configured', 403, false]);
    assert.equal(out.deny, 'Deny');
    assert.equal(out.built, undefined);
    assert.deepEqual(out.refused, ['config', NOT_INSTALLED]);
    assert.match(NOT_INSTALLED, /npm install github:rcbj\/iya-pep-nodejs#[0-9a-f]{40}$/);
  });

  it('re-exports the package\'s own Decision at wsfed-caep-nodejs/pep, and the main entry\'s types name no iya-pep', async () => {
    const sub = await import('../src/pep-package.ts');
    assert.equal(sub.Decision, PackageDecision);
    assert.equal(typeof sub.user, 'function');
    assert.equal(typeof sub.access, 'function');
    const manifest = JSON.parse(readFileSync(join(here, '..', 'package.json'), 'utf8')) as { exports: Record<string, { default: string }> };
    assert.equal(manifest.exports['./pep']?.default, './dist/pep-package.js');
    // A consumer without the optional package type-checks the main entry's declarations, so no
    // source file the main entry reaches may name iya-pep in an exported declaration. The build's
    // declaration output is checked where it exists (npm run build), and the sources always.
    const index = readFileSync(join(here, '..', 'src', 'index.ts'), 'utf8');
    assert.equal(/from 'iya-pep'/.test(index), false);
    assert.equal(/pep-package/.test(index), false);
  });

  it('pins the same iya-pep commit in the peer dependency, the dev dependency, the lockfile and NOT_INSTALLED', () => {
    const manifest = JSON.parse(readFileSync(join(here, '..', 'package.json'), 'utf8')) as Record<string, Record<string, unknown>>;
    const spec = manifest.peerDependencies!['iya-pep'] as string;
    assert.match(spec, /^github:rcbj\/iya-pep-nodejs#[0-9a-f]{40}$/);
    assert.equal((manifest.peerDependenciesMeta!['iya-pep'] as { optional: boolean }).optional, true);
    assert.equal(manifest.devDependencies!['iya-pep'], spec);
    assert.equal(manifest.dependencies!['iya-pep'], undefined, 'iya-pep is not a hard dependency');
    assert.ok(NOT_INSTALLED.endsWith(spec));
    const lock = JSON.parse(readFileSync(join(here, '..', '..', '..', 'package-lock.json'), 'utf8')) as { packages: Record<string, { resolved?: string }> };
    assert.ok(lock.packages['node_modules/iya-pep']?.resolved?.endsWith(`#${spec.split('#')[1]}`));
    const demo = JSON.parse(readFileSync(join(here, '..', '..', '..', 'demo', 'package.json'), 'utf8')) as { dependencies: Record<string, string> };
    assert.equal(demo.dependencies['iya-pep'], spec, 'the demo image installs the pinned package');
  });

  it('builds the installed iya-pep, and refuses a key that is the relying party\'s', async () => {
    const mod = await import('iya-pep');
    assert.equal(typeof mod.create, 'function');
    assert.equal(typeof mod.fromJson, 'function');
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const keyDir = mkdtempSync(join(tmpdir(), 'wsfed-pep-engine-'));
    const keyPath = join(keyDir, 'pep.pem');
    writeFileSync(keyPath, pem, { mode: 0o600 });
    const local = await buildPep(resolveConfig({
      ...base, pep: { name: 'pep-orders', mode: 'local', assertionKey: keyPath },
    }), 'https://idp.example');
    assert.ok(local);
    assert.equal(local.keyThumbprint(), pemThumbprint(pem));
    assert.equal(wantsEvents(local), true);
    assert.equal(local.config().application, 'https://app.example/');
    const held = await local.decide(
      mod.user('ada', { acr: 'urn:example:acr' }),
      mod.access('read', 'order', '42'),
    );
    assert.ok(held instanceof PackageDecision);
    assert.equal(held.kind, 'Unavailable');
    assert.equal(held.httpStatus(), 403);
    assert.match(held.why, /no policy is held yet/);
    const central = await buildPep(resolveConfig({
      ...base, pep: { name: 'pep-orders', mode: 'central', assertionKey: keyPath },
    }), 'https://idp.example');
    assert.equal(wantsEvents(central!), false);
    const cached = await buildPep(resolveConfig({
      ...base, pep: { name: 'pep-orders', mode: 'central', assertionKey: keyPath, permitCacheMs: 1000 },
    }), 'https://idp.example');
    assert.equal(wantsEvents(cached!), true);
    await assert.rejects(() => buildPep(resolveConfig({
      ...base,
      privateKey: fixture('rp.key'),
      certificate: fixture('rp.crt'),
      pep: { name: 'pep-orders', mode: 'local', assertionKey: fixture('rp.key') },
    }), 'https://idp.example'), /pep\.assertionKey is the relying party's privateKey/);
  });

  it('wants policy events in local mode or with a permit cache, and refuses the receiver\'s own key', () => {
    assert.equal(wantsEvents({ config: () => ({ mode: 'local', permitCacheMs: 0, application: 'app' }) }), true);
    assert.equal(wantsEvents({ config: () => ({ mode: 'central', permitCacheMs: 0 }) }), false);
    assert.equal(wantsEvents({ config: () => ({ mode: 'central', permitCacheMs: 5 }) }), true);
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const thumbprint = jwkThumbprint(privateKey);
    assert.ok(thumbprint);
    assert.notEqual(thumbprint, jwkThumbprint(generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey));
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const clash: PolicyPep = {
      keyThumbprint: () => thumbprint!,
      config: () => ({ mode: 'local', application: 'https://app.example/' }),
      start() {}, stop() {}, decide() { return PackageDecision.deny('no'); }, onPolicyEvent() {}, setEventStream() {}, status() { return {}; },
    };
    assert.throws(() => new SignalsReceiver({
      transmitter: 'http://127.0.0.1:9', tls: { key: pem, cert: 'cert' }, pep: clash, onEndSessions() {},
    }), /the receiver's TLS client key is pep\.assertionKey/);
    const other = jwkThumbprint(generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey)!;
    assert.notEqual(other, thumbprint);
  });
});

describe('the receiver and the PEP', () => {
  it('adds the application subject once, reports the stream, and does not patch a stream that already lists the event', async () => {
    const subjects: Array<{ path: string; body: unknown }> = [];
    const states: string[] = [];
    let patched = 0;
    const streams: Record<string, unknown>[] = [];
    let baseUrl = '';
    const live = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const path = new URL(req.url ?? '/', baseUrl).pathname;
        if (path === '/.well-known/ssf-configuration') {
          return out(200, {
            issuer: 'https://idp.example', jwks_uri: `${baseUrl}/jwks`,
            configuration_endpoint: `${baseUrl}/ssf/stream`,
            add_subject_endpoint: `${baseUrl}/ssf/add`,
            remove_subject_endpoint: `${baseUrl}/ssf/remove`,
            delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (path === '/jwks') return out(200, { keys: [] });
        if (path === '/ssf/stream' && req.method === 'GET') return out(200, streams);
        if (path === '/ssf/stream' && req.method === 'POST') {
          const body = JSON.parse(text) as { events_requested: string[]; delivery: { method: string } };
          const stream = {
            stream_id: 's1', delivery: { method: body.delivery.method, endpoint_url: `${baseUrl}/ssf/poll` },
            events_requested: body.events_requested, events_delivered: body.events_requested,
          };
          streams.push(stream);
          return out(201, stream);
        }
        if (path === '/ssf/stream' && req.method === 'PATCH') { patched += 1; return out(200, {}); }
        if (path === '/ssf/add' || path === '/ssf/remove') {
          subjects.push({ path, body: JSON.parse(text) });
          return out(204);
        }
        if (path === '/ssf/poll') return out(200, { sets: {}, moreAvailable: false });
        return out(404);
      });
    });
    await new Promise<void>((resolve) => live.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${(live.address() as AddressInfo).port}`;
    const policies: unknown[] = [];
    const pep: PolicyPep = {
      keyThumbprint: () => 'pep-key',
      config: () => ({ mode: 'local', permitCacheMs: 0, application: 'https://app.example/' }),
      start() {}, stop() {}, decide() { return PackageDecision.deny('no'); },
      onPolicyEvent(payload) { policies.push(payload); },
      setEventStream(state) { states.push(state); },
      status() { return { name: 'pep-orders', mode: 'local', application: 'https://app.example/', registered: true, running: true, holdsPolicy: true, policyCount: 1, syncToken: 't', decisions: 0, allowed: 0, refused: 0, unavailable: 0, keyThumbprint: 'pep-key', lastError: null, pdpUrl: 'https://idp.example', eventStream: 'requested', eventsReceived: 0, catalogueSubjectProperties: ['acr'] }; },
    };
    const index = new MemorySessionIndex();
    const receiver = new SignalsReceiver({
      transmitter: baseUrl, pep, sessionIndex: index, pollIntervalMs: 60_000,
      onEndSessions() {}, log: { info() {}, warn() {}, error() {} },
    });
    assert.equal(receiver.eventsRequested().includes(POLICIES_CHANGED_EVENT), true);
    await receiver.start();
    assert.equal(states[0], 'requested');
    assert.equal(patched, 0);
    const added = subjects.filter((item) => (item as { path: string }).path.endsWith('/add'));
    assert.equal(added.length, 1);
    assert.deepEqual((added[0] as { body: unknown }).body, {
      stream_id: 's1', verified: true, subject: { format: 'opaque', id: 'https://app.example/' },
    });
    await receiver.track('L1', login());
    assert.equal(await receiver.isTracked('L1'), true);
    await receiver.untrack('L1');
    const adds = subjects.filter((item) => item.path.endsWith('/add'));
    const removes = subjects.filter((item) => item.path.endsWith('/remove'));
    const application = adds.filter((item) => JSON.stringify((item.body as { subject?: unknown }).subject) === JSON.stringify({ format: 'opaque', id: 'https://app.example/' }));
    assert.equal(application.length, 1, 'the application subject is added once');
    assert.equal(removes.some((item) => JSON.stringify((item.body as { subject?: unknown }).subject) === JSON.stringify({ format: 'opaque', id: 'https://app.example/' })), false, 'the application subject is never removed');
    assert.equal(removes.length, 1, 'the person is removed at the last sign-out');
    assert.equal(policies.length, 0);
    receiver.stop();
    assert.equal(states.at(-1), 'down');
    const again = new SignalsReceiver({
      transmitter: baseUrl, pep, onEndSessions() {}, log: { info() {}, warn() {}, error() {} },
    });
    await again.start();
    again.stop();
    assert.equal(patched, 0, 'a stream that already lists the event is not patched');
    assert.equal(streams.length, 1);
    await new Promise<void>((resolve) => live.close(() => resolve()));
  });
});
