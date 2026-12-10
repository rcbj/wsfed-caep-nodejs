// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The setup script's plan, offline: what it registers, and where.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { ATTRIBUTE_PROTECTED, MULTIPLE_ACCOUNTS, OWN_POLICY_IDS, PEP_EVENT, PEP_KEY_IN_SECTION, PEP_NAME, TEST_ATTRIBUTE, TEST_ATTRIBUTE_VALUE, filesOf, metadataFor, ordersPolicy, pepPlan, ssfCalls, idpMetadataUrl, parseArgs, planFor, realmOf, waitUntilReadable } from './configure-iya-sts.ts';
import { demoPort, endpointsFor, onPort } from './redirects.mjs';

describe('configure-iya-sts', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wsfed-setup-'));
  const config = join(dir, 'wsfed.json');
  writeFileSync(config, JSON.stringify({
    realm: 'http://localhost:3000/', replyUrl: 'http://localhost:3000/wsfed',
    privateKey: 'generated/rp.key', certificate: 'generated/rp.crt',
    idpMetadata: 'generated/idp-metadata.xml', idpCa: 'generated/idp-ca.pem',
  }));

  it('resolves the configuration\'s files next to it', () => {
    const files = filesOf(config);
    assert.equal(files.key, join(dir, 'generated/rp.key'));
    assert.equal(files.rpMetadata, join(dir, 'generated/rp-metadata.xml'));
    assert.equal(files.idpCa, join(dir, 'generated/idp-ca.pem'));
    assert.equal(files.replyUrl, 'http://localhost:3000/wsfed');
  });

  it('registers the realm for wsfed with its reply URL, and fetches the per-RP federation metadata', () => {
    const files = filesOf(config);
    const plan = planFor(files, 'https://localhost:8081', 'wsfed-caep-nodejs-demo-user');
    const create = plan[0]!;
    assert.match(create.path, /\/admin-api\/applications\/create$/);
    assert.deepEqual(create.body, {
      identifier: 'http://localhost:3000/', name: 'wsfed-caep-nodejs demo', protocols: ['wsfed'],
      fields: { wsfedRealm: ['http://localhost:3000/'], wsfedReplyUrl: ['http://localhost:3000/wsfed'] },
    });
    assert.deepEqual(plan[1]!.body, { application: 'http://localhost:3000/', attribute: 'wsfedReplyUrl', value: 'http://localhost:3000/wsfed' });
    assert.ok(plan.some((c) => c.path === 'https://localhost:8081/wsfed/metadata/http%3A%2F%2Flocalhost%3A3000%2F'));
    assert.deepEqual(plan.find((c) => c.path.endsWith('/admin-api/config/set'))?.body, MULTIPLE_ACCOUNTS);
    assert.match(plan[plan.length - 1]!.path, /\/users\/set-attribute$/);
    assert.deepEqual(plan[plan.length - 1]!.body, { user: 'wsfed-caep-nodejs-demo-user', attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE });
    assert.ok(plan.some((c) => c.path.endsWith('/policies/define-person-attribute')));
    assert.ok(plan.some((c) => c.path.endsWith('/users/create')));
    assert.equal(planFor(files, 'https://localhost:8081', '').some((c) => c.path.endsWith('/users/create')), false);
    assert.equal(planFor(files, 'https://localhost:8081', '').some((c) => c.path.endsWith('/users/set-attribute')), false);
  });

  it('with an ssf block, issues the receiver a TLS client certificate and retires the old pin', () => {
    const withSsf = join(dir, 'wsfed-ssf.json');
    writeFileSync(withSsf, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), ssf: { transmitter: 'https://localhost:8081' } }));
    const files = filesOf(withSsf);
    assert.equal(files.ssfTransmitter, 'https://localhost:8081');
    assert.equal(files.ssfClientKey, join(dir, 'generated/ssf-client.key'));
    assert.equal(files.ssfClientCert, join(dir, 'generated/ssf-client.crt'));
    const calls = ssfCalls(files, 'https://localhost:8081');
    assert.deepEqual(calls.map((c) => c.path.replace('https://localhost:8081/admin-api', '')), [
      '/applications/add', '/roles/add-member',
      `/applications?application=${encodeURIComponent('http://localhost:3000/')}`,
      '/applications/issue-tls-client-certificate', '/tls/trust/remove', '/applications/remove-certificate',
    ]);
    assert.deepEqual(calls[0]!.body, { application: 'http://localhost:3000/', attribute: 'oauthAllowedScope', value: 'ssf.manage' });
    assert.deepEqual(calls[1]!.body, { role: 'SSF_MANAGE', kind: 'application', member: 'http://localhost:3000/' });
    assert.deepEqual(calls[3]!.body, { application: 'http://localhost:3000/', password: '<one-time, generated>', keyAlg: 'ec-p256', label: 'wsfed-caep-nodejs demo SSF receiver' });
    assert.ok(planFor(files, 'https://localhost:8081', '').some((c) => c.path.endsWith('/applications/issue-tls-client-certificate')));
    assert.equal(planFor(filesOf(config), 'https://localhost:8081', '').some((c) => c.path.includes('issue-tls-client-certificate')), false, 'no ssf block, no access');
    const inline = join(dir, 'wsfed-ssf-inline.json');
    writeFileSync(inline, JSON.stringify({
      ...JSON.parse(readFileSync(config, 'utf8')),
      ssf: { transmitter: 'https://localhost:8081', clientKey: 'env:SSF_KEY', clientCertificate: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----' },
    }));
    assert.equal(filesOf(inline).ssfClientKey, null);
    assert.equal(filesOf(inline).ssfClientCert, null);
  });

  it('with signals false, does not register Shared Signals roles even when ssf is set', () => {
    const off = join(dir, 'wsfed-signals-off.json');
    writeFileSync(off, JSON.stringify({
      ...JSON.parse(readFileSync(config, 'utf8')),
      signals: false,
      ssf: { transmitter: 'https://localhost:8081' },
    }));
    const files = filesOf(off);
    assert.equal(files.signals, false);
    assert.equal(files.ssfTransmitter, 'https://localhost:8081');
    assert.equal(files.realm, 'http://localhost:3000/');
    assert.equal(files.replyUrl, 'http://localhost:3000/wsfed');
    assert.equal(planFor(files, 'https://localhost:8081', '').some((c) => c.path.includes('issue-tls-client-certificate')), false);
    assert.equal(planFor(files, 'https://localhost:8081', '').some((c) => c.path.endsWith('/roles/add-member')), false);
    const on = join(dir, 'wsfed-signals-on.json');
    writeFileSync(on, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), signals: true, ssf: { transmitter: 'https://localhost:8081' } }));
    assert.equal(Object.hasOwn(filesOf(on), 'signals'), false);
    assert.ok(planFor(filesOf(on), 'https://localhost:8081', '').some((c) => c.path.includes('issue-tls-client-certificate')));
    const bad = join(dir, 'wsfed-signals-bad.json');
    writeFileSync(bad, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), signals: 'no' }));
    assert.throws(() => filesOf(bad), /signals must be true or false/);
  });

  it('keeps a realm\'s base and refuses any other path', () => {
    assert.deepEqual(realmOf('https://idp.test/realm/acme'), { origin: 'https://idp.test', base: 'https://idp.test/realm/acme' });
    assert.throws(() => realmOf('https://idp.test/wsfed'), /realm/);
    assert.equal(idpMetadataUrl('https://idp.test/realm/acme', 'urn:x'), 'https://idp.test/realm/acme/wsfed/metadata/urn%3Ax');
  });

  it('takes its options, and refuses plain http', () => {
    const a = parseArgs(['--idp', 'https://idp.test/', '--public-url', 'http://app.test/', '--no-test-user', '--dry-run'], {});
    assert.equal(a.idp, 'https://idp.test');
    assert.equal(a.publicUrl, 'http://app.test');
    assert.equal(a.publicUrlGiven, true);
    assert.equal(parseArgs([], {}).publicUrlGiven, false);
    assert.equal(parseArgs([], { PUBLIC_URL: 'http://demo.test' }).publicUrlGiven, true);
    assert.equal(a.testUser, '');
    assert.equal(a.dryRun, true);
    assert.equal(a.pep, '');
    const local = parseArgs(['--pep', '--dry-run'], {});
    assert.equal(local.pep, 'local');
    assert.equal(local.pepName, PEP_NAME);
    assert.equal(parseArgs(['--pep', 'central'], {}).pep, 'central');
    assert.equal(parseArgs(['--pep', 'local', '--pep-name', 'pep-other'], {}).pepName, 'pep-other');
    assert.throws(() => parseArgs(['--pep', 'remote'], {}), /central or local/);
    assert.throws(() => parseArgs(['--pep-name', ''], {}), /pep-name/);
    assert.throws(() => parseArgs(['--idp', 'http://idp.test'], {}), /https/);
    assert.throws(() => parseArgs(['--public-url', ''], {}), /public-url/);
    assert.throws(() => parseArgs(['--bogus'], {}), /Unknown argument/);
  });

  it('registers a loopback realm and reply URL on the port the demo listens on', () => {
    const moved = endpointsFor('http://localhost:3000/', 'http://localhost:3000/wsfed', { publicUrlGiven: false, port: 3001 });
    assert.equal(moved.realm, 'http://localhost:3001/');
    assert.equal(moved.replyUrl, 'http://localhost:3001/wsfed');
    assert.equal(onPort('http://127.0.0.1:3000/wsfed', 3001), 'http://127.0.0.1:3001/wsfed');
    assert.equal(onPort('http://[::1]:3000/wsfed', 3001), 'http://[::1]:3001/wsfed');
    assert.equal(onPort('not a url', 3001), 'not a url');
    const published = endpointsFor('https://app.example/', 'https://app.example/wsfed', { publicUrlGiven: false, port: 3001 });
    assert.equal(published.realm, 'https://app.example/');
    assert.equal(published.replyUrl, 'https://app.example/wsfed');
    const explicit = endpointsFor('http://localhost:3000/', 'http://localhost:3000/wsfed', { publicUrl: 'http://app.test:9', publicUrlGiven: true, port: 3001 });
    assert.equal(explicit.realm, 'http://app.test:9/');
    assert.equal(explicit.replyUrl, 'http://app.test:9/wsfed');
    const plain = endpointsFor('wsfed-caep-nodejs-demo', 'http://localhost:3000/wsfed', { publicUrl: 'http://app.test:9', publicUrlGiven: true, port: 3001 });
    assert.equal(plain.realm, 'wsfed-caep-nodejs-demo');
    assert.equal(plain.replyUrl, 'http://app.test:9/wsfed');
    assert.equal(demoPort('3000', '3001'), 3001);
    assert.equal(demoPort('3001', ''), 3001);
    assert.equal(demoPort('3002', 'nope'), 3002);
    assert.equal(demoPort('', undefined), undefined);
    assert.equal(demoPort('nope', undefined), undefined);
    const files = filesOf(config);
    const endpoints = endpointsFor(files.realm, files.replyUrl, { publicUrlGiven: false, port: 3001 });
    files.realm = endpoints.realm;
    files.replyUrl = endpoints.replyUrl;
    const plan = planFor(files, 'https://localhost:8081', '');
    const body = plan[0]!.body as { identifier: string; fields: { wsfedRealm: string[]; wsfedReplyUrl: string[] } };
    assert.equal(body.identifier, 'http://localhost:3001/');
    assert.deepEqual(body.fields.wsfedRealm, ['http://localhost:3001/']);
    assert.deepEqual(body.fields.wsfedReplyUrl, ['http://localhost:3001/wsfed']);
    assert.deepEqual(plan[1]!.body, { application: 'http://localhost:3001/', attribute: 'wsfedReplyUrl', value: 'http://localhost:3001/wsfed' });
    assert.ok(plan.some((c) => c.path === 'https://localhost:8081/wsfed/metadata/http%3A%2F%2Flocalhost%3A3001%2F'));
  });

  it('writes metadata for the realm and reply URL this run registers', () => {
    const metaConfig = join(dir, 'wsfed-port.json');
    writeFileSync(metaConfig, JSON.stringify({
      realm: 'http://localhost:3000/', replyUrl: 'http://localhost:3000/wsfed',
      idpMetadata: 'https://idp.example/metadata',
      ssf: { clientKey: 'generated/missing.key', clientCertificate: 'generated/missing.crt' },
    }));
    const xml = metadataFor(metaConfig, 'http://localhost:3001/', 'http://localhost:3001/wsfed');
    assert.match(xml, /entityID="http:\/\/localhost:3001\/"/);
    assert.match(xml, /<wsa:Address>http:\/\/localhost:3001\/wsfed<\/wsa:Address>/);
    assert.doesNotMatch(xml, /localhost:3000/);
    const saved = JSON.parse(readFileSync(metaConfig, 'utf8'));
    assert.equal(saved.realm, 'http://localhost:3000/');
    assert.equal(saved.ssf.clientKey, 'generated/missing.key');
  });

  it('waits for a file that is already there and gives up quickly when it is not', () => {
    const present = join(dir, 'already.txt');
    writeFileSync(present, 'x');
    waitUntilReadable(present, 'ssf.clientKey', 0.3);
    const started = Date.now();
    assert.throws(() => waitUntilReadable(join(dir, 'missing.key'), 'ssf.clientKey', 0.3), /was not a readable file/);
    assert.ok(Date.now() - started < 2000);
  });

  it('plans the embedded PEP and the demo policy without making a key', () => {
    const files = filesOf(config);
    const lines = pepPlan(files, 'https://localhost:8081', PEP_NAME, 'local');
    assert.ok(lines.some((line) => line.includes('/users/create') && line.includes(PEP_NAME)));
    assert.ok(lines.some((line) => line.includes('/xacml/issue-pep-credential')));
    assert.ok(lines.some((line) => line.includes('/xacml/authzen/set-attribute') && line.includes('subject.acr')));
    assert.ok(lines.some((line) => line.includes(PEP_EVENT)));
    assert.ok(lines.some((line) => line.includes(PEP_KEY_IN_SECTION) && line.includes('"mode": "local"')));
    assert.equal(lines.some((line) => line.includes('BEGIN')), false);
    const alfa = ordersPolicy();
    assert.match(alfa, new RegExp(TEST_ATTRIBUTE_VALUE));
    assert.match(alfa, /urn:example:acr/);
    assert.match(alfa, /urn:example:wsfeddemo-orders/);
    assert.match(alfa, new RegExp(ATTRIBUTE_PROTECTED));
    assert.ok(OWN_POLICY_IDS.includes('urn:example:wsfeddemo-orders'));
    const locked = ordersPolicy('wsfeddemolocked', 'deny');
    assert.match(locked, /deny/);
    assert.doesNotMatch(locked, /integerGreaterThan/);
    assert.match(locked, /urn:example:wsfeddemolocked-orders/);
  });
});
