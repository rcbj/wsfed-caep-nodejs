// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The algorithm table (src/crypto/algorithms.ts) as a migration checklist, and the two providers under
// concurrent use.
//
// - IYA_ROWS below is every row still on this library's own code, with the library release expected to
//   make it `standard`. Adding a row, or moving one, fails here until this list says so: moving a row
//   is deliberate, and its interop vectors (test/sig-interop*.test.ts, test/xmlenc.test.ts) are the gate.
// - Every policy list (SUPPORTED_JWS_ALGS, SIGNATURE_ALGORITHMS, the digests, the key managements and
//   content ciphers) has exactly one row, and nothing in the table is outside the policy.
// - xml-crypto is probed: each `standard` XML Signature row is a method xml-crypto ships, and each `iya`
//   row is one it does not, so a dependency update that adds one fails here and says which row to flip.
// - A barrier-started run verifies and decrypts with `standard` and `iya` rows at once.

import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { DOMParser } from '@xmldom/xmldom';
import { ALGORITHM_TABLE, providerOf } from '../src/crypto/algorithms.ts';
import { standardJose, standardXml } from '../src/crypto/standard.ts';
import { contentCiphers, decryptElementWithProvider } from '../src/encryption.ts';
import { readIdpMetadata } from '../src/metadata.ts';
import { SIGNATURE_ALGORITHMS, verifySigned } from '../src/signature.ts';
import { SUPPORTED_JWS_ALGS, verifyCompactJws, type Jwk } from '../src/ssf/jws.ts';
import { DIGEST_METHODS } from '../src/xml-algorithms.ts';
import { parseXml, pemBody } from '../src/xml.ts';

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

/** Every `iya` row, and the library release expected to take it. Change with src/crypto/algorithms.ts. */
const IYA_ROWS: Record<string, string> = {
  'jws ES256K': 'jose: none planned (secp256k1 is not in Web Cryptography)',
  'jws EdDSA/Ed448': 'jose: none planned (Ed448 is not in Node.js Web Cryptography)',
  'jws ML-DSA-44': 'jose 6.3.1 already verifies it: when Node marks WebCrypto ML-DSA stable',
  'jws ML-DSA-65': 'jose 6.3.1 already verifies it: when Node marks WebCrypto ML-DSA stable',
  'jws ML-DSA-87': 'jose 6.3.1 already verifies it: when Node marks WebCrypto ML-DSA stable',
  'jws SLH-DSA-SHA2-128s': 'jose: a release with SLH-DSA',
  'jws SLH-DSA-SHAKE-128s': 'jose: a release with SLH-DSA',
  'jws ML-DSA-44-ES256': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC',
  'jws ML-DSA-65-ES256': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC',
  'jws ML-DSA-65-ES384': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC',
  'jws ML-DSA-87-ES384': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC',
  'jws ML-DSA-44-Ed25519': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC',
  'jws ML-DSA-65-Ed25519': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC (-03 name)',
  'jws ML-DSA-87-Ed448': 'jose: after draft-ietf-jose-pq-composite-sigs is an RFC (-03 name)',
  [`xmldsig-method ${MORE}rsa-sha384`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${MORE}ecdsa-sha256`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${MORE}ecdsa-sha384`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${PQ}ml-dsa-44`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${PQ}ml-dsa-65`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${PQ}ml-dsa-87`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-method ${PQ}slh-dsa-sha2-128s`]: 'xml-crypto: a release after 6.4.0',
  [`xmldsig-digest ${MORE}sha384`]: 'xml-crypto: a release after 6.4.0',
  [`xmlenc-key ${XENC}rsa-oaep-mgf1p sha384`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-key ${XENC11}rsa-oaep sha384`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-key ${XENC11}ECDH-ES`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-key ${PQ}ml-kem-512`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-key ${PQ}ml-kem-768`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-key ${PQ}ml-kem-1024`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-content ${XENC11}aes192-gcm`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-content ${XENC}aes128-cbc`]: 'xml-encryption: a release after 6.0.2 with CBC under its insecure-algorithm check',
  [`xmlenc-content ${XENC}aes192-cbc`]: 'xml-encryption: a release after 6.0.2',
  [`xmlenc-content ${XENC}aes256-cbc`]: 'xml-encryption: a release after 6.0.2 with CBC under its insecure-algorithm check',
};

describe('the algorithm table', () => {
  it('lists every iya row with the library release expected to take it', () => {
    const iya = ALGORITHM_TABLE.filter((row) => row.provider === 'iya');
    assert.deepEqual(iya.map((row) => `${row.kind} ${row.id}`).sort(), Object.keys(IYA_ROWS).sort());
    for (const row of iya) {
      assert.ok(row.until && row.until.length > 10, `${row.id} says which release takes it`);
      const library = IYA_ROWS[`${row.kind} ${row.id}`]!.split(/[: ]/)[0]!;
      assert.ok(row.until.startsWith(library), `${row.id}: ${row.until}`);
    }
    for (const row of ALGORITHM_TABLE.filter((r) => r.provider === 'standard')) assert.equal(row.until, undefined, row.id);
  });

  it('has exactly one row for everything the policy accepts, and nothing else', () => {
    const ids = (kind: string) => ALGORITHM_TABLE.filter((row) => row.kind === kind).map((row) => row.id);
    const keys = ALGORITHM_TABLE.map((row) => `${row.kind} ${row.id}`);
    assert.equal(new Set(keys).size, keys.length, 'no row twice');
    const jws = SUPPORTED_JWS_ALGS.flatMap((alg) => (alg === 'EdDSA' ? ['EdDSA/Ed25519', 'EdDSA/Ed448'] : [alg]));
    assert.deepEqual(ids('jws').sort(), jws.sort());
    assert.deepEqual(ids('xmldsig-method').sort(), [...SIGNATURE_ALGORITHMS].sort());
    assert.deepEqual(ids('xmldsig-digest').sort(), Object.keys(DIGEST_METHODS).sort());
    assert.deepEqual(ids('xmlenc-content').sort(), contentCiphers(true).sort());
    const oaep = [`${XENC}rsa-oaep-mgf1p`, `${XENC11}rsa-oaep`].flatMap((uri) => ['sha1', 'sha256', 'sha384', 'sha512'].map((d) => `${uri} ${d}`));
    assert.deepEqual(ids('xmlenc-key').sort(), [...oaep, `${XENC11}ECDH-ES`, `${PQ}ml-kem-512`, `${PQ}ml-kem-768`, `${PQ}ml-kem-1024`].sort());
    assert.equal(providerOf('jws', 'none'), undefined);
    assert.equal(providerOf('jws', 'HS256'), undefined);
    assert.equal(providerOf('xmldsig-method', 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'), undefined);
    assert.equal(providerOf('xmlenc-key', `${XENC}rsa-1_5`), undefined);
  });

  it('standard XML Signature rows are xml-crypto\'s own methods, and iya rows are ones xml-crypto does not ship', () => {
    for (const row of ALGORITHM_TABLE.filter((r) => r.kind === 'xmldsig-method' || r.kind === 'xmldsig-digest')) {
      const ships = (() => {
        try {
          if (row.kind === 'xmldsig-method') standardXml.signatureMethod(row.id);
          else standardXml.digestMethod(row.id);
          return true;
        } catch {
          return false;
        }
      })();
      assert.equal(ships, row.provider === 'standard', `${row.id}: xml-crypto ${ships ? 'ships it; move the row to standard' : 'does not ship it'}`);
    }
  });
});

// The interop vectors, as the per-algorithm tests read them.
const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const load = <T>(kind: string) => index.vectors.filter((e) => e.kind === kind).map((e) => ({ ...JSON.parse(readFileSync(new URL(e.file, dir), 'utf8')), file: e.file }) as T);
interface JwsVector { file: string; alg: string; token: string; jwks: { keys: Jwk[] }; payload: Record<string, unknown>; expect: string }
interface XmlVector { file: string; method: string; method_uri: string; certificate_pem: string; assertion_xml?: string; response_xml?: string; expect: string }
const jwsVectors = load<JwsVector>('jws');
const xmlVectors = load<XmlVector>('xml');
const ENC = new URL('./fixtures/outbound-xmlenc/', import.meta.url);
const encVectors = readdirSync(ENC).filter((f) => f.endsWith('.json')).sort()
  .map((f) => JSON.parse(readFileSync(new URL(f, ENC), 'utf8')) as { recipient_private_key_pem: string; encrypted_xml: string; plaintext_xml: string });

const jwsByFile = (name: string) => jwsVectors.find((v) => v.file.endsWith(`/${name}`))!;
const metadataWith = (pem: string) => `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" entityID="https://sts.example.test/realms/interop"><md:RoleDescriptor xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${pemBody(pem)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><fed:PassiveRequestorEndpoint><wsa:EndpointReference><wsa:Address>https://sts.example.test/wsfed</wsa:Address></wsa:EndpointReference></fed:PassiveRequestorEndpoint></md:RoleDescriptor></md:EntityDescriptor>`;

/** Releases every task together, as a barrier does: each waits for the same promise before it acts. */
async function together<T>(n: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  let go!: () => void;
  const gate = new Promise<void>((r) => { go = r; });
  const all = Array.from({ length: n }, (_, i) => gate.then(() => task(i)));
  go();
  return Promise.allSettled(all);
}

describe('rows waiting on a runtime, not on a library release', () => {
  it('jose verifies every ML-DSA vector already, so moving those rows is a one-word change', async () => {
    for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
      assert.equal(providerOf('jws', alg), 'iya');
      const v = jwsByFile(`${alg}.json`);
      const payload = await standardJose.verify(v.token, alg, v.jwks.keys[0]!);
      assert.ok(payload, `jose verifies ${alg}`);
      assert.deepEqual(JSON.parse(Buffer.from(payload).toString('utf8')), v.payload);
      const bad = jwsByFile(`${alg}--sig-flipped.json`);
      assert.equal(await standardJose.verify(bad.token, alg, bad.jwks.keys[0]!), undefined, `jose refuses ${alg}--sig-flipped`);
    }
  });
});

describe('concurrency: standard and iya providers at once', () => {
  it('concurrency: 96 verifications and decryptions, mixing both providers, all released together', async () => {
    const jws = ['ES256.json', 'PS384.json', 'ML-DSA-65.json', 'EdDSA-ed25519.json', 'ES256K.json', 'EdDSA-ed448.json', 'SLH-DSA-SHA2-128s.json', 'ML-DSA-65-ES384-draft07.json']
      .map(jwsByFile);
    const jwsBad = ['ES256--wrong-key.json', 'ES256K--sig-flipped.json'].map(jwsByFile);
    const xml = ['rsa-sha256', 'rsa-sha512', 'ecdsa-sha256', 'ml-dsa-44', 'rsa-sha384']
      .map((m) => xmlVectors.find((v) => v.method === m && v.expect === 'valid')!);
    const enc = encVectors.map((v) => ({ ...v, key: createPrivateKey(v.recipient_private_key_pem) }));
    const kinds = jws.length + jwsBad.length + xml.length + enc.length;
    const seen: Record<string, Set<string>> = { jws: new Set(), xmlenc: new Set() };
    const results = await together(96, async (i) => {
      let n = i % kinds;
      if (n < jws.length) {
        const v = jws[n]!;
        const out = await verifyCompactJws(v.token, v.jwks.keys);
        assert.deepEqual(out.payload, v.payload, v.file);
        seen.jws!.add(out.provider);
        return;
      }
      n -= jws.length;
      if (n < jwsBad.length) {
        const v = jwsBad[n]!;
        await assert.rejects(verifyCompactJws(v.token, v.jwks.keys), /does not verify|cannot be used/, v.file);
        return;
      }
      n -= jwsBad.length;
      if (n < xml.length) {
        const v = xml[n]!;
        const text = v.assertion_xml ?? v.response_xml!;
        const signed = verifySigned(text, parseXml(text).documentElement, readIdpMetadata(metadataWith(v.certificate_pem)).signingCertificates, 'the element');
        assert.ok(signed, v.file);
        return;
      }
      n -= xml.length;
      const v = enc[n]!;
      const root = new DOMParser().parseFromString(v.encrypted_xml, 'text/xml').documentElement as unknown as Element;
      const out = decryptElementWithProvider(root, v.key);
      assert.equal(out.plaintext, v.plaintext_xml);
      seen.xmlenc!.add(out.provider);
    });
    results.forEach((r, i) => assert.equal(r.status, 'fulfilled', `task ${i}: ${String((r as PromiseRejectedResult).reason)}`));
    assert.deepEqual([...seen.jws!].sort(), ['iya', 'standard']);
    assert.deepEqual([...seen.xmlenc!].sort(), ['iya', 'standard']);
    // And the XML Signature methods above are on both providers.
    assert.deepEqual([...new Set(xml.map((v) => providerOf('xmldsig-method', v.method_uri)))].sort(), ['iya', 'standard']);
  });
});
