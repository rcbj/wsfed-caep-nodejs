// What iya-sts encrypts to a WS-Federation relying party (sig-interop-vectors/OUTBOUND_SPEC.md section 10),
// and everything else src/encryption.ts accepts:
//   - every assertion in test/fixtures/outbound-xmlenc (made by iya-sts: ML-KEM-512/768/1024, RSA-OAEP
//     both forms, ECDH-ES on P-256) decrypts to its plaintext, and fails with the one uniform error under
//     another key of the same type;
//   - each content cipher and key method the library accepts decrypts something made by the test's own
//     encryptor (test/xmlenc-encrypt.ts), and the guard below fails if one has no such test;
//   - AES-CBC is refused unless allowCbcEncryption is on, and its padding is XML Encryption's;
//   - the key loader's refusals, the metadata's advertised methods, and generate-keys for every key type.

import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync, X509Certificate, type KeyObject } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { DOMParser } from '@xmldom/xmldom';
import { DECRYPTION_FAILED, KEY_TYPES, RelyingParty, WsFedError, createSelfSignedKeyPair, encryptionMethods, resolveConfig } from '../src/index.ts';
import { decryptElement, contentCiphers, keyMethodsFor } from '../src/encryption.ts';
import { main } from '../src/cli.ts';
import { REALM, REPLY, idpMetadata, signedAssertion, wresult } from './stub-idp.ts';
import { encryptXml, type Cipher, type EncryptOptions } from './xmlenc-encrypt.ts';

const DIR = new URL('./fixtures/outbound-xmlenc/', import.meta.url);
interface Vector { recipient: string; cipher: string; recipient_certificate_pem: string; recipient_private_key_pem: string; encrypted_xml: string; plaintext_xml: string; expect: string }
const VECTORS = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort()
  .map((f) => ({ name: f, ...(JSON.parse(readFileSync(new URL(f, DIR), 'utf8')) as Vector) }));
const WEAK_RSA_PEM = readFileSync(new URL('./fixtures/weak-rsa-1024.pem', import.meta.url), 'utf8');

const root = (xml: string) => new DOMParser().parseFromString(xml, 'text/xml').documentElement as unknown as Element;
const open = (xml: string, key: KeyObject, allowCbc = false) => decryptElement(root(xml), key, { allowCbc });
function uniform(fn: () => unknown): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof WsFedError, String(err));
    assert.equal(err.code, 'decryption');
    assert.equal(err.message, DECRYPTION_FAILED);
    return true;
  });
}

/** Every (key method, content cipher) the tests below decrypt; the guard compares it with what is accepted. */
const covered = new Set<string>();

const PLAIN = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a">héllo</saml:Assertion>';

describe('XML Encryption from iya-sts', () => {
  assert.equal(VECTORS.length, 7);
  for (const v of VECTORS) {
    it(`decrypts ${v.name}, and the uniform error under another key`, () => {
      assert.equal(v.expect, 'decrypts');
      const key = createPrivateKey(v.recipient_private_key_pem);
      assert.equal(new X509Certificate(v.recipient_certificate_pem).checkPrivateKey(key), true);
      assert.equal(open(v.encrypted_xml, key), v.plaintext_xml);
      const method = /<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="([^"]+)"/.exec(v.encrypted_xml)![1]!;
      covered.add(`${method} ${/<xenc:EncryptionMethod Algorithm="([^"]+)"/.exec(v.encrypted_xml)![1]}`);
      const type = key.asymmetricKeyType!;
      const other = type === 'ec'
        ? generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
        : type === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey : generateKeyPairSync(type as 'ml-kem-768').privateKey;
      uniform(() => open(v.encrypted_xml, other));
      // A key of another type fails the same way.
      uniform(() => open(v.encrypted_xml, type === 'rsa' ? generateKeyPairSync('ml-kem-768').privateKey : generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey));
    });
  }
});

const KEYS: Record<string, KeyObject> = {
  rsa: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey,
  'P-256': generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey,
  'P-384': generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey,
  'P-521': generateKeyPairSync('ec', { namedCurve: 'P-521' }).privateKey,
  'ml-kem-512': generateKeyPairSync('ml-kem-512').privateKey,
  'ml-kem-768': generateKeyPairSync('ml-kem-768').privateKey,
  'ml-kem-1024': generateKeyPairSync('ml-kem-1024').privateKey,
};
const CIPHERS: Cipher[] = ['aes128-gcm', 'aes192-gcm', 'aes256-gcm', 'aes128-cbc', 'aes192-cbc', 'aes256-cbc'];

function roundTrip(keyName: string, options: EncryptOptions): void {
  const key = KEYS[keyName]!;
  const xml = encryptXml(PLAIN, createPublicKey(key), options);
  const cbc = (options.cipher ?? 'aes256-gcm').endsWith('cbc');
  if (cbc) uniform(() => open(xml, key));
  assert.equal(open(xml, key, cbc), PLAIN);
  const method = /<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="([^"]+)"/.exec(xml)![1]!;
  covered.add(`${method} ${/<xenc:EncryptionMethod Algorithm="([^"]+)"/.exec(xml)![1]}`);
}

describe('every key method and content cipher', () => {
  for (const keyName of Object.keys(KEYS)) {
    it(`${keyName}: every content cipher (CBC only with allowCbc)`, () => {
      for (const cipher of CIPHERS) {
        if (keyName.startsWith('P-')) for (const kw of [128, 192, 256] as const) roundTrip(keyName, { cipher, kw });
        else if (keyName === 'rsa') for (const oaep of ['mgf1p', { digest: 'sha256', mgf: 'sha256' }] as const) roundTrip(keyName, { cipher, oaep });
        else roundTrip(keyName, { cipher });
      }
    });
  }

  it('RSA-OAEP: mgf1p, and xmlenc11#rsa-oaep with every digest and MGF1 hash, the two different', () => {
    roundTrip('rsa', { oaep: 'mgf1p' });
    for (const digest of ['sha1', 'sha256', 'sha384', 'sha512']) {
      for (const mgf of ['sha1', 'sha256', 'sha384', 'sha512']) {
        roundTrip('rsa', { oaep: { digest, mgf } });
      }
    }
  });

  it('ECDH-ES: ConcatKDF with SHA-256, SHA-384 and SHA-512', () => {
    for (const kdfDigest of ['sha256', 'sha384', 'sha512']) roundTrip('P-384', { kdfDigest });
    uniform(() => open(encryptXml(PLAIN, createPublicKey(KEYS['P-256']!), { kdfDigest: 'sha1' }), KEYS['P-256']!));
    // An originator key on another curve.
    uniform(() => open(encryptXml(PLAIN, createPublicKey(KEYS['P-384']!)), KEYS['P-256']!));
  });

  it('ML-KEM: HKDF with HMAC-SHA256, -384 and -512; a KeyLength that is not the cipher\'s is refused', () => {
    for (const prf of ['sha256', 'sha384', 'sha512']) roundTrip('ml-kem-768', { prf });
    uniform(() => open(encryptXml(PLAIN, createPublicKey(KEYS['ml-kem-768']!), { keyLength: 16 }), KEYS['ml-kem-768']!));
    // A ciphertext of the wrong length.
    const xml = encryptXml(PLAIN, createPublicKey(KEYS['ml-kem-512']!));
    uniform(() => open(xml, KEYS['ml-kem-768']!));
  });

  it('AES-CBC: XML Encryption padding (random pad octets) is read; a bad pad length is the same uniform error', () => {
    const key = KEYS.rsa!;
    for (let i = 0; i < 8; i++) assert.equal(open(encryptXml(PLAIN, createPublicKey(key), { cipher: 'aes128-cbc', randomPad: true }), key, true), PLAIN);
    // Flip the last ciphertext block's preceding block so the pad length octet changes.
    const xml = encryptXml(PLAIN, createPublicKey(key), { cipher: 'aes128-cbc' });
    const values = [...xml.matchAll(/<xenc:CipherValue>([^<]+)<\/xenc:CipherValue>/g)];
    const body = Buffer.from(values.at(-1)![1]!, 'base64');
    body[body.length - 17] ^= 0x40;
    uniform(() => open(xml.replace(values.at(-1)![1]!, body.toString('base64')), key, true));
  });

  it('a tampered GCM tag, an unknown cipher, PKCS#1 v1.5 and a missing EncryptedKey are the uniform error', () => {
    const key = KEYS.rsa!;
    const xml = encryptXml(PLAIN, createPublicKey(key));
    const values = [...xml.matchAll(/<xenc:CipherValue>([^<]+)<\/xenc:CipherValue>/g)];
    const body = Buffer.from(values.at(-1)![1]!, 'base64');
    body[body.length - 1] ^= 1;
    uniform(() => open(xml.replace(values.at(-1)![1]!, body.toString('base64')), key));
    uniform(() => open(xml.replace('xmlenc11#aes256-gcm', 'xmlenc11#chacha20'), key));
    uniform(() => open(xml.replace('http://www.w3.org/2009/xmlenc11#rsa-oaep"', 'http://www.w3.org/2001/04/xmlenc#rsa-1_5"'), key));
    uniform(() => open(xml.replace(/<xenc:EncryptedKey>[\s\S]*<\/xenc:EncryptedKey>/, ''), key));
  });

  it('refuses an XML Encryption element\'s look-alike in another namespace, on both routes', () => {
    const key = KEYS.rsa!;
    const pub = createPublicKey(key);
    // An rsa-1_5 EncryptionMethod in another namespace before the real one, with a PKCS#1 v1.5 key.
    for (const cipher of ['aes128-cbc', 'aes256-cbc', 'aes128-gcm', 'aes256-gcm'] as const) {
      uniform(() => open(encryptXml(PLAIN, pub, { cipher, pkcs1LookalikeMethod: true }), key, true));
    }
    const lookalike = (xml: string, at: string, element: string) => {
      assert.ok(xml.includes(at), at);
      return xml.replace(at, `${at}${element}`);
    };
    const OAEP_METHOD = '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">';
    for (const cipher of ['aes256-gcm', 'aes192-gcm', 'aes128-cbc'] as const) {
      for (const digest of ['sha256', 'sha384']) {
        const xml = encryptXml(PLAIN, pub, { cipher, oaep: { digest, mgf: 'sha256' } });
        assert.equal(open(xml, key, true), PLAIN);
        // A DigestMethod, an MGF, an OAEPparams in another namespace, ahead of the real ones.
        uniform(() => open(lookalike(xml, OAEP_METHOD, '<f:DigestMethod xmlns:f="urn:x" Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/>'), key, true));
        uniform(() => open(lookalike(xml, OAEP_METHOD, '<f:MGF xmlns:f="urn:x" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha512"/>'), key, true));
        uniform(() => open(lookalike(xml, OAEP_METHOD, '<f:OAEPparams xmlns:f="urn:x">AAAA</f:OAEPparams>'), key, true));
        // A CipherValue in another namespace, in the EncryptedKey's CipherData and in the EncryptedData's.
        for (const cd of [...xml.matchAll(/<xenc:CipherData>/g)].map((m) => m.index!)) {
          const at = cd + '<xenc:CipherData>'.length;
          uniform(() => open(`${xml.slice(0, at)}<f:CipherValue xmlns:f="urn:x">AAAA</f:CipherValue>${xml.slice(at)}`, key, true));
        }
        // An EncryptionMethod in another namespace in the EncryptedData.
        uniform(() => open(lookalike(xml, 'Type="http://www.w3.org/2001/04/xmlenc#Element">', '<f:EncryptionMethod xmlns:f="urn:x" Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/>'), key, true));
      }
    }
  });

  it('refuses an MGF under rsa-oaep-mgf1p whatever the content cipher and OAEP digest', () => {
    const key = KEYS.rsa!;
    const pub = createPublicKey(key);
    const MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
    for (const cipher of ['aes256-gcm', 'aes192-gcm', 'aes128-cbc'] as const) {
      for (const digest of ['sha1', 'sha256', 'sha384']) {
        // rsa-oaep-mgf1p with this DigestMethod: MGF1 is SHA-1.
        const withMgf = encryptXml(PLAIN, pub, { cipher, oaep: { digest, mgf: 'sha1' } }).replace('http://www.w3.org/2009/xmlenc11#rsa-oaep"', `${MGF1P}"`);
        uniform(() => open(withMgf, key, true));
        const without = withMgf.replace(/<xenc11:MGF [^>]*\/>/, '');
        assert.equal(open(without, key, true), PLAIN, `${cipher} ${digest}`);
      }
    }
  });

  it('guard: every key method the library accepts, with every content cipher, has a passing test', () => {
    const expected: string[] = [];
    for (const key of Object.values(KEYS)) {
      for (const method of keyMethodsFor(key)) {
        if (method.endsWith('#ECDH-ES')) continue; // the agreement; its key wraps are listed with it
        for (const cipher of contentCiphers(true)) expected.push(`${method} ${cipher}`);
      }
    }
    const missing = [...new Set(expected)].filter((e) => !covered.has(e));
    assert.deepEqual(missing, []);
  });
});

describe('the decryption key and the metadata', () => {
  const base = { realm: REALM, replyUrl: REPLY, idpMetadata: 'https://idp.example/metadata' };
  function withKey(key: KeyObject, cert: string) {
    return { ...base, privateKey: key.export({ type: 'pkcs8', format: 'pem' }) as string, certificate: cert };
  }

  it('refuses an RSA key under 2048 bits, an EC key off P-256/384/521, and a key that cannot decrypt', () => {
    const certFor = createSelfSignedKeyPair({ commonName: 'x' }).certificatePem;
    const refused = (pem: string, pattern: RegExp) => assert.throws(
      () => resolveConfig({ ...base, privateKey: pem, certificate: certFor }),
      (err: unknown) => err instanceof WsFedError && err.code === 'config' && pattern.test(err.message),
    );
    refused(WEAK_RSA_PEM, /1024 bits; at least 2048/);
    refused(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, /secp256k1/);
    refused(generateKeyPairSync('x25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, /x25519/);
    refused(generateKeyPairSync('ml-dsa-65').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, /ml-dsa-65/);
  });

  it('generate-keys makes every key type; each loads, is advertised by its type, and decrypts a sign-in', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wsfed-keys-'));
    for (const type of KEY_TYPES) {
      const key = join(dir, `${type}.key`);
      const cert = join(dir, `${type}.crt`);
      let printed = '';
      await main(['generate-keys', '--key', key, '--cert', cert, '--cn', 'rp', '--type', type], (s) => { printed += s; });
      assert.match(printed, /Wrote the certificate/);
      const certificate = new X509Certificate(readFileSync(cert, 'utf8'));
      const privateKey = createPrivateKey(readFileSync(key, 'utf8'));
      assert.equal(certificate.checkPrivateKey(privateKey), true, type);
      assert.equal(certificate.publicKey.asymmetricKeyType, type === 'rsa' ? 'rsa' : type.startsWith('ec-') ? 'ec' : type);
      const rp = await RelyingParty.create({ realm: REALM, replyUrl: REPLY, idpMetadata: idpMetadata(), privateKey: key, certificate: cert, wantAssertionsEncrypted: true });
      const xml = rp.metadata();
      for (const m of encryptionMethods(certificate)) assert.ok(xml.includes(`<md:EncryptionMethod Algorithm="${m}"/>`), `${type} ${m}`);
      assert.doesNotMatch(xml, /EncryptionMethod Algorithm="[^"]*cbc/);
      const who = await rp.handleReply({ method: 'POST', url: '/wsfed', body: { wa: 'wsignin1.0', wresult: wresult({ token: encryptXml(signedAssertion().xml, certificate.publicKey) }), wctx: 'id=_r' } }, { requestId: '_r' });
      assert.equal(who.encrypted, true, type);
      assert.equal(who.nameId, 'alice-1234');
    }
    await assert.rejects(main(['generate-keys', '--key', join(dir, 'a'), '--cert', join(dir, 'b'), '--type', 'ed25519']), /--type must be one of/);
    await assert.rejects(main(['generate-keys', '--key', join(dir, 'a'), '--cert', join(dir, 'b'), '--type', 'ec-p256', '--bits', '2048']), /--bits is for an RSA key/);
  });

  it('advertises exactly what is accepted: by key type, and AES-CBC only with allowCbcEncryption', async () => {
    const pair = createSelfSignedKeyPair({ commonName: 'rp' });
    const plain = (await RelyingParty.create({ ...withKey(createPrivateKey(pair.privateKeyPem), pair.certificatePem), idpMetadata: idpMetadata() })).metadata();
    const methods = [...plain.matchAll(/<md:EncryptionMethod Algorithm="([^"]+)"\/>/g)].map((m) => m[1]);
    assert.deepEqual(methods, [
      'http://www.w3.org/2009/xmlenc11#aes256-gcm', 'http://www.w3.org/2009/xmlenc11#aes192-gcm', 'http://www.w3.org/2009/xmlenc11#aes128-gcm',
      'http://www.w3.org/2009/xmlenc11#rsa-oaep', 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
    ]);
    const cbc = (await RelyingParty.create({ ...withKey(createPrivateKey(pair.privateKeyPem), pair.certificatePem), idpMetadata: idpMetadata(), allowCbcEncryption: true })).metadata();
    assert.match(cbc, /xmlenc#aes256-cbc[\s\S]*xmlenc#aes192-cbc[\s\S]*xmlenc#aes128-cbc/);
  });
});
