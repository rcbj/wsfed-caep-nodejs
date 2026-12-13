// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A self-signed certificate for a service provider's signing key, made with node:crypto alone (node can
// make keys but not certificates, and needing openssl on every machine would be a dependency). WS-Federation uses
// the certificate only as a container for the public key, exchanged in metadata, so self-signed is the
// norm: nobody validates its chain. The DER is written by hand below; it is small.

import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';

function length(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag: number, ...content: Buffer[]) => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
};
const seq = (...c: Buffer[]) => tlv(0x30, ...c);
const set = (...c: Buffer[]) => tlv(0x31, ...c);

function oid(dotted: string): Buffer {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a! * 40 + b!];
  for (const n of rest) {
    const chunk: number[] = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

function time(d: Date): Buffer {
  // UTCTime up to 2049, GeneralizedTime from 2050 (RFC 5280 4.1.2.5).
  const iso = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  return d.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(iso.slice(2), 'ascii')) : tlv(0x18, Buffer.from(iso, 'ascii'));
}

/** The bytes of a DER SubjectPublicKeyInfo's subjectPublicKey BIT STRING, without its unused-bits byte. */
function subjectPublicKeyBits(spki: Buffer): Buffer {
  const header = (at: number): { body: number; end: number } => {
    const first = spki[at + 1]!;
    if (first < 0x80) return { body: at + 2, end: at + 2 + first };
    const n = first & 0x7f;
    let len = 0;
    for (let i = 0; i < n; i += 1) len = len * 256 + spki[at + 2 + i]!;
    return { body: at + 2 + n, end: at + 2 + n + len };
  };
  const outer = header(0);
  const algorithm = header(outer.body);
  const bits = header(algorithm.end);
  return spki.subarray(bits.body + 1, bits.end);
}

const name = (cn: string) => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))));
const SHA256_RSA = seq(oid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00]));

/** The key types `generate-keys` makes. */
export const KEY_TYPES = ['rsa', 'ec-p256', 'ec-p384', 'ec-p521', 'ml-kem-512', 'ml-kem-768', 'ml-kem-1024'] as const;
export type KeyType = (typeof KEY_TYPES)[number];
const EC: Record<string, { curve: string; hash: string; sigOid: string }> = {
  'ec-p256': { curve: 'prime256v1', hash: 'sha256', sigOid: '1.2.840.10045.4.3.2' },
  'ec-p384': { curve: 'secp384r1', hash: 'sha384', sigOid: '1.2.840.10045.4.3.3' },
  'ec-p521': { curve: 'secp521r1', hash: 'sha512', sigOid: '1.2.840.10045.4.3.4' },
};

export interface KeyPairOptions {
  /** The certificate's subject (and issuer) common name. */
  commonName: string;
  /** How long the certificate is valid for, in days. Default 1095 (three years). */
  days?: number;
  /** The RSA modulus length. Default 3072. */
  bits?: number;
  /**
   * The key type. Default `rsa`. `ec-*` keys decrypt by ECDH-ES (iya-sts refuses them in SP metadata
   * until rcbj/iya-sts#2710). An ML-KEM key cannot sign, so its certificate is signed by a throwaway RSA
   * key that is discarded (issuer `<commonName> issuer`); an identity provider pins the certificate
   * itself, as it does a self-signed one. An ML-KEM key pair is no TLS client identity.
   */
  type?: KeyType;
}

export interface KeyPair {
  /** The private key, PKCS#8 PEM. */
  privateKeyPem: string;
  /** The self-signed certificate, PEM. */
  certificatePem: string;
  certificate: X509Certificate;
}

/**
 * A new key (RSA by default; EC or ML-KEM by `type`) and a certificate for it, with the key usages token
 * encryption (and, for RSA and EC, TLS client authentication) need.
 */
export function createSelfSignedKeyPair(options: KeyPairOptions): KeyPair {
  return selfSignedKeyPair(options, randomBytes);
}

/**
 * A certificate serial number from 16 random bytes: a positive DER INTEGER of exactly 16 octets.
 * The top bit of the first octet is cleared, so the INTEGER is positive (RFC 5280 4.1.2.2), and the
 * next bit is set, so the first octet is never zero. A leading zero octet followed by one whose top
 * bit is clear is not minimal, which DER forbids (X.690 8.3.2): OpenSSL refuses such a certificate
 * ("illegal padding"), and clearing only the top bit produced one about one time in 256.
 * @internal
 */
export function certificateSerial(random: Buffer): Buffer {
  const serial = Buffer.from(random.subarray(0, 16));
  serial[0] = (serial[0]! & 0x7f) | 0x40;
  return serial;
}

/** createSelfSignedKeyPair, with its source of random bytes passed in so a test can choose them. @internal */
export function selfSignedKeyPair(options: KeyPairOptions, random: (size: number) => Buffer): KeyPair {
  const days = options.days ?? 1095;
  const type = options.type ?? 'rsa';
  if (!KEY_TYPES.includes(type)) throw new Error(`the key type must be one of ${KEY_TYPES.join(', ')}`);
  const ec = EC[type];
  const kem = type.startsWith('ml-kem-');
  const { privateKey, publicKey } = ec
    ? generateKeyPairSync('ec', { namedCurve: ec.curve })
    : kem ? generateKeyPairSync(type as 'ml-kem-768')
      : generateKeyPairSync('rsa', { modulusLength: options.bits ?? 3072 });
  // Who signs the certificate: the key itself, or, for ML-KEM, a throwaway RSA key.
  const issuerKey = kem ? generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey : privateKey;
  const issuerName = kem ? `${options.commonName} issuer` : options.commonName;
  const sigAlg = ec ? seq(oid(ec.sigOid)) : SHA256_RSA;
  // keyUsage: RSA digitalSignature + keyEncipherment; EC digitalSignature + keyAgreement; ML-KEM keyEncipherment.
  const usage = ec ? Buffer.from([0x03, 0x88]) : kem ? Buffer.from([0x05, 0x20]) : Buffer.from([0x05, 0xa0]);
  const serial = certificateSerial(random(16));
  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(notBefore.getTime() + days * 86_400_000);
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  // The key identifier (RFC 5280 4.2.1.2, method 1): SHA-1 of the subjectPublicKey BIT STRING's bytes,
  // the last element of the SubjectPublicKeyInfo. A truststore holding two certificates with the same
  // name tells them apart by it: without it, a self-signed certificate is matched to an anchor by name
  // alone, and two of them called CN=localhost:3000 shadow each other (rcbj/iya-sts#1242).
  const keyId = createHash('sha1').update(subjectPublicKeyBits(spki)).digest();
  const extensions = tlv(0xa3, seq(
    // subjectKeyIdentifier, and authorityKeyIdentifier naming the same key when it issued itself.
    seq(oid('2.5.29.14'), tlv(0x04, tlv(0x04, keyId))),
    ...(kem ? [] : [seq(oid('2.5.29.35'), tlv(0x04, seq(tlv(0x80, keyId))))]),
    // basicConstraints, critical: not a CA.
    seq(oid('2.5.29.19'), tlv(0x01, Buffer.from([0xff])), tlv(0x04, seq())),
    // keyUsage, critical.
    seq(oid('2.5.29.15'), tlv(0x01, Buffer.from([0xff])), tlv(0x04, tlv(0x03, usage))),
  ));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([0x02]))),
    tlv(0x02, serial),
    sigAlg,
    name(issuerName),
    seq(time(notBefore), time(notAfter)),
    name(options.commonName),
    spki,
    extensions,
  );
  const signature = sign(ec ? ec.hash : 'sha256', tbs, issuerKey);
  const der = seq(tbs, sigAlg, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const certificatePem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END CERTIFICATE-----\n`;
  const certificate = new X509Certificate(certificatePem);
  return { privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, certificatePem, certificate };
}
