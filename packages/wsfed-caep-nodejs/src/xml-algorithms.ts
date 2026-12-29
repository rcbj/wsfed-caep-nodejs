// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The XML Signature methods this library verifies, registered on each xml-crypto SignedXml in place of
// xml-crypto's own defaults (so SHA-1 and HMAC are never there). This file is the POLICY, the same for
// both providers: every method checks that the configured certificate's key is of its kind before any
// cryptography, so an RSA method is never run with an EC key and the other way round.
//
// - rsa-sha256/384/512 (RFC 9231): RSASSA-PKCS1-v1_5, an RSA key of 2048 bits or more.
// - ecdsa-sha256/384 (RFC 9231, XML Signature 1.1 section 6.4.3): P-256, P-384 or P-521; nothing weaker.
// - ml-dsa-44/65/87 and slh-dsa-sha2-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11): the key from an
//   X.509 certificate whose subjectPublicKeyInfo is the signing key (RFC 9881, RFC 9909).
//
// Then the algorithm table (src/crypto/algorithms.ts) names who runs the method: xml-crypto's own
// RsaSha256 and RsaSha512 and its Sha256 and Sha512 digests (`standard`), and this library's code
// (src/crypto/iya/xmldsig.ts) for rsa-sha384, ECDSA, ML-DSA, SLH-DSA and the SHA-384 digest (`iya`),
// registered through xml-crypto's SignatureAlgorithms and HashAlgorithms, its extension point.
//
// The registry is built once, at load, and frozen: every SignedXml gets the same object and nothing
// changes it per call, so concurrent verifications share it safely.

import { createPublicKey, KeyObject, X509Certificate, type KeyLike } from 'node:crypto';
import { routeOf, xmlProvider } from './crypto/route.ts';

type Kind =
  | { kind: 'rsa' }
  | { kind: 'ecdsa' }
  | { kind: 'pq'; type: string };

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';

const METHODS: Record<string, Kind> = {
  [`${MORE}rsa-sha256`]: { kind: 'rsa' },
  [`${MORE}rsa-sha384`]: { kind: 'rsa' },
  [`${MORE}rsa-sha512`]: { kind: 'rsa' },
  [`${MORE}ecdsa-sha256`]: { kind: 'ecdsa' },
  [`${MORE}ecdsa-sha384`]: { kind: 'ecdsa' },
  [`${PQ}ml-dsa-44`]: { kind: 'pq', type: 'ml-dsa-44' },
  [`${PQ}ml-dsa-65`]: { kind: 'pq', type: 'ml-dsa-65' },
  [`${PQ}ml-dsa-87`]: { kind: 'pq', type: 'ml-dsa-87' },
  [`${PQ}slh-dsa-sha2-128s`]: { kind: 'pq', type: 'slh-dsa-sha2-128s' },
};

/** The digest methods accepted for a Reference. SHA-1 is not among them. */
export const DIGEST_METHODS: Record<string, string> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};

const EC_CURVES = new Set(['prime256v1', 'secp384r1', 'secp521r1']);

/** The SignatureMethod URIs this library verifies. */
export const SIGNATURE_METHODS: readonly string[] = Object.freeze(Object.keys(METHODS));

/** The key xml-crypto hands over: the configured certificate's PEM, or a key. */
function publicKeyOf(key: KeyLike): KeyObject {
  if (key instanceof KeyObject) return key.type === 'public' ? key : createPublicKey(key);
  const text = typeof key === 'string' ? key : Buffer.isBuffer(key) ? key.toString('latin1') : '';
  if (text.includes('-----BEGIN CERTIFICATE-----')) return new X509Certificate(text).publicKey;
  return createPublicKey(key as never);
}

/** Verifies one SignatureValue (base64) over the canonical SignedInfo with the method's rules. */
export function verifySignatureValue(uri: string, material: string | Buffer, key: KeyLike, signatureValue: string): boolean {
  const method = Object.hasOwn(METHODS, uri) ? METHODS[uri] : undefined;
  if (!method) throw new Error(`the signature method ${uri} is not supported`);
  const keyObject = publicKeyOf(key);
  const type = keyObject.asymmetricKeyType;
  switch (method.kind) {
    case 'rsa': {
      if (type !== 'rsa') throw new Error(`the certificate's key is ${type}, and the signature method is RSA`);
      const bits = keyObject.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw new Error(`the certificate's RSA key is ${bits} bits; at least 2048 are required`);
      break;
    }
    case 'ecdsa': {
      if (type !== 'ec') throw new Error(`the certificate's key is ${type}, and the signature method is ECDSA`);
      const curve = keyObject.asymmetricKeyDetails?.namedCurve ?? '';
      if (!EC_CURVES.has(curve)) throw new Error(`the certificate's key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`);
      break;
    }
    case 'pq': {
      if (type !== method.type) throw new Error(`the certificate's key is ${type}, and the signature method is ${method.type}`);
      break;
    }
  }
  return xmlProvider(routeOf('xmldsig-method', uri)).signatureMethod(uri).verifySignature(material, keyObject, signatureValue);
}

/** A verify-only xml-crypto signature algorithm for one method URI. */
class VerifyOnly {
  readonly #uri: string;
  constructor(uri: string) { this.#uri = uri; }
  getAlgorithmName = (): string => this.#uri;
  getSignature = (): never => { throw new Error(`${this.#uri} is for verification only`); };
  verifySignature = (material: string | Buffer, key: KeyLike, signatureValue: string): boolean => verifySignatureValue(this.#uri, material, key, signatureValue);
}

class Digest {
  readonly #uri: string;
  constructor(uri: string) { this.#uri = uri; }
  getAlgorithmName = (): string => this.#uri;
  getHash = (xml: string): string => xmlProvider(routeOf('xmldsig-digest', this.#uri)).digestMethod(this.#uri).getHash(xml);
}

interface Registry {
  SignatureAlgorithms: Record<string, unknown>;
  HashAlgorithms: Record<string, unknown>;
}

const SIGNATURE_REGISTRY = Object.freeze(Object.fromEntries(SIGNATURE_METHODS.map((uri) => [uri, class { constructor() { return new VerifyOnly(uri); } }])));
const HASH_REGISTRY = Object.freeze(Object.fromEntries(Object.keys(DIGEST_METHODS).map((uri) => [uri, class { constructor() { return new Digest(uri); } }])));

/**
 * Replaces an xml-crypto SignedXml's verification methods with exactly this module's: no SHA-1, no
 * HMAC, and every method checking the key's kind. Used on a SignedXml that verifies, never one that signs.
 */
export function useVerificationAlgorithms(sig: object): void {
  const registry = sig as unknown as Registry;
  registry.SignatureAlgorithms = SIGNATURE_REGISTRY;
  registry.HashAlgorithms = HASH_REGISTRY;
}
