// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The `iya` XML Signature methods and digest: this library's own node:crypto code for what xml-crypto
// 6.4.0 does not ship (src/crypto/algorithms.ts):
//
// - rsa-sha384 (RFC 9231): RSASSA-PKCS1-v1_5 with SHA-384.
// - ecdsa-sha256/384 (RFC 9231, XML Signature 1.1 section 6.4.3): SignatureValue is the raw r || s, each
//   half the field width; a DER Ecdsa-Sig-Value is read too.
// - ml-dsa-44/65/87 and slh-dsa-sha2-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft
//   whose URIs may still change): pure ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) with an empty context over
//   the canonical SignedInfo.
// - the SHA-384 Reference digest (xmldsig-more#sha384).
//
// This is the code src/xml-algorithms.ts held, moved and trimmed to those rows. The key-type and key-size
// checks are made by src/xml-algorithms.ts before a method here is run.

import { createHash, verify, type KeyObject } from 'node:crypto';
import type { XmlDigestMethod, XmlSignatureMethod } from '../providers.ts';

type Kind =
  | { kind: 'rsa'; hash: string }
  | { kind: 'ecdsa'; hash: string }
  | { kind: 'pq'; size: number };

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';

const METHODS: Record<string, Kind> = {
  [`${MORE}rsa-sha384`]: { kind: 'rsa', hash: 'sha384' },
  [`${MORE}ecdsa-sha256`]: { kind: 'ecdsa', hash: 'sha256' },
  [`${MORE}ecdsa-sha384`]: { kind: 'ecdsa', hash: 'sha384' },
  [`${PQ}ml-dsa-44`]: { kind: 'pq', size: 2420 },
  [`${PQ}ml-dsa-65`]: { kind: 'pq', size: 3309 },
  [`${PQ}ml-dsa-87`]: { kind: 'pq', size: 4627 },
  [`${PQ}slh-dsa-sha2-128s`]: { kind: 'pq', size: 7856 },
};

const DIGESTS: Record<string, string> = {
  [`${MORE}sha384`]: 'sha384',
};

const EC_FIELD: Record<string, number> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };

class Method implements XmlSignatureMethod {
  readonly #method: Kind;
  constructor(method: Kind) { this.#method = method; }
  verifySignature(material: string | Buffer, key: string | Buffer | KeyObject, signatureValue: string): boolean {
    const keyObject = key as KeyObject;
    const data = Buffer.isBuffer(material) ? material : Buffer.from(material, 'utf8');
    const signature = Buffer.from(signatureValue.replace(/\s+/g, ''), 'base64');
    const method = this.#method;
    switch (method.kind) {
      case 'rsa': return verify(method.hash, data, keyObject, signature);
      case 'ecdsa': {
        const field = EC_FIELD[keyObject.asymmetricKeyDetails?.namedCurve ?? ''] ?? 0;
        // Raw r || s is what XML Signature 1.1 specifies; a DER value is read as well.
        if (signature.length === 2 * field) return verify(method.hash, data, { key: keyObject, dsaEncoding: 'ieee-p1363' }, signature);
        if (signature[0] !== 0x30) return false;
        try {
          return verify(method.hash, data, { key: keyObject, dsaEncoding: 'der' }, signature);
        } catch {
          return false;
        }
      }
      case 'pq': {
        if (signature.length !== method.size) return false;
        // Pure ML-DSA / SLH-DSA, empty context: no SignatureContext element is read.
        return verify(null, data, keyObject, signature);
      }
    }
  }
}

class Digest implements XmlDigestMethod {
  readonly #hash: string;
  constructor(hash: string) { this.#hash = hash; }
  getHash(xml: string): string {
    return createHash(this.#hash).update(xml, 'utf8').digest('base64');
  }
}

/** The SignatureMethod URIs and digest URIs this provider runs. */
export const IYA_XMLDSIG_METHODS: readonly string[] = Object.freeze(Object.keys(METHODS));
export const IYA_XMLDSIG_DIGESTS: readonly string[] = Object.freeze(Object.keys(DIGESTS));

export function iyaSignatureMethod(uri: string): XmlSignatureMethod {
  const method = METHODS[uri];
  if (!method) throw new Error(`${uri} is not an iya signature method`);
  return new Method(method);
}

export function iyaDigestMethod(uri: string): XmlDigestMethod {
  const hash = DIGESTS[uri];
  if (!hash) throw new Error(`${uri} is not an iya digest method`);
  return new Digest(hash);
}
