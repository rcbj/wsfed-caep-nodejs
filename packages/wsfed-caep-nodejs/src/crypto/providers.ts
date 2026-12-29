// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The two provider interfaces. src/crypto/standard.ts implements them on jose, xml-crypto and
// xml-encryption; src/crypto/iya/ implements them with this library's own node:crypto code, for the
// rows src/crypto/algorithms.ts routes there. A caller asks the table for the provider and then calls
// the interface, never a provider's internals, so moving a row moves nothing else.
//
// Both interfaces are verify and decrypt only: in WS-Federation this library signs nothing (the
// passive requestor profile has no request signature, and metadata is unsigned) and decrypts no JWE
// (a Security Event Token is a compact JWS). Signing a generated certificate is src/x509.ts.

import type { KeyObject } from 'node:crypto';

/** A JSON Web Key as a JWKS publishes it. */
export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

/** JWS verification (RFC 7515 compact serialization). */
export interface JoseProvider {
  /**
   * Verifies `token` with one public key for `alg`. Returns the verified payload's octets, or
   * undefined when the signature does not verify. Throws when the key cannot be used for `alg`.
   */
  verify(token: string, alg: string, jwk: Jwk): Promise<Uint8Array | undefined>;
}

/** An xml-crypto SignatureAlgorithm, verify side. `key` is what xml-crypto hands over: the certificate's PEM. */
export interface XmlSignatureMethod {
  verifySignature(material: string | Buffer, key: string | Buffer | KeyObject, signatureValue: string): boolean;
}

/** An xml-crypto HashAlgorithm. */
export interface XmlDigestMethod {
  getHash(xml: string): string;
}

/** XML Signature verification (the methods xml-crypto runs) and XML Encryption decryption. */
export interface XmlProvider {
  signatureMethod(uri: string): XmlSignatureMethod;
  digestMethod(uri: string): XmlDigestMethod;
  /**
   * Decrypts one `xenc:EncryptedData` with the content key in one `xenc:EncryptedKey` and returns the
   * plaintext. Throws on any failure; the caller turns every failure into its one error.
   */
  decrypt(encryptedData: Element, encryptedKey: Element, key: KeyObject, options: { allowCbc: boolean }): string;
}
