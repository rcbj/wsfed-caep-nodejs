// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// THE ALGORITHM TABLE. Every algorithm this library verifies or decrypts is one row here, and the row
// is the only place its provider is chosen:
//
//   standard  a maintained library does the cryptography: jose (JWS), xml-crypto (XML Signature
//             methods and digests), xml-encryption (XML Encryption key transport and content).
//   iya       the library's own node:crypto code (src/crypto/iya/), kept for what no released version of
//             those libraries supports yet: post-quantum, composite, secp256k1, Ed448, the XML Signature
//             methods xml-crypto lacks, and the XML Encryption key managements xml-encryption lacks.
//
// Each `iya` row says which library release is expected to make it `standard` (`until`). Moving a row
// is a one-word change here, once the library's release passes the row's interop vectors
// (test/sig-interop*.test.ts, test/xmlenc.test.ts); test/algorithm-table.test.ts lists every `iya` row
// and fails when one is added or moved without the list being changed with it.
//
// What this table does NOT decide is policy: which algorithms are accepted at all, key sizes, key
// selection, the refusals and the error a caller sees are in the callers (src/ssf/jws.ts,
// src/signature.ts, src/xml-algorithms.ts, src/encryption.ts), above both providers, and the same for
// both. A URI or `alg` that is not a row here is refused there before any provider is asked.

export type Provider = 'standard' | 'iya';

/** What a row is: a JWS `alg`, an XML SignatureMethod, a Reference DigestMethod, an XML Encryption key management or content cipher. */
export type RowKind = 'jws' | 'xmldsig-method' | 'xmldsig-digest' | 'xmlenc-key' | 'xmlenc-content';

export interface AlgorithmRow {
  readonly kind: RowKind;
  /** The JWS `alg` (with the OKP curve for EdDSA: `EdDSA/Ed25519`), or the URI. For RSA-OAEP the URI and digest. */
  readonly id: string;
  readonly provider: Provider;
  /** For an `iya` row: the library and the release expected to add it, and why it is not standard now. */
  readonly until?: string;
}

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

const JOSE_NONE = 'jose: no release planned (jose 6 is Web Cryptography only, which has no';
const JOSE_DRAFT = 'jose: after the draft is an RFC and a jose release ships it (we pin the draft wire format ourselves)';
const JOSE_WEBCRYPTO_MLDSA = 'jose 6.3.1 already verifies it: when Node marks WebCrypto ML-DSA stable';
const XML_CRYPTO = 'xml-crypto: a release after 6.4.0 that ships it (none announced)';
const XML_ENC = 'xml-encryption: a release after 6.0.2 that ships it (none announced)';

const std = (kind: RowKind, id: string): AlgorithmRow => ({ kind, id, provider: 'standard' });
const iya = (kind: RowKind, id: string, until: string): AlgorithmRow => ({ kind, id, provider: 'iya', until });

/** Every row. Frozen at load and never changed afterwards, so concurrent callers all read one table. */
export const ALGORITHM_TABLE: readonly AlgorithmRow[] = Object.freeze([
  // JWS: Security Event Tokens (src/ssf/jws.ts).
  std('jws', 'RS256'), std('jws', 'RS384'), std('jws', 'RS512'),
  std('jws', 'PS256'), std('jws', 'PS384'), std('jws', 'PS512'),
  std('jws', 'ES256'), std('jws', 'ES384'), std('jws', 'ES512'),
  iya('jws', 'ES256K', `${JOSE_NONE} secp256k1)`),
  std('jws', 'EdDSA/Ed25519'),
  iya('jws', 'EdDSA/Ed448', `${JOSE_NONE} Ed448 in Node.js)`),
  std('jws', 'Ed25519'),
  // jose verifies these on Node.js's Web Cryptography ML-DSA, which Node.js still marks experimental
  // (ExperimentalWarning); test/algorithm-table.test.ts checks that jose passes their vectors.
  iya('jws', 'ML-DSA-44', JOSE_WEBCRYPTO_MLDSA),
  iya('jws', 'ML-DSA-65', JOSE_WEBCRYPTO_MLDSA),
  iya('jws', 'ML-DSA-87', JOSE_WEBCRYPTO_MLDSA),
  iya('jws', 'SLH-DSA-SHA2-128s', 'jose: a release with SLH-DSA (needs it in Web Cryptography first; draft JOSE name)'),
  iya('jws', 'SLH-DSA-SHAKE-128s', 'jose: a release with SLH-DSA (needs it in Web Cryptography first; draft JOSE name)'),
  iya('jws', 'ML-DSA-44-ES256', JOSE_DRAFT),
  iya('jws', 'ML-DSA-65-ES256', JOSE_DRAFT),
  iya('jws', 'ML-DSA-65-ES384', JOSE_DRAFT),
  iya('jws', 'ML-DSA-87-ES384', JOSE_DRAFT),
  iya('jws', 'ML-DSA-44-Ed25519', JOSE_DRAFT),
  iya('jws', 'ML-DSA-65-Ed25519', `${JOSE_DRAFT}; a -03 name, dropped from -07`),
  iya('jws', 'ML-DSA-87-Ed448', `${JOSE_DRAFT}; a -03 name, dropped from -07`),

  // XML Signature methods (src/xml-algorithms.ts registers them on xml-crypto).
  std('xmldsig-method', `${MORE}rsa-sha256`),
  iya('xmldsig-method', `${MORE}rsa-sha384`, XML_CRYPTO),
  std('xmldsig-method', `${MORE}rsa-sha512`),
  iya('xmldsig-method', `${MORE}ecdsa-sha256`, XML_CRYPTO),
  iya('xmldsig-method', `${MORE}ecdsa-sha384`, XML_CRYPTO),
  iya('xmldsig-method', `${PQ}ml-dsa-44`, `${XML_CRYPTO}; draft-eastlake-rfc9231bis URI`),
  iya('xmldsig-method', `${PQ}ml-dsa-65`, `${XML_CRYPTO}; draft-eastlake-rfc9231bis URI`),
  iya('xmldsig-method', `${PQ}ml-dsa-87`, `${XML_CRYPTO}; draft-eastlake-rfc9231bis URI`),
  iya('xmldsig-method', `${PQ}slh-dsa-sha2-128s`, `${XML_CRYPTO}; draft-eastlake-rfc9231bis URI`),

  // Reference digests.
  std('xmldsig-digest', 'http://www.w3.org/2001/04/xmlenc#sha256'),
  iya('xmldsig-digest', `${MORE}sha384`, XML_CRYPTO),
  std('xmldsig-digest', 'http://www.w3.org/2001/04/xmlenc#sha512'),

  // XML Encryption key management (src/encryption.ts). RSA-OAEP rows are URI + OAEP digest; the MGF1
  // hash may be any of SHA-1/256/384/512 on either route.
  std('xmlenc-key', `${XENC}rsa-oaep-mgf1p sha1`),
  std('xmlenc-key', `${XENC}rsa-oaep-mgf1p sha256`),
  iya('xmlenc-key', `${XENC}rsa-oaep-mgf1p sha384`, `${XML_ENC} (6.0.2 reads a SHA-384 DigestMethod as SHA-1)`),
  std('xmlenc-key', `${XENC}rsa-oaep-mgf1p sha512`),
  std('xmlenc-key', `${XENC11}rsa-oaep sha1`),
  std('xmlenc-key', `${XENC11}rsa-oaep sha256`),
  iya('xmlenc-key', `${XENC11}rsa-oaep sha384`, `${XML_ENC} (6.0.2 reads a SHA-384 DigestMethod as SHA-1)`),
  std('xmlenc-key', `${XENC11}rsa-oaep sha512`),
  iya('xmlenc-key', `${XENC11}ECDH-ES`, `${XML_ENC}: ECDH-ES with ConcatKDF and AES key wrap`),
  iya('xmlenc-key', `${PQ}ml-kem-512`, `${XML_ENC}: ML-KEM with HKDF (draft-eastlake-rfc9231bis URI)`),
  iya('xmlenc-key', `${PQ}ml-kem-768`, `${XML_ENC}: ML-KEM with HKDF (draft-eastlake-rfc9231bis URI)`),
  iya('xmlenc-key', `${PQ}ml-kem-1024`, `${XML_ENC}: ML-KEM with HKDF (draft-eastlake-rfc9231bis URI)`),

  // XML Encryption content ciphers. xml-encryption decrypts key and content in one call, so a content
  // row is `standard` only under a `standard` key-management row; under an `iya` one, iya decrypts both.
  std('xmlenc-content', `${XENC11}aes128-gcm`),
  iya('xmlenc-content', `${XENC11}aes192-gcm`, `${XML_ENC} (6.0.2 has AES-128-GCM and AES-256-GCM only)`),
  std('xmlenc-content', `${XENC11}aes256-gcm`),
  iya('xmlenc-content', `${XENC}aes128-cbc`, `${XML_ENC} that decrypts AES-CBC with its insecure-algorithm check on (6.0.2 needs it off, which also admits RSA PKCS#1 v1.5)`),
  iya('xmlenc-content', `${XENC}aes192-cbc`, `${XML_ENC} (6.0.2 has AES-128-CBC and AES-256-CBC only)`),
  iya('xmlenc-content', `${XENC}aes256-cbc`, `${XML_ENC} that decrypts AES-CBC with its insecure-algorithm check on (6.0.2 needs it off, which also admits RSA PKCS#1 v1.5)`),
].map((row) => Object.freeze(row)));

const INDEX: ReadonlyMap<string, AlgorithmRow> = new Map(ALGORITHM_TABLE.map((row) => [`${row.kind} ${row.id}`, row]));

/** The provider of one row, or undefined when the table has no such row (the caller refuses it). */
export function providerOf(kind: RowKind, id: string): Provider | undefined {
  return INDEX.get(`${kind} ${id}`)?.provider;
}
