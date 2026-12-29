// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The `standard` providers: the rows src/crypto/algorithms.ts marks `standard`, on maintained libraries.
//
//   JWS             jose (compactVerify, importJWK). jose has no extension point for an algorithm, so
//                   src/ssf/jws.ts dispatches on the protected header's `alg` before asking.
//   XML Signature   xml-crypto's own RsaSha256 and RsaSha512 methods and Sha256 and Sha512 digests: the
//                   classes xml-crypto registers by default, taken once from a SignedXml at load.
//   XML Encryption  xml-encryption's decrypt(), on an EncryptedData that holds the one EncryptedKey being
//                   tried in its KeyInfo (the content key may arrive beside the EncryptedData, or as one
//                   of several; src/encryption.ts finds the candidates and hands them over one at a time).
//
// Nothing here is mutated after load, so concurrent requests share it safely.

import { createRequire } from 'node:module';
import type { KeyObject } from 'node:crypto';
import { compactVerify, errors, importJWK, type JWK } from 'jose';
import { SignedXml } from 'xml-crypto';
import { NS, child, parseXml } from '../xml.ts';
import type { JoseProvider, Jwk, XmlDigestMethod, XmlProvider, XmlSignatureMethod } from './providers.ts';

export const standardJose: JoseProvider = {
  async verify(token: string, alg: string, jwk: Jwk): Promise<Uint8Array | undefined> {
    const key = await importJWK(jwk as JWK, alg);
    try {
      const { payload } = await compactVerify(token, key, { algorithms: [alg] });
      return payload;
    } catch (err) {
      if (err instanceof errors.JWSSignatureVerificationFailed) return undefined;
      throw err;
    }
  },
};

type Constructor<T> = new () => T;
interface Registry {
  SignatureAlgorithms: Record<string, Constructor<XmlSignatureMethod>>;
  HashAlgorithms: Record<string, Constructor<XmlDigestMethod>>;
}

// xml-crypto's own classes, as its SignedXml registers them by default.
const XML_CRYPTO = new SignedXml() as unknown as Registry;
const SIGNATURE_CLASSES: Readonly<Record<string, Constructor<XmlSignatureMethod>>> = Object.freeze({ ...XML_CRYPTO.SignatureAlgorithms });
const DIGEST_CLASSES: Readonly<Record<string, Constructor<XmlDigestMethod>>> = Object.freeze({ ...XML_CRYPTO.HashAlgorithms });

/** xml-encryption 6 is CommonJS with no type declarations: the part of it this module calls. */
interface XmlEncryption {
  decrypt(
    xml: string | Document,
    options: { key: string; disallowDecryptionWithInsecureAlgorithm: boolean; warnInsecureAlgorithm: boolean },
    callback: (err: Error | null, result?: string) => void,
  ): void;
}
const xmlenc = createRequire(import.meta.url)('xml-encryption') as XmlEncryption;

const PEMS = new WeakMap<KeyObject, string>();
function pemOf(key: KeyObject): string {
  let pem = PEMS.get(key);
  if (!pem) {
    pem = key.export({ type: 'pkcs8', format: 'pem' }) as string;
    PEMS.set(key, pem);
  }
  return pem;
}

export const standardXml: XmlProvider = {
  signatureMethod(uri: string): XmlSignatureMethod {
    const Method = SIGNATURE_CLASSES[uri];
    if (!Method) throw new Error(`xml-crypto has no signature method ${uri}`);
    return new Method();
  },
  digestMethod(uri: string): XmlDigestMethod {
    const Digest = DIGEST_CLASSES[uri];
    if (!Digest) throw new Error(`xml-crypto has no digest method ${uri}`);
    return new Digest();
  },
  decrypt(encryptedData: Element, encryptedKey: Element, key: KeyObject, options: { allowCbc: boolean }): string {
    // A document of its own holding exactly what is decrypted: this EncryptedData's method and
    // ciphertext, and this one EncryptedKey in its KeyInfo.
    const doc = parseXml(`<xenc:EncryptedData xmlns:xenc="${NS.xenc}"><ds:KeyInfo xmlns:ds="${NS.ds}"/></xenc:EncryptedData>`, 'the encrypted data');
    const root = doc.documentElement;
    const keyInfo = root.firstChild!;
    const method = child(encryptedData, NS.xenc, 'EncryptionMethod');
    const cipherData = child(encryptedData, NS.xenc, 'CipherData');
    if (!method || !cipherData) throw new Error('the EncryptedData has no EncryptionMethod or CipherData');
    root.insertBefore(doc.importNode(method, true), keyInfo);
    keyInfo.appendChild(doc.importNode(encryptedKey, true));
    root.appendChild(doc.importNode(cipherData, true));
    let outcome: { err: Error | null; result?: string } | undefined;
    xmlenc.decrypt(doc, {
      key: pemOf(key),
      // AES-CBC is on xml-encryption's insecure list; src/encryption.ts has already refused it unless
      // the relying party allowed it. RSA PKCS#1 v1.5 and 3DES never reach here.
      disallowDecryptionWithInsecureAlgorithm: !options.allowCbc,
      warnInsecureAlgorithm: false,
    }, (err, result) => { outcome = { err, result }; });
    // xml-encryption 6 answers synchronously; anything else is a change this code must be told about.
    if (!outcome) throw new Error('xml-encryption did not answer synchronously');
    if (outcome.err) throw outcome.err;
    if (typeof outcome.result !== 'string') throw new Error('xml-encryption returned no plaintext');
    return outcome.result;
  },
};
