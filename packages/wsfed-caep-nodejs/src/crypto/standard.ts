// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The `standard` providers: the rows src/crypto/algorithms.ts marks `standard`, on maintained libraries.
//
//   JWS             jose (compactVerify, importJWK). jose has no extension point for an algorithm, so
//                   src/ssf/jws.ts dispatches on the protected header's `alg` before asking.
//   XML Signature   xml-crypto's own RsaSha256 and RsaSha512 methods and Sha256 and Sha512 digests: the
//                   classes xml-crypto registers by default, taken once from a SignedXml at load.
//   XML Encryption  xml-encryption's decrypt(), on an EncryptedData rebuilt from the validated elements,
//                   holding the one EncryptedKey being tried in its KeyInfo (the content key may arrive
//                   beside the EncryptedData, or as one of several; src/encryption.ts finds the
//                   candidates and hands them over one at a time).
//
// Nothing here is mutated after load, so concurrent requests share it safely.

import { createRequire } from 'node:module';
import type { KeyObject } from 'node:crypto';
import { compactVerify, errors, importJWK, type JWK } from 'jose';
import { SignedXml } from 'xml-crypto';
import { NS, attr, child, parseXml, text } from '../xml.ts';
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

/** The one element `parent` has with this namespace and local name, or a refusal. */
function one(parent: Element, ns: string, local: string): Element {
  const found = child(parent, ns, local);
  if (!found) throw new Error(`<${parent.localName}> has no ${local}`);
  return found;
}

/**
 * The EncryptedData and EncryptedKey given to xml-encryption, REBUILT from the validated elements only:
 * xml-encryption finds a child by its local name alone and takes the first, so the received elements are
 * never handed over. What is copied is the content cipher's Algorithm and CipherValue, and the key
 * transport's Algorithm, its ds:DigestMethod, xenc11:MGF and xenc:OAEPparams, and its CipherValue, each
 * read here by namespace and local name (src/encryption.ts has already checked them).
 */
function rebuild(encryptedData: Element, encryptedKey: Element): Document {
  const doc = parseXml(`<xenc:EncryptedData xmlns:xenc="${NS.xenc}" xmlns:ds="${NS.ds}" xmlns:xenc11="${NS.xenc11}"/>`, 'the encrypted data');
  const root = doc.documentElement;
  const element = (ns: string, qname: string, algorithm?: string, value?: string): Element => {
    const el = doc.createElementNS(ns, qname);
    if (algorithm !== undefined) el.setAttribute('Algorithm', algorithm);
    if (value !== undefined) el.appendChild(doc.createTextNode(value));
    return el;
  };
  const cipherData = (from: Element): Element => {
    const cd = element(NS.xenc, 'xenc:CipherData');
    cd.appendChild(element(NS.xenc, 'xenc:CipherValue', undefined, text(one(one(from, NS.xenc, 'CipherData'), NS.xenc, 'CipherValue'))));
    return cd;
  };
  root.appendChild(element(NS.xenc, 'xenc:EncryptionMethod', attr(one(encryptedData, NS.xenc, 'EncryptionMethod'), 'Algorithm') ?? ''));
  const keyInfo = root.appendChild(element(NS.ds, 'ds:KeyInfo'));
  const ek = keyInfo.appendChild(element(NS.xenc, 'xenc:EncryptedKey'));
  const received = one(encryptedKey, NS.xenc, 'EncryptionMethod');
  const method = ek.appendChild(element(NS.xenc, 'xenc:EncryptionMethod', attr(received, 'Algorithm') ?? ''));
  const digest = child(received, NS.ds, 'DigestMethod');
  if (digest) method.appendChild(element(NS.ds, 'ds:DigestMethod', attr(digest, 'Algorithm') ?? ''));
  const mgf = child(received, NS.xenc11, 'MGF');
  if (mgf) method.appendChild(element(NS.xenc11, 'xenc11:MGF', attr(mgf, 'Algorithm') ?? ''));
  const params = child(received, NS.xenc, 'OAEPparams');
  if (params) method.appendChild(element(NS.xenc, 'xenc:OAEPparams', undefined, text(params)));
  ek.appendChild(cipherData(encryptedKey));
  root.appendChild(cipherData(encryptedData));
  return doc;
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
  decrypt(encryptedData: Element, encryptedKey: Element, key: KeyObject, _options: { allowCbc: boolean }): string {
    const doc = rebuild(encryptedData, encryptedKey);
    let outcome: { err: Error | null; result?: string } | undefined;
    xmlenc.decrypt(doc, {
      key: pemOf(key),
      // Always on: xml-encryption's insecure list (RSA PKCS#1 v1.5, 3DES, AES-CBC) is never decrypted
      // here. The table routes AES-CBC to the iya provider, and src/encryption.ts refuses the rest.
      disallowDecryptionWithInsecureAlgorithm: true,
      warnInsecureAlgorithm: false,
    }, (err, result) => { outcome = { err, result }; });
    // xml-encryption 6 answers synchronously; anything else is a change this code must be told about.
    if (!outcome) throw new Error('xml-encryption did not answer synchronously');
    if (outcome.err) throw outcome.err;
    if (typeof outcome.result !== 'string') throw new Error('xml-encryption returned no plaintext');
    return outcome.result;
  },
};
