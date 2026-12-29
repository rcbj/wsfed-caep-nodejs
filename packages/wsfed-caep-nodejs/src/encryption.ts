// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Decrypting an <saml:EncryptedAssertion>, <saml:EncryptedID>, <saml:EncryptedAttribute> or a bare
// <xenc:EncryptedData> (XML Encryption 1.1). The content key reaches this relying party one of three ways,
// by its key's type:
//
//   RSA (2048 bits or more)   RSA-OAEP key transport: xmlenc#rsa-oaep-mgf1p, or xmlenc11#rsa-oaep with any
//                             of SHA-1/256/384/512 as digest and as MGF1 hash, the two chosen separately.
//   EC P-256, P-384, P-521    xmlenc11#ECDH-ES key agreement, xmlenc11#ConcatKDF (SHA-256/384/512), the
//                             derived key unwrapping the content key with xmlenc#kw-aes128/192/256.
//   ML-KEM-512, -768, -1024   the 2026/08 xmldsig-more#ml-kem-* URIs: ML-KEM decapsulation, then HKDF
//                             (hmac-sha256/384/512) whose output is the content key itself.
//
// The content is AES-GCM (128/192/256). AES-CBC is unauthenticated, so it is refused unless the relying
// party opts in (`allowCbc`); then its padding is read as XML Encryption defines it (only the last octet,
// the pad length, is fixed). RSA PKCS#1 v1.5 key transport is refused always.
//
// This file is the POLICY, above both providers: which methods are accepted, which key type each needs,
// where the content key is looked for, the ciphertext's shape, and the one error. The algorithm table
// (src/crypto/algorithms.ts) then names who decrypts: xml-encryption (`standard`) when both the key
// transport and the content cipher are standard rows (RSA-OAEP with a SHA-1, SHA-256 or SHA-512 digest;
// AES-128/256-GCM), and this library's own code (src/crypto/iya/xmlenc.ts) otherwise: ECDH-ES, ML-KEM, an
// OAEP SHA-384 digest, AES-192, and AES-CBC (xml-encryption decrypts CBC only with its insecure-algorithm
// check turned off, which would admit RSA PKCS#1 v1.5 too). A child with the local name of an XML
// Encryption element but another namespace is refused, on both routes. xml-encryption is not pluggable and decrypts key and content
// in one call, so the dispatch is here, on the EncryptedKey's and the EncryptedData's method URIs.
//
// Every failure, whatever its cause, is one error with one message (DECRYPTION_FAILED), so that nothing
// about the key, the padding or the tag reaches whoever sent the ciphertext. The reason is the error's
// `cause`, for the relying party's own log.

import type { KeyObject } from 'node:crypto';
import type { Provider } from './crypto/algorithms.ts';
import { routeOf, xmlProvider } from './crypto/route.ts';
import { WsFedError } from './errors.ts';
import { NS, attr, child, descendants, elementChildren, is, text } from './xml.ts';

/** The one message every decryption failure carries. */
export const DECRYPTION_FAILED = 'the encrypted XML could not be decrypted';

const GCM: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2009/xmlenc11#aes128-gcm': { name: 'aes-128-gcm', keyLength: 16 },
  'http://www.w3.org/2009/xmlenc11#aes192-gcm': { name: 'aes-192-gcm', keyLength: 24 },
  'http://www.w3.org/2009/xmlenc11#aes256-gcm': { name: 'aes-256-gcm', keyLength: 32 },
};
const CBC: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2001/04/xmlenc#aes128-cbc': { name: 'aes-128-cbc', keyLength: 16 },
  'http://www.w3.org/2001/04/xmlenc#aes192-cbc': { name: 'aes-192-cbc', keyLength: 24 },
  'http://www.w3.org/2001/04/xmlenc#aes256-cbc': { name: 'aes-256-cbc', keyLength: 32 },
};

/** RSA key transport. */
export const RSA_OAEP_MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
export const RSA_OAEP = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
/** EC key agreement. */
export const ECDH_ES = 'http://www.w3.org/2009/xmlenc11#ECDH-ES';
export const CONCAT_KDF = 'http://www.w3.org/2009/xmlenc11#ConcatKDF';
const KEY_WRAP: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2001/04/xmlenc#kw-aes128': { name: 'id-aes128-wrap', keyLength: 16 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes192': { name: 'id-aes192-wrap', keyLength: 24 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes256': { name: 'id-aes256-wrap', keyLength: 32 },
};
/** ML-KEM key encapsulation (draft-eastlake-rfc9231bis-xmlsec-uris), and the HKDF it uses (src/crypto/iya/xmlenc.ts). */
export const ML_KEM: Record<string, string> = {
  'ml-kem-512': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-512',
  'ml-kem-768': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-768',
  'ml-kem-1024': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024',
};
export const HKDF = 'http://www.w3.org/2021/04/xmldsig-more#hkdf';

const DIGESTS: Record<string, string> = {
  'http://www.w3.org/2000/09/xmldsig#sha1': 'sha1',
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};
const MGFS: Record<string, string> = {
  'http://www.w3.org/2009/xmlenc11#mgf1sha1': 'sha1',
  'http://www.w3.org/2009/xmlenc11#mgf1sha256': 'sha256',
  'http://www.w3.org/2009/xmlenc11#mgf1sha384': 'sha384',
  'http://www.w3.org/2009/xmlenc11#mgf1sha512': 'sha512',
};
const NODE_CURVES: Record<string, string> = { 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1' };

/** The content ciphers accepted: AES-GCM always; AES-CBC only with `allowCbc`. */
export function contentCiphers(allowCbc = false): string[] {
  return [...Object.keys(GCM).reverse(), ...(allowCbc ? Object.keys(CBC).reverse() : [])];
}

/** What the metadata advertises for a decryption key of this type: the key transport, agreement or KEM it accepts. */
export function keyMethodsFor(key: KeyObject): string[] {
  const type = key.asymmetricKeyType ?? '';
  if (type === 'rsa') return [RSA_OAEP, RSA_OAEP_MGF1P];
  if (type === 'ec') return [ECDH_ES, ...Object.keys(KEY_WRAP).reverse()];
  if (ML_KEM[type]) return [ML_KEM[type]!];
  return [];
}

/**
 * Checks that `key` is one this library decrypts with: RSA of 2048 bits or more, EC on P-256, P-384 or
 * P-521 (named by the key's OID), or ML-KEM-512/768/1024. Returns a reason when it is not.
 */
export function decryptionKeyProblem(key: KeyObject): string | undefined {
  const type = key.asymmetricKeyType ?? '';
  if (type === 'rsa') {
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    return bits >= 2048 ? undefined : `the RSA key is ${bits} bits; at least 2048 are required`;
  }
  if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve ?? '';
    return Object.values(NODE_CURVES).includes(curve) ? undefined : `the EC key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`;
  }
  if (ML_KEM[type]) return undefined;
  return `the key is ${type || 'of an unknown type'}; an RSA, EC (P-256, P-384, P-521) or ML-KEM key is required`;
}

export interface DecryptOptions {
  /** Accept AES-CBC content (unauthenticated). Default false. */
  allowCbc?: boolean;
}

class Refusal extends Error {}
function refuse(reason: string): never {
  throw new Refusal(reason);
}

function b64(el: Element | undefined): Buffer {
  return Buffer.from(text(el).replace(/\s+/g, ''), 'base64');
}

/** The children XML Encryption defines for each element this library reads, by local name, with their namespace. */
const KNOWN_CHILDREN: Record<string, Record<string, string>> = {
  EncryptedData: { EncryptionMethod: NS.xenc, KeyInfo: NS.ds, CipherData: NS.xenc, EncryptionProperties: NS.xenc },
  EncryptedKey: { EncryptionMethod: NS.xenc, KeyInfo: NS.ds, CipherData: NS.xenc, ReferenceList: NS.xenc, CarriedKeyName: NS.xenc },
  EncryptionMethod: { DigestMethod: NS.ds, MGF: NS.xenc11, OAEPparams: NS.xenc, KeySize: NS.xenc, KeyDerivationMethod: NS.xenc11 },
  CipherData: { CipherValue: NS.xenc, CipherReference: NS.xenc },
};

/**
 * Refuses a child that has the local name of an element XML Encryption defines here but another
 * namespace: a reader that matched by local name alone would take it for the real one.
 */
function refuseLookalikes(el: Element | undefined): void {
  if (!el) return;
  const known = KNOWN_CHILDREN[el.localName];
  if (!known) return;
  for (const c of elementChildren(el)) {
    const ns = known[c.localName];
    if (ns !== undefined && c.namespaceURI !== ns) refuse(`<${el.localName}> holds a ${c.localName} in the namespace ${c.namespaceURI ?? '(none)'}`);
  }
}

/** {@link refuseLookalikes} on an EncryptedData or EncryptedKey, its EncryptionMethod and its CipherData. */
function refuseLookalikesIn(el: Element): void {
  refuseLookalikes(el);
  refuseLookalikes(child(el, NS.xenc, 'EncryptionMethod'));
  refuseLookalikes(child(el, NS.xenc, 'CipherData'));
}

/**
 * The table's row for one EncryptedKey's key management, after checking that the method is one this
 * library accepts and that it fits the key's type. RSA-OAEP rows are the URI and the OAEP digest.
 */
function keyRow(encryptedKey: Element, key: KeyObject): string {
  refuseLookalikesIn(encryptedKey);
  const type = key.asymmetricKeyType ?? '';
  const method = child(encryptedKey, NS.xenc, 'EncryptionMethod');
  const alg = method ? attr(method, 'Algorithm') ?? '' : '';
  if (alg === RSA_OAEP_MGF1P || alg === RSA_OAEP) {
    if (type !== 'rsa') refuse(`${alg} needs an RSA key`);
    const digestMethod = child(method!, NS.ds, 'DigestMethod');
    const digestAlg = digestMethod ? attr(digestMethod, 'Algorithm') : undefined;
    const digest = digestAlg ? DIGESTS[digestAlg] ?? refuse(`the OAEP digest ${digestAlg} is not supported`) : 'sha1';
    const mgfEl = child(method!, NS.xenc11, 'MGF');
    if (mgfEl && alg === RSA_OAEP_MGF1P) refuse(`${alg} fixes MGF1 to SHA-1 and takes no MGF element`);
    const mgfAlg = mgfEl ? attr(mgfEl, 'Algorithm') : undefined;
    if (mgfAlg && !MGFS[mgfAlg]) refuse(`the OAEP mask generation function ${mgfAlg} is not supported`);
    return `${alg} ${digest}`;
  }
  if (KEY_WRAP[alg]) {
    if (type !== 'ec') refuse('ECDH-ES needs an EC key');
    return ECDH_ES;
  }
  if (Object.values(ML_KEM).includes(alg)) {
    if (ML_KEM[type] !== alg) refuse(`${alg} needs that ML-KEM key`);
    return alg;
  }
  return refuse(`the content key is transported with ${alg || '(none)'}, which is not accepted`);
}

/** The decrypted XML and which provider decrypted it (src/crypto/algorithms.ts). */
export interface Decrypted {
  plaintext: string;
  provider: Provider;
}

/**
 * {@link decryptElement}, and which provider decrypted. Any failure is a `decryption` WsFedError with the
 * message {@link DECRYPTION_FAILED}; its cause says why.
 */
export function decryptElementWithProvider(encrypted: Element, key: KeyObject, options: DecryptOptions = {}): Decrypted {
  try {
    const allowCbc = !!options.allowCbc;
    const data = is(encrypted, NS.xenc, 'EncryptedData') ? encrypted : child(encrypted, NS.xenc, 'EncryptedData');
    if (!data) refuse(`<${encrypted.localName}> has no EncryptedData`);
    refuseLookalikesIn(data);
    const method = child(data, NS.xenc, 'EncryptionMethod');
    const uri = method ? attr(method, 'Algorithm') ?? '' : '';
    const gcm = GCM[uri];
    const cbc = CBC[uri];
    if (cbc && !allowCbc) refuse(`the content is encrypted with ${uri}, and AES-CBC is accepted only with allowCbc`);
    if (!gcm && !cbc) refuse(`the content is encrypted with ${uri || '(none)'}, which is not supported`);
    const cipherData = child(data, NS.xenc, 'CipherData');
    const bytes = b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined);
    if (gcm && bytes.length < 12 + 16) refuse('the ciphertext is too short');
    if (cbc && (bytes.length < 32 || bytes.length % 16)) refuse('the ciphertext is not a whole number of blocks');
    const contentProvider = routeOf('xmlenc-content', uri);
    // The content key is looked for inside the EncryptedData's KeyInfo and, as many identity providers
    // place it, beside the EncryptedData; the first EncryptedKey that opens with this key is used.
    const reasons: string[] = [];
    for (const encryptedKey of descendants(encrypted, NS.xenc, 'EncryptedKey')) {
      try {
        const keyProvider = routeOf('xmlenc-key', keyRow(encryptedKey, key));
        const provider: Provider = keyProvider === 'standard' && contentProvider === 'standard' ? 'standard' : 'iya';
        return { plaintext: xmlProvider(provider).decrypt(data, encryptedKey, key, { allowCbc }), provider };
      } catch (err) {
        reasons.push(err instanceof Error ? err.message : String(err));
      }
    }
    return refuse(reasons.length ? reasons.join('; ') : 'there is no EncryptedKey');
  } catch (err) {
    throw new WsFedError('decryption', DECRYPTION_FAILED, { cause: err });
  }
}

/**
 * Decrypts `encrypted` (an `<xenc:EncryptedData>` itself, or an element holding one: EncryptedAssertion,
 * EncryptedID, EncryptedAttribute) and returns the plaintext XML. The content key is looked for inside
 * the EncryptedData's KeyInfo and, as many identity providers place it, beside the EncryptedData. Any
 * failure is a `decryption` WsFedError with the message {@link DECRYPTION_FAILED}; its cause says why.
 */
export function decryptElement(encrypted: Element, key: KeyObject, options: DecryptOptions = {}): string {
  return decryptElementWithProvider(encrypted, key, options).plaintext;
}
