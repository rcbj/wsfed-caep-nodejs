// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Verifying a Security Event Token (RFC 8417, a JWT) against the transmitter's published keys. This file
// is the POLICY, the same whichever provider verifies: the key is chosen by `kid` from the JWKS, never
// from the token, and the key's type must fit the algorithm (an EC key on another curve, an OKP key whose
// crv the algorithm does not use, or an AKP key bound to another algorithm is not a candidate); RSA keys
// under 2048 bits are refused; `none`, the HMAC algorithms and a header with `crit` are refused; base64url
// is decoded strictly, in every segment and in every key member (n, e, x, y, pub), for both providers.
// Then the algorithm table (src/crypto/algorithms.ts) names the provider of the row:
// jose for RS/PS/ES256-512, EdDSA on Ed25519 and Ed25519; this library's own code
// (src/crypto/iya/jws.ts) for ES256K, EdDSA on Ed448, ML-DSA, SLH-DSA and the composites. jose has no extension
// point for an algorithm, so the dispatch is here, on the protected header's `alg`, before jose is asked.

import { WsFedError } from '../errors.ts';
import { compositeMessage as iyaCompositeMessage } from '../crypto/iya/jws.ts';
import type { Jwk } from '../crypto/providers.ts';
import { joseProvider, routeOf } from '../crypto/route.ts';
import type { Provider } from '../crypto/algorithms.ts';

export type { Jwk } from '../crypto/providers.ts';

const fail = (message: string, cause?: unknown): WsFedError => new WsFedError('signature', message, cause === undefined ? undefined : { cause });

/** What key an algorithm takes. */
type Rule =
  | { kty: 'RSA' }
  | { kty: 'EC'; crv: string }
  | { kty: 'OKP'; curves: readonly string[] }
  | { kty: 'AKP' };

const RSA: Rule = { kty: 'RSA' };
const AKP: Rule = { kty: 'AKP' };

const ALGS: Record<string, Rule> = {
  RS256: RSA, RS384: RSA, RS512: RSA,
  PS256: RSA, PS384: RSA, PS512: RSA,
  ES256: { kty: 'EC', crv: 'P-256' },
  ES384: { kty: 'EC', crv: 'P-384' },
  ES512: { kty: 'EC', crv: 'P-521' },
  ES256K: { kty: 'EC', crv: 'secp256k1' },
  EdDSA: { kty: 'OKP', curves: ['Ed25519', 'Ed448'] },
  Ed25519: { kty: 'OKP', curves: ['Ed25519'] },
  'ML-DSA-44': AKP, 'ML-DSA-65': AKP, 'ML-DSA-87': AKP,
  'SLH-DSA-SHA2-128s': AKP, 'SLH-DSA-SHAKE-128s': AKP,
  'ML-DSA-44-ES256': AKP, 'ML-DSA-65-ES256': AKP, 'ML-DSA-65-ES384': AKP, 'ML-DSA-87-ES384': AKP,
  'ML-DSA-44-Ed25519': AKP, 'ML-DSA-65-Ed25519': AKP, 'ML-DSA-87-Ed448': AKP,
};

/** Strict base64url (RFC 7515 section 2): no padding, nothing outside the alphabet, no stray trailing bits. */
const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw fail(`the JWS ${what} is not base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw fail(`the JWS ${what} is not canonical base64url`);
  return bytes;
};

/** Whether the key could be one for this algorithm, before any cryptography. */
function fits(jwk: Jwk, alg: string, rule: Rule): boolean {
  if (jwk.kty !== rule.kty) return false;
  if (jwk.use && jwk.use !== 'sig') return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  switch (rule.kty) {
    case 'EC': return jwk.crv === rule.crv;
    case 'OKP': return typeof jwk.crv === 'string' && rule.curves.includes(jwk.crv);
    // An AKP key is bound to one algorithm (RFC 9964 section 3): alg is required.
    case 'AKP': return jwk.alg === alg && typeof jwk.pub === 'string';
    default: return true;
  }
}

/** The JWK members that are base64url (RFC 7518 section 6, RFC 8037, RFC 9964): each must be strict too. */
const KEY_MEMBERS = ['n', 'e', 'x', 'y', 'pub'] as const;

/** Refuses a key whose base64url members are not strict, before any provider reads them. */
function checkKeyMembers(jwk: Jwk): void {
  for (const member of KEY_MEMBERS) {
    const value = jwk[member];
    if (value === undefined) continue;
    if (typeof value !== 'string') throw new Error(`the key's ${member} member is not a string`);
    if (!/^[A-Za-z0-9_-]*$/.test(value) || Buffer.from(value, 'base64url').toString('base64url') !== value) {
      throw new Error(`the key's ${member} member is not canonical base64url`);
    }
  }
}

/** The bit length of an RSA JWK's modulus, read from `n`. */
function modulusBits(jwk: Jwk): number {
  const n = Buffer.from(typeof jwk.n === 'string' ? jwk.n : '', 'base64url');
  let i = 0;
  while (i < n.length && n[i] === 0) i += 1;
  if (i === n.length) return 0;
  return (n.length - i - 1) * 8 + (32 - Math.clz32(n[i]!));
}

/** The table's row for this algorithm and key: EdDSA is a row per curve. */
const rowOf = (alg: string, jwk: Jwk): string => (alg === 'EdDSA' ? `EdDSA/${String(jwk.crv)}` : alg);

/** The JWS algorithms this module verifies. HMAC and `none` are not among them. */
export const SUPPORTED_JWS_ALGS: readonly string[] = Object.freeze(Object.keys(ALGS));

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
export function compositeMessage(alg: string, message: Buffer): Buffer {
  const m = iyaCompositeMessage(alg, message);
  if (!m) throw fail(`${alg} is not a composite algorithm`);
  return m;
}

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** Which provider verified it (src/crypto/algorithms.ts). */
  provider: Provider;
}

/** Verifies a compact JWS against the keys of a JWKS and returns its header and payload. */
export async function verifyCompactJws(token: string, keys: readonly Jwk[]): Promise<VerifiedJws> {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw fail('the SET is not a compact JWS');
  const h = parts[0];
  const p = parts[1];
  const s = parts[2];
  let header: Record<string, unknown>;
  try {
    header = JSON.parse(b64url(h, 'header').toString('utf8')) as Record<string, unknown>;
    const payload = JSON.parse(b64url(p, 'payload').toString('utf8')) as unknown;
    if (!payload || typeof payload !== 'object') throw fail('the SET\'s header or payload is not a JSON object');
  } catch (err) {
    if (err instanceof WsFedError) throw err;
    throw fail('the SET\'s header or payload is not JSON', err);
  }
  if (!header || typeof header !== 'object') throw fail('the SET\'s header or payload is not a JSON object');
  const alg = String(header.alg ?? '');
  const rule = Object.hasOwn(ALGS, alg) ? ALGS[alg] : undefined;
  if (!rule) throw fail(`the SET is signed with ${alg || '(no alg)'}, which this receiver does not verify (${SUPPORTED_JWS_ALGS.join(', ')})`);
  if (header.crit !== undefined) throw fail('the SET\'s header has a crit member this receiver does not understand');
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const candidates = keys.filter((k) => (kid ? k.kid === kid : true) && fits(k, alg, rule));
  if (!candidates.length) throw fail(`the transmitter publishes no ${rule.kty} signing key${kid ? ` with kid ${kid}` : ''} for ${alg}`);
  b64url(s, 'signature');
  let unusable: unknown;
  for (const jwk of candidates) {
    try {
      checkKeyMembers(jwk);
      if (rule.kty === 'RSA') {
        const bits = modulusBits(jwk);
        if (bits < 2048) throw new Error(`the RSA key is ${bits} bits; at least 2048 are required`);
      }
      const provider = routeOf('jws', rowOf(alg, jwk));
      const verified = await joseProvider(provider).verify(token, alg, jwk);
      if (verified) {
        const payload = JSON.parse(Buffer.from(verified).toString('utf8')) as Record<string, unknown>;
        return { header, payload, provider };
      }
    } catch (err) {
      if (err instanceof WsFedError) throw err;
      unusable = err;
    }
  }
  if (unusable && candidates.length === 1) {
    throw fail(`the key ${candidates[0]!.kid ?? ''} cannot be used for ${alg}: ${(unusable as Error).message}; the SET's signature does not verify`, unusable);
  }
  throw fail('the SET\'s signature does not verify against the transmitter\'s keys');
}
