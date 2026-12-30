// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// What the library's session state is sealed and keyed with (docs/token-cache.md).
//
//   - An entry is an envelope { v: 1, kid, nonce, ct }: AES-256-GCM from node:crypto, a fresh 12-byte
//     nonce per write, the 16-byte tag appended to ct. The additional authenticated data binds it to
//     "iya-token-cache/v1", the store's namespace, its (hashed) slot and the key id, each prefixed by
//     its 4-byte big-endian length, so an entry copied to another slot or store does not open.
//   - A slot is never the raw id: base64url(HMAC-SHA-256(indexKey, id)), or base64url(SHA-256(id))
//     when there is no key provider. The same for every secondary index.
//   - The default key provider is RandomCacheKeyProvider: 32 random bytes made when the store is built,
//     held in this process's memory only, never exported, never logged. A store shared between
//     processes needs a provider every process holds (StaticCacheKeyProvider, or a callback over a KMS).
//
// JavaScript cannot wipe memory reliably: strings are immutable and the collector copies. Buffers this
// module owns are zeroed after use, and destroy() zeroes a provider's keys, as best effort only.

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { WsFedError } from './errors.ts';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const LABEL = 'iya-token-cache/v1';

/** One cache key: an id and 32 bytes. */
export interface CacheKey {
  kid: string;
  key: Buffer;
}

/**
 * Calls a provider method. A provider that throws, or returns a Promise (the methods are synchronous:
 * a key service's keys are fetched ahead of use), is unavailable: a `WsFedError` with code
 * `cache_key_unavailable` and a fixed message, so nothing of the provider's own error reaches a log.
 */
function fromProvider<T>(call: () => T): T {
  let out: T;
  try {
    out = call();
  } catch {
    throw new WsFedError('cache_key_unavailable', 'the cache key provider is unavailable');
  }
  if (out instanceof Promise) {
    out.catch(() => {});
    throw new WsFedError('cache_key_unavailable', 'the cache key provider is unavailable');
  }
  return out;
}

/**
 * Where a store's keys come from. Its methods are synchronous. Writes use `current()`; a read uses the key its entry names, so
 * entries written before a rotation stay readable until they expire. `indexKey()` keys the slot hashes
 * and must not change while entries should stay findable.
 */
export interface CacheKeyProvider {
  current(): CacheKey;
  byId(kid: string): Buffer | undefined;
  indexKey(): Buffer;
}

function redact(name: string): object {
  return {
    toString: () => `[${name}]`,
    toJSON: () => `[${name}]`,
    [INSPECT]: () => `[${name}]`,
  };
}

function hide(target: object, name: string): void {
  for (const [k, v] of Object.entries(redact(name))) {
    Object.defineProperty(target, k, { value: v, enumerable: false });
  }
  Object.defineProperty(target, INSPECT, { value: () => `[${name}]`, enumerable: false });
}

function key32(k: Buffer | Uint8Array | string, what: string): Buffer {
  const b = typeof k === 'string' ? Buffer.from(k, 'base64url') : Buffer.from(k);
  if (b.length !== 32) throw new TypeError(`${what} must be 32 bytes`);
  return b;
}

/** The default: one random 32-byte key and one random index key, made now, in this process only. */
export class RandomCacheKeyProvider implements CacheKeyProvider {
  readonly #kid = randomBytes(8).toString('base64url');
  readonly #key = randomBytes(32);
  readonly #index = randomBytes(32);

  constructor() {
    hide(this, 'RandomCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#kid, key: this.#key };
  }

  byId(kid: string): Buffer | undefined {
    return kid === this.#kid ? this.#key : undefined;
  }

  indexKey(): Buffer {
    return this.#index;
  }

  /** Zeroes both keys (best effort). Nothing sealed with them opens afterwards. */
  destroy(): void {
    this.#key.fill(0);
    this.#index.fill(0);
  }
}

/**
 * Keys the application supplies, for a store several processes share: `keys` by id (32 bytes each, or
 * base64url), the id writes use, and the index key. Opt-in; nothing builds one by default.
 */
export class StaticCacheKeyProvider implements CacheKeyProvider {
  readonly #keys = new Map<string, Buffer>();
  readonly #current: string;
  readonly #index: Buffer;

  constructor(keys: Record<string, Buffer | Uint8Array | string>, currentKid: string, indexKey: Buffer | Uint8Array | string) {
    for (const [kid, k] of Object.entries(keys)) this.#keys.set(kid, key32(k, `cache key ${kid}`));
    if (!this.#keys.has(currentKid)) throw new TypeError(`no cache key named ${currentKid}`);
    this.#current = currentKid;
    this.#index = key32(indexKey, 'the index key');
    hide(this, 'StaticCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#current, key: this.#keys.get(this.#current)! };
  }

  byId(kid: string): Buffer | undefined {
    return this.#keys.get(kid);
  }

  indexKey(): Buffer {
    return this.#index;
  }

  /** Zeroes every key (best effort). */
  destroy(): void {
    for (const k of this.#keys.values()) k.fill(0);
    this.#index.fill(0);
  }
}

/** The slot a raw id is stored under: HMAC-SHA-256 under the index key, or SHA-256 with no provider. */
export function slotKey(provider: CacheKeyProvider | undefined, id: string): string {
  if (provider) return createHmac('sha256', fromProvider(() => provider.indexKey())).update(id, 'utf8').digest('base64url');
  return createHash('sha256').update(id, 'utf8').digest('base64url');
}

function aad(namespace: string, slot: string, kid: string): Buffer {
  const parts = [LABEL, namespace, slot, kid].map((s) => Buffer.from(s, 'utf8'));
  const out = Buffer.alloc(parts.reduce((n, p) => n + 4 + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.writeUInt32BE(p.length, at);
    p.copy(out, at + 4);
    at += 4 + p.length;
  }
  return out;
}

/** The serialised envelope: JSON of { v: 1, kid, nonce, ct }, base64url members. */
export function seal(provider: CacheKeyProvider, namespace: string, slot: string, plaintext: string): string {
  const { kid, key } = fromProvider(() => provider.current());
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad(namespace, slot, kid));
  const clear = Buffer.from(plaintext, 'utf8');
  const ct = Buffer.concat([cipher.update(clear), cipher.final(), cipher.getAuthTag()]);
  clear.fill(0);
  return JSON.stringify({ v: 1, kid, nonce: nonce.toString('base64url'), ct: ct.toString('base64url') });
}

/**
 * What opening an envelope gave: the plaintext; `bad` (a malformed envelope, or one that does not
 * authenticate: the entry is worthless and may be deleted); or `miss` (an id this provider does not
 * know yet: during a rolling rotation another process may already hold it). A miss is no session for
 * this read and keeps the entry. A provider that FAILS throws `cache_key_unavailable` instead, and the
 * caller deletes nothing.
 */
export type Opened = { text: string } | 'bad' | 'miss';

export function open(provider: CacheKeyProvider, namespace: string, slot: string, data: string): Opened {
  let env: { v?: unknown; kid?: unknown; nonce?: unknown; ct?: unknown };
  try {
    env = JSON.parse(data);
  } catch {
    return 'bad';
  }
  if (!env || env.v !== 1 || typeof env.kid !== 'string' || typeof env.nonce !== 'string' || typeof env.ct !== 'string') return 'bad';
  const nonce = strictBase64url(env.nonce);
  const ct = strictBase64url(env.ct);
  if (!nonce || !ct || nonce.length !== 12 || ct.length < 16) return 'bad';
  const kid = env.kid;
  const key = fromProvider(() => provider.byId(kid));
  if (!key) return 'miss';
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad(namespace, slot, env.kid));
    decipher.setAuthTag(ct.subarray(ct.length - 16));
    const clear = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
    const text = clear.toString('utf8');
    clear.fill(0);
    return { text };
  } catch {
    return 'bad';
  }
}

/**
 * base64url as written by this module and nothing else: only the URL-safe alphabet, no padding, and the
 * text must be the one encoding of its bytes (Node's decoder ignores stray characters and unused bits).
 */
function strictBase64url(text: string): Buffer | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.toString('base64url') === text ? bytes : undefined;
}

/** Marks an object so util.inspect, JSON and String() show only its name. */
export function redacted(target: object, name: string): void {
  hide(target, name);
}
