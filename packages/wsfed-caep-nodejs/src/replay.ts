// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { RandomCacheKeyProvider, redacted, slotKey, type CacheKeyProvider } from './cache-crypto.ts';

/**
 * Remembers which assertions have been accepted, so none is accepted twice (the one-time use SAML Profiles 4.1.4.5 asks of a bearer assertion).
 * Give the service provider one shared by every process when the application runs more than one.
 */
export interface ReplayCache {
  /**
   * Records `id` as used until `expiresAt`, and answers whether it had ALREADY been recorded. Must be
   * atomic: two concurrent calls with one id must not both answer false.
   */
  checkAndRecord(id: string, expiresAt: Date): boolean | Promise<boolean>;
}

/**
 * The default: one process's memory, at most `max` live entries. Expired entries are dropped as new ones
 * arrive, and when every slot holds a live assertion the next one is REFUSED rather than forgetting one
 * that could still be replayed. Ids are held as HMAC-SHA-256 under a random key made with the cache
 * (or under `cacheKeyProvider`'s index key), never as given.
 */
export class MemoryReplayCache implements ReplayCache {
  readonly #entries = new Map<string, number>();
  readonly #max: number;
  readonly #key: CacheKeyProvider;

  constructor(options: number | { max?: number; cacheKeyProvider?: CacheKeyProvider } = {}) {
    const o = typeof options === 'number' ? { max: options } : options;
    this.#max = o.max ?? 10_000;
    this.#key = o.cacheKeyProvider ?? new RandomCacheKeyProvider();
    redacted(this, 'MemoryReplayCache');
  }

  get size(): number {
    return this.#entries.size;
  }

  checkAndRecord(given: string, expiresAt: Date): boolean {
    const id = slotKey(this.#key, given);
    const now = Date.now();
    const until = this.#entries.get(id);
    if (until !== undefined && until > now) return true;
    if (this.#entries.size >= this.#max) {
      for (const [k, v] of this.#entries) if (v <= now) this.#entries.delete(k);
      if (this.#entries.size >= this.#max) {
        throw new Error(`the replay cache holds ${this.#max} live assertions and cannot record another`);
      }
    }
    this.#entries.set(id, expiresAt.getTime());
    return false;
  }
}
