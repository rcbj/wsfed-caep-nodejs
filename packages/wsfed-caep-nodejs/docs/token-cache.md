# Session state: how it is kept

The library keeps two kinds of state, and no tokens. The **session index** records, for each of the application's sessions, the person and identity provider session it came from, so a Shared Signals event can end it. The **replay cache** records the assertions already accepted. It never holds an access token, a refresh token or an assertion, so there is no refresh to rotate and nothing to bind with DPoP.

Everything on this page is on by default and needs nothing outside the process: no key service, no database, no transmitter, no new setting. The two key-provider options are opt-in, for an application that shares a store between processes.

* TOC
{:toc}

## Defaults

| What | Default | Option to change it |
|---|---|---|
| Entries of the built-in `MemorySessionIndex` | Sealed with AES-256-GCM under a random 32-byte key made when its `MemorySessionStore` is built, held in memory only | `cacheKeyProvider` |
| Entries of a `StoredSessionIndex` over your own store | Plain JSON, as before, and one warning naming `cacheKeyProvider` | `cacheKeyProvider` (opt-in) |
| Slot and secondary-index keys (session, person, email, IdP session) | HMAC-SHA-256 under the provider's index key; SHA-256 with no provider | `cacheKeyProvider` |
| Replay-cache ids given to your `replayCache` | SHA-256 of the identity provider and assertion id, and (`legacyReplayKeys`, on) the raw id as well | `cacheKeyProvider` on `RelyingParty` (opt-in): HMAC-SHA-256; `legacyReplayKeys: false` once every process is upgraded |
| Replay-cache ids inside `MemoryReplayCache` | HMAC-SHA-256 under a random key made with the cache | `cacheKeyProvider` |
| `idleTimeout` | off (`DEFAULT_IDLE_TIMEOUT` is `0`) | opt-in: milliseconds |
| `absoluteLifetime` | 30 days (`DEFAULT_ABSOLUTE_LIFETIME`) | milliseconds; `0` is off |
| `lastUsedAt` write-back | at most once a minute, by compare-and-set | none |
| Size bound | `MemorySessionStore` 100,000 rows: ended rows are evicted first, earliest end first, without opening any entry; when every row is live the oldest is dropped, as before, with one warning per run of drops (`isTracked()` answers false for a dropped session, and a revocation no longer reaches it); `MemoryReplayCache` 10,000 live ids, then refused; both checked at the insert | `max`; `whenFull: 'refuse'` (opt-in) throws instead and keeps every row. A `MemorySessionIndex` given a store takes the store's own bound: `max` or `whenFull` beside it must match, or the constructor throws a TypeError (the `store` option is new in 0.2, so no earlier caller passes both) |
| Ending sessions on Shared Signals | only when the application runs a `SignalsReceiver`; with none, nothing changes. The five `DEFAULT_ENDING_EVENTS`, as before | `endOn`; `MORE_ENDING_EVENTS` is opt-in |
| A SET whose sessions the index could not remove | never acknowledged; left for redelivery for 15 minutes from its first failure (`DEFAULT_RETRY_WINDOW_MS`), then reported and kept on a retry list of 10,000 events (`DEFAULT_RETRY_LIST_SIZE`) applied again at every poll | `retryWindowMs`; `retryListSize` |
| SETs in their redelivery window whose first failure is remembered | 10,000 (`DEFAULT_FAILURE_TRACK_SIZE`); one forgotten is past the window | `failureTrackSize` |
| Retry deadline of an event on the retry list | first failure + `retryWindowMs` + the index's `absoluteLifetime` (30 days when off or unknown) + 60 seconds | `retryWindowMs`; `absoluteLifetime` |
| Clock tolerance for an event applied from the retry list | ends sessions created up to 60 seconds after the earlier of the SET's `iat` and its first failure (`DEFAULT_RETRY_CLOCK_SKEW_MS`) | `retryClockSkewMs`: milliseconds; `0` is off |
| Redaction of keys, entries and `ssfClientKey` | on | none |
| Process hardening (core dumps, locked memory) | not done | none: see *Wiping and dumps* |

## Sealed entries

An entry is the envelope `{ "v": 1, "kid", "nonce", "ct" }`, serialised as JSON with base64url members. `ct` is the AES-256-GCM ciphertext of the entry with its 16-byte tag appended, from `node:crypto`, under a fresh 12-byte random nonce for every write. The additional authenticated data is the 4-byte big-endian length and the UTF-8 bytes of each of `iya-token-cache/v1`, the index's `namespace` (default `wsfed-caep-nodejs/sessions`), the hashed slot and the `kid`. An entry copied to another slot, another store or another key id does not open.

An entry that is malformed (including base64url that is not the one canonical encoding of its bytes) or does not authenticate (tampered, moved to another slot, or a plain entry written before a key was configured) is treated as no session and deleted. An entry with an unknown `kid` is KEPT: during a rolling rotation another process may already hold the new key. `has()` (`isTracked()`) answers no session for it; `take()` and the three lookups (`byPerson`, `byEmail`, `byIdpSession`) throw `cache_key_unavailable`, so that a revocation never reports such a row as matching nobody. **A sign-out never fails on a key problem**: `untrack()` deletes a row it cannot open by its version, without decrypting it, and sends no Remove Subject for it, since the row names nobody this process can read. If the row changes under three such deletes in a row (a concurrent `lastUsedAt` write-back), the fourth delete is unconditional: removing the row is what the sign-out asked for. When the index key itself is not to hand, so the row cannot even be found, `untrack()` logs one fixed warning, does not throw, and leaves the entry to end with its lifetime (`absoluteLifetime`, or the assertion's own expiry). The receiver uses `lookup()`, which answers the sessions whose rows opened and a `missed` flag for the rest: it ends the sessions it could read, and leaves the event for another process, or a later delivery, rather than report it as matching nobody. `take()` also throws, rather than answer "not tracked", when the row kept changing under it through three attempts.

**A key provider that fails is an error, and deletes nothing.** When `current()`, `byId()` or `indexKey()` throws, or returns a Promise (the methods are synchronous; fetch a key service's keys ahead of use), every session-index read and write (`has`, `isTracked`, `take`, the lookups an event makes, `add`) throws a `WsFedError` with code `cache_key_unavailable` and a fixed message that carries nothing of the provider's own error. The entry stays, and is found again once the provider recovers. The replay cache fails closed: a provider error while checking an assertion, in `MemoryReplayCache` or in the HMAC id the relying party gives your `replayCache`, refuses that sign-in with `cache_key_unavailable`. It never accepts it, and an assertion already recorded is still refused as a replay once the provider is back. A Shared Signals event whose session-index step fails (a key provider error, a row under a key this process does not hold, or your store's error) is never acknowledged. For `retryWindowMs` (15 minutes) from its first failure it is not reported as invalid either, so the transmitter delivers it again, however many times it does. A SET whose `iat` is already more than `retryWindowMs` old is past the window at its first failure. Past that window the SET is reported in `setErrs`, and its events go on a retry list (`retryListSize`, 10,000 events; when it is full the oldest is dropped and that is logged once per run of drops) that the receiver applies again at the start of every poll, at most 100 entries or 2 seconds (of the receiver's `now` clock) per poll: an entry tried and still failing goes to the back, so the next poll starts with the ones this poll did not reach, and running out of budget is logged once per run of polls. An event leaves the list once its sessions are removed.

**A lookup answers a row only when its entry carries what the row is filed under**: the entry's person, email or IdP session, hashed, must be the hash looked up. A row whose clear column says one thing and whose entry holds another is no match, and is counted as a row this process cannot read (kept, not deleted by the lookup; the event is left for redelivery, and past the bound it is handled as below). Its clear person and email columns are not followed to an owner's other sessions, as those of a row that only cannot be opened are. Past the bound it is handled like any other unreadable row: captured at the first failure, then deleted by its marker on a retry. Like those, it is not reported to `onEndSessions`.

**Rows this process cannot open, under a person an event names.** Inside the redelivery bound such a row is kept: the receiver ends the sessions it can read, reports them to `onEndSessions`, and leaves the SET unacknowledged, so another process, or a later delivery, can end the rest. Past the bound the receiver deletes only the unreadable rows it captured when the SET first failed here, and each only while it still carries the same sign-in marker, by compare-and-delete: a row that changed between the read and the delete is read and checked again, never deleted blindly. The marker is a random id written once, when a sign-in creates the row, and kept by every later write of it (an idle-time write-back, a re-seal under a newer key); it is a plain row column, readable without opening the entry. A newer sign-in in the same slot carries a new marker and is kept, and so is any unreadable row the first failure did not capture: it is a newer sign-in, and no failure, so the event leaves the list once nothing else is pending. When the first failure could not list the person's sessions at all (the lookup itself failed), the event stays on the list until a retry can list them; that first listing becomes the capture, and the next retry deletes the rows on it by their marker. A row that changes under every one of three compare-and-deletes while still carrying its marker is not counted as handled: the retry fails and the event stays on the list. An event on the list ends there at its retry deadline: the SET's first failure here, plus `retryWindowMs`, plus the session index's absolute lifetime (`absoluteLifetime`, 30 days by default; 30 days when it is off, or for an index of your own that does not report one), plus 60 seconds. Every session it could name has ended by then. Each retry pass drops the events past their deadline before it applies any, with one fixed line per pass that drops any. The list's size bound also drops the oldest (logged once per run of drops). A row deleted this way was never readable here, so it is not reported to `onEndSessions`; the application's own session check (`isTracked()`) answers false for it from then on. A row written before the marker existed has none, and is deleted only while its version is the one captured; an index of your own needs `lookup()`'s `unreadable` and `discardUnreadable()` for any of this, and without them keeps every such row. At most `failureTrackSize` (10,000) SETs in their window are remembered; when that is full the oldest is forgotten, and a forgotten SET that fails again is treated as past the window, never given a new one. An event applied from the list, or a SET delivered again inside its window, removes only the sessions created at or before the earlier of the SET's `iat` and the time it first failed here, plus `retryClockSkewMs` (60 seconds; 0 turns the tolerance off), with each session's creation time taken in whole seconds as `iat` is, so a sign-in well after the event is not ended by it (an index of your own needs `lookup()` for that). The tolerance is there because the transmitter's clock and this one can differ: signing a fresh sign-in out once more is the safer error than missing a revocation. Each such SET is logged once, with fixed text and no identifiers. The receiver remembers the ids of the SETs it applied, and applies a redelivered one once, and the event types of a SET it already applied are not applied again.

**The receiver's own removals come first.** When an event ends sessions, the receiver removes them from the index and then calls `onEndSessions` with the ones it removed. A removal that fails does not stop the others: the receiver removes every session it can, reports those to `onEndSessions` at once, and only then leaves the SET for redelivery, which reports only the rest. A callback that throws is logged once, with fixed text, and the SET is still acknowledged: the index no longer holds those sessions, so a redelivery would find nothing to end. End your own sessions inside the callback, or check `isTracked()` on each request, which already answers false for them.

## Key providers

```ts
interface CacheKeyProvider {
  current(): { kid: string; key: Buffer };   // writes use this
  byId(kid: string): Buffer | undefined;     // a read uses the key its entry names
  indexKey(): Buffer;                        // keys the slot hashes; keep it stable
}
```

The three methods are synchronous. A provider that throws makes the read or write fail with `cache_key_unavailable` (below).

- **`RandomCacheKeyProvider`**, the default: a random key and a random index key, made when it is built, never exported or logged. Each `MemorySessionStore` makes one, so several `MemorySessionIndex` instances over one store share it. Nothing sealed with it survives the process, which is right for memory.
- **`StaticCacheKeyProvider(keys, currentKid, indexKey)`**, opt-in: keys the application holds (32 bytes each, as `Buffer` or base64url), for a store several processes share. Every process gets the same keys. To rotate, add the new key, make it current, and keep the old one until its entries have expired: writes use `current()` and reads the entry's `kid`.
- **Your own**, opt-in: any object with the three methods, for example over a key service. The service's SDK is your dependency, not the library's.

## Your own store

`StoredSessionIndex` is the session index over any `SessionStore`: a table, Redis, anything with these operations.

```ts
import { SignalsReceiver, StaticCacheKeyProvider, StoredSessionIndex } from 'wsfed-caep-nodejs';

const sessionIndex = new StoredSessionIndex({
  store: mySessionTable,                       // implements SessionStore
  cacheKeyProvider: new StaticCacheKeyProvider({ '2026-12': key }, '2026-12', indexKey),
});
const signals = new SignalsReceiver({ transmitter, tls, onEndSessions, sessionIndex });
```

| `SessionStore` method | What it must do |
|---|---|
| `get(slot)` | The row, or undefined. |
| `put(row)` | Insert or replace, with a version never given before for that slot, even after a delete (a sequence that never restarts, or a random generation mixed in), so a compare-and-set that read an old entry fails on its successor. |
| `delete(slot, expectedVersion?)` | Remove, only while the version is `expectedVersion` when one is given. True when it removed the row. |
| `marker` (a row member) | Store it as a plain column, unchanged, with the row. It is how a row this process cannot open is told from a newer sign-in in the same slot. A row without one still works. |
| `find(field, hash)` | The rows whose `person`, `email` or `idpSession` column holds this hash. Index those three columns. |
| `compareAndSet(slot, expectedVersion, next)` | Optional. Replace only while the version is `expectedVersion`, with a greater version. Without it the index reads, compares and writes: a concurrent writer can win a `lastUsedAt` update (harmless), and in a narrow race the write-back can put back a row a concurrent delete had just removed. Implement it for a store several processes share. |

A row is `{ slot, version, data, person?, email?, idpSession?, notAfter?, marker? }`. Only `data` holds the entry; every other column is a hash, a number or the random sign-in marker. The email an entry records is the address the identity provider asserted in the sign-in (one of its email attributes, or an email-format NameID), lower-cased; this library does not verify it, and an event's `email` subject is matched against it as asserted. `notAfter` is when the entry ends whatever happens, for a store's own clean-up.

A store you supply without `cacheKeyProvider` keeps working as before: entries are plain JSON, slots are SHA-256, and the index logs one warning naming `cacheKeyProvider`. A `SessionIndex` you implement yourself, without `StoredSessionIndex`, is called exactly as before.

## Hashed keys, and upgrading

No store is keyed by the application's session id, the person's subject, their email address or the identity provider's session id. Each is `base64url(HMAC-SHA-256(indexKey, namespace NUL field NUL value))`, or SHA-256 of the same with no provider.

**Upgrading changes the slot keys.** The built-in stores are in memory and start empty anyway. A persistent store written by an earlier version is not found by the new hashes: track each session again at its next sign-in. The replay cache's ids also change. With an application `replayCache` shared between processes during a rolling upgrade, `legacyReplayKeys` (default on) checks and records each assertion under both its hash and the raw id an earlier version uses, so a replay is caught whichever version sees it first; set it to `false` once every process is upgraded.

## Lifetimes, checked at the read

Each entry carries `createdAt` and `lastUsedAt`, and the assertion's `expiresAt` when it had one. An entry past any of them is deleted and reported as no session by `has()` (`receiver.isTracked()`, and so `decideSession()`). Nothing runs on a timer; the size bound stays at the insert.

- **`idleTimeout`** (default off; opt-in): the time since `has()` last found the entry. While it is on, `has()` writes `lastUsedAt` back at most once a minute, by compare-and-set against the version it read, so reads stay cheap and a lost race changes nothing.
- **`absoluteLifetime`** (default 30 days): the time since the entry was written.

**A lifetime does not weaken revocation.** The lookups an event makes still return an entry past its lifetimes, so the receiver removes it and calls `onEndSessions` for it. Call `isTracked()` on each request and treat false as signed out.

## Revocation on Shared Signals

When the application runs a `SignalsReceiver`, these events end the matching sessions (`DEFAULT_ENDING_EVENTS`, unchanged, by default; the opt-in rows with `endOn: [...DEFAULT_ENDING_EVENTS, ...MORE_ENDING_EVENTS]`): the receiver removes them from the index, through the store, then calls `onEndSessions`, so every process sharing it sees the change.

| Event | Sessions ended |
|---|---|
| CAEP `session-revoked` | those started from the IdP session it names; every session of the person when it names none |
| Every other event below, even with a complex subject that also names a session | every session of the person |
| Any of them with a complex subject that names only a session | every session of the person who owns that IdP session (as the index recorded them at sign-in); only the sessions started from it when the index knows no owner, or is an index of your own without `lookup()`. A session row this process cannot open is followed to its owner by the clear hash of their subject (else their email), without opening it, so the owner's other sessions are found too |
| A bare `opaque` subject, or a complex subject whose `user` is `opaque` | a bare opaque subject is the subject identifier: every session of the person whose subject it is; never a session whose id it equals |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person |
| Opt-in (`MORE_ENDING_EVENTS`): CAEP `credential-change`, `token-claims-change` | every session of the person |
| Opt-in (`MORE_ENDING_EVENTS`): RISC `identifier-changed` (also add it to `eventsRequested`) | every session found by the old identifier |

`endOn` replaces the list. With no receiver, none of this happens and nothing else changes. [Handling CAEP and RISC events](signals.md) describes each event.

## Redaction

`util.inspect`, `JSON.stringify` and `String()` of a key provider, a `MemorySessionStore`, a session index and a `MemoryReplayCache` show only the class name. A resolved configuration shows `ssfClientKey: '[redacted]'`; `config.ssfClientKey` still reads the PEM. No log line or error message of the library carries a key, a session id or an entry.

## Wiping and dumps

JavaScript cannot wipe memory reliably: strings cannot be overwritten and the collector may copy anything. The library zeroes the plaintext buffers it encrypts and decrypts, and `destroy()` on a provider zeroes its keys, as best effort only. The library changes nothing about the process. To keep keys out of core dumps, run the process with core dumps off (`ulimit -c 0`, or `LimitCORE=0` in a systemd unit) and without swap, or in a container that has neither.

## Concurrency

The built-in stores are synchronous, so each operation is atomic within the process. `take()` deletes by version, so two takers of one session (a sign-out and an event, or two processes) never both get it. The tests start parallel callers together across many rounds, over two indexes sharing one store, with sign-outs racing events and write-backs.
