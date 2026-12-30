// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
/**
 * wsfed-caep-nodejs: a server-side WS-Federation relying party that accepts SAML 2.0 assertions, and a
 * CAEP and RISC receiver that ends its sessions. `"signals": false` turns the receiver off. The
 * relying party does not start one itself; the default is on. Sign-in does not change. A `pep`
 * section embeds iya-sts's remote PEP; `decide` answers Unavailable when there is none, and
 * `httpStatus()` is 200 only for a Permit.
 *
 * ```ts
 * import { RelyingParty } from 'wsfed-caep-nodejs';
 *
 * const rp = await RelyingParty.fromFile('wsfed.json');
 * const request = rp.login({ relayState: '/' });   // keep request.id with the browser, then redirect to request.url
 * const who = await rp.handleReply({ method, url, body }, { requestId });   // at the reply URL
 * ```
 *
 * @packageDocumentation
 */

export { RelyingParty } from './relying-party.ts';
export type { LoginOptions, LoginRequest, RelyingPartyOptions, ReplyOptions, ReplyRequest } from './relying-party.ts';
export { readConfigFile, resolveConfig, ssfTlsClient } from './config.ts';
export type { ResolvedConfig, WsFedConfig } from './config.ts';
export {
  AUTHENTICATION_METHOD_CLAIM, IYA_PEP_SPEC, NAME_CLAIM, NOT_INSTALLED, POLICIES_CHANGED_EVENT, buildPep, deny,
  jwkThumbprint, pemThumbprint, pepSection, permit, propertyName, statusMap, subjectOf as pepSubjectOf, unavailable,
  usernameOf, wantsEvents,
} from './pep.ts';
export type { AccessRequest, Decision, EventStreamState, Obligation, PepDecision, PepView, PolicyPep } from './pep.ts';
export type { WsFedLogin } from './token.ts';
export type { IdpMetadata } from './metadata.ts';
export { MemoryReplayCache } from './replay.ts';
export type { ReplayCache } from './replay.ts';
export { WsFedError } from './errors.ts';
export type { WsFedErrorCode } from './errors.ts';
export { KEY_TYPES, createSelfSignedKeyPair } from './x509.ts';
export type { KeyType } from './x509.ts';
export { DECRYPTION_FAILED } from './encryption.ts';
export type { DecryptOptions } from './encryption.ts';
export { encryptionMethods } from './metadata.ts';
export type { KeyPair, KeyPairOptions } from './x509.ts';
export { SignalsReceiver, DEFAULT_RETRY_WINDOW_MS, DEFAULT_RETRY_LIST_SIZE, DEFAULT_RETRY_CLOCK_SKEW_MS, DEFAULT_FAILURE_TRACK_SIZE } from './ssf/receiver.ts';
export type { SignalEvent, SignalsReceiverOptions, SubjectsHealth } from './ssf/receiver.ts';
export {
  MemorySessionIndex, MemorySessionStore, StoredSessionIndex, trackedFrom, DEFAULT_SUBJECT_ATTRIBUTE,
  DEFAULT_IDLE_TIMEOUT, DEFAULT_ABSOLUTE_LIFETIME,
} from './ssf/session-index.ts';
export type {
  MemorySessionStoreOptions, SessionField, SessionIndex, SessionIndexOptions, SessionLookup, LookupOptions, UnreadableRow, WhenFull, SessionRow, SessionRowInput, SessionStore, TrackedSession,
} from './ssf/session-index.ts';
export { RandomCacheKeyProvider, StaticCacheKeyProvider } from './cache-crypto.ts';
export type { CacheKey, CacheKeyProvider } from './cache-crypto.ts';
export { EVENT, CAEP_EVENTS, RISC_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_ENDING_EVENTS, MORE_ENDING_EVENTS, subjectOf } from './ssf/events.ts';
export type { SubjectRef } from './ssf/events.ts';
