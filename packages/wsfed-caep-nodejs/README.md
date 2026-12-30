# wsfed-caep-nodejs

A **WS-Federation relying party** for server-side Node.js applications: the passive requestor profile of WS-Federation 1.2 (`wsignin1.0`, `wsignout1.0`, `wsignoutcleanup1.0`), with the token a **SAML 2.0 assertion**, validated strictly and decrypted when it is encrypted, and a **CAEP and RISC receiver** that ends the application's sessions when the identity provider says so. Written in TypeScript, usable from JavaScript (ESM, or `require()` on Node 24.22.1+). Runtime dependencies: [`jose`](https://github.com/panva/jose) (JWS), [`xml-crypto`](https://github.com/node-saml/xml-crypto) (XML Signature), [`xml-encryption`](https://github.com/auth0/node-xml-encryption) (XML Encryption), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) (an optional peer dependency pinned to a commit, needed only for a `pep` section, which is refused without it). The algorithms those libraries do not yet support (post-quantum, composite, secp256k1, Ed448, ECDSA and RSA-SHA384 XML signatures, ECDH-ES and ML-KEM key management, AES-192, AES-CBC) are this library's own `node:crypto` code behind one algorithm table, `src/crypto/algorithms.ts`; [Signature and encryption algorithms](../../docs/algorithms.md) names the provider of each. Everything else is `node:crypto` and `node:https`.

**Documentation:** <https://rcbj.github.io/wsfed-caep-nodejs/> (guide, Shared Signals handlers, API reference)

```sh
npm install wsfed-caep-nodejs
```

It speaks no web framework. The calls take and return plain values, so it fits Express, Fastify, Koa or `node:http` alike. See the [server-side guide](docs/guide.md) for a walkthrough, and [`examples/node-http.mjs`](examples/node-http.mjs) for a complete application in plain JavaScript.

## Quick look

```ts
import { RelyingParty, WsFedError } from 'wsfed-caep-nodejs';

const rp = await RelyingParty.fromFile('wsfed.json');

// GET /login: to the identity provider with wa=wsignin1.0. Keep request.id with the browser until it comes back.
const request = rp.login({ relayState: '/' });
// redirect to request.url

// POST /wsfed (the reply URL): the identity provider's form posts wa, wresult and wctx here.
try {
  const who = await rp.handleReply({ method: req.method, url: req.url, body }, { requestId });
  // who.nameId, who.attributes, who.sessionIndex, who.relayState, ...
} catch (err) {
  if (err instanceof WsFedError) console.warn(err.code, err.message);
}

// GET /wsfed?wa=wsignoutcleanup1.0: the identity provider signing the person out of every relying party.
if (rp.isSignOutCleanup({ method: req.method, url: req.url })) { /* end the session; answer with an image */ }

// GET /FederationMetadata/2007-06/FederationMetadata.xml: this relying party's metadata.
res.end(rp.metadata());
```

From JavaScript it is the same without the types:

```js
import { RelyingParty } from 'wsfed-caep-nodejs';           // ESM
const { RelyingParty } = require('wsfed-caep-nodejs');       // CommonJS, Node 24.22.1+
```

## The configuration

```json
{
  "realm": "https://app.example.com/",
  "replyUrl": "https://app.example.com/wsfed",
  "idpMetadata": "https://idp.example.com/FederationMetadata/2007-06/FederationMetadata.xml"
}
```

| Setting | Default | |
|---|---|---|
| `realm` | required | This relying party's realm: the `wtrealm` it sends, the audience every assertion must name, and its metadata's entityID. |
| `replyUrl` | required | The reply URL (`wreply`): where the identity provider posts the token, and sends `wsignoutcleanup1.0`. |
| `idpMetadata` | required | The identity provider's federation metadata: a file path, an `https` URL (plain `http` only to a loopback host), or the XML. Its entityID, passive requestor endpoint, token types and signing certificates are read from it. |
| `privateKey`, `certificate` | — | A key and its certificate (file paths relative to the configuration file, or the PEM): RSA of 2048 bits or more, EC P-256/P-384/P-521, or ML-KEM-512/768/1024 (see [Encryption algorithms](../../docs/algorithms.md#encryption-algorithms); iya-sts refuses EC in metadata until rcbj/iya-sts#2710). Encrypted assertions are decrypted with it, the metadata publishes it as the encryption key, and the Shared Signals receiver presents an RSA or EC pair as a TLS client certificate when `ssf.clientCertificate` is unset. WS-Federation itself signs nothing. |
| `ssf.clientCertificate`, `ssf.clientKey` | — | The receiver's own TLS identity, both or neither: PEM or a `file:` path. The install script fills them from `issue-tls-client-certificate`. |
| `pep` | — | The embedded remote PEP. Absent means no PEP. `mode` defaults to `local`. `pdpUrl` defaults to the identity provider's entityID. `application` defaults to the realm. `assertionKey` must not be `privateKey` or the receiver's TLS key. Needs the optional `iya-pep` package; refused without it. `decide` takes `action`, `resourceType`, `resourceId`, and optionally `actionProperties`, `resourceProperties` and `context`, and answers the package's `Decision` (`kind` `Permit`, `Deny` or `Unavailable`). `httpStatus()` is 200 only for a Permit. |
| `wantAssertionsEncrypted` | `false` | Refuse an assertion that is not encrypted. Needs the key pair. |
| `allowCbcEncryption` | `false` | Decrypt AES-CBC content (unauthenticated) as well as AES-GCM, and advertise it in the metadata. |
| `requestTokenType` | `true` | Ask for a SAML 2.0 assertion with a `wreq` RequestSecurityToken naming its TokenType. Turn off only for an identity provider that refuses `wreq` and issues SAML 2.0 to this realm by itself. |
| `idpCa` | — | PEM certificate(s) to trust for TLS to the identity provider (the metadata URL), in addition to node's own store. |
| `idpEntityId` | — | For metadata that is an aggregate: which identity provider. |
| `clockSkewSeconds` | `60` | How far the two clocks may disagree. |
| `allowUnsolicited` | `false` | Accept a sign-in response no request asked for (identity-provider-initiated sign-in). |
| `signals` | `true` | Receive CAEP and RISC. `"signals": false` turns them off. Sign-in is unchanged. The relying party does not start a receiver; the application should not start one when this is false. Transmitter metadata is not required then. |

`RelyingParty.create(config, { baseDir })` takes the same members as an object.

## The protocol

| Message | | This library |
|---|---|---|
| `wsignin1.0` request | The browser is redirected to the identity provider's PassiveRequestorEndpoint with `wtrealm`, `wreply`, `wctx`, `wct`, and `wreq` asking for `urn:oasis:names:tc:SAML:2.0:assertion`. Optionally `wfresh` (`forceAuthn` is `wfresh=0`), `wauth` (`authenticationMethod`), `whr`. | `rp.login()` |
| `wsignin1.0` response | The identity provider's page POSTs `wa`, `wresult` (a WS-Trust RequestSecurityTokenResponse around the assertion) and `wctx` to the reply URL. | `rp.handleReply()` |
| `wsignout1.0` | The browser is sent to the identity provider to end its session there. | `rp.logout({ reply })` |
| `wsignoutcleanup1.0` | The identity provider loads the reply URL as an image, so the relying party ends its session. | `rp.isSignOutCleanup()` |

**`wauth`.** Pass it as `authenticationMethod` to `login()`. The value is one URI. Two factors is `http://schemas.microsoft.com/claims/multipleauthn`:

```ts
rp.login({
  relayState: '/',
  authenticationMethod: 'http://schemas.microsoft.com/claims/multipleauthn',
});
```

The [guide](docs/guide.md#asking-for-a-sign-in-method-wauth) walks through the call. iya-sts treats a demand the session does not already meet as a step-up, and the URIs it accepts are on its [WS-Federation page](https://rcbj.github.io/iya-sts/configure-ws-federation.html#wauth-demand-a-sign-in-method).

The response is read in either WS-Trust shape: a February 2005 `RequestSecurityTokenResponse` (what AD FS and iya-sts send by default), or a WS-Trust 1.3 `RequestSecurityTokenResponseCollection` holding one. `wresultptr` is refused: a reference is never dereferenced.

**`wctx` correlates the response with the request.** A WS-Federation sign-in request is not signed, and the assertion answers no request id. The one value the identity provider returns unchanged is `wctx`, so `login()` puts the request's id there (`id=<id>&ru=<relayState>`, the shape WIF uses) and `handleReply()` requires it to be one this browser has outstanding. That stops a response from being pushed into a browser that never asked for one (login CSRF). It is not what makes the sign-in genuine: the assertion's signature, audience and lifetime are.

## What it checks

Every sign-in response:

- **No DOCTYPE**, and no two elements sharing an ID (by local name, so `wsu:Id` counts), which is how a signature is made to point at the wrong element.
- **The response**: `wa=wsignin1.0`, POSTed, with `wresult`; exactly one RequestSecurityTokenResponse, its `AppliesTo` (when present) this realm, its `Lifetime` not passed, its `TokenType` (when present) SAML 2.0, and exactly one token in its `RequestedSecurityToken`.
- **A SAML 2.0 assertion.** A SAML 1.1 assertion, the default token many identity providers issue to a WS-Federation relying party, is refused with a message saying how to ask for SAML 2.0.
- **The assertion's signature, always required**, against the identity provider's own certificates from its metadata, never against a certificate the message carries. In WS-Federation the response around the assertion is not signed, so the assertion's signature is the only one. The methods, and the key each needs, are under [Signature algorithms](../../docs/algorithms.md#signature-algorithms). It must be an enveloped signature of the assertion: one reference, to its ID, with only the enveloped and canonicalization transforms.
- **What was signed is what is read.** Once the signature verifies, the assertion is parsed from the XML that was signed, so a forged element beside it is not seen.
- **The assertion**: the identity provider as Issuer; a bearer `SubjectConfirmation` that has not expired, has no `NotBefore`, and has no `InResponseTo` (there was no AuthnRequest; one that answers a SAML request belongs to a SAML Web SSO exchange, not to this one) and whose `Recipient`, if the identity provider sets one, is the reply URL; `Conditions` in their time window; this realm in every `AudienceRestriction`; an `AuthnStatement`, its `SessionNotOnOrAfter` not passed.
- **Once only**: the assertion's ID is remembered until it could no longer be presented, as a hash, never as given. The default `MemoryReplayCache` is one process's. Give `RelyingParty` a shared `replayCache` when the application runs several. [Session state](docs/token-cache.md) says what is hashed with what.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](../../docs/algorithms.md).

## Shared Signals: CAEP and RISC

`SignalsReceiver` makes the application a Shared Signals receiver (OpenID SSF 1.0, poll delivery per RFC 8936). It has **one stream** at the identity provider, carrying CAEP session events and RISC account events about **every person** who uses the application. Each event is turned into the application's own sessions to end. WS-Federation's own sign-out reaches the relying party only through the browser (`wsignoutcleanup1.0`, an image load a browser may block); a CAEP event reaches it whether or not the browser is open.

The default is on. `"signals": false` turns CAEP and RISC off. Sign-in is unchanged. The relying party does not start a receiver by itself; the application should not start one when `config.signals === false`. The property is omitted from the resolved configuration when the flag is on, so test `config.signals !== false`. Transmitter metadata is not required when the flag is false. The demo follows that.

`ssfTlsClient(config)` is the receiver's certificate and key: the `ssf.clientCertificate` pair when it is set, otherwise the relying party's own key pair. Pass `pep: rp.pep()` when the configuration has a `pep` section. `addSubjects` defaults to true. When the PEP wants policy events, the receiver adds `{"format":"opaque","id":"<application>"}` at start and never removes it, and it reports the stream (`requested`, `excluded`, `down`, `none`).

```ts
const decision = await rp.decideSession(receiver, sessionId, login, {
  action: 'read', resourceType: 'order', resourceId: '42',
});
// 200 only for a Permit. A Deny and Unavailable are 403. decideSession does not throw.
res.writeHead(decision.httpStatus());
```

[Using the remote PEP](https://rcbj.github.io/wsfed-caep-nodejs/remote-pep.html) is the longer page. The root [README](https://github.com/rcbj/wsfed-caep-nodejs#credentials) lists the credentials.

```ts
import { EVENT, RelyingParty, SignalsReceiver } from 'wsfed-caep-nodejs';

const rp = await RelyingParty.fromFile('wsfed.json');
const signals = new SignalsReceiver({
  transmitter: 'https://idp.example.com',
  // Mutual TLS with the RP's own key pair: no token, no secret.
  tls: { ca: rp.config.idpCa, cert: rp.config.certificate!.toString(),
         key: rp.config.privateKey!.export({ type: 'pkcs8', format: 'pem' }) as string },
  onEndSessions: (localIds, event) => { for (const id of localIds) sessionStore.destroy(id); },
});
signals.on(EVENT.credentialChange, (event) => console.log('credential changed:', event.payload.credential_type));
signals.on('*', (event) => console.log(event.type, event.subject));
await signals.start();

// at the reply URL, after the session is created:
await signals.track(session.id, who);
// at sign-out:
await signals.untrack(session.id);
```

- **One stream, found or created.** `start()` reads `/.well-known/ssf-configuration`. It reuses the application's poll stream (`GET` on the configuration endpoint lists the caller's streams) or creates one, then polls.
- **Every SET is verified before anything acts on it**: the signature against the transmitter's JWKS (any algorithm under [Signature algorithms](../../docs/algorithms.md#signature-algorithms); the key is chosen by `kid`, never from the token, and must fit the algorithm), `iss`, `aud` (the stream's), `typ` and `jti`. A SET is acknowledged only once handled. One it refuses is reported in `setErrs` and changes nothing.
- **Matching events to sessions.** `track()` records three things from the sign-in:
  - the person's subject, read from the claim `subjectAttribute` names, which defaults to the `nameidentifier` claim iya-sts and AD FS issue (`urn:uuid:…` on iya-sts);
  - their email address (the `emailaddress` claim, among others);
  - the IdP session, the assertion's `SessionIndex`, which is the session id a CAEP event names.

  A `session-revoked` naming an IdP session ends only the local sessions started from it. An account event (`account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked`) ends all of the person's local sessions; `MORE_ENDING_EVENTS` (`credential-change`, `token-claims-change`, `identifier-changed`) does too when added to `endOn`. `endOn` changes which types end sessions; every event also goes to the `on(type)` handlers.
- **Handlers, one per event type.** `on(EVENT.x, handler)` for any of CAEP's eight and RISC's fourteen types (`EVENT`, `CAEP_EVENTS`, `RISC_EVENTS`), or `'*'` for all. Handlers run after the SET is verified and before it is acknowledged. One that throws is logged, and the SET is still acknowledged. The receiver removes the sessions an event ends from the index before it calls `onEndSessions`; a callback that throws is logged and the SET is still acknowledged. A SET whose sessions the index could not remove is never acknowledged: it is left for redelivery for `retryWindowMs` (15 minutes), then reported and kept on a retry list that every poll applies again. **[Handling CAEP and RISC events](docs/signals.md)** lists every type, its members, its default and a handler for each.
- **Several processes.** The default `MemorySessionIndex` is one process's memory. Give every process the same `sessionIndex` (a `StoredSessionIndex` over a table or Redis, with a `cacheKeyProvider` every process holds), and run the receiver in one of them, so an event ends sessions wherever they were created.
- **Session state.** The index's entries are sealed with AES-256-GCM (by default under a random key held in memory), keyed by hashes, and are no session to `isTracked()` after `absoluteLifetime` (30 days; `idleTimeout` is opt-in); an event still finds and removes them. **[Session state: how it is kept](docs/token-cache.md)** lists every option and default.
- **Authentication.** Use `tls.cert`/`tls.key` (mutual TLS), or `headers()` to supply an `authorization` header for a transmitter that wants a token.

## Concurrency and sharing

Make one `RelyingParty` and one `SignalsReceiver` when the application starts, and share them across every request. Node runs them on one thread, but their operations interleave at every `await`, and they are written for that:

- **`RelyingParty`** may serve any number of concurrent sign-ins. `login()` and `handleReply()` keep no per-person state on the object; what belongs to one browser (the request `id`) is the caller's to keep with that browser, and `handleReply()` checks it. Its replay cache records an assertion once, so of any number of concurrent replies carrying one assertion exactly one is accepted. A `ReplayCache` of your own must keep that: `checkAndRecord` is atomic.
- **`SignalsReceiver`** may be shared by every request: `track()` and `untrack()` from any number of sign-ins and sign-outs at once. Add Subject and Remove Subject for one person run one at a time, each deciding from the session index as it is at its turn, so the stream follows whether the person still has a session here. `start()` is re-entrant (concurrent calls share one start), `stop()` during a start wins, and `stop()` then `start()` while a poll is in flight leaves one poll loop. Sessions tracked before `start()` get their Add Subject when it starts.
- **`MemorySessionIndex` and `MemoryReplayCache`** are one process's memory, safe under concurrent use within that process; several `MemorySessionIndex` instances may share one `MemorySessionStore`. Several processes need one shared index and replay cache (a table, Redis); a `SessionIndex` of your own is called concurrently and must tolerate it.
- **Per browser, never shared:** the `WsFedLogin` a sign-in resolves to, and the request `id` kept until the browser returns. Keep each in that browser's own session; never in a process-wide "current user".

The tests named `concurrency:` hold these, and the demo's: many people signing in at once in separate browsers, two sign-ins finishing at once in one browser (both kept when it already has an account; one kept and nothing left of the other when it has none), account sets that never join across browsers, one assertion presented many times at once, the stores under concurrent use, a session-revoked event about one person leaving another signed in, and the receiver's start, stop and subject calls.

## Errors

Every failure is a `WsFedError` with a `code`: `config`, `metadata`, `message` (not a sign-in response this relying party reads), `xml`, `signature`, `validation`, `replay`, `decryption`, `ssf` (the Shared Signals transmitter or stream) or `cache_key_unavailable` (a session-index or replay-cache key provider failed; nothing was deleted and the sign-in is refused). Log the message; tell the person only that sign-in failed.

## The command line

```sh
npx wsfed-caep-nodejs generate-keys --config wsfed.json   # a new RSA key and a self-signed certificate
npx wsfed-caep-nodejs metadata --config wsfed.json --out rp-metadata.xml
```

`generate-keys` writes where the configuration's `privateKey` and `certificate` point (or `--key`/`--cert`), refuses to replace them without `--force`, and takes `--cn`, `--days` (1095) and `--bits` (3072).

## API

| | |
|---|---|
| `RelyingParty.fromFile(path, overrides?, options?)` | Read a JSON configuration (paths relative to it) and load the IdP metadata. |
| `RelyingParty.create(config, { baseDir?, replayCache?, cacheKeyProvider?, legacyReplayKeys? })` | The same from an object. `cacheKeyProvider` (opt-in) keys the hash a shared `replayCache` is given; `legacyReplayKeys` (default true) also checks and records the raw id an earlier version uses, for a rolling upgrade. |
| `rp.login({ relayState?, forceAuthn?, freshness?, authenticationMethod?, homeRealm?, params? })` | A `wsignin1.0` request: `{ id, url, wctx }`. Redirect to `url`; keep `id`. `params` adds query parameters of the identity provider's own (e.g. `login_hint`). |
| `rp.handleReply({ method, url, body? }, { requestId? })` | Validate the sign-in response; resolves to a `WsFedLogin`. `body` is the raw form text or a parsed object. |
| `rp.isSignOutCleanup({ method, url, body? })` | Whether the request is `wsignoutcleanup1.0` (or `wsignout1.0`). |
| `rp.logout({ reply? })` | The `wsignout1.0` URL. |
| `rp.metadata()` | This relying party's federation metadata. |
| `rp.refreshMetadata()` | Read the IdP metadata again (a key rollover). |
| `rp.idp`, `rp.config` | What was read. |
| `MemoryReplayCache`, `ReplayCache` | The default replay cache, and the interface for a shared one (`checkAndRecord(id, expiresAt)`; `id` is a hash). |
| `MemorySessionIndex`, `MemorySessionStore`, `StoredSessionIndex`, `SessionStore` | The session index: in memory, or over a store of your own. Options `cacheKeyProvider`, `idleTimeout`, `absoluteLifetime`, `namespace`. [Session state](docs/token-cache.md). |
| `CacheKeyProvider`, `RandomCacheKeyProvider`, `StaticCacheKeyProvider` | Where the session state's keys come from: a random in-memory key by default, or keys every process holds. |
| `WsFedError` | Every failure. |

`WsFedLogin`: `nameId`, `nameIdFormat`, `nameQualifier`, `spNameQualifier`, `sessionIndex`, `sessionNotOnOrAfter`, `authnInstant`, `authnContextClassRef`, `attributes` (claim URI → values), `attributeFriendlyNames`, `issuer`, `realm`, `requestId`, `relayState`, `trustVersion` (`'2005/02'` or `'1.3'`), `encrypted`, `assertionId`, `notOnOrAfter`.

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
