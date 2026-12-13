# wsfed-caep-nodejs

A **WS-Federation relying party** for server-side Node.js applications: the passive requestor profile of WS-Federation 1.2 (`wsignin1.0`, `wsignout1.0`, `wsignoutcleanup1.0`), with the token a **SAML 2.0 assertion**, validated strictly and decrypted when it is encrypted, and a **CAEP and RISC receiver** that ends the application's sessions when the identity provider says so. Written in TypeScript, usable from JavaScript (ESM, or `require()` on Node 24.22.1+). Runtime dependencies: [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) (an optional peer dependency pinned to a commit, needed only for a `pep` section, which is refused without it). Everything else is `node:crypto` and `node:https`.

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
| `privateKey`, `certificate` | — | A key and its certificate (file paths relative to the configuration file, or the PEM): RSA of 2048 bits or more, EC P-256/P-384/P-521, or ML-KEM-512/768/1024 (see [Encryption algorithms](#encryption-algorithms); iya-sts refuses EC in metadata until rcbj/iya-sts#2710). Encrypted assertions are decrypted with it, the metadata publishes it as the encryption key, and the Shared Signals receiver presents an RSA or EC pair as a TLS client certificate when `ssf.clientCertificate` is unset. WS-Federation itself signs nothing. |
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
- **The assertion's signature, always required**, against the identity provider's own certificates from its metadata, never against a certificate the message carries. In WS-Federation the response around the assertion is not signed, so the assertion's signature is the only one. The methods, and the key each needs, are under [Signature algorithms](#signature-algorithms). It must be an enveloped signature of the assertion: one reference, to its ID, with only the enveloped and canonicalization transforms.
- **What was signed is what is read.** Once the signature verifies, the assertion is parsed from the XML that was signed, so a forged element beside it is not seen.
- **The assertion**: the identity provider as Issuer; a bearer `SubjectConfirmation` that has not expired, has no `NotBefore`, and has no `InResponseTo` (there was no AuthnRequest; one that answers a SAML request belongs to a SAML Web SSO exchange, not to this one) and whose `Recipient`, if the identity provider sets one, is the reply URL; `Conditions` in their time window; this realm in every `AudienceRestriction`; an `AuthnStatement`, its `SessionNotOnOrAfter` not passed.
- **Once only**: the assertion's ID is remembered until it could no longer be presented. The default `MemoryReplayCache` is one process's. Give `RelyingParty` a shared `replayCache` when the application runs several.

## Signature algorithms

### Verified

Everything this library verifies, by its exact identifier. An algorithm not in these tables is refused.

#### JWS

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens | `crv` P-256; signature `r \|\| s`, 64 octets |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens | `crv` P-384; signature `r \|\| s`, 96 octets |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens | `crv` P-521; signature `r \|\| s`, 132 octets |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens | `crv` secp256k1; signature `r \|\| s`, 64 octets |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 or Ed448 | Security Event Tokens | the key's `crv` decides which; an OKP key on another curve is not a candidate |
| `Ed25519` | EdDSA on Ed25519, fully specified (RFC 9864) | Security Event Tokens | `crv` Ed25519 only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key (RFC 9964) whose `alg` is ML-DSA-44 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-65 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-87 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHA2-128s; draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHAKE-128s; draft name |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 and Ed25519 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 and Ed25519 | Security Event Tokens | -03 name (dropped from -07) |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 and Ed448 | Security Event Tokens | -03 name (dropped from -07) |

#### XML Signature

| Algorithm (SignatureMethod URI) | Kind | Verified on | Notes |
|---|---|---|---|
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | RSA PKCS#1 v1.5, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | RSA PKCS#1 v1.5, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | RSA PKCS#1 v1.5, SHA-512 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | ECDSA, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | ECDSA, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | ML-DSA-44 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-44 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | ML-DSA-65 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-65 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | ML-DSA-87 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-87 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (FIPS 205), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | SLH-DSA-SHA2-128s certificate key (RFC 9909) |

- **XML keys.** The identity provider's certificates come from its metadata, never from the message. A metadata certificate may hold an RSA key (2048 bits or more), an EC key on P-256, P-384 or P-521, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, or an SLH-DSA-SHA2-128s key; each method runs only with a key of its own kind. Digests: SHA-256, SHA-384, SHA-512.
- **The `http://www.w3.org/2026/08/xmldsig-more#` URIs** are those of draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change.
- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 encoding (ECDSA public key `0x04 || x || y`, DER signature) and the -03 encoding (`x || y`, `r || s`) are both accepted. Both halves must verify; the ML-DSA half uses the algorithm's label as its FIPS 204 context. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names, not in -07. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the SLH-DSA and composite names are draft names and may change.
- **JWS keys.** The key is chosen by `kid` from the transmitter's JWKS, never from the token, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an AKP key's `alg` (required). A key whose `use` is not `sig` is not a candidate. RSA keys under 2048 bits are refused.
- **Refused.** `alg` `none`; HS256, HS384 and HS512 (a transmitter signs with its private key); a JWS header with `crit`; XML Signature with SHA-1 (rsa-sha1, ecdsa-sha1, a SHA-1 digest), HMAC or DSA.
- **Runtime.** Every signature is checked with `node:crypto` and the OpenSSL 3.5 bundled with Node.js; no other cryptography library. `xml-crypto` (MIT) and `@xmldom/xmldom` (MIT) parse and canonicalize the XML, with xml-crypto's own signature methods replaced by this library's (`src/xml-algorithms.ts`). **Node.js 24.22.1 or later** (`engines` `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497). Every signature algorithm works from Node.js 24.8.0 (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite on 24.22.1 as well as in the Node 26.13.1 image.
- **iya-sts ECDSA (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a RequestSecurityTokenResponse (in WS-Federation it always is), because iya-sts omits the exclusive canonicalization transform. This library follows XML Signature and does not work around it.
- **Interop.** Every algorithm above is verified against vectors made by iya-sts's own signer, in `packages/wsfed-caep-nodejs/test/fixtures/sig-interop`: `packages/wsfed-caep-nodejs/test/sig-interop.test.ts` (JWS, also through the SET receiver) and `packages/wsfed-caep-nodejs/test/sig-interop-xml.test.ts` (XML Signature). Each fails if an algorithm on the library's list has no passing vector.

### Signed by the library

This library signs nothing in WS-Federation. A `wsignin1.0` or `wsignout1.0` request is a plain URL (the passive requestor profile has no request signature), and the relying party's federation metadata (`writeRpMetadata`) is not signed. Its key pair is for decryption and, optionally, for TLS.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| The certificate made by `createSelfSignedKeyPair` and `npx wsfed-caep-nodejs generate-keys` (`src/x509.ts`) | `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) for an RSA key, self-signed; `ecdsa-with-SHA256` / `-SHA384` / `-SHA512` (1.2.840.10045.4.3.2 / .3 / .4) for EC P-256 / P-384 / P-521, self-signed; for an ML-KEM key, which cannot sign, `sha256WithRSAEncryption` by a throwaway RSA-3072 key that is discarded (issuer `<cn> issuer`) | `rsa` | `--type rsa` (3072 bits by default; `--bits` 2048, 3072 or 4096; keyUsage `digitalSignature`, `keyEncipherment`), `ec-p256`, `ec-p384`, `ec-p521` (keyUsage `digitalSignature`, `keyAgreement`), `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` (keyUsage `keyEncipherment`, RFC 9935) | `--type`, `--bits` / `type`, `bits` |
| The Shared Signals receiver's mutual TLS (`ssf.clientCertificate` and `ssf.clientKey`, else the relying party's key pair when it is RSA or EC) | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL) with the scheme TLS negotiates; the library itself signs nothing | — | the certificate's key (EC P-256 from the realm's TLS client CA in the demo, or the RSA or EC key pair; an ML-KEM key pair is no TLS identity) | `ssf.clientCertificate`, `ssf.clientKey` |

The embedded PEP's RFC 7523 assertion and DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

The library decrypts; it never encrypts. Everything is `node:crypto` (`decryptElement` in `src/encryption.ts`), with the relying party's `privateKey`, whose type picks the key management:

| `privateKey` | Key management accepted | Refused when the configuration is read |
|---|---|---|
| RSA, 2048 bits or more | RSA-OAEP key transport: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (SHA-1, MGF1-SHA-1), `http://www.w3.org/2009/xmlenc11#rsa-oaep` with `DigestMethod` `http://www.w3.org/2000/09/xmldsig#sha1` (the default), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`, and `xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default), `#mgf1sha256`, `#mgf1sha384` or `#mgf1sha512`, the two chosen independently (OAEP is decoded by the library over the raw RSA result); `OAEPparams` is the label | RSA under 2048 bits |
| EC P-256, P-384 or P-521 (named by the key's OID) | `http://www.w3.org/2009/xmlenc11#ECDH-ES` key agreement (`xenc:AgreementMethod` in the `EncryptedKey`'s `KeyInfo`; the originator's `dsig11:ECKeyValue` must be on the key's curve), `http://www.w3.org/2009/xmlenc11#ConcatKDF` with `DigestMethod` SHA-256, SHA-384 or SHA-512 (`AlgorithmID`, `PartyUInfo`, `PartyVInfo`, `SuppPubInfo`, `SuppPrivInfo` as XML Encryption 1.1 defines them), and the derived key unwrapping the content key with `http://www.w3.org/2001/04/xmlenc#kw-aes128`, `#kw-aes192` or `#kw-aes256` (RFC 3394) | any other curve (secp256k1, brainpool) |
| ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (FIPS 203; certificate SPKI `id-alg-ml-kem-*`, RFC 9935) | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` (the key's own), with `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`: the shared secret from decapsulating the `CipherValue` (which must be the parameter set's ciphertext length) is the HKDF input key, `HKDFParams` `PRF` `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256` (what iya-sts writes), `#hmac-sha384` or `#hmac-sha512`, `Salt` (absent: zeros), `Info`, and `KeyLength`, which must be the content cipher's key length; the HKDF output is the content key (nothing is wrapped). This is iya-sts's form (draft-eastlake-rfc9231bis-xmlsec-uris; XML Encryption 1.1 has no KEM) | — |
| anything else (Ed25519, X25519, ML-DSA, DSA) | — | refused |

**Decrypted (received).** The decrypted assertion must still carry its own valid signature. No JWE is decrypted: a Security Event Token must be a compact JWS.

| What | Content encryption | Refused | Config |
|---|---|---|---|
| An `EncryptedAssertion` in the `RequestedSecurityToken`, or a bare `xenc:EncryptedData` there (how AD FS encrypts a WS-Federation token); an `EncryptedID` in the assertion's `Subject`; an `EncryptedAttribute` in an `AttributeStatement`. The `EncryptedKey` may be in the `EncryptedData`'s `KeyInfo` or beside it; when there are several, the first that opens with this key is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag). With `allowCbcEncryption`: `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-byte IV; XML Encryption padding: only the last octet, the pad length 1 to 16, is read, the other pad octets may be anything). The content key must be the cipher's length | AES-CBC unless `allowCbcEncryption` is on (it is unauthenticated); RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`); a key management that is not the key's type; DH; 3DES (`tripledes-cbc`); any other URI | `privateKey` and `certificate` (both or neither). `wantAssertionsEncrypted` (default `false`) refuses an assertion that is not encrypted. `allowCbcEncryption` (default `false`). Something encrypted with no `privateKey` configured fails with `decryption` |

**One error.** Every decryption failure (a wrong key, a key of the wrong type, a bad tag, bad CBC padding, an unknown algorithm, CBC without the opt-in) is the same `WsFedError` with code `decryption` and the message `the encrypted XML could not be decrypted` (`DECRYPTION_FAILED`), so that a sender learns nothing about why; the reason is the error's `cause`, for the relying party's own log.

**Encrypted (sent):** nothing.

**Published:** with a key pair, `writeRpMetadata` puts the certificate in `<md:KeyDescriptor use="encryption">` with exactly what the library accepts with that key (`encryptionMethods`): `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `#aes192-gcm`, `#aes128-gcm`, then, with `allowCbcEncryption` only, `http://www.w3.org/2001/04/xmlenc#aes256-cbc`, `#aes192-cbc`, `#aes128-cbc`, then, for RSA, `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`; for EC, `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2001/04/xmlenc#kw-aes256`, `#kw-aes192`, `#kw-aes128`; for ML-KEM, the key's `http://www.w3.org/2026/08/xmldsig-more#ml-kem-*`. iya-sts ignores `md:EncryptionMethod` and chooses by the certificate's key type.

**With iya-sts.** iya-sts encrypts to the metadata's encryption certificate: AES-256-GCM (default) or AES-128-GCM content; RSA-OAEP for an RSA key, ML-KEM with HKDF-SHA256 for an ML-KEM key. **An EC encryption key in the metadata makes iya-sts refuse the whole metadata until [rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)**: with an EC key, have the operator set the realm's `samlEncryptionCertificate` for this relying party instead of importing the metadata (iya-sts then encrypts by ECDH-ES, which this library decrypts). To make an ML-KEM key pair: `npx wsfed-caep-nodejs generate-keys --config wsfed.json --type ml-kem-768`; or with OpenSSL 3.5, `openssl genpkey -algorithm ML-KEM-768 -out rp.key`, `openssl pkey -in rp.key -pubout -out rp.pub`, then a certificate for it signed by any CA key, for example a throwaway RSA one: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key`, `openssl req -new -x509 -key ca.key -subj /CN=ca -out ca.crt`, `openssl x509 -new -force_pubkey rp.pub -subj /CN=rp -CA ca.crt -CAkey ca.key -ext keyUsage=critical,keyEncipherment -days 1095 -out rp.crt`. `test/xmlenc.test.ts` decrypts every assertion iya-sts made for the vectors in `test/fixtures/outbound-xmlenc` (ML-KEM-512/768/1024, RSA-OAEP both forms, ECDH-ES P-256) and every key management and content cipher above, and fails if one has no passing test.

TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** the `wctx` request id, 20 random bytes from `node:crypto` `randomBytes`; Reference digests `sha256`, `sha384`, `sha512` (SHA-1 refused) in XML signature verification; the PEP-key check's RFC 7638 SHA-256 thumbprint; the generated certificate's subjectKeyIdentifier, SHA-1 of the public key (RFC 5280 method 1, an identifier, not a signature).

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
- **Every SET is verified before anything acts on it**: the signature against the transmitter's JWKS (any algorithm under [Signature algorithms](#signature-algorithms); the key is chosen by `kid`, never from the token, and must fit the algorithm), `iss`, `aud` (the stream's), `typ` and `jti`. A SET is acknowledged only once handled. One it refuses is reported in `setErrs` and changes nothing.
- **Matching events to sessions.** `track()` records three things from the sign-in:
  - the person's subject, read from the claim `subjectAttribute` names, which defaults to the `nameidentifier` claim iya-sts and AD FS issue (`urn:uuid:…` on iya-sts);
  - their email address (the `emailaddress` claim, among others);
  - the IdP session, the assertion's `SessionIndex`, which is the session id a CAEP event names.

  A `session-revoked` naming an IdP session ends only the local sessions started from it. An account event (`account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked`) ends all of the person's local sessions. `endOn` changes which types end sessions; every event also goes to the `on(type)` handlers.
- **Handlers, one per event type.** `on(EVENT.x, handler)` for any of CAEP's eight and RISC's fourteen types (`EVENT`, `CAEP_EVENTS`, `RISC_EVENTS`), or `'*'` for all. Handlers run after the SET is verified and before it is acknowledged. One that throws is logged, and the SET is still acknowledged. **[Handling CAEP and RISC events](docs/signals.md)** lists every type, its members, its default and a handler for each.
- **Several processes.** The default `MemorySessionIndex` is one process's memory. Give every process the same `sessionIndex` (a table, Redis), and run the receiver in one of them, so an event ends sessions wherever they were created.
- **Authentication.** Use `tls.cert`/`tls.key` (mutual TLS), or `headers()` to supply an `authorization` header for a transmitter that wants a token.

## Concurrency and sharing

Make one `RelyingParty` and one `SignalsReceiver` when the application starts, and share them across every request. Node runs them on one thread, but their operations interleave at every `await`, and they are written for that:

- **`RelyingParty`** may serve any number of concurrent sign-ins. `login()` and `handleReply()` keep no per-person state on the object; what belongs to one browser (the request `id`) is the caller's to keep with that browser, and `handleReply()` checks it. Its replay cache records an assertion once, so of any number of concurrent replies carrying one assertion exactly one is accepted. A `ReplayCache` of your own must keep that: `checkAndRecord` is atomic.
- **`SignalsReceiver`** may be shared by every request: `track()` and `untrack()` from any number of sign-ins and sign-outs at once. Add Subject and Remove Subject for one person run one at a time, each deciding from the session index as it is at its turn, so the stream follows whether the person still has a session here. `start()` is re-entrant (concurrent calls share one start), `stop()` during a start wins, and `stop()` then `start()` while a poll is in flight leaves one poll loop. Sessions tracked before `start()` get their Add Subject when it starts.
- **`MemorySessionIndex` and `MemoryReplayCache`** are one process's memory, safe under concurrent use within that process. Several processes need one shared index and replay cache (a table, Redis); a `SessionIndex` of your own is called concurrently and must tolerate it.
- **Per browser, never shared:** the `WsFedLogin` a sign-in resolves to, and the request `id` kept until the browser returns. Keep each in that browser's own session; never in a process-wide "current user".

The tests named `concurrency:` hold these, and the demo's: many people signing in at once in separate browsers, two sign-ins finishing at once in one browser (both kept when it already has an account; one kept and nothing left of the other when it has none), account sets that never join across browsers, one assertion presented many times at once, the stores under concurrent use, a session-revoked event about one person leaving another signed in, and the receiver's start, stop and subject calls.

## Errors

Every failure is a `WsFedError` with a `code`: `config`, `metadata`, `message` (not a sign-in response this relying party reads), `xml`, `signature`, `validation`, `replay`, `decryption` or `ssf` (the Shared Signals transmitter or stream). Log the message; tell the person only that sign-in failed.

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
| `RelyingParty.create(config, { baseDir?, replayCache? })` | The same from an object. |
| `rp.login({ relayState?, forceAuthn?, freshness?, authenticationMethod?, homeRealm?, params? })` | A `wsignin1.0` request: `{ id, url, wctx }`. Redirect to `url`; keep `id`. `params` adds query parameters of the identity provider's own (e.g. `login_hint`). |
| `rp.handleReply({ method, url, body? }, { requestId? })` | Validate the sign-in response; resolves to a `WsFedLogin`. `body` is the raw form text or a parsed object. |
| `rp.isSignOutCleanup({ method, url, body? })` | Whether the request is `wsignoutcleanup1.0` (or `wsignout1.0`). |
| `rp.logout({ reply? })` | The `wsignout1.0` URL. |
| `rp.metadata()` | This relying party's federation metadata. |
| `rp.refreshMetadata()` | Read the IdP metadata again (a key rollover). |
| `rp.idp`, `rp.config` | What was read. |
| `MemoryReplayCache`, `ReplayCache` | The default replay cache, and the interface for a shared one (`checkAndRecord(id, expiresAt)`). |
| `WsFedError` | Every failure. |

`WsFedLogin`: `nameId`, `nameIdFormat`, `nameQualifier`, `spNameQualifier`, `sessionIndex`, `sessionNotOnOrAfter`, `authnInstant`, `authnContextClassRef`, `attributes` (claim URI → values), `attributeFriendlyNames`, `issuer`, `realm`, `requestId`, `relayState`, `trustVersion` (`'2005/02'` or `'1.3'`), `encrypted`, `assertionId`, `notOnOrAfter`.

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
