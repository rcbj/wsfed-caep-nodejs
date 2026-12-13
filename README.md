# wsfed-caep-nodejs

A **WS-Federation relying party** for server-side Node.js applications, written in TypeScript and usable from JavaScript, and a demo app built on it. It sends the browser to the identity provider with `wsignin1.0`, asking for a **SAML 2.0 assertion**, receives the WS-Trust response at the reply URL, validates the assertion strictly and decrypts it when it is encrypted, and handles `wsignout1.0` and `wsignoutcleanup1.0`. A **CAEP and RISC receiver** (OpenID Shared Signals) ends the application's sessions when the identity provider revokes them. `"signals": false` turns that off. The default is on. Sign-in is unchanged. The relying party does not start a receiver; the demo does not start one when the flag is false. An optional `pep` section embeds iya-sts's remote PEP ([Using the remote PEP](docs/remote-pep.md)). It depends on `xml-crypto` and `@xmldom/xmldom`. The PEP's engine, `iya-pep`, is an optional peer dependency pinned to a commit: install it (`npm install github:rcbj/iya-pep-nodejs#<the pinned commit>`) to enable the PEP. Without it the library works, and a `pep` section is refused. It is not vendored.

It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/ws-federation.html)'s WS-Federation identity provider, and follows [`saml2-sp-nodejs`](https://github.com/rcbj/saml2-sp-nodejs)'s layout: the same thing, with WS-Federation in place of the SAML 2.0 HTTP bindings.

**Documentation:** <https://rcbj.github.io/wsfed-caep-nodejs/>

| Path | |
|---|---|
| [`packages/wsfed-caep-nodejs`](packages/wsfed-caep-nodejs) | The library, published to npm as [`wsfed-caep-nodejs`](https://www.npmjs.com/package/wsfed-caep-nodejs). [`examples/node-http.mjs`](packages/wsfed-caep-nodejs/examples/node-http.mjs) is a complete relying party in plain JavaScript. |
| [`demo`](demo) | A traditional server-rendered web application, run in one container. |
| [`scripts/configure-iya-sts.ts`](scripts/configure-iya-sts.ts) | The install script. Registers the demo on a running iya-sts as a WS-Federation relying party, writes the iya-sts listener CA trust chain to the file `idpCa` names, and reads iya-sts's federation metadata back. |

## Install

```sh
npm install wsfed-caep-nodejs
```

See the [package README](packages/wsfed-caep-nodejs/README.md) for the reference and the [server-side guide](packages/wsfed-caep-nodejs/docs/guide.md) for a walkthrough.

## Run the demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… WSFED_DEMO_USER_PASSWORD=… npm run configure-iya-sts   # key pair, metadata, registration on iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `wsfed-caep-nodejs-demo-user`. Unless `WSFED_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/wsfed-caep-nodejs-demo-user.password` (created mode 0600) and prints only that path, never the password. See [Running the demo](docs/demo.md) and [Setting up iya-sts](docs/configure.md).

## Embedded PEP

With an `ssf` block and signals on, the install script has the realm issue the receiver a TLS client certificate (`POST /admin-api/applications/issue-tls-client-certificate`, `keyAlg` `ec-p256`). The key is `demo/generated/ssf-client.key` (0600, decrypted with openssl, never printed) and the leaf and chain are `demo/generated/ssf-client.crt`. A re-run keeps a certificate the application still holds. Earlier versions pinned the relying party's self-signed certificate; those pins are removed by its SHA-256. A missing anchor, or a 403, does not stop the run.

`--pep [central|local]` (a bare `--pep` is `local`) also creates the PEP's service account `pep-wsfed-caep-nodejs-demo`, makes `demo/generated/pep-key.pem` (0600), binds it to the realm, adds the catalogue row `subject.acr` → `urn:example:acr`, enforces the application's own policy, and writes a `pep` section. The realm root is never touched. The display name stays `wsfed-caep-nodejs demo`. Whenever a test user exists, the script gives that user `attr1=abc123`. `GET /attribute-protected` permits that value. `GET /orders/42` permits a sign-in that carried an `acr`. Signed out, both pages are 401. A Permit is 200. A Deny and Unavailable are 403. [docs/remote-pep.md](docs/remote-pep.md) has the details.

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/wsfed.json` names the iya-sts TLS listener CA trust chain the library trusts when it reads the identity provider's metadata over HTTPS and calls the Shared Signals transmitter. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be the PEM itself. The library trusts every certificate in it, in addition to Node's own store, and still checks the host name against the listener certificate's subjectAltName.

`scripts/configure-iya-sts.ts`, the install script, writes that file on every run. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer (`scripts/trust-chain.mjs`). When the file already holds a chain, the fetch is verified against it; only when that chain cannot verify the server (no file yet, or a new CA) is the chain taken on first use, after checking that the leaf names the host and is the one the handshake presented, and that each certificate is signed by the next. It prints whether it verified, the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts (a development iya-sts makes a new CA when it restarts). `.dockerignore` admits only that file from `demo/generated`; the key pair and both metadata documents stay out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `idpCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both. The container does not refresh the chain at start. `node scripts/trust-chain.mjs --config demo/wsfed.json --idp https://localhost:8081` refreshes the file by hand. Compose mounts `demo/generated` (for the key, the certificate and the IdP metadata), which hides the image's copy behind the host's file.

**Plain http (#18).** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys and Shared Signals carry SETs and the bearer token. A URL with userinfo is never loopback, and a URL with whitespace or a control character is refused. The `WsFedError` keeps the fetch's code (`metadata`, `ssf`) and names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http; they are never fetched.

## Live sign-in

The unit suite is one image. It does not run as part of `docker build .` or `docker compose build`.

```sh
docker build --target test .
```

`python3 scripts/live_iya_sts.py` is the live half, on the host's Python. It starts a fresh iya-sts in memory mode unless `IYA_STS_URL` is already set (`IYA_STS_IMAGE` names an iya-sts image to start instead of building `main`). It copies this checkout to a scratch build context, builds the demo image there and runs the install script `node scripts/configure-iya-sts.ts` inside it, with `demo/generated` and `demo/wsfed.json` mounted, which writes the key pair, the IdP metadata, the `idpCa` chain, and, when signals are on, the realm-issued Shared Signals client identity. Then it builds the demo image again, checks the image carries the chain and nothing else from `demo/generated`, and starts it with the key, the certificate, the IdP metadata, and that client identity when it was written, one file each. It never rewrites `idpCa` or fetches the CA for the demo. Do not run node or npm on the host. `LIVE_STS_PORT` (default 18551) and `LIVE_DEMO_PORT` (default 18651) choose the ports. The script signs in, emits credential-change, then session-revoked, and requires `GET /live-status` to show both. That JSON is `signedIn`, `subject`, `receiver`, and `events` of `type` and `jti`. It has no tokens. session-revoked leaves `signedIn` false.

`--pep` (or `LIVE_PEP=1`) configures with `--pep central`, writes `demo/wsfed.pep-local.json`, mounts `pep-key.pem`, and checks central against local: both protected pages, then a policy change that arrives as `pep-policies-changed` (`via` is `event`). The result adds `pep.central` and `pep.local`. `scripts/live_ui.py` uses 18561 and 18661. `scripts/live_authzen.py` uses 18571 and 18671 and does not start iya-sts when this repository has no AuthZEN table.

iya-sts main sets the WS-Federation assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index finds nobody. The demo's event handler then ends the local sessions of the person the event names (its subject, else its email), and nobody else's. An event about a person who is not signed in to the demo ends nothing.

It never binds host port 3000, 8081, or 18481 to 18495. [`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) runs the unit image and then the live script at 06:07 UTC (`7 6 * * *`), and on `workflow_dispatch`. Push and pull-request CI stays in `tests.yml`.

## Develop

```sh
npm install
npm test
npm run build
```

Branch from `develop`. See [Development and releases](docs/development.md).

## Credentials

Every credential the library, the demo and its scripts use. Paths are relative to `demo/`. No script prints a key, a password or a secret: only paths. [docs/remote-pep.md](docs/remote-pep.md#credentials) is the PEP's half of this section.

### The application's own credentials

These are the relying party's own credentials, for its WS-Federation registration and sign-in and for its Shared Signals stream.

| Credential | What it is | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| WS-Federation key pair | An RSA key and a self-signed certificate. | `node scripts/configure-iya-sts.ts`, or `npm run generate-keys`, inside the demo image. The script does not run node on the host for the live suite. | `privateKey` → `generated/rp.key` and `certificate` → `generated/rp.crt`. | Decrypting encrypted assertions. It is also the receiver's TLS client identity when the configuration names no `ssf.clientCertificate`. | The registration is the realm and the reply URL. The install script writes `generated/rp-metadata.xml` and does not upload it. Earlier versions pinned this certificate for Shared Signals; the current one removes that. | Run `generate-keys` again inside the image, then the install script, then restart the demo. |
| Shared Signals client certificate | An EC P-256 key and a TLS client certificate (`clientAuth`, `urn:sts:application:<realm>`), with its chain. | iya-sts's realm tls-client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`), whenever signals are on. The one-time key is decrypted with openssl. `WSFED_SSF_CLIENT_KEY_PASSWORD` is never printed. | `ssf.clientKey` → `generated/ssf-client.key` (0600) and `ssf.clientCertificate` → `generated/ssf-client.crt` (leaf, then chain). | Mutual TLS on every call the receiver makes to `/ssf/*`. | iya-sts issued it, and the application's record lists it. | Delete the two files, then run the install script again and restart the demo. A re-run keeps a certificate the application still holds. |
| Fallback: the WS-Federation key pair at `/ssf/*` | The row above's key pair, presented when `ssf.clientCertificate` and `ssf.clientKey` are absent. | (as above) | (as above) | Mutual TLS at `/ssf/*`. | Only if an administrator trusts that self-signed certificate. The install script no longer sets this up. | (as above) |
| Test user's password | The password of `wsfed-caep-nodejs-demo-user` (`--test-user`). | `WSFED_DEMO_USER_PASSWORD` when set; otherwise iya-sts generates one. | `generated/wsfed-caep-nodejs-demo-user.password` (0600), written only when iya-sts generated it. Only the path is printed. | Signing in at iya-sts's sign-in page. | It is iya-sts's directory entry. | Set `WSFED_DEMO_USER_PASSWORD` and run the install script again. |
| `attr1` | The realm's custom attribute, value `abc123` on the test user. | The install script, whenever a test user exists. Defining it uses `admin:read admin:security`. | iya-sts's directory. | `GET /attribute-protected`. | The attribute policy and the user's entry. | Run the install script again. |
| Session cookies | HMAC over `aset` (the account set) and `wsfed_pending` (the outstanding sign-in). | The demo, 32 random bytes, or `SESSION_SECRET`. | Memory only. | The browser's account set. | It doesn't. | Every restart, unless `SESSION_SECRET` is set. |

The live script makes its own users and passwords for each run and keeps them in memory. They reach containers as `-e NAME`.

### The embedded PEP's credentials

The PEP is a separate client of iya-sts. [docs/remote-pep.md](docs/remote-pep.md#credentials) has the details.

| Credential | What it is | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| The PEP's service account | `pep-wsfed-caep-nodejs-demo` (`--pep-name`): a service account with no password, owned by `admin-write`, a member of `remote-peps`. | The install script (`--pep`), only when it does not exist. | iya-sts's directory; the `pep` section's `name`. | Being the PEP. | Kept on every run. |
| The PEP's key | An EC P-256 key. | `openssl genpkey` inside the install script. Only its certificate request is sent. | `pep.assertionKey` → `generated/pep-key.pem` (0600). Never printed and never in the image. | Signing the PEP's assertion and its DPoP proofs. | `--pep` keeps an existing key. Delete the file and run `--pep` again to replace it. |

The library refuses a PEP key whose thumbprint is the relying party's `privateKey` or the receiver's TLS client key, including `ssf.clientKey`.

### Install-time only

| Credential | What it is | Where it lives | Used for |
|---|---|---|---|
| The management client's secret | The secret of iya-sts's `sts-api-client`. | `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`, in the environment of `scripts/configure-iya-sts.ts`. Never written to a file or printed. | `client_credentials` with `admin:read admin:write`. A second token, `admin:read admin:security`, is minted only for the call that defines `attr1`. |

Neither the demo nor the library ever sees this secret.

### Trust material

All of it is public.

| What | Where | What it verifies |
|---|---|---|
| iya-sts's listener CA chain | `idpCa` → `generated/idp-ca.pem`, written on every run and copied into the demo image. | iya-sts's TLS certificate, for metadata, Shared Signals, and the PEP (`tlsCa` defaults to `idpCa`). |
| The identity provider's metadata | `idpMetadata` → `generated/idp-metadata.xml`. | The signature on every security token. |
| The transmitter's JWKS | Fetched at run time from `jwks_uri`. | The signature on every Security Event Token. |
| The relying party's metadata | `generated/rp-metadata.xml`. | Nothing here. It is for an identity provider that wants this relying party's encryption certificate. |

### Development and product iya-sts

- **Realm-issued certificates work in both modes.** A certificate iya-sts issues chains to its Service Root. Nothing has to be pinned in the process-wide client-certificate trust store.
- **Why not pin the RP's certificate.** That trust store is process-wide. A self-signed certificate added there is trusted for every realm and ties the Shared Signals identity to the WS-Federation key pair. The install script has the realm issue a certificate and removes the anchor earlier versions added.
- **Development checks fewer passwords.** iya-sts's development sign-in page checks no password: the username is the identity. Product checks the test user's password.
- **The PEP's credential is the same in both modes:** its certified key and the `remote-peps` membership.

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

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
