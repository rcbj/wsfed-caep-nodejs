# wsfed-caep-nodejs

A WS-Federation 1.2 passive-requestor relying party for a traditional Node.js application, and a CAEP and RISC receiver. It sends the browser with `wsignin1.0`, asks for a SAML 2.0 assertion, validates that assertion strictly, decrypts it when it is encrypted, and handles `wsignout1.0` and `wsignoutcleanup1.0`. It is TypeScript, usable from JavaScript. Runtime dependencies are `jose`, `xml-crypto`, `xml-encryption` and `@xmldom/xmldom`. `iya-pep` is an optional peer dependency pinned to a commit (`IYA_PEP_SPEC` in `src/pep.ts`, `peerDependencies`, `devDependencies`, `demo/package.json` and the lockfile name the same commit; a test holds them together). It is imported only when a configuration has a `pep` section, and a `pep` section without it is refused. The decision is the package's `Decision`: `wsfed-caep-nodejs/pep` (`src/pep-package.ts`) re-exports the class, and the main entry restates its type, since a consumer without the optional package type-checks the main entry's `.d.ts` (npm-publish.yml's Pack step does, with `skipLibCheck` off). No exported declaration the main entry reaches may name `iya-pep`; compile-time checks at the end of `src/pep.ts` hold the restated types equal to the package's. The engine is not vendored. `httpStatus()` is 200 only for a Permit.

`"signals": false` turns CAEP and RISC off. The default is on, and a configuration that omits `signals` keeps receiving events. Sign-in is unchanged. The relying party does not start a receiver by itself. The demo does not start one when the flag is false, even if `ssf` is set, and does not require transmitter metadata. `scripts/configure-iya-sts.ts` does not register SSF roles then.

It follows the layout of [saml2-sp-nodejs](https://github.com/rcbj/saml2-sp-nodejs), with WS-Federation in place of the SAML 2.0 HTTP bindings. `packages/wsfed-caep-nodejs/examples/node-http.mjs` is a complete relying party in plain JavaScript.

Documentation: <https://rcbj.github.io/wsfed-caep-nodejs/>. The license is the MIT License in `LICENSE`. The Business Source License used by iya-sts does not apply here.

Node.js 24.22.1 or later. The package engines field and `.nvmrc` say 24.22.1, the release that fixes HTTP2Shell (CVE-2026-111497). Node.js 24.8.0 is the oldest whose node:crypto verifies every signature algorithm on the list (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite with `docker build --target test` in the Node 26.13.1 image, and the `floor` job of `tests.yml` runs the same test stage on `node:24.22.1-alpine`. Do not lower the floor below either.

Signature algorithms: every JWS and XML Signature algorithm the library verifies is in one "Signature algorithms" section, the same in the root `README.md`, `packages/wsfed-caep-nodejs/README.md` (the site's reference page) and `docs/index.md`. `test/sig-interop.test.ts` and `test/sig-interop-xml.test.ts` hold it: each fails if `ALGS` (`src/ssf/jws.ts`) or `METHODS` (`src/xml-algorithms.ts`) lists an algorithm with no passing vector. Change the code, the vectors and the three sections together. The same three places carry *Signed by the library* (nothing in WS-Federation; only the `generate-keys` certificate, `src/x509.ts`) and *Encryption algorithms* (what `src/encryption.ts` decrypts and refuses, and what `writeRpMetadata` in `src/metadata.ts` advertises); change them with that code. Decryption keys are RSA (2048 bits or more, RSA-OAEP), EC P-256/384/521 (ECDH-ES, ConcatKDF, AES-KW) or ML-KEM-512/768/1024 (iya-sts's HKDF form); AES-CBC only with `allowCbcEncryption`; every failure is one error, `DECRYPTION_FAILED`. EC in metadata is refused by iya-sts until rcbj/iya-sts#2710. `test/xmlenc.test.ts` decrypts iya-sts's vectors (`test/fixtures/outbound-xmlenc`) and, through its own encryptor (`test/xmlenc-encrypt.ts`), every accepted method, with a guard; `generate-keys --type` makes every key type. The package README's former *Encryption* section is now *Encryption algorithms*.

## Cryptography: one algorithm table, two providers

`src/crypto/algorithms.ts` is the only place a provider is chosen. Every JWS `alg`, XML SignatureMethod, Reference digest, XML Encryption key management and content cipher is one row, `standard` or `iya`. `standard` is jose (JWS), xml-crypto's own methods and digests (XML Signature) and xml-encryption (XML Encryption); `iya` is `src/crypto/iya/`, the code the library had before, moved and trimmed to what no released library version supports (post-quantum, composites, ES256K, Ed448, JWS ML-DSA while Node.js marks Web Cryptography ML-DSA experimental, rsa-sha384, ECDSA, the SHA-384 digest, ECDH-ES, ML-KEM, an OAEP SHA-384 digest, AES-192, AES-CBC). `src/crypto/providers.ts` is the two interfaces, `src/crypto/standard.ts` the standard adapter, `src/crypto/route.ts` from a row to an implementation. The policy (which algorithms are accepted, key choice and sizes, the refusals, the one decryption error, the anti-wrapping checks in `src/signature.ts`) stays in `src/ssf/jws.ts`, `src/xml-algorithms.ts`, `src/signature.ts` and `src/encryption.ts`, above both providers. jose and xml-encryption have no extension point, so those callers dispatch on the `alg` or the method URIs; XML Signature methods are registered through xml-crypto's `SignatureAlgorithms` and `HashAlgorithms`, built once at load and frozen. xml-encryption decrypts key and content in one call, so a decryption is `standard` only when both its rows are; it is given an EncryptedData and EncryptedKey rebuilt from the validated elements (it matches children by local name alone), and its insecure-algorithm check is never turned off. To move a row: change its provider, update `IYA_ROWS` in `test/algorithm-table.test.ts`, and run the row's interop vectors. Only released library versions count; a draft algorithm stays `iya` because the library pins the draft's wire format itself. SAML 1.1 assertions are refused, so the signed element's ID is always `ID`; never pass xml-crypto an `idAttribute`.

## Layout

| Path | What it is |
|---|---|
| `packages/wsfed-caep-nodejs` | The library published to npm as `wsfed-caep-nodejs`. Source is `src/` (`relying-party.ts`, `token.ts`, `metadata.ts`, `signature.ts`, `encryption.ts`, `x509.ts`, `pep.ts`, `cache-crypto.ts`, `replay.ts`, `ssf/`). `cache-crypto.ts` seals session-index entries (AES-256-GCM from node:crypto) and hashes every slot; `ssf/session-index.ts` holds `MemorySessionIndex`, `MemorySessionStore` and `StoredSessionIndex`; `docs/token-cache.md` documents them and every default. Tests and the stub identity provider are `test/`. `examples/node-http.mjs` is the plain-JavaScript sample. `npm run build` writes `dist/`. |
| `demo` | The server-rendered demo. `demo/server.ts` and `demo/public/`. Config is `demo/wsfed.json`. |
| `scripts` | `configure-iya-sts.ts`, the install script, registers the relying party on iya-sts, writes the listener CA trust chain to the file `idpCa` names, issues the receiver's TLS client certificate (`issue-tls-client-certificate`) when signals are on, retires a previously pinned RP certificate, gives a test user `attr1=abc123`, and with `--pep` writes the embedded PEP (service account, `generated/pep-key.pem` at 0600, catalogue `subject.acr`, the application's own policy, a `pep` section). It runs with `node` inside the demo image, which has openssl for the key and for decrypting the client key. `trust-chain.mjs` holds `saveTrustChain()`. `live_iya_sts.py` is the host Python live sign-in (`--pep`, and `--ui` / `--authzen`). `live_ui.py` and `live_ui_browser.py` drive the protected pages. `live_authzen.py` skips when there is no AuthZEN table. `redirects.mjs` rewrites a loopback URL onto `PORT`. `version.mjs` stamps the published version. |
| `docs` | The GitHub Pages site. |
| `tools/apidocs` | TypeDoc. It is outside the npm workspace. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

The root `package.json` is a private workspace. Committed manifests stay at `M.N.0` from the root `VERSION` file.

## Usage

```sh
npm install wsfed-caep-nodejs
```

```ts
import { RelyingParty, WsFedError } from 'wsfed-caep-nodejs';

const rp = await RelyingParty.fromFile('wsfed.json');
const request = rp.login({ relayState: '/' });
// redirect the browser to request.url
const who = await rp.handleReply({ method: req.method, url: req.url, body }, { requestId });
```

Keep `request.id` with the browser until it returns. The package README and `packages/wsfed-caep-nodejs/docs/guide.md` are the reference.

## Tests

```sh
docker build --target test .
```

The test stage runs `npm test`, `npm run build`, a CommonJS `require()` and an ESM `import` of the built package, `node --check` of `examples/node-http.mjs`, and the manifest check. `npm test` runs `node:test` on the TypeScript sources in `packages/wsfed-caep-nodejs/test` and on `scripts/*.test.ts`. The library tests use the stub identity provider in `test/stub-idp.ts`. `test/sig-interop.test.ts` and `test/sig-interop-xml.test.ts` run iya-sts's interop vectors (`test/fixtures/sig-interop`, generated by iya-sts's signer; data only): every SET algorithm through `verifyCompactJws` and the receiver's poll, and every XML SignatureMethod through `verifySigned` with the certificate read from metadata. Each fails if a listed algorithm has no passing vector. `test/algorithm-table.test.ts` lists every `iya` row of the algorithm table with the library release expected to take it, probes xml-crypto for each XML Signature row, and runs both providers at once from a barrier. No algorithm depends on the runtime: the list is fixed, and the engines floor has them all. `version:check` fails unless every manifest is `M.N.0`. The test stage is not a parent of the demo image, so `docker build .` and `docker compose build` do not run it. Do not run node or npm on the host for the suite.

`.github/workflows/tests.yml` runs that build on every push and pull request, then builds the demo image. The demo job publishes host port 3000. Do not run it while a demo is already bound there.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:${PORT}/healthz`.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… WSFED_DEMO_USER_PASSWORD=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `wsfed-caep-nodejs-demo-user`. Unless `WSFED_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/wsfed-caep-nodejs-demo-user.password` (created mode 0600) and prints only that path, never the password.

A loopback realm and reply URL follow `PORT` in the running server and in `scripts/configure-iya-sts.ts`. The metadata file is built from those rewritten values, not from the on-disk `localhost:3000` file alone. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. A different port is a different realm, so run `configure-iya-sts` again after changing `PORT`. The previous `:3000` registration stays on iya-sts. `pollIntervalMs` is a millisecond pause, not a port.

`GET /live-status` is JSON: `signedIn`, `subject` (the username, not the opaque sub), `receiver`, `events` (`type` and `jti`), and `pep` when a PEP is configured. No tokens. `python3 scripts/live_iya_sts.py` signs the demo in to a fresh iya-sts and checks that JSON. `IYA_STS_URL` uses one already running; `IYA_STS_IMAGE` starts a fresh container from that image instead of cloning and building `main`. It copies the checkout to a scratch build context, builds the demo image there, and runs the install script `node scripts/configure-iya-sts.ts` in it, with `demo/generated` and `demo/wsfed.json` mounted, which writes the key pair, the IdP metadata, the `idpCa` chain, and the realm-issued client identity. Then it builds the demo image again, checks it carries that chain (and nothing else from `demo/generated`), and runs it on `LIVE_DEMO_PORT` (default 18651) with host networking and those files mounted one each, plus `ssf-client.key`, `ssf-client.crt`, and, with `--pep`, `pep-key.pem`. It never rewrites `idpCa` or fetches the CA for the demo. iya-sts is published on `127.0.0.1:LIVE_STS_PORT` (default 18551). `--pep` checks central against local (both pages, then a policy change via `pep-policies-changed`) and adds `pep.central` and `pep.local`. `live_ui.py` uses 18561/18661. `live_authzen.py` uses 18571/18671 and exits before starting iya-sts when there is no table. Use a fresh iya-sts for every run. Do not run node or npm on the host for it. Its Driver logs no request URL or status: CodeQL treats anything after the password POST as derived from the password. Every `ssl` context it makes has a TLS 1.2 minimum.

iya-sts main sets the assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index finds nobody. The event handler then ends the sessions of the person the event names (subject, else email), never anyone else's; an event about nobody signed in here ends nothing. session-revoked leaves that person's `signedIn` false. The protected pages decide for the account in the URL (`/u/<a>/attribute-protected`, `/u/<a>/orders/<id>`); the top-level paths decide only when the browser holds one account, and answer 300 with a link per account otherwise. `scripts/demo-concurrency.test.ts` starts `demo/server.ts` against the library's sources (`scripts/demo-src-hooks.mjs`), the stub identity provider and `test/stub-transmitter.ts`, and drives it from many cookie jars at once; `packages/wsfed-caep-nodejs/test/concurrency.test.ts` is the library's half. Both run in `npm test`.

`.github/workflows/nightly.yml` runs `docker build --target test .` and then `python3 scripts/live_iya_sts.py` at 06:07 UTC (`7 6 * * *`), and on `workflow_dispatch`. It never binds host port 3000, 8081, or 18481 to 18495.

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/wsfed.json` names the iya-sts TLS listener CA trust chain the library trusts when it reads the identity provider's metadata over HTTPS and calls the Shared Signals transmitter. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be the PEM itself. The library trusts every certificate in it, in addition to Node's own store, and still checks the host name against the listener certificate's subjectAltName.

`scripts/configure-iya-sts.ts`, the install script, writes that file on every run. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer (`scripts/trust-chain.mjs`). When the file already holds a chain, the fetch is verified against it; only when that chain cannot verify the server (no file yet, or a new CA) is the chain taken on first use, after checking that the leaf names the host and is the one the handshake presented, and that each certificate is signed by the next. It prints whether it verified, the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts (a development iya-sts makes a new CA when it restarts). `.dockerignore` admits only that file from `demo/generated`; the key pair and both metadata documents stay out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `idpCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both. The container does not refresh the chain at start. `node scripts/trust-chain.mjs --config demo/wsfed.json --idp https://localhost:8081` refreshes the file by hand. Compose mounts `demo/generated` (for the key, the certificate and the IdP metadata), which hides the image's copy behind the host's file.

**Plain http (#18).** `send()` in `packages/wsfed-caep-nodejs/src/http.ts` is the one place every fetch goes through (metadata URL, SSF configuration, JWKS, stream and poll). It refuses a URL with whitespace or a control character, and plain `http://` to a host that is not loopback (`127.0.0.0/8`, `[::1]`, `localhost`, by `isLoopbackHost()` on the WHATWG hostname), before any lookup or connection, keeping the fetch's `WsFedError` code and naming only `http://host[:port]`; userinfo is never loopback. node:http(s) follows no redirect. No opt-out. `test/plain-http.test.ts` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so its tripwire listener proves no connection is opened.

## Releases

`main` publishes `M.N.P` as npm `latest`. `develop` publishes nothing, so every release tag is on `main`. `M.N.P-next.R` under `next` comes only from running the workflow by hand on `main`. The patch is chosen at publish time by `scripts/version.mjs` from the versions already on npm. After bumping `VERSION`, run `npm run version:sync`.

`.github/workflows/npm-publish.yml` runs only when the push changes the package directory (not its tests), `VERSION`, or `package-lock.json`. A change that is only this file, the demo, the docs, the tests, `scripts/version.mjs`, or that workflow does not publish. Every publish, `latest` and `next`, gets a tag and a GitHub Release; `next` is marked a pre-release. A pull request packs and publishes nothing.

## Changes

Branch from `develop`. Open a pull request into `develop` and merge it there. The default branch is `main`, so a closing keyword on that pull request does not close the issue. Close the issue in a comment that names the `develop` commit. Then merge `develop` into `main`, and fast-forward `develop` to that same commit so both branches name one hash.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
