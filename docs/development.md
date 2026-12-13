---
title: Development and releases
---

# Development and releases

## Tests

```sh
docker build --target test .
```

That image runs `npm test`, the TypeScript build, a CommonJS `require()` and an ESM `import` of the build, `node --check` of `examples/node-http.mjs`, and the manifest check.

The library's tests run with `node:test` on the TypeScript sources directly, against a stub WS-Federation identity provider (`packages/wsfed-caep-nodejs/test/stub-idp.ts`) that publishes federation metadata, writes and signs SAML 2.0 assertions with its own key, encrypts them, and wraps them in WS-Trust responses. They cover:

- the configuration (including `signals`, on unless set to `false`), the IdP's federation metadata (the STS role found by its resolved `xsi:type`, its passive endpoint, token types and keys), and this relying party's metadata;
- the `wsignin1.0` request: realm, reply URL, `wctx`, the `wreq` asking for SAML 2.0, `wfresh`, `wauth`, `whr`; and `wsignout1.0`;
- the response in both WS-Trust shapes: an unsigned assertion, an altered one, another key, four signature-wrapping attacks (one through `wsu:Id`), audience, recipient, issuer, expiry, `AppliesTo`, the response's `Lifetime`, an assertion answering a SAML request, a SAML 1.1 token, the `wctx` correlation, unsolicited, replay, a DOCTYPE;
- signature algorithms: iya-sts's interop vectors (`test/fixtures/sig-interop`), every XML SignatureMethod and every SET algorithm, valid and tampered, and the allow-lists held to what the vectors prove;
- encryption: AES-GCM and AES-CBC, RSA-OAEP with SHA-1 and SHA-256, `EncryptedAssertion` and a bare `EncryptedData`, an altered ciphertext, `EncryptedAttribute`, no key, and `wantAssertionsEncrypted`;
- the reply URL: a GET, a wrong `wa`, `wresultptr`, `wsignoutcleanup1.0`;
- the Shared Signals receiver against a stub transmitter;
- **from plain JavaScript**: the example application `examples/node-http.mjs` through a whole sign-in, cleanup and sign-out over HTTP;
- the setup script's plan, offline.

`npm run build` compiles `src/*.ts` to `dist/*.js` and `dist/*.d.ts` with TypeScript 7, strict. The test stage then loads the build with `require()` and with `import`.

Node.js 24.22.1 or later is required (`engines` `>=24.22.1`): it is the release that fixes HTTP2Shell (CVE-2026-111497), and it runs the TypeScript sources as they are. Node.js 24.8 is the oldest whose node:crypto verifies every signature algorithm the library accepts. The `floor` job in `tests.yml` runs the suite on `node:24.22.1-alpine`.

## Continuous integration

| Workflow | Runs on | Does |
|---|---|---|
| `tests.yml` | every push and pull request | `docker build --target test` (the suite, the build, the CommonJS and ESM loads, the manifests check); the same test stage on `node:24.22.1-alpine`, the engines floor; then builds the demo image and checks its pages, headers, metadata, `wsignin1.0` and cleanup |
| `npm-publish.yml` | pushes to `main` and `develop` that change the package | tests, stamps the version, packs and publishes to npm with provenance |
| `pages.yml` | pushes to `main` that change the docs or the source | builds this site and the TypeDoc reference |

## Branches

- **`develop`** is where work comes together: branch from it and merge back into it.
- **`main`** is what is released.

## Versions and releases

`M.N` is in the `VERSION` file; the patch number is worked out at build time from what is on npm (`scripts/version.mjs`). `main` publishes `M.N.P` under `latest`; `develop` publishes `M.N.P-next.R` under `next`. After bumping `VERSION`, run `npm run version:sync`.

## One-time setup on GitHub and npm

**GitHub Pages** (`pages.yml`). Pages must exist and build from GitHub Actions:

```sh
gh api -X POST repos/rcbj/wsfed-caep-nodejs/pages -f build_type=workflow
```

or **Settings → Pages → Source: GitHub Actions**. The site is then published at <https://rcbj.github.io/wsfed-caep-nodejs/>.

**npm** (`npm-publish.yml`). The package is published as [`wsfed-caep-nodejs`](https://www.npmjs.com/package/wsfed-caep-nodejs), with provenance.

1. Create the repository environment **`npm`** (**Settings → Environments**).
2. For the **first** publish, add the repository secret **`NPM_TOKEN`**: an npm granular access token with publish rights.
3. After the first publish, configure **trusted publishing** on npmjs.com: repository `rcbj/wsfed-caep-nodejs`, workflow `npm-publish.yml`, environment `npm`. Then delete `NPM_TOKEN`.
