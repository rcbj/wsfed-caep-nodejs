---
title: Setting up iya-sts
---

# Setting up iya-sts

iya-sts is a WS-Federation identity provider at `/wsfed`, with its federation metadata at `/FederationMetadata/2007-06/FederationMetadata.xml` and, for one registered relying party, at `/wsfed/metadata/<realm>`. In product mode it posts a token only to a **registered** relying party and only to a **registered** reply URL. Its default token is SAML 1.1; the library asks for SAML 2.0 with a `wreq` RequestSecurityToken, which iya-sts honours. See [iya-sts's WS-Federation page](https://rcbj.github.io/iya-sts/ws-federation.html).

## The script

```sh
npm install
ADMIN_API_CLIENT_SECRET=… npm run configure-iya-sts
```

[`scripts/configure-iya-sts.ts`](https://github.com/rcbj/wsfed-caep-nodejs/blob/main/scripts/configure-iya-sts.ts) reads [`demo/wsfed.json`](https://github.com/rcbj/wsfed-caep-nodejs/blob/main/demo/wsfed.json) and:

1. **Makes the key pair** if the files `privateKey` and `certificate` name do not exist yet (the same as `npm run generate-keys`). WS-Federation signs nothing. The key decrypts an assertion an identity provider encrypts, and it is the receiver's TLS identity only when `ssf.clientKey` is unset.
2. **Saves the iya-sts listener CA trust chain** to the `idpCa` file, on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that path does not answer. When the file already holds a chain, the fetch is verified against it. Only when that chain cannot verify iya-sts (no file yet, or a development iya-sts that made a new CA) is the chain taken unverified, on first use: the leaf must still name the host and be the certificate the handshake presented, and each certificate must be signed by the next. The trust anchor's subject and SHA-256 fingerprint are printed: compare them with the Root CA on iya-sts's **Server configuration → PKI** page. The demo image build copies that file in, so rebuild the image after running the script against a different iya-sts.
3. **Writes this relying party's federation metadata** to `demo/generated/rp-metadata.xml`. The document is the protocol key pair only. `ssf.clientCertificate` is issued in a later step and is not read here. After that certificate is issued, the script waits until `ssf.clientKey` and `ssf.clientCertificate` are readable. It **registers the relying party**: `POST /admin-api/applications/create` with `protocols: ["wsfed"]`, the realm as identifier and `wsfedRealm`, and the reply URL in `wsfedReplyUrl`. When the application exists already, `POST /admin-api/applications/add` puts the reply URL on it (which also confirms one development mode merely observed).
4. **Turns on `authn.multipleAccounts` for the realm** (`POST /admin-api/config/set`), so one browser may hold several signed-in people. With the setting off, iya-sts ends the first person's session when the second signs in there, and sends CAEP `session-revoked` for it, which ends that person's account in the demo too.
5. **With an `ssf` block, and `signals` not false, gives the application Shared Signals access** (mutual TLS: no token, no secret). `"signals": false` skips this step: CAEP and RISC are off, SSF roles are not registered, and transmitter metadata is not required. The relying party is still registered for WS-Federation. Sign-in is unchanged. The default is on:
   - `POST /admin-api/applications/add`: `oauthAllowedScope` `ssf.manage`;
   - `POST /admin-api/roles/add-member`: the application in `SSF_MANAGE`;
   - `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`): the realm issues the receiver its own TLS client certificate. The key is written to `ssf.clientKey` (0600, decrypted with openssl, never printed) and the leaf and chain to `ssf.clientCertificate`. A certificate the application still holds is kept. An inline PEM or an `env:` value is left alone;
   - `POST /admin-api/tls/trust/remove` and `POST /admin-api/applications/remove-certificate`: retire the relying party's self-signed certificate that earlier versions pinned, by its SHA-256. A missing anchor (`holds no anchor`, `STS-TLS-0016`), a certificate the application does not store (`stores no certificate`, `STS-ADMIN-0900`), or a 403 does not stop the run.
6. **Fetches iya-sts's metadata for this relying party**, `/wsfed/metadata/<realm>`, checks it with the library's own reader, and saves it where `idpMetadata` points.
7. **Creates a test user**, `wsfed-caep-nodejs-demo-user`. Its password is `WSFED_DEMO_USER_PASSWORD`, or iya-sts generates one; the script writes a generated one to `demo/generated/wsfed-caep-nodejs-demo-user.password` (created mode 0600) and prints only that path, never the password. With `WSFED_DEMO_USER_PASSWORD` set, an existing user's password is replaced. Whenever a test user exists, the script also defines the realm's custom attribute `attr1` (a token with `admin:security`, minted only for that call) and sets the user's value to `abc123`. A Security Administrator refusal is not fatal: the script says what to add on the console and carries on.
8. **`--pep [central|local]`** (local when the mode is left out) sets up the embedded PEP: the service account, `generated/pep-key.pem` (0600), the catalogue row `subject.acr` = `urn:example:acr`, the application's own policy, and a `pep` section. The realm root is never touched. `--dry-run` prints that plan and makes no key. See [Using the remote PEP](remote-pep.md).

Every step can be run again.

| Option | Use |
|---|---|
| `--idp url` | iya-sts is not at `https://localhost:8081` (or `$IYA_STS_URL`). A trust realm's base, `https://host/realm/<id>`, registers in that realm. |
| `--config path` | Another configuration file. |
| `--test-user name`, `--no-test-user` | Another test user, or none. A test user also receives `attr1=abc123`. |
| `--pep [central\|local]`, `--pep-name name` | Set up the embedded PEP. A bare `--pep` is `local`. The account defaults to `pep-wsfed-caep-nodejs-demo`. |
| `--dry-run` | Print the plan and send nothing. |

### The management API secret

The script mints a token as iya-sts's seeded client `sts-api-client` (`client_credentials`, HTTP Basic, audience `<idp>/admin-api`, scope `admin:read admin:write`). The secret is `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`. [iya-sts's management API page](https://rcbj.github.io/iya-sts/management-api.html) says where a compose stack keeps it.

### Transaction identifiers

In product mode iya-sts's `transactions.enforce` is `on`: an operation the management API marks (its row in the `GET /admin-api` index has `transaction: {"type":"api"}`, among them `roles/add-member` and `users/set-password`) is refused with 400 `transaction_required` unless the call carries an `Iya-Transaction-ID`. The script reads the index once, and before each marked call creates an identifier with `POST /admin-api/transactions` (`{"operation":<operationId>,"type":"api"}`), using the same token that then makes the call, and sends it in that header. Each identifier is used once. Neither it nor the status handle is printed.

When the index cannot be read, or iya-sts refuses the create (an iya-sts without rcbj/iya-sts#2761 answers 403 `transaction_forbidden`), the call goes without the header, which works under `warn` or `off`. If iya-sts then refuses it with `transaction_required`, the script stops and says what to do: run an iya-sts that includes rcbj/iya-sts#2761, or set the realm's `transactions.enforce` to `warn` (`POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}`).

## What iya-sts does, in product mode

- **The relying party must be registered.** A `wsignin1.0` for an unknown `wtrealm` is a 404 page before the sign-in screen.
- **The reply URL must be registered**, matched exactly.
- **The assertion is signed** with the realm's XML signing key, published in the metadata. Its Issuer is the realm's OAuth 2.0 issuer, the same string as the metadata's entityID.
- **No token encryption** in the passive profile, so the demo leaves `wantAssertionsEncrypted` off.
- **`wsignout1.0`** loads each relying party's reply URL with `wa=wsignoutcleanup1.0` as an image.

## Doing it by hand

On iya-sts's console: **Applications → New application**, identifier the realm, tick **WS-Federation**, and enter the reply URL in `wsfedReplyUrl`. Then save `/wsfed/metadata/<realm>` where `idpMetadata` points. See [Configuring WS-Federation](https://rcbj.github.io/iya-sts/configure-ws-federation.html).

## Another identity provider

The library needs nothing iya-sts-specific. Register the realm and reply URL at any WS-Federation identity provider (AD FS: a relying party trust, with `rp-metadata.xml` or by hand, issuing SAML 2.0), and save its federation metadata where `idpMetadata` points (or set `idpMetadata` to its URL, with `idpCa` if its TLS certificate chains to a private root). If it refuses `wreq`, set `requestTokenType` to `false` and configure it to issue SAML 2.0 to the realm.
