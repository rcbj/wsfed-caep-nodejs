---
title: Using the iya-sts Remote PEP
---

# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (the login `handleReply` returned) may do something to a resource, through an embedded **remote PEP**. The engine is the shared [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) package. This library builds it from the `pep` section, turns the WS-Federation sign-in into the PEP's subject, and hands it policy-change events from the Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The package is imported only when a configuration has a `pep` section.

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, or an engine fault) is a refusal. `httpStatus()` is 200 for a Permit and 403 for a Deny and for Unavailable. `decide` and `decideSession` do not throw.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own engine |
| How this library includes it | always; there is no feature flag | the same dependency. `local` is the default mode |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |

Both modes give the same answer for the same request. `pdpUrl` defaults to the identity provider's entityID. `application` defaults to the realm (`wtrealm`).

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). For the demo, one command does the steps below:

```sh
ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts --pep central
```

A bare `--pep` is `local`. The script needs `openssl` (the demo image has it).

### 1. Register the application

Register the WS-Federation relying party as usual. Its identifier is the realm, and that is the `application` the PEP is bound to.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person and never as the application. The demo's account is `pep-wsfed-caep-nodejs-demo` (`--pep-name`), credential `none`, owned by `admin-write`, and a member of `remote-peps`.

### 3. Make the PEP's key, certify it and bind the PEP

`openssl genpkey` makes an EC P-256 key at `demo/generated/pep-key.pem`, mode 0600. Only the certificate request (`CN` the account name) is sent, to `POST /admin-api/xacml/issue-pep-credential` with `application` equal to the realm. A later run that still has the key and the account calls `set-pep-application` instead.

### 4. Declare the claims your policy reads

The demo's catalogue row is `subject.acr` → `urn:example:acr` (`POST /admin-api/xacml/authzen/set-attribute`). The assertion's authentication context class arrives as `acr` only because of that row. `attr1` is a directory attribute the PIP answers; it is not a claim.

### 5. Write the policy

The application's **own** policy, enforced. The realm root is never touched. Read on an order needs an `acr`. Read on `attribute-protected` needs `attr1=abc123`. Anything else is denied. The script rewrites that policy only while its PolicyId is `urn:example:wsfeddemo-orders`. Another PolicyId is left alone.

### 6. Let the policy-change event through

Only an application that already restricts `ssfAllowedEvents` needs `urn:iya:sts:secevent:event-type:pep-policies-changed` added. An application that delivers every event needs nothing here.

## Dependency

The PEP is optional, as it is in the Rust library (its `pep` feature). `iya-pep` is an **optional peer dependency** of `wsfed-caep-nodejs`, pinned to one commit, never a branch:

```json
"peerDependencies": { "iya-pep": "github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2" },
"peerDependenciesMeta": { "iya-pep": { "optional": true } }
```

npm does not install an optional peer, so a relying party without a PEP fetches nothing from GitHub and works as before. To enable the PEP, install that commit in the application:

```sh
npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2
```

The library's own tests and the demo (`demo/package.json`) depend on the same commit, and the lockfile pins it. The engine is not vendored. A relying party with no `pep` section never loads the package. A `pep` section without the package installed is refused when the relying party is built, with the error `config`:

```text
pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2
```

`local` is the default when `pep.mode` is omitted.

## Configure

```json
{
  "realm": "https://app.example/",
  "replyUrl": "https://app.example/wsfed",
  "idpMetadata": "generated/idp-metadata.xml",
  "idpCa": "generated/idp-ca.pem",
  "privateKey": "generated/rp.key",
  "certificate": "generated/rp.crt",
  "ssf": {
    "transmitter": "https://idp.example",
    "clientCertificate": "file:generated/ssf-client.crt",
    "clientKey": "file:generated/ssf-client.key"
  },
  "pep": {
    "name": "pep-wsfed-caep-nodejs-demo",
    "mode": "local",
    "assertionKey": "file:generated/pep-key.pem"
  }
}
```

`assertionKey` is a path (`file:` is optional) or a PEM. The library does not read it until the engine does. `tlsCa` defaults to `idpCa` when that value is a PEM. `signals` defaults to on; only `false` is stored on the resolved configuration.

The PEP's key must not be one of the application's keys. The messages are:

- `pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own`
- `the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own`

The receiver's TLS identity is `ssf.clientCertificate` and `ssf.clientKey` together, or the relying party's own key pair when that pair is absent.

## Decide

The subject id is the username claim (`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`), else the NameID. `nameidentifier` (the opaque `sub`) is a property and is never the id. `acr` is the authentication context class. `usernameOf` prefers `username`, then `upn`, `name`, and `preferred_username`.

```ts
import { RelyingParty, SignalsReceiver } from 'wsfed-caep-nodejs';

const rp = await RelyingParty.fromFile('wsfed.json');
const receiver = new SignalsReceiver({ /* transmitter, tls, pep: rp.pep() */ });
await receiver.start();

const decision = await rp.decideSession(receiver, sessionId, login, {
  action: 'read',
  resourceType: 'order',
  resourceId: '42',
});
res.writeHead(decision.httpStatus());
```

The access takes the AuthZEN members in camelCase: `action`, `resourceType`, `resourceId`, and optionally `actionProperties`, `resourceProperties` and `context`. All of them reach the PEP; the package sets `context.application` and `context.supported_obligations` itself.

The decision is an instance of the `iya-pep` package's `Decision`: `kind` is `Permit`, `Deny` or `Unavailable`; `why`, `obligations` and `advice` are properties; `isPermit()` is true and `httpStatus()` is 200 only for a Permit. It is the same `Decision` every Node library and every Rust library answers. `wsfed-caep-nodejs/pep` re-exports the package's class itself (with `user` and `access`), for an application that installed the package. The main entry exports its type as `Decision` (and `PepDecision`, the name it had before), restated so that an application without the package still type-checks; the build fails if the two ever differ.

`decideSession` denies when the identity provider's session has ended, and when the receiver is not tracking that session. A missing `sessionNotOnOrAfter` is not that denial. With no `pep` section the decision is Unavailable, `no pep section is configured`, and `httpStatus()` is 403.

### Obligations

A Permit can carry obligations and advice. This library returns them on the decision and does not enforce them. An application that cannot meet an obligation should refuse the request itself.

## Receive policy-change events

A `local` PEP, and a `central` PEP with `permitCacheMs` greater than 0, wants `urn:iya:sts:secevent:event-type:pep-policies-changed`. The receiver adds that type to the stream, verifies the SET, and calls `pep.onPolicyEvent`. It does not fail sign-in when the transmitter refuses the update.

`addSubjects` defaults to true. At receiver start, when the PEP wants those events, the receiver adds the application subject `{"format":"opaque","id":"<application>"}` and never removes it. A person's subject is added at sign-in and removed at the last sign-out.

The receiver reports the stream to the PEP: `requested` when the policy event is delivered (or when the stream does not list events), `excluded` when the list omits it, and `down` when a poll fails or the receiver stops. A successful poll reports the held `requested` or `excluded` again. `down` does not replace that held state.

## Operate it

`pep.status()` holds no secret: name, mode, application, whether it is registered and running, whether it holds a policy, the sync token, decision counters, the key thumbprint, the last error, `pdpUrl`, `eventStream`, and `eventsReceived`. The demo's `GET /live-status` includes that map under `pep` when a PEP is configured. `GET /pep-status` returns it alone, or `{"configured":false}`, to a signed-in browser, and 401 otherwise.

## Credentials

The headings match the [README](../README.md#credentials).

### The application's own credentials

The relying party's key pair (`privateKey`, `certificate`) and the realm-issued Shared Signals client certificate (`ssf.clientCertificate`, `ssf.clientKey`) belong to the application. The PEP uses neither. The README's table lists them.

### The embedded PEP's credentials

**The service account.** `pep-wsfed-caep-nodejs-demo` in the demo, no password, owned by `admin-write`, a member of `remote-peps`. The install script creates it only when it does not already exist.

**The key.** `pep.assertionKey`, an EC P-256 PEM in the demo (`generated/pep-key.pem`, mode 0600, never printed, never in the image). iya-pep signs the PEP's client assertion with it and signs every DPoP proof with the same key. The install script keeps an existing key and only binds it again. Delete the file and run `--pep` again to replace it.

**Separate from the application's keys.** `RelyingParty` refuses a PEP key that is `privateKey`. `SignalsReceiver` refuses a PEP key that is the TLS client key, including `ssf.clientKey`. Both compare RFC 7638 thumbprints. An empty thumbprint is not a match.

### Install-time only

The install script's token is `sts-api-client` with `admin:read admin:write`, from `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`. Defining the realm's custom attribute `attr1` uses a second token, `admin:read admin:security`, minted only for that call. The script does that whenever it creates or keeps a test user, not only with `--pep`. The PEP never sees either secret.

### Trust material

`tlsCa` defaults to `idpCa`, the listener CA chain the install script saves. The PEP verifies iya-sts's TLS with it. A `pep-policies-changed` event is a hint the receiver verifies as a SET; the PEP then pulls with its own credential.

### Development and product iya-sts

The PEP's credential is the same in both: the certified key and the `remote-peps` membership. Its TLS trust is `tlsCa`.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision Unavailable, `registered` false, a 403 | The PEP is not bound to this application. Repeat step 3. |
| Unavailable naming the token endpoint (`invalid_grant`) | The key is not certified for this account, or the account is not in `remote-peps`. |
| Unavailable, "no policy is held yet" (`local`) | The first pull has not succeeded. Read `lastError`. |
| The configuration is refused for the assertion key | It is `privateKey`, or it is the receiver's TLS client key. The messages are in [Configure](#configure). |
| `pep must be an object` | `pep` is present and is not a JSON object. |
| `ssf.clientCertificate and ssf.clientKey go together` | One of the pair is set and the other is not. |
| `pep is configured, and the iya-pep package is not installed` | The `pep` section is set and the optional `iya-pep` package is not installed. Install the commit the message names. |
| `iya-pep could not be loaded` | The package is installed and failed to load; the message says why. |

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`GET /attribute-protected` is `read` on `attribute-protected` / `attr1`. The policy permits it when the person's directory attribute `attr1` is `abc123`. `GET /orders/42` is `read` on order `42` (a permit needs an `acr`); any other method is `write`. Signed out, both are 401 with the heading Sign in, and the PEP is not asked. Otherwise the status is `httpStatus()`: 200 with Allowed (or Order 42) on a Permit, 403 with Not allowed on a Deny, 403 with No decision when the PEP could not decide. The account menu shows `usernameOf`, not the opaque `sub`.

The top bar links Home, Order 42, and Attribute-protected. `GET /live-status` includes `pep` when one is configured. Its `subject` is that username.

```sh
ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts --idp https://localhost:8081 --pep central
```

The script issues the receiver's TLS client certificate on every signals-on run (`issue-tls-client-certificate`), retires a previously pinned relying-party certificate, gives the test user `attr1=abc123`, and with `--pep` does steps 2 to 6 and writes the `pep` section. `--dry-run` prints the plan and makes no key. The display name stays `wsfed-caep-nodejs demo`.

`python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) runs that install with `--pep central` inside the demo image, writes `demo/wsfed.pep-local.json`, creates `wsfed-caep-nodejs-demo-user-denied` with `attr1=not-abc123`, and checks both modes: central equals local on both pages, then a policy change that arrives as the event (`via` is `event`). The result has `pep.central` and `pep.local`. Ports default to 18551 and 18651 and are never 3000, 8081, or 18481–18495. The containers are `iya-sts-live-wsfed-caep-nodejs` and `wsfed-caep-nodejs-live-demo`. The image's `demo/generated` holds only `idp-ca.pem`. The key pair, the IdP metadata, the Shared Signals client identity, and `pep-key.pem` are mounted one file each. `scripts/live_ui.py` (18561/18661) and `scripts/live_ui_browser.py` drive the same pages in a browser. `scripts/live_authzen.py` (18571/18671) does not start iya-sts when this repository has no AuthZEN table.

## See also

- [iya-pep](https://github.com/rcbj/iya-pep-nodejs): `Pep`, `PepConfig`, and `Decision`.
- [Setting up iya-sts](configure.md) and [Running the demo](demo.md).
- iya-sts's remote PEP page: the service's side of the binding.
