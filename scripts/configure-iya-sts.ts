#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
/**
 * Sets up the demo against a running iya-sts as a WS-Federation relying party:
 *
 *   1. the relying party's key pair, if the files the configuration names do not exist yet (the same as
 *      `npm run generate-keys`). WS-Federation signs nothing. The key decrypts an assertion an identity
 *      provider encrypts, and it is the receiver's TLS identity only when `ssf.clientKey` is unset;
 *   2. the iya-sts TLS listener CA trust chain, on every run, written whole to the file the
 *      configuration's `idpCa` names: the chain iya-sts publishes at `GET /tls/server-certificate`
 *      (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that
 *      path does not answer (scripts/trust-chain.mjs). That first fetch is not verified (trust on
 *      first use); the anchor's subject and SHA-256 fingerprint are printed, for you to compare with
 *      iya-sts's Server configuration → PKI page. The demo image build copies that file in, so
 *      rebuild the image after running this against a different iya-sts;
 *   3. this relying party's federation METADATA, from the configuration's certificate when it has
 *      one, with the realm and reply URL this run registers (a loopback pair follows PORT), written
 *      to demo/generated/rp-metadata.xml for an identity provider that reads one, and the relying party
 *      REGISTERED on iya-sts: an application declared for the `wsfed` protocol family, its identifier and
 *      `wsfedRealm` the realm, and the reply URL in `wsfedReplyUrl` — product mode posts a token only to a
 *      registered reply URL, matched exactly. When the application exists already, the reply URL is added
 *      to it (`applications/add`, which also confirms an address development mode merely observed);
 *   3a. turns on `authn.multipleAccounts` for the realm: the demo signs several people in to one browser,
 *      and with the setting off, iya-sts would END one person's session when the next signs in there
 *      (and send CAEP session-revoked for it, which ends that person's account here);
 *   3b. with an `ssf` block and `signals` not false, the Shared Signals receiver's access, by MUTUAL TLS
 *      with a TLS client certificate the realm issues the application (`issue-tls-client-certificate`,
 *      `keyAlg` `ec-p256`). The application declares `ssf.manage` and is made a member of SSF_MANAGE.
 *      The key is written to `ssf.clientKey` (0600, decrypted with openssl, never printed) and the leaf
 *      and chain to `ssf.clientCertificate`. A certificate the application still holds is kept. Earlier
 *      versions pinned the relying party's self-signed certificate (`tls/trust/add` and
 *      `applications/add-certificate`); those are removed by that certificate's SHA-256. A missing
 *      anchor, or a 403, does not stop the run. `"signals": false` skips this. The default is on.
 *   3c. `--pep [central|local]` (local when the mode is left out) sets up the embedded PEP: its service
 *      account, a P-256 key in `generated/pep-key.pem` (0600, never printed), the catalogue row
 *      `subject.acr` = `urn:example:acr`, the application's own policy, and a `pep` section. The realm
 *      root is never touched. `--dry-run` prints that plan and makes no key.
 *   4. iya-sts's federation METADATA for this relying party (`/wsfed/metadata/<realm>`), checked with the
 *      library's own reader and written where the configuration's `idpMetadata` points, so the library
 *      learns the identity provider (entityID, passive requestor endpoint, signing certificate) from it;
 *   5. a test user to sign in as. A password iya-sts generates for it is written to
 *      demo/generated/<user>.password (mode 0600), never printed; only that path is.
 *
 *   ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts
 *   node scripts/configure-iya-sts.ts --idp https://localhost:8081 --config demo/wsfed.json
 *   node scripts/configure-iya-sts.ts --dry-run          # print the plan, send nothing
 *
 * The management API token is minted as iya-sts's seeded client `sts-api-client` (client_credentials,
 * HTTP Basic), audienced to `<idp>/admin-api`, scope `admin:read admin:write`. The secret is
 * ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET; iya-sts's docs/management-api.md says where
 * a compose stack keeps it.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { X509Certificate, createHash, randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fchmodSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, resolve } from 'node:path';
import { umask } from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { main as cli } from '../packages/wsfed-caep-nodejs/src/cli.ts';
import { resolveConfig, type WsFedConfig } from '../packages/wsfed-caep-nodejs/src/config.ts';
import { send } from '../packages/wsfed-caep-nodejs/src/http.ts';
import { readIdpMetadata } from '../packages/wsfed-caep-nodejs/src/metadata.ts';
import { RelyingParty } from '../packages/wsfed-caep-nodejs/src/relying-party.ts';
import { demoPort, endpointsFor } from './redirects.mjs';
import { saveTrustChain, trustNote } from './trust-chain.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** The embedded PEP (`--pep`). The key's path is relative to the configuration's directory. */
export const PEP_MODES = ['central', 'local'] as const;
export const SSF_CLIENT_KEY = 'generated/ssf-client.key';
export const SSF_CLIENT_CERT = 'generated/ssf-client.crt';
export const SSF_CLIENT_LABEL = 'wsfed-caep-nodejs demo SSF receiver';
export const PEP_NAME = 'pep-wsfed-caep-nodejs-demo';
export const PEP_KEY = 'generated/pep-key.pem';
export const PEP_KEY_IN_SECTION = 'file:generated/pep-key.pem';
export const PEP_GROUP = 'remote-peps';
export const PEP_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';
export const ACR_ATTRIBUTE = 'urn:example:acr';
export const TEST_ATTRIBUTE = 'attr1';
export const TEST_ATTRIBUTE_VALUE = 'abc123';
export const TEST_ATTRIBUTE_ID = 'urn:sts:xacml:attribute:attr1';
export const ATTRIBUTE_PROTECTED = 'attribute-protected';
/** PolicyIds this script writes. Another PolicyId on the application is left alone. */
export const OWN_POLICY_IDS = ['urn:example:wsfeddemo-orders'] as const;

/**
 * ALFA for the demo application's own policy. Read on an order is `readEffect` (a permit also needs
 * an acr). Read on attribute-protected needs attr1=abc123. Everything else is denied.
 */
export function ordersPolicy(namespace = 'wsfeddemo', readEffect = 'permit'): string {
  const condition = readEffect === 'permit' ? '            condition integerGreaterThan(stringBagSize(acr), 0)\n' : '';
  return `namespace ${namespace} {\n`
    + '    attribute act { category = actionCat id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }\n'
    + '    attribute rtype { category = resourceCat id = "urn:sts:xacml:authzen:resource-type" type = string }\n'
    + `    attribute acr { category = subjectCat id = "${ACR_ATTRIBUTE}" type = string }\n`
    + `    attribute ${TEST_ATTRIBUTE} { category = subjectCat id = "${TEST_ATTRIBUTE_ID}" type = string }\n`
    + `    policy ${namespace}Orders {\n`
    + `        id = "urn:example:${namespace}-orders"\n`
    + '        apply firstApplicable\n'
    + '        rule readOrder {\n'
    + `            ${readEffect}\n`
    + '            target clause act == "read" and rtype == "order"\n'
    + condition
    + '        }\n'
    + '        rule readAttributeProtected {\n'
    + '            permit\n'
    + '            target clause act == "read"\n'
    + `            target clause rtype == "${ATTRIBUTE_PROTECTED}"\n`
    + `            target clause ${TEST_ATTRIBUTE} == "${TEST_ATTRIBUTE_VALUE}"\n`
    + '        }\n'
    + '        rule otherwise {\n'
    + '            deny\n'
    + '        }\n'
    + '    }\n'
    + '}\n';
}

export function usage(): string {
  return `Usage: node scripts/configure-iya-sts.ts [--config path] [--idp url] [--public-url url]
                                        [--test-user name | --no-test-user]
                                        [--pep [central|local]] [--pep-name name] [--dry-run]

  --config        The demo's WS-Federation configuration (default: demo/wsfed.json)
  --idp           iya-sts's base URL; the realm's, e.g. https://host/realm/acme, for a trust realm
                  (default: $IYA_STS_URL or https://localhost:8081)
  --public-url    Replace the origin of the file's realm and reply URL with this URL, and keep
                  their paths (default: unset; $PUBLIC_URL). Without it, a loopback realm and
                  reply URL follow the running demo's PORT, then $PORT. Any other host is left
                  as written.
  --test-user     The test user to create (default: wsfed-caep-nodejs-demo-user). Its password is
                  $WSFED_DEMO_USER_PASSWORD, or one is generated and written to
                  demo/generated/<user>.password (mode 0600); only that path is printed. With that
                  variable set, an existing user's password is replaced.
  --no-test-user  Do not create a test user.
  --pep [MODE]    Also set up the demo's embedded PEP in this mode, local (the default: it caches
                  the application's policies and decides in process) or central: its service
                  account, its key (generated/pep-key.pem beside the configuration, 0600, made
                  with openssl), its binding to the demo's application, the catalogue row and
                  the application's own policy (enforced), and a pep section written into the
                  configuration. Run it again with the other mode to switch; the account and
                  the key are kept, and the script's own policy is written again while its
                  PolicyId is one of OWN_POLICY_IDS (any other policy is left alone).
  --pep-name      The PEP's service account (default: pep-wsfed-caep-nodejs-demo).
  --dry-run       Print what would be done, and send nothing.

The management API secret is ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.`;
}

export interface Args {
  config: string;
  idp: string;
  publicUrl: string;
  /** Set when --public-url or PUBLIC_URL was given. The default does not count. */
  publicUrlGiven: boolean;
  testUser: string;
  /** `central` or `local` when `--pep` was given. Empty when it was not. */
  pep: '' | 'central' | 'local';
  pepName: string;
  dryRun: boolean;
  help: boolean;
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Args {
  const out: Args = {
    config: resolve(repoRoot, 'demo/wsfed.json'),
    idp: (env.IYA_STS_URL || 'https://localhost:8081').replace(/\/+$/, ''),
    publicUrl: (env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
    publicUrlGiven: Boolean(env.PUBLIC_URL),
    testUser: 'wsfed-caep-nodejs-demo-user',
    pep: '',
    pepName: PEP_NAME,
    dryRun: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${arg} needs a value\n${usage()}`);
      return v;
    };
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--config') out.config = resolve(value());
    else if (arg === '--idp') out.idp = value().replace(/\/+$/, '');
    else if (arg === '--public-url') {
      out.publicUrl = value().replace(/\/+$/, '');
      out.publicUrlGiven = true;
    } else if (arg === '--test-user') out.testUser = value().trim();
    else if (arg === '--no-test-user') out.testUser = '';
    else if (arg === '--pep') {
      const next = argv[i + 1];
      out.pep = next !== undefined && !next.startsWith('--') ? value() : 'local';
      if (out.pep !== 'central' && out.pep !== 'local') throw new Error(`--pep must be central or local, not ${out.pep}\n${usage()}`);
    } else if (arg === '--pep-name') {
      out.pepName = value().trim();
      if (!out.pepName) throw new Error(`--pep-name is empty\n${usage()}`);
    } else if (arg === '--dry-run') out.dryRun = true;
    else throw new Error(`Unknown argument ${arg}\n${usage()}`);
  }
  const u = new URL(out.idp);
  if (u.protocol !== 'https:') throw new Error(`--idp must be https, not ${out.idp}`);
  if (!out.publicUrl) throw new Error('--public-url is empty');
  return out;
}

/** The realm, the reply URL and the files the configuration names, resolved against it. */
export interface DemoFiles {
  realm: string;
  replyUrl: string;
  key: string;
  cert: string;
  idpMetadata: string;
  idpCa: string | undefined;
  rpMetadata: string;
  /** The Shared Signals transmitter, when the configuration has an `ssf` block. Not used when `signals` is false. */
  ssfTransmitter: string | undefined;
  /**
   * Where the realm-issued Shared Signals client identity is written. Null when the configuration
   * already names an inline PEM or an `env:` value: those are the operator's and are left alone.
   */
  ssfClientKey: string | null;
  ssfClientCert: string | null;
  /**
   * Present only when CAEP and RISC are off. Omitted when on. Registration tests `signals !== false`
   * and then skips SSF roles even if `ssfTransmitter` is set.
   */
  signals?: false;
}

/** `signals` defaults to on. Only `false` turns CAEP and RISC off; any other set value is an error. */
function signalsOff(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value !== 'boolean') throw new Error('signals must be true or false');
  return value === false;
}

export function filesOf(configPath: string): DemoFiles {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as {
    realm?: string;
    replyUrl?: string;
    privateKey?: string;
    certificate?: string;
    idpMetadata?: string;
    idpCa?: string;
    signals?: unknown;
    ssf?: { transmitter?: string; clientKey?: string; clientCertificate?: string };
  };
  const base = dirname(configPath);
  const at = (p: string | undefined, what: string) => {
    if (!p || p.includes('-----BEGIN') || /^https?:/.test(p) || p.startsWith('<')) {
      throw new Error(`${configPath}'s ${what} must be a file path for this script to write`);
    }
    return isAbsolute(p) ? p : resolve(base, p);
  };
  if (!raw.realm) throw new Error(`${configPath} has no realm`);
  if (!raw.replyUrl) throw new Error(`${configPath} has no replyUrl`);
  const key = at(raw.privateKey, 'privateKey');
  return {
    realm: raw.realm,
    replyUrl: raw.replyUrl,
    key,
    cert: at(raw.certificate, 'certificate'),
    idpMetadata: at(raw.idpMetadata, 'idpMetadata'),
    idpCa: raw.idpCa ? at(raw.idpCa, 'idpCa') : undefined,
    rpMetadata: resolve(dirname(key), 'rp-metadata.xml'),
    ssfTransmitter: raw.ssf?.transmitter,
    ssfClientKey: clientFile(base, raw.ssf?.clientKey, SSF_CLIENT_KEY),
    ssfClientCert: clientFile(base, raw.ssf?.clientCertificate, SSF_CLIENT_CERT),
    ...(signalsOff(raw.signals) ? { signals: false as const } : {}),
  };
}

/** A path this script may write, or null when the value is a PEM or `env:` (the operator's own). */
function clientFile(base: string, value: string | undefined, fallback: string): string | null {
  const raw = (value ?? '').trim() || fallback;
  if (raw.includes('-----BEGIN') || raw.startsWith('env:') || /^https?:/.test(raw)) return null;
  const text = raw.startsWith('file:') ? raw.slice('file:'.length) : raw;
  if (!text || text.includes('-----BEGIN') || text.startsWith('env:')) return null;
  return isAbsolute(text) ? text : resolve(base, text);
}

/** The realm's base and the origin a token is minted at: `/realm/<id>` is kept, anything else refused. */
export function realmOf(idp: string): { origin: string; base: string } {
  const u = new URL(idp);
  const path = u.pathname.replace(/\/+$/, '');
  if (path && !/^\/realm\/[^/]+$/.test(path)) throw new Error(`--idp must be iya-sts's base URL or a realm's (/realm/<id>), not ${idp}`);
  return { origin: u.origin, base: `${u.origin}${path}` };
}

/** iya-sts's federation metadata for one registered relying party. */
export const idpMetadataUrl = (base: string, realm: string) => `${base}/wsfed/metadata/${encodeURIComponent(realm)}`;

/** The realm setting that lets one browser hold several signed-in people (iya-sts #561). */
export const MULTIPLE_ACCOUNTS = { key: 'authn.multipleAccounts', value: true } as const;

/** The management API calls, in order, as `{ method, path, body, why }`. Pure, for --dry-run and the tests. */
export function planFor(files: DemoFiles, base: string, testUser: string) {
  const calls: Array<{ method: string; path: string; body: unknown; why: string }> = [
    {
      method: 'POST', path: `${base}/admin-api/applications/create`, why: `register the relying party ${files.realm}`,
      body: {
        identifier: files.realm, name: 'wsfed-caep-nodejs demo', protocols: ['wsfed'],
        fields: { wsfedRealm: [files.realm], wsfedReplyUrl: [files.replyUrl] },
      },
    },
    {
      method: 'POST', path: `${base}/admin-api/applications/add`, why: '(only if it already exists) register the reply URL on it',
      body: { application: files.realm, attribute: 'wsfedReplyUrl', value: files.replyUrl },
    },
    { method: 'POST', path: `${base}/admin-api/config/set`, why: 'let one browser hold several accounts', body: MULTIPLE_ACCOUNTS },
    { method: 'GET', path: idpMetadataUrl(base, files.realm), body: undefined, why: `fetch the IdP metadata into ${files.idpMetadata}` },
  ];
  if (files.signals !== false && files.ssfTransmitter) calls.splice(3, 0, ...ssfCalls(files, base));
  if (testUser) {
    calls.push({ method: 'POST', path: `${base}/admin-api/users/create`, why: `create the test user ${testUser}`, body: { username: testUser } });
    calls.push({
      method: 'POST', path: `${base}/admin-api/policies/define-person-attribute`,
      why: `define the realm's custom attribute ${TEST_ATTRIBUTE} (an admin:security token; unless it is defined)`,
      body: { name: TEST_ATTRIBUTE, label: 'Attribute 1', syntax: 'string', multiValued: false },
    });
    calls.push({
      method: 'POST', path: `${base}/admin-api/users/set-attribute`, why: `give ${testUser} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}`,
      body: { user: testUser, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE },
    });
  }
  return calls;
}

/** The scope the application declares and the role that authorizes its stream. */
export function ssfGrants(files: DemoFiles, base: string) {
  return [
    { method: 'POST', path: `${base}/admin-api/applications/add`, why: 'declare the Shared Signals write scope',
      body: { application: files.realm, attribute: 'oauthAllowedScope', value: 'ssf.manage' } },
    { method: 'POST', path: `${base}/admin-api/roles/add-member`, why: 'hold SSF_MANAGE, which authorizes it',
      body: { role: 'SSF_MANAGE', kind: 'application', member: files.realm } },
  ];
}

/**
 * Every Shared Signals call, as `--dry-run` lists them: the grants, the realm-issued TLS client
 * certificate, and the retirement of the RP certificate earlier versions pinned.
 */
export function ssfCalls(files: DemoFiles, base: string) {
  const where = files.ssfClientKey ?? SSF_CLIENT_KEY;
  const cert = files.ssfClientCert ?? SSF_CLIENT_CERT;
  return [
    ...ssfGrants(files, base),
    { method: 'GET', path: `${base}/admin-api/applications?application=${encodeURIComponent(files.realm)}`,
      why: 'is the certificate in ssf.clientCertificate one this application holds? then it is kept', body: undefined },
    { method: 'POST', path: `${base}/admin-api/applications/issue-tls-client-certificate`,
      why: `otherwise have the realm issue the receiver its TLS client certificate into ${where} (0600) and ${cert}`,
      body: { application: files.realm, password: '<one-time, generated>', keyAlg: 'ec-p256', label: SSF_CLIENT_LABEL } },
    { method: 'POST', path: `${base}/admin-api/tls/trust/remove`,
      why: 'then stop trusting the RP\'s self-signed certificate at the handshake (added by earlier versions)',
      body: { fingerprint: '<SHA-256 of the RP certificate>' } },
    { method: 'POST', path: `${base}/admin-api/applications/remove-certificate`,
      why: 'and take it off the application\'s entry (stored by earlier versions)',
      body: { application: files.realm, sha256: '<SHA-256 of the RP certificate>' } },
  ];
}

/** What `--pep` does, for `--dry-run`. No key and no request leaves here. */
export function pepPlan(files: DemoFiles, base: string, name: string, mode: string): string[] {
  const app = files.realm;
  return [
    `GET  ${base}/admin-api/users?user=${name}  # create the service account unless it exists`,
    `POST ${base}/admin-api/users/create  # ${name}: a service account, owned by admin-write, no credential`,
    `POST ${base}/admin-api/groups/add-member  # ${name} in ${PEP_GROUP}`,
    `# make a P-256 key in ${PEP_KEY} beside the configuration (0600) unless one is there`,
    `POST ${base}/admin-api/xacml/issue-pep-credential  # its certificate request, bound to ${app} (a new key or account)`,
    `POST ${base}/admin-api/xacml/set-pep-application  # or, with both kept, the binding to ${app} again`,
    `POST ${base}/admin-api/xacml/authzen/set-attribute  # subject.acr -> ${ACR_ATTRIBUTE}`,
    `POST ${base}/admin-api/applications/fga-create-policy  # ${app}'s own policy, unless it has one`,
    `POST ${base}/admin-api/xacml/import-alfa  # the demo policy into it (while ${app} enforces none, or this script's own)`,
    `POST ${base}/admin-api/applications/fga-enable  # ${app} enforces its own policy (the realm root is never touched)`,
    `POST ${base}/admin-api/applications/add  # ${PEP_EVENT} in ssfAllowedEvents, only if ${app} restricts them`,
    `# write "pep": {"name": "${name}", "mode": "${mode}", "assertionKey": "${PEP_KEY_IN_SECTION}"} into the configuration`,
  ];
}

async function json(url: string, ca: string | undefined, init: { method?: string; headers?: Record<string, string>; body?: string }) {
  const tls = ca ? { ca } : {};
  const answer = await send(url, init, tls, 'config');
  let body: Record<string, unknown> = {};
  try {
    body = answer.body ? JSON.parse(answer.body) : {};
  } catch {
    throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status} with non-JSON: ${answer.body.slice(0, 300)}`);
  }
  if (answer.status === 401 || answer.status === 403) throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status}: ${JSON.stringify(body).slice(0, 300)}`);
  return { status: answer.status, body };
}

/** One answer from /admin-api: the status and the JSON body ({} when there is none). */
export type AdminReply = { status: number; body: Record<string, unknown> };

/**
 * One /admin-api request, as the transaction layer sends it. `path` is under `<base>/admin-api`
 * ('' for the index, '/roles/add-member', or one with a query). `headers` are added to the
 * request's own. It answers any status; it may throw on a transport failure or a status the
 * caller treats as fatal.
 */
export type AdminSend = (method: string, path: string, token: string, body: unknown, headers: Record<string, string>) => Promise<AdminReply>;

export const TRANSACTION_HEADER = 'Iya-Transaction-ID';

/**
 * iya-sts's transaction identifiers. In product mode `transactions.enforce` is `on`, and an operation
 * the management API marks (its index row's `transaction` is `{"type":"api"}`: roles/add-member,
 * users/set-password and others) is refused with 400 `transaction_required` unless the call carries
 * an `Iya-Transaction-ID`. A program creates one per call with `POST /admin-api/transactions`
 * (`{"operation":<operationId>,"type":"api"}`), using THE SAME access token that makes the call:
 * the identifier is bound to that token's jti, and it is good for one use.
 *
 * The index (`GET /admin-api`) is read once, with the first token that asks. When it cannot be read,
 * or the create is refused (an iya-sts without rcbj/iya-sts#2761 answers 403
 * `transaction_forbidden`), the call goes without the header: under `warn` or `off` it runs, and
 * under `on` {@link adminCall} turns the refusal into a message that says what to do.
 *
 * The identifier and the status handle are secrets. Neither is logged, printed or kept.
 */
export class AdminTransactions {
  readonly #send: AdminSend;
  readonly #log: (line: string) => void;
  /** METHOD + ' ' + /admin-api path → operationId, for the marked operations only. */
  #marked: Promise<Map<string, string> | null> | undefined;

  constructor(send: AdminSend, log: (line: string) => void = (line) => console.log(line)) {
    this.#send = send;
    this.#log = log;
  }

  /** The marked operations from the index, read once; null when the index is unavailable. */
  #index(token: string): Promise<Map<string, string> | null> {
    this.#marked ??= (async () => {
      let answer: AdminReply;
      try {
        answer = await this.#send('GET', '', token, undefined, {});
      } catch (err) {
        this.#log(`  The /admin-api index could not be read (${(err as Error).message.slice(0, 200)}); calls go without a transaction identifier.`);
        return null;
      }
      const operations = answer.body.operations;
      if (answer.status !== 200 || !Array.isArray(operations)) {
        this.#log(`  The /admin-api index answered ${answer.status} without operations; calls go without a transaction identifier.`);
        return null;
      }
      const marked = new Map<string, string>();
      for (const row of operations as Array<Record<string, unknown>>) {
        const transaction = row?.transaction as { type?: unknown } | null | undefined;
        if (!transaction || transaction.type !== 'api') continue;
        if (typeof row.method !== 'string' || typeof row.path !== 'string' || typeof row.operationId !== 'string') continue;
        marked.set(`${row.method.toUpperCase()} ${row.path}`, row.operationId);
      }
      return marked;
    })();
    return this.#marked;
  }

  /** The operationId of a call when the index marks it, else undefined. */
  async operationOf(method: string, path: string, token: string): Promise<string | undefined> {
    const marked = await this.#index(token);
    return marked?.get(`${method.toUpperCase()} /admin-api${path.split('?')[0]}`);
  }

  /**
   * The headers one call needs: a fresh `Iya-Transaction-ID` for a marked operation, created with
   * `token`, the token that will make the call. {} for any other call, and when none can be created.
   */
  async headersFor(method: string, path: string, token: string): Promise<Record<string, string>> {
    const operation = await this.operationOf(method, path, token);
    if (!operation) return {};
    let answer: AdminReply;
    try {
      answer = await this.#send('POST', '/transactions', token, { operation, type: 'api' }, {});
    } catch (err) {
      this.#log(`  No transaction identifier for ${operation} (${(err as Error).message.slice(0, 200)}); calling without one.`);
      return {};
    }
    const id = answer.body.transactionId;
    if (answer.status !== 200 || typeof id !== 'string' || !id) {
      const why = typeof answer.body.error === 'string' ? answer.body.error : `status ${answer.status}`;
      this.#log(`  iya-sts did not create a transaction identifier for ${operation} (${why}); calling without one.`);
      return {};
    }
    return { [TRANSACTION_HEADER]: id };
  }
}

/** Whether iya-sts refused a call for want of a transaction identifier. */
export function transactionRequired(answer: AdminReply): boolean {
  return answer.status === 400 && answer.body.error === 'transaction_required';
}

/** What to do when a marked call was refused anyway. */
export function transactionRequiredMessage(method: string, path: string): string {
  return `${method.toUpperCase()} /admin-api${path.split('?')[0]} was refused with transaction_required: this iya-sts enforces `
    + 'transaction identifiers (transactions.enforce is on) and did not create one for this script\'s client-credentials '
    + 'token. Run an iya-sts that includes rcbj/iya-sts#2761, or set the realm\'s transactions.enforce to warn '
    + '(POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}), then run this script again.';
}

/** One /admin-api call with the transaction identifier it needs, if any; a transaction_required refusal throws. */
export async function adminCall(transactions: AdminTransactions, send: AdminSend, method: string, path: string, token: string, body?: unknown): Promise<AdminReply> {
  const headers = await transactions.headersFor(method, path, token);
  const answer = await send(method, path, token, body, headers);
  if (transactionRequired(answer)) throw new Error(transactionRequiredMessage(method, path));
  return answer;
}

const errorsOf = (body: Record<string, unknown>) => ([] as unknown[]).concat(body.errors ?? []).map(String);

async function mintAdminToken(origin: string, base: string, ca: string | undefined, secret: string, scope = 'admin:read admin:write'): Promise<string> {
  const form = new URLSearchParams({ grant_type: 'client_credentials', scope, resource: `${base}/admin-api` });
  const reply = await json(`${base}/oauth2/token`, ca, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`sts-api-client:${secret}`).toString('base64')}` },
    body: form.toString(),
  });
  if (reply.status !== 200 || typeof reply.body.access_token !== 'string') {
    throw new Error(`the token endpoint at ${origin} answered ${reply.status} ${JSON.stringify(reply.body).slice(0, 300)}`);
  }
  return reply.body.access_token;
}

/**
 * The file a generated test-user password is written to: <directory>/<username>.password. It is
 * computed apart from the password, so the path the script prints is not derived from one.
 */
export function generatedFile(directory: string, username: string): string {
  if (!username || /[/\\]/.test(username) || username === '.' || username === '..') {
    throw new Error(`${JSON.stringify(username)} cannot name a file`);
  }
  return resolve(directory, `${username}.password`);
}

/**
 * Writes text to path, readable and writable by its owner only. The file is CREATED 0600, so it is
 * never readable by anyone else, not even for a moment; an existing file is narrowed to 0600 before
 * it is rewritten. A generated password goes here and is never printed: a password does not belong
 * in a log. demo/generated never enters an image except the IdP trust chain (.dockerignore).
 */
export function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const fd = openSync(path, 'w', 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/** PORT from the running wsfed-demo container, when compose has one. Docker being absent is not an error. */
export function containerPort(cwd = repoRoot): string | undefined {
  try {
    const id = execFileSync('docker', ['compose', 'ps', '-q', 'wsfed-demo'], {
      cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().split('\n')[0];
    if (!id) return undefined;
    const env = execFileSync('docker', ['inspect', '-f', '{{range .Config.Env}}{{println .}}{{end}}', id], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    });
    return env.split('\n').find((line) => line.startsWith('PORT='))?.slice('PORT='.length);
  } catch {
    return undefined;
  }
}

/**
 * This relying party's metadata, from the configuration's certificate when it has one, with the realm
 * and reply URL this run registers. The file on disk is not what is written: a loopback realm is a
 * different application on a different port.
 */
type ApiBody = Record<string, unknown>;
type ApiReply = { status: number; body: ApiBody };
type ApiFn = (path: string, body: unknown, security?: boolean) => Promise<ApiReply>;

/** An admin-api act that worked, or one refused only because it is already so (`allow` is in the words). */
function okAnswer(answer: ApiReply, what: string, allow = ''): boolean {
  const body = answer.body;
  if (answer.status === 200 && body.ok !== false) return true;
  const words = `${errorsOf(body).join(' ')} ${String(body.why ?? '')}`.toLowerCase();
  if (allow && words.includes(allow)) return false;
  throw new Error(`${what}: refused (${answer.status}): ${JSON.stringify(body).slice(0, 400)}`);
}

/** SHA-256 of a PEM's first certificate, lowercase hex: how iya-sts names a trust anchor and a stored certificate. */
export function pemSha256(pem: string): string {
  const body = pem.split('-----BEGIN CERTIFICATE-----')[1]?.split('-----END CERTIFICATE-----')[0];
  if (body === undefined) throw new Error('the certificate holds no CERTIFICATE block');
  return createHash('sha256').update(Buffer.from(body.replace(/\s/g, ''), 'base64')).digest('hex');
}

/** Uppercase hex without leading zeros, as `page.mtls.certificates[].serialHex` is compared. */
function serialKey(hex: string): string {
  return hex.replace(/:/g, '').toUpperCase().replace(/^0+/, '');
}

function certificateIdentity(path: string): { subject: string; issuer: string; serial: string } | undefined {
  try {
    const cert = new X509Certificate(readFileSync(path));
    return { subject: cert.subject, issuer: cert.issuer, serial: serialKey(cert.serialNumber) };
  } catch {
    return undefined;
  }
}

/** Serials the realm issued this application and has not revoked. Null when this iya-sts does not say. */
async function heldSerials(get: (path: string) => Promise<ApiBody>, application: string): Promise<string[] | null> {
  const page = ((await get(`/applications?application=${encodeURIComponent(application)}`)).page ?? {}) as ApiBody;
  const mtls = page.mtls;
  if (!mtls || typeof mtls !== 'object' || !Array.isArray((mtls as ApiBody).certificates)) return null;
  return ((mtls as ApiBody).certificates as unknown[]).flatMap((one) => {
    if (!one || typeof one !== 'object') return [];
    const row = one as ApiBody;
    if (['revoked', 'expired'].includes(String(row.state ?? '').toLowerCase())) return [];
    return [serialKey(String(row.serialHex ?? ''))];
  });
}

function writeSection(configPath: string, key: 'ssf' | 'pep', fill: (section: ApiBody) => void): void {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as ApiBody;
  const existing = raw[key];
  const section: ApiBody = existing && typeof existing === 'object' && !Array.isArray(existing) ? { ...(existing as ApiBody) } : {};
  fill(section);
  raw[key] = section;
  writeFileSync(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

/** `ssf.clientCertificate` and `ssf.clientKey`, unless the configuration names its own already. */
function writeSsfClientSection(configPath: string): void {
  writeSection(configPath, 'ssf', (section) => {
    if (section.clientCertificate === undefined) section.clientCertificate = `file:${SSF_CLIENT_CERT}`;
    if (section.clientKey === undefined) section.clientKey = `file:${SSF_CLIENT_KEY}`;
  });
}

/** The `pep` section: name, mode and key. Other members of the section and of the file are kept. */
function writePepSection(configPath: string, name: string, mode: string): void {
  writeSection(configPath, 'pep', (section) => {
    section.name = name;
    section.mode = mode;
    section.assertionKey = PEP_KEY_IN_SECTION;
  });
}

/**
 * The realm's custom attribute attr1, and the test user's value of it, which GET /attribute-protected
 * is decided on. Defining it needs `admin:security`. A Security Administrator refusal is not fatal:
 * the value is tried anyway. Answers whether the test user now holds the value.
 */
export async function setTestAttribute(api: ApiFn, user: string): Promise<boolean> {
  let defined: ApiReply;
  try {
    defined = await api('/policies/define-person-attribute', {
      name: TEST_ATTRIBUTE, label: 'Attribute 1', syntax: 'string', multiValued: false,
      description: "The demo's attribute-protected resource is permitted when this is abc123.",
    }, true);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (!message.includes('403') || !message.toLowerCase().includes('security administrator')) throw err;
    defined = { status: 403, body: { errors: ['Only a Security Administrator may make this change'] } };
  }
  const words = errorsOf(defined.body).join(' ').toLowerCase();
  const notAllowed = defined.status === 403 && words.includes('security administrator');
  if (!notAllowed && !(defined.status === 200 && defined.body.ok !== false)) {
    if (!words.includes('already') && !words.includes('exists')) {
      throw new Error(`defining the custom attribute ${TEST_ATTRIBUTE}: refused (${defined.status}): ${JSON.stringify(defined.body).slice(0, 400)}`);
    }
  }
  let answered: ApiReply;
  try {
    answered = await api('/users/set-attribute', { user, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE });
  } catch (err) {
    answered = { status: 0, body: { errors: [err instanceof Error ? err.message : String(err)] } };
  }
  if (answered.status === 200 && answered.body.ok !== false) {
    console.log(`${user} has ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE} (a custom attribute of the realm).`);
    return true;
  }
  if (notAllowed) {
    console.log(`The custom attribute ${TEST_ATTRIBUTE} is not defined, and this credential cannot define it:`);
    console.log('sts-api-client no longer holds SECURITY_ADMIN here (iya-sts seeds it there; an operator took it');
    console.log('out). Put it back on Roles, or sign in to the console as a Security Administrator');
    console.log('(the bootstrap administrator is), open Directory > Policies > Attribute policy > Custom');
    console.log(`attributes, and add ${TEST_ATTRIBUTE} (label "Attribute 1", syntax string, one value). Then run`);
    console.log(`this script again to give ${user} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}.`);
  } else {
    console.log(`${user} does not have ${TEST_ATTRIBUTE} yet: ${errorsOf(answered.body).join(' ').slice(0, 300)}`);
  }
  return false;
}

/** A P-256 key made here with openssl, created 0600. Neither it nor its contents are printed. */
export function makePepKey(keyFile: string): void {
  mkdirSync(dirname(keyFile), { recursive: true });
  const old = umask(0o077);
  let made;
  try {
    made = spawnSync('openssl', ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', keyFile], { encoding: 'utf8' });
  } finally {
    umask(old);
  }
  if (made.status !== 0) throw new Error('openssl could not make the PEP\'s key (is openssl installed?)');
  chmodSync(keyFile, 0o600);
}

/** The key's certificate request: the one thing about the key that leaves this machine. */
function pepCsr(keyFile: string, name: string): string {
  const work = mkdtempSync(`${tmpdir()}/wsfed-pep-`);
  try {
    const csr = resolve(work, 'pep.csr');
    const asked = spawnSync('openssl', ['req', '-new', '-key', keyFile, '-subj', `/CN=${name}`, '-out', csr], { encoding: 'utf8' });
    if (asked.status !== 0) throw new Error('openssl could not make the PEP\'s certificate request from its key');
    return readFileSync(csr, 'utf8');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/**
 * The Shared Signals receiver's TLS client certificate, issued by the realm to the application.
 * The key goes to `ssf.clientKey` (0600, decrypted with openssl, never printed) and the certificate
 * and its chain to `ssf.clientCertificate`. A certificate this application still holds is kept.
 * Answers whether one was issued.
 */
export async function issueSsfClientCertificate(api: ApiFn, get: (path: string) => Promise<ApiBody>, files: DemoFiles, configPath: string): Promise<boolean> {
  const keyPath = files.ssfClientKey;
  const certPath = files.ssfClientCert;
  if (!keyPath || !certPath) {
    console.log('ssf.clientCertificate and ssf.clientKey are given inline or from the environment; they are yours and left as they are.');
    return false;
  }
  if (existsSync(certPath) && existsSync(keyPath)) {
    const fields = certificateIdentity(certPath);
    const held = await heldSerials(get, files.realm);
    const issuedHere = Boolean(fields) && fields!.subject !== fields!.issuer;
    if (issuedHere && (held === null || held.includes(fields!.serial))) {
      console.log(`The Shared Signals client certificate in ${certPath} is one ${files.realm} holds (serial ${fields!.serial}); kept.`);
      writeSsfClientSection(configPath);
      return false;
    }
  }
  const password = randomBytes(24).toString('base64url');
  const answered = await api('/applications/issue-tls-client-certificate', {
    application: files.realm, password, keyAlg: 'ec-p256', label: SSF_CLIENT_LABEL,
  });
  const body = answered.body;
  if (!body.ok) {
    const shown = { ...body };
    delete shown.files;
    throw new Error(`issuing ${files.realm} a TLS client certificate for Shared Signals was refused: ${JSON.stringify(shown).slice(0, 400)}`);
  }
  const filesBody = (body.files ?? {}) as ApiBody;
  const encrypted = String(((filesBody.key ?? {}) as ApiBody).text ?? '');
  const issued = (body.certificate ?? {}) as ApiBody;
  const leaf = String(issued.certificatePem ?? '');
  const chain = issued.chainPem;
  if (!encrypted || !leaf) throw new Error('the issued certificate\'s answer carried no key or certificate');
  mkdirSync(dirname(keyPath), { recursive: true });
  closeSync(openSync(keyPath, 'w', 0o600));
  const done = spawnSync('openssl', ['pkey', '-passin', 'env:WSFED_SSF_CLIENT_KEY_PASSWORD', '-out', keyPath], {
    input: encrypted, encoding: 'utf8', env: { ...process.env, WSFED_SSF_CLIENT_KEY_PASSWORD: password },
  });
  if (done.status !== 0) throw new Error(`the issued key could not be opened: ${(done.stderr ?? '').trim().slice(0, 200)}`);
  chmodSync(keyPath, 0o600);
  const extras = (Array.isArray(chain) ? chain : [chain]).filter((pem): pem is string => typeof pem === 'string' && pem.trim() !== '' && pem.trim() !== leaf.trim());
  writeFileSync(certPath, [leaf, ...extras].map((pem) => (pem.endsWith('\n') ? pem : `${pem}\n`)).join(''));
  writeSsfClientSection(configPath);
  const implicit = String(issued.implicitName ?? '') || `urn:sts:application:${files.realm}`;
  console.log(`Issued ${files.realm} a TLS client certificate from the realm's CA for Shared Signals (serial ${String(issued.serialHex ?? '?')},`);
  console.log(`  ${implicit}); wrote ${keyPath} (0600) and ${certPath},`);
  console.log('  and named them in ssf.clientKey and ssf.clientCertificate.');
  return true;
}

/**
 * Removes the process-wide client-certificate trust anchor and the certificate stored on the
 * application's entry that earlier versions pinned for the RP's self-signed certificate. A missing
 * anchor, a missing stored certificate, or a 403 does not stop the run.
 */
export async function retirePinnedCertificate(api: ApiFn, files: DemoFiles): Promise<string[]> {
  if (!existsSync(files.cert)) return [];
  const fingerprint = pemSha256(readFileSync(files.cert, 'utf8'));
  const colon = fingerprint.match(/.{2}/g)!.join(':').toUpperCase();
  const removed: string[] = [];
  const steps: Array<{ path: string; body: unknown; what: string; absent: string[] }> = [
    { path: '/tls/trust/remove', body: { fingerprint: colon }, what: 'the client-certificate trust anchor', absent: ['holds no anchor', 'STS-TLS-0016'] },
    { path: '/applications/remove-certificate', body: { application: files.realm, sha256: fingerprint }, what: 'the certificate stored on the application', absent: ['stores no certificate', 'STS-ADMIN-0900'] },
  ];
  for (const step of steps) {
    let reply: ApiReply;
    try {
      reply = await api(step.path, step.body);
    } catch (err) {
      console.log(`Could not remove ${step.what} for the RP certificate (SHA-256 ${colon}): ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }
    const words = `${errorsOf(reply.body).join(' ')} ${String(reply.body.code ?? '')}`;
    if (reply.body.ok) removed.push(step.what);
    else if (!step.absent.some((marker) => words.toLowerCase().includes(marker.toLowerCase()))) {
      console.log(`Removing ${step.what} for the RP certificate (SHA-256 ${colon}) was refused: ${words.trim().slice(0, 300)}`);
    }
  }
  if (removed.length) {
    console.log(`Retired ${removed.join(' and ')} for the RP's self-signed certificate (SHA-256 ${colon}): the receiver uses the realm-issued one.`);
  }
  return removed;
}

/** docs/remote-pep.md steps 2 to 6. An account, a key and a policy that are there are kept. */
export async function setupPep(api: ApiFn, get: (path: string) => Promise<ApiBody>, files: DemoFiles, configPath: string, name: string, mode: string): Promise<void> {
  const app = files.realm;
  const madeAccount = (await get(`/users?user=${encodeURIComponent(name)}`)).known !== true;
  if (madeAccount) {
    okAnswer(await api('/users/create', {
      username: name, invent: false, credential: 'none', serviceAccount: true,
      owners: ['admin-write'], attributes: { cn: name, displayName: name },
    }), `creating the service account ${name}`);
    console.log(`Created the PEP's service account ${name}.`);
  } else {
    console.log(`The PEP's service account ${name} already exists.`);
  }
  okAnswer(await api('/groups/add-member', { group: PEP_GROUP, member: name }), `adding ${name} to ${PEP_GROUP}`, 'already');
  const keyFile = resolve(dirname(resolve(configPath)), PEP_KEY);
  const madeKey = !existsSync(keyFile);
  if (madeKey) {
    makePepKey(keyFile);
    console.log(`Generated the PEP's P-256 key in ${keyFile} (readable by you only).`);
  }
  if (madeKey || madeAccount) {
    okAnswer(await api('/xacml/issue-pep-credential', { name, csr: pepCsr(keyFile, name), application: app }), 'certifying the PEP\'s key');
    console.log(`Certified the PEP's key and bound ${name} to ${app}.`);
  } else {
    okAnswer(await api('/xacml/set-pep-application', { name, application: app }), `binding ${name} to ${app}`);
    console.log(`Kept the PEP's key; ${name} is bound to ${app}.`);
  }
  okAnswer(await api('/xacml/authzen/set-attribute', { object: 'subject', property: 'acr', attributeId: ACR_ATTRIBUTE }), 'the catalogue row subject.acr');
  const pagePath = `/applications?application=${encodeURIComponent(app)}`;
  let page = ((await get(pagePath)).page ?? {}) as ApiBody;
  let fga = (page.fga ?? {}) as ApiBody;
  const policyOf = (row: ApiBody) => ((row.policy ?? {}) as ApiBody);
  let currentId = String(policyOf(fga).policyId ?? '');
  if (fga.enforced === true && !OWN_POLICY_IDS.includes(currentId as typeof OWN_POLICY_IDS[number])) {
    console.log(`${app} already enforces a policy of its own (${currentId || 'unnamed'}); it is left as it is.`);
  } else if (fga.enforced === true) {
    const policy = String(policyOf(fga).name ?? fga.reference ?? '');
    okAnswer(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    console.log(`${app} enforces this script's policy ${policy}; it now holds the current version.`);
  } else {
    okAnswer(await api('/applications/fga-create-policy', { application: app }), `${app}'s own policy`, 'already');
    page = ((await get(pagePath)).page ?? {}) as ApiBody;
    fga = (page.fga ?? {}) as ApiBody;
    const policy = String(policyOf(fga).name ?? fga.reference ?? '');
    if (!policy) throw new Error(`${app}'s page names no policy of its own: ${JSON.stringify(fga).slice(0, 300)}`);
    okAnswer(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    okAnswer(await api('/applications/fga-enable', { application: app }), `enforcing ${app}'s own policy`);
    console.log(`${app} now enforces its own policy ${policy}: read on an order needs an acr; read on ${ATTRIBUTE_PROTECTED} needs ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}; anything else is denied.`);
  }
  const attributes = (page.attributes ?? {}) as ApiBody;
  let allowed: unknown = attributes.ssfAllowedEvents ?? [];
  if (typeof allowed === 'string') allowed = [allowed];
  if (Array.isArray(allowed) && allowed.length > 0 && !allowed.includes(PEP_EVENT)) {
    okAnswer(await api('/applications/add', { application: app, attribute: 'ssfAllowedEvents', value: PEP_EVENT }), 'letting pep-policies-changed through ssfAllowedEvents', 'already');
    console.log(`Added ${PEP_EVENT} to ${app}'s ssfAllowedEvents.`);
  }
  writePepSection(configPath, name, mode);
  console.log(`Wrote a ${mode} pep section into ${configPath}.`);
}

/** Poll until path is a non-empty file. The realm writes the Shared Signals client certificate after the application exists. */
export function waitUntilReadable(path: string, label: string, seconds = Number(process.env.SSF_CLIENT_WAIT_SECONDS ?? '30')): void {
  const bound = Number.isFinite(seconds) ? seconds : 30;
  const deadline = Date.now() + Math.max(bound, 0) * 1000;
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try {
      const st = statSync(path);
      if (st.isFile() && st.size > 0) return;
    } catch {
      // The file is not there yet.
    }
    if (Date.now() >= deadline) throw new Error(`${label} was not a readable file (${path})`);
    Atomics.wait(pause, 0, 0, 200);
  }
}

export function metadataFor(configPath: string, realm: string, replyUrl: string): string {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as WsFedConfig;
  delete raw.idpCa;
  // The metadata is the protocol key pair only. The SSF client certificate
  // may not exist yet: the realm issues it later in this run.
  delete raw.ssf;
  raw.realm = realm;
  raw.replyUrl = replyUrl;
  return new RelyingParty(resolveConfig(raw, dirname(resolve(configPath))), undefined).metadata();
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    console.log(usage());
    return;
  }
  const files = filesOf(args.config);
  // The realm is the application identifier (wtrealm) and the reply URL is wreply. A loopback pair
  // follows the port the demo listens on, so a port change registers that realm. An explicit public
  // URL replaces the origin instead. pollIntervalMs is a timer and is not an address.
  const port = demoPort(process.env.PORT, containerPort());
  const endpoints = endpointsFor(files.realm, files.replyUrl, {
    publicUrl: args.publicUrl, publicUrlGiven: args.publicUrlGiven, port,
  });
  files.realm = endpoints.realm;
  files.replyUrl = endpoints.replyUrl;
  const { origin, base } = realmOf(args.idp);

  if (args.dryRun) {
    if (!existsSync(files.key)) console.log(`# would generate the key pair ${files.key}, ${files.cert}`);
    if (files.idpCa) console.log(`# would save ${origin}'s listener CA trust chain to ${files.idpCa}`);
    console.log(`# would write ${files.rpMetadata}`);
    for (const c of planFor(files, base, args.testUser)) {
      console.log(`${c.method} ${c.path}  # ${c.why}${c.body ? `\n${JSON.stringify(c.body, null, 2)}` : ''}`);
    }
    if (args.pep) {
      for (const line of pepPlan(files, base, args.pepName, args.pep)) console.log(line);
    }
    return;
  }

  // 1. The key pair.
  if (!existsSync(files.key) && !existsSync(files.cert)) {
    console.log('No key pair yet; generating one.');
    await cli(['generate-keys', '--config', args.config]);
  }

  // 2. The listener CA trust chain, written whole to idpCa's file on every run (trust on first use).
  let ca: string | undefined;
  if (files.idpCa) {
    const chain = await saveTrustChain(origin, files.idpCa);
    console.log(`Saved ${origin}'s listener CA trust chain (${chain.count} certificate(s)) to ${chain.path}:`);
    console.log(`  ${trustNote(chain)}`);
    console.log(`  trust anchor ${chain.anchor.subject.replace(/\n/g, ', ')}`);
    console.log(`  sha256 ${chain.anchor.fingerprint256}`);
    console.log('  Compare the anchor with the Root CA on iya-sts\'s Server configuration → PKI page.');
    console.log('  The demo image build copies that trust chain in. Rebuild it after running this against another iya-sts.');
    ca = readFileSync(files.idpCa, 'utf8');
  }

  // 3. The RP metadata uses the realm and reply URL this run registers, then the relying party.
  const rpMetadataXml = metadataFor(args.config, files.realm, files.replyUrl);
  mkdirSync(dirname(files.rpMetadata), { recursive: true });
  writeFileSync(files.rpMetadata, rpMetadataXml);
  console.log(`Wrote the relying party metadata to ${files.rpMetadata}`);
  const secret = process.env.ADMIN_API_CLIENT_SECRET || process.env.STS_ADMIN_API_CLIENT_SECRET || '';
  if (!secret) throw new Error('neither ADMIN_API_CLIENT_SECRET nor STS_ADMIN_API_CLIENT_SECRET is set, so no /admin-api token can be minted.');
  const token = await mintAdminToken(origin, base, ca, secret);
  let securityToken = '';
  // Every /admin-api call goes through adminCall(): a marked operation gets a fresh transaction
  // identifier, created with the token that makes the call.
  const raw: AdminSend = (method, path, bearer, body, headers) => json(`${base}/admin-api${path}`, ca, {
    method,
    headers: {
      accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      authorization: `Bearer ${bearer}`,
      ...headers,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const transactions = new AdminTransactions(raw);
  const api: ApiFn = async (path, body, security = false) => {
    // Defining a custom attribute needs admin:security. That token is minted only for that call.
    let bearer = token;
    if (security) {
      if (!securityToken) securityToken = await mintAdminToken(origin, base, ca, secret, 'admin:read admin:security');
      bearer = securityToken;
    }
    return adminCall(transactions, raw, 'POST', path, bearer, body);
  };
  const get = async (path: string) => (await adminCall(transactions, raw, 'GET', path, token)).body;
  const [create, addReply] = planFor(files, base, args.testUser);
  const created = await api('/applications/create', create!.body);
  if (created.body.ok) {
    console.log(`Registered the relying party ${files.realm}, replying to ${files.replyUrl}.`);
  } else if (errorsOf(created.body).some((e) => /already in this registry/i.test(e))) {
    const added = await api('/applications/add', addReply!.body);
    if (!added.body.ok && !/already/i.test(errorsOf(added.body).join(' '))) {
      throw new Error(`iya-sts refused the reply URL: ${JSON.stringify(added.body).slice(0, 500)}`);
    }
    console.log(`${files.realm} was registered already; ${files.replyUrl} is one of its reply URLs.`);
  } else {
    throw new Error(`iya-sts refused to create ${files.realm}: ${JSON.stringify(created.body).slice(0, 500)}`);
  }

  // 3a. Several people in one browser.
  const multiple = await api('/config/set', MULTIPLE_ACCOUNTS);
  if (!multiple.body.ok) throw new Error(`setting authn.multipleAccounts was refused: ${JSON.stringify(multiple.body).slice(0, 300)}`);
  console.log('authn.multipleAccounts is on: one browser may hold several signed-in people.');

  // 3b. The Shared Signals receiver's access. `"signals": false` does not register roles or read a transmitter.
  if (files.signals !== false && files.ssfTransmitter) {
    for (const call of ssfGrants(files, base)) {
      const r = await api(call.path.slice(`${base}/admin-api`.length), call.body);
      const errors = errorsOf(r.body).join(' ');
      if (!r.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(r.body).slice(0, 400)}`);
      if (!r.body.ok) console.log(`  ${call.why}: already so (${errors.slice(0, 160)})`);
    }
    await issueSsfClientCertificate(api, get, files, args.config);
    if (files.ssfClientKey && files.ssfClientCert) {
      waitUntilReadable(files.ssfClientKey, 'ssf.clientKey');
      waitUntilReadable(files.ssfClientCert, 'ssf.clientCertificate');
    }
    await retirePinnedCertificate(api, files);
    console.log(`Shared Signals: ${files.realm} holds SSF_MANAGE and authenticates to /ssf/* with the TLS client certificate its realm issued it (mutual TLS).`);
  }

  // 4. The IdP metadata, for the library.
  const url = idpMetadataUrl(base, files.realm);
  const fetched = await send(url, { headers: { accept: 'application/samlmetadata+xml' } }, ca ? { ca } : {}, 'metadata');
  if (fetched.status !== 200) throw new Error(`${url} answered ${fetched.status}`);
  const idp = readIdpMetadata(fetched.body);
  mkdirSync(dirname(files.idpMetadata), { recursive: true });
  writeFileSync(files.idpMetadata, fetched.body);
  console.log(`Saved the IdP metadata to ${files.idpMetadata}:`);
  console.log(`  entityID     ${idp.entityId}`);
  console.log(`  passive      ${idp.passiveRequestorEndpoint}`);
  console.log(`  token types  ${idp.tokenTypesOffered.join(', ') || '(not stated)'}`);

  // 5. The test user.
  if (args.testUser) {
    const found = { body: await get(`/users?user=${encodeURIComponent(args.testUser)}`) };
    const password = process.env.WSFED_DEMO_USER_PASSWORD || '';
    if (found.body.known === true && password) {
      const set = await api('/users/set-password', { user: args.testUser, password, passwordConfirm: password });
      if (!set.body.ok) throw new Error(`setting ${args.testUser}'s password was refused: ${JSON.stringify(set.body).slice(0, 300)}`);
      console.log(`User ${args.testUser} already exists; its password is now WSFED_DEMO_USER_PASSWORD.`);
    } else if (found.body.known === true) {
      console.log(`User ${args.testUser} already exists; its password is unchanged (set WSFED_DEMO_USER_PASSWORD to replace it).`);
    } else {
      const attributes = { cn: `WS-Fed Demo ${args.testUser}`, givenName: 'WS-Fed', sn: 'Demo', displayName: `WS-Fed Demo ${args.testUser}`, mail: `${args.testUser}@wsfed-demo.test` };
      const body = password
        ? { username: args.testUser, invent: false, credential: 'password', password, passwordConfirm: password, attributes }
        : { username: args.testUser, invent: false, credential: 'generate', attributes };
      const made = await api('/users/create', body);
      if (!made.body.ok) throw new Error(`creating ${args.testUser} was refused: ${JSON.stringify(made.body).slice(0, 300)}`);
      console.log(`Created user ${args.testUser}.`);
      if (made.body.password) {
        // rcbj: a generated password is never printed. It goes to a file only its owner can read,
        // and only the path, which does not depend on the password, is printed.
        const saved = generatedFile(resolve(dirname(resolve(args.config)), 'generated'), args.testUser);
        writePrivate(saved, `${String(made.body.password)}\n`);
        console.log(`Generated a password for ${args.testUser}; it is in ${saved} (readable by you only).`);
      }
    }
    await setTestAttribute(api, args.testUser);
  }
  if (args.pep) {
    await setupPep(api, get, files, args.config, args.pepName, args.pep);
    console.log(`pep:  ${args.pepName}, ${args.pep} (GET /orders/<id> needs a sign-in with an acr; any other method is denied;`);
    console.log(`      GET /${ATTRIBUTE_PROTECTED} needs ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE} in the directory)`);
  }
  console.log('Done. Start the demo with: docker compose up --build');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err: Error) => {
    console.error(err.message);
    process.exit(1);
  });
}
