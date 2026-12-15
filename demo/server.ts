// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The demo: a traditional server-rendered web application that signs people in with WS-Federation (the
// passive requestor profile, carrying a SAML 2.0 assertion) through wsfed-caep-nodejs. node:http and
// nothing else; Node runs this TypeScript file as it is.
//
// SEVERAL PEOPLE IN ONE BROWSER. The browser holds one cookie, `wsfed_caep_nodejs_sid`, naming an ACCOUNT SET: the people
// signed in to it, each a session of their own (their own sign-in, events and live channel). Which one
// a tab shows is in its URL, `/u/<account>/`, an id stable for as long as that person stays signed in, so
// two tabs can show two people at once and an account that ends never makes another tab show someone else.
//
//   GET  /                to the first account's page, or the sign-in buttons when nobody is signed in
//   GET  /u/<a>/          that account's page; ?tab=events shows its CAEP and RISC events, ?tab=pep policy enforcement
//   GET  /login           to the identity provider with wa=wsignin1.0, asking for a SAML 2.0 assertion;
//                         ?add=1 adds another person (wfresh=0); ?account=<a> signs that person in again (wfresh=0)
//   POST /wsfed           the reply URL: the sign-in response (wa=wsignin1.0, wresult, wctx)
//   GET  /wsfed           the reply URL: the identity provider's wa=wsignoutcleanup1.0, loaded as an image
//   GET  /FederationMetadata/2007-06/FederationMetadata.xml   this relying party's federation metadata
//   GET  /u/<a>/events    Server-Sent Events for that account's tab: each event about THAT account's session
//                         or person, as JSON, the moment the receiver has it (and the ones a reconnecting
//                         tab missed, from Last-Event-ID); the stream's status; and that the session ended
//   GET  /u/<a>/api/signals  the same events as JSON (?after=<id>), for a tab without a working event stream
//   POST /u/<a>/signals/verify  asks the identity provider for a verification event, for that account
//   POST /u/<a>/signals/clear  empties that account's event log
//   POST /u/<a>/logout    signs that account out of this application; the others stay
//   POST /logout          signs every account in this browser out of this application; ?idp=1 then signs
//                         out at the identity provider too (wa=wsignout1.0)
//   GET  /u/<a>/attribute-protected   the PEP, for THAT account: read on attribute-protected/attr1.
//                         401 when it is not signed in here, else httpStatus()
//   GET  /u/<a>/orders/<id>  read on that order, for that account; any other method is write. No extra slash.
//   GET  /attribute-protected, /orders/<id>   the same, when this browser holds exactly one account; with
//                         several, a page linking each account's own URL (the PEP is not asked for anyone)
//   GET  /pep-status      the embedded PEP's status, or {"configured":false}. No secret. 401 signed out.
//   GET  /live-status     signedIn, subject (the username, not the opaque sub), receiver, events, and pep.
//   GET  /healthz         for the container's health check
//
// SHARED SIGNALS: with an `ssf` block, and `signals` not false, the demo is also a CAEP and RISC receiver
// (the library's SignalsReceiver): one poll stream at the identity provider, authenticated by mutual TLS
// with the receiver's own TLS identity (`ssf.clientCertificate` and `ssf.clientKey`), or the relying
// party's key pair when those are absent. `"signals": false` turns that off. The receiver is not started,
// and transmitter metadata is not required, even when `ssf` is present. Sign-in is unchanged. The default
// is on. An event that revokes a session, or disables, purges or compromises an account, ENDS the matching
// local sessions here, and their open tabs are told at once. iya-sts main sets the assertion SessionIndex
// to the assertion id. A CAEP session-revoked subject names the sign-on session, so the index finds nobody
// and onEndSessions is not asked to drop the login. This demo then ends the sessions of the event's PERSON
// (its subject, else its email) from the event handler, and nobody else's: an event that names nobody
// signed in here ends nothing. A `pep` section is the embedded PEP. The demo passes it to the receiver and
// decides /u/<a>/attribute-protected and /u/<a>/orders/<id> with decideSession, for that account.
//
// SEVERAL USERS AT ONCE. Every request is served concurrently by Node's event loop. Nothing per person is
// kept in a process-wide "current" variable: each person's sign-in, events and tabs hang off their own
// session, found from their browser's cookie. The account-set bookkeeping of a sign-in is done without an
// await between reading the set and writing it, so two sign-ins finishing at once cannot lose an account.
//
// ACCOUNT SETS AND SIGN-IN. /login gives the browser's live account set a fresh id before it sends the
// browser away, so an `wsfed_caep_nodejs_sid` cookie planted earlier no longer reaches the set the person signs in to,
// and records that id in the sealed `wsfed_caep_nodejs_pending` cookie. The reply merges into that recorded set only
// while it is live; it never renames it, so two tabs of one browser finishing at once both land in it,
// and it clears only its own request id. A reply that carries a live set cookie (`wsfed_caep_nodejs_sid` on a same-site
// POST, or `wsfed_caep_nodejs_cleanup`) naming another set is refused, neither merged into it nor replacing it. No
// set id ever leads to another one.
//
// A browser with no set yet that finishes two sign-ins at the same moment keeps one of them. The first
// reply to place its person creates the set and claims the browser's other outstanding request ids; a
// reply whose pending cookie names a claimed id while that set is live is from the same browser, found
// no set because the first response has not reached it yet, and creates no session: nothing is tracked,
// and the tab is told to sign in again. The claim is by request id, which only that browser's sealed
// cookie carries, so it can never place or drop a sign-in in another browser.
//
// Three cookies. `wsfed_caep_nodejs_pending` holds the outstanding sign-in ids (the `id` in each wctx) and the set
// they were started from, HMAC-signed, path / (so /login sees the ids of tabs already signing in), and
// SameSite=None: the identity provider posts the sign-in response from a CROSS-SITE page, and a Lax
// cookie is not sent on that POST. `wsfed_caep_nodejs_sid` is the account set, SameSite=Lax, set by /login and the reply
// URL. `wsfed_caep_nodejs_cleanup` names the account set too, sealed, scoped to the reply URL and
// SameSite=None, because the identity provider's wsignoutcleanup1.0 arrives as a cross-site IMAGE load,
// which carries no Lax cookie either.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { EVENT, RelyingParty, SignalsReceiver, WsFedError, ssfTlsClient, statusMap, trackedFrom, usernameOf, type AccessRequest, type SignalEvent, type WsFedLogin } from 'wsfed-caep-nodejs';
import { internalErrorPage, pepStatusAnswer, protectedAnswer, siteNav, userMenu } from './access.ts';
import { chosenTab, policyPanel, tabs, type Tab } from './sections.ts';
import { onPort } from '../scripts/redirects.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const CONFIG = resolve(process.env.WSFED_CONFIG || resolve(here, 'wsfed.json'));
const SECRET = process.env.SESSION_SECRET ? Buffer.from(process.env.SESSION_SECRET) : randomBytes(32);
const SESSION_MS = 8 * 3600_000;
const MAX_SESSIONS = 10_000;
const MAX_BODY = 512 * 1024;
const STYLES = readFileSync(resolve(here, 'public/styles.css'));
const APP_JS = readFileSync(resolve(here, 'public/app.js'));
const FILE = (() => {
  try {
    return JSON.parse(readFileSync(CONFIG, 'utf8')) as {
      realm?: string; replyUrl?: string; signals?: boolean;
      ssf?: { transmitter?: string; pollIntervalMs?: number; addSubjects?: boolean };
    };
  } catch (err) {
    console.warn(`cannot read ${CONFIG}: ${(err as Error).message}`);
    return {};
  }
})();
const REPLY_PATH = (() => {
  try {
    return new URL(FILE.replyUrl ?? '').pathname;
  } catch {
    return '/wsfed';
  }
})();
const replyPath = (rp: RelyingParty) => new URL(rp.config.replyUrl).pathname;
const SSF = FILE.signals !== false && FILE.ssf?.transmitter ? FILE.ssf : undefined;

// The relying party is built on first use and again after a failure, so the demo starts (and is healthy)
// before the identity provider is reachable or the setup script has been run.
let rpPromise: Promise<RelyingParty> | undefined;
let ssfWaitDeadline: number | undefined;

function waitForSsfClientFiles(): void {
  let raw: { signals?: unknown; ssf?: { clientKey?: unknown; clientCertificate?: unknown } };
  try {
    raw = JSON.parse(readFileSync(CONFIG, 'utf8'));
  } catch {
    return;
  }
  if (raw.signals === false || !raw.ssf || typeof raw.ssf !== 'object') return;
  const base = dirname(CONFIG);
  const paths: string[] = [];
  for (const member of ['clientKey', 'clientCertificate'] as const) {
    const value = raw.ssf[member];
    if (typeof value !== 'string' || !value) continue;
    const text = value.startsWith('file:') ? value.slice(5) : value;
    if (!text || text.includes('-----BEGIN') || text.startsWith('env:')) continue;
    paths.push(text.startsWith('/') ? text : resolve(base, text));
  }
  if (paths.length === 0) return;
  if (ssfWaitDeadline === undefined) {
    const seconds = Number(process.env.SSF_CLIENT_WAIT_SECONDS ?? '30');
    const bound = Number.isFinite(seconds) ? Math.max(seconds, 0) : 30;
    ssfWaitDeadline = Date.now() + bound * 1000;
  }
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (const path of paths) {
    for (;;) {
      try {
        const st = statSync(path);
        if (st.isFile() && st.size > 0) break;
      } catch {
        // The file is not there yet.
      }
      if (Date.now() >= ssfWaitDeadline) return;
      Atomics.wait(pause, 0, 0, 200);
    }
  }
}

function relyingParty(): Promise<RelyingParty> {
  // A loopback realm and reply URL follow the port this process listens on, the address
  // configure-iya-sts registers. Any other host is left as written. The file is not rewritten.
  // pollIntervalMs is a timer, not an address.
  if (!rpPromise) waitForSsfClientFiles();
  rpPromise ??= RelyingParty.fromFile(CONFIG, {
    ...(FILE.realm ? { realm: onPort(FILE.realm, PORT) } : {}),
    ...(FILE.replyUrl ? { replyUrl: onPort(FILE.replyUrl, PORT) } : {}),
  }).then((rp) => {
    startReceiver(rp);
    return rp;
  }, (err: unknown) => {
    rpPromise = undefined;
    throw err;
  });
  return rpPromise;
}

/** One received event, as the events tab draws it and the browser receives it. */
interface LoggedEvent {
  /** This process's sequence number: the SSE event id, and what ?after= counts from. */
  id: number;
  at: string;
  /** The event type URI. */
  type: string;
  family: 'CAEP' | 'RISC' | 'SSF';
  /** Whether it ended this session (for a stream event: never). */
  ended: boolean;
  /** `session`: about this session or its person. `stream`: the verification this session asked for. */
  about: 'session' | 'stream';
  /** Who and what the event names: person, email, IdP session. */
  subject: string;
  /** The event's own members: initiating_entity, reason_admin, credential_type, state, ... */
  members: Record<string, unknown>;
  jti: string;
}

interface Session {
  login: WsFedLogin;
  expires: number;
  /** The account set it is in, and its account id there (the `/u/<a>/` in its URLs). */
  setId: string;
  account: string;
  /** Shared Signals events about this session or its person, newest first. */
  signals: LoggedEvent[];
}
const sessions = new Map<string, Session>();
// Account sets: the browser's `wsfed_caep_nodejs_sid` cookie names one; it lists the sessions of the people signed in there.
const accountSets = new Map<string, string[]>();

/**
 * Request ids of a browser whose first account set a reply created, each with that set: the creating
 * reply's own id and every other id its pending cookie named. A reply with no live set whose pending
 * cookie names one of these while that set is still live is a second sign-in from the same browser that
 * finished at the same moment, and is not placed. Nothing here is ever used to reach a set. Each id is
 * random and carried only by that browser's sealed cookie. Capped by count.
 */
const claimedRequests = new Map<string, string>();

function claim(ids: readonly string[], setId: string): void {
  for (const id of ids) {
    claimedRequests.delete(id);
    claimedRequests.set(id, setId);
  }
  while (claimedRequests.size > MAX_SESSIONS) claimedRequests.delete(claimedRequests.keys().next().value!);
}

/** Whether another sign-in from this browser already created its first account set, still live. */
function siblingPlaced(ids: readonly string[]): boolean {
  return ids.some((id) => {
    const setId = claimedRequests.get(id);
    return setId !== undefined && accountSets.has(setId);
  });
}

/** Moves a live account set to a fresh id; the old id stops working at once. */
function renewSet(held: string): string {
  const setId = randomBytes(32).toString('base64url');
  const members = accountSets.get(held) ?? [];
  accountSets.set(setId, members);
  accountSets.delete(held);
  for (const x of members) {
    const s = sessions.get(x);
    if (s) s.setId = setId;
  }
  return setId;
}

/** How long the cookies naming a set may last: as long as its longest session. */
function setMaxAge(setId: string): number {
  const longest = Math.max(...(accountSets.get(setId) ?? []).map((x) => sessions.get(x)?.expires ?? 0));
  return Math.max(0, Math.floor((longest - Date.now()) / 1000));
}

/** Ends a local session wherever it was: the session, its place in its account set, its tabs. */
function endSession(sid: string): void {
  const s = sessions.get(sid);
  sessions.delete(sid);
  if (!s) return;
  const set = accountSets.get(s.setId);
  if (set) {
    const left = set.filter((x) => x !== sid);
    if (left.length) accountSets.set(s.setId, left);
    else accountSets.delete(s.setId);
  }
}
// The open /events streams of each session, told when a signal arrives or ends it.
const listeners = new Map<string, Set<ServerResponse>>();

function tell(sid: string, event: string, data: unknown, id?: number): void {
  for (const res of listeners.get(sid) ?? []) {
    res.write(`${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    if (event === 'signed-out') res.end();
  }
  if (event === 'signed-out') listeners.delete(sid);
}

const shortType = (uri: string) => uri.replace(/^.*\/event-type\//, '');
const familyOf = (uri: string): LoggedEvent['family'] => (/\/caep\//.test(uri) ? 'CAEP' : /\/risc\//.test(uri) ? 'RISC' : 'SSF');

// WHO SEES WHAT. A session's log holds only events the receiver matched to that session or its person,
// and only that session's /events and /api/signals read it: user A never receives an event about user B.
// The stream's own two events name nobody: a verification goes only to the session that asked for it
// (by the `state` it sent), and stream-updated changes the stream's status, which carries no person.
const LOG_SIZE = 25;
let sequence = 0;
const verificationsAsked = new Map<string, string>(); // state -> the session that asked
let streamStatus: { status: string; reason?: unknown; at: string } | undefined;

function logFor(sid: string, entry: LoggedEvent): void {
  const s = sessions.get(sid);
  if (!s) return;
  s.signals.unshift(entry);
  s.signals.length = Math.min(s.signals.length, LOG_SIZE);
  tell(sid, 'signal', entry, entry.id);
}

// THE RECEIVER, started once the service provider is loaded. Its state is shown on the home page.
let receiver: SignalsReceiver | undefined;
let receiverState = FILE.signals === false ? 'signals are off' : SSF ? 'starting' : 'not configured (no ssf block in the configuration file)';
/** What the events tab says the receiver presents. The realm-issued certificate replaces the RP's own. */
let receiverTls = 'this service provider\'s own certificate';
/** Accepted events for GET /live-status: type and jti only. No tokens. */
/** The newest LIVE_EVENTS, oldest first. Bounded, as every process-wide list here is. */
const LIVE_EVENTS = 100;
const liveEvents: Array<{ type: string; jti: string }> = [];

/**
 * The local sessions of the person a session-revoked event names, by subject, else by email. Never
 * anyone else's: an event about a person who is not signed in here names nothing.
 */
export function sessionsOfPerson(event: Pick<SignalEvent, 'subject'>, all: Iterable<[string, { login: WsFedLogin }]>): string[] {
  const { person, email } = event.subject;
  if (!person && !email) return [];
  const out: string[] = [];
  for (const [sid, s] of all) {
    const tracked = trackedFrom(sid, s.login);
    if (person ? tracked.person === person : !!tracked.email && tracked.email.toLowerCase() === email!.toLowerCase()) out.push(sid);
  }
  return out;
}

async function remember(event: SignalEvent): Promise<void> {
  liveEvents.push({ type: event.type, jti: event.jti ?? '' });
  if (liveEvents.length > LIVE_EVENTS) liveEvents.splice(0, liveEvents.length - LIVE_EVENTS);
  // iya-sts main sets the WS-Federation assertion SessionIndex to the assertion id.
  // The CAEP session-revoked subject names the sign-on session, so the index finds
  // nobody and onEndSessions is not asked to drop this login. This demo then ends
  // the sessions of the PERSON the event names, and only theirs.
  if (event.type !== EVENT.sessionRevoked || event.sessions.length > 0) return;
  const ids = sessionsOfPerson(event, sessions);
  for (const sid of ids) {
    endSession(sid);
    tell(sid, 'signed-out', {
      type: shortType(event.type),
      reason: event.payload.reason_user ?? event.payload.reason_admin ?? event.payload.reason ?? null,
    });
    await receiver?.untrack(sid);
  }
  console.log(`ssf: session-revoked matched no IdP session; ended ${ids.length} local session(s) of the person it names`);
}

function startReceiver(rp: RelyingParty): void {
  // Omitted means on. Do not start a receiver, or read transmitter metadata, when signals is false.
  if (rp.config.signals === false) {
    receiverState = 'signals are off';
    return;
  }
  if (!SSF || receiver) return;
  const identity = ssfTlsClient(rp.config);
  if (!identity) {
    receiverState = 'not running: no TLS client identity (ssf.clientCertificate and ssf.clientKey, or the relying party\'s key pair)';
    return;
  }
  if (rp.config.ssfClientCertificate) receiverTls = 'the certificate the realm issued this application';
  const r = new SignalsReceiver({
    transmitter: SSF.transmitter!,
    // Mutual TLS. The realm-issued pair when the configuration names one, else the relying party's.
    tls: {
      ...(rp.config.idpCa ? { ca: rp.config.idpCa } : {}),
      cert: identity.cert,
      key: identity.key,
    },
    description: `wsfed-caep-nodejs demo (${rp.config.realm})`,
    ...(SSF.pollIntervalMs ? { pollIntervalMs: SSF.pollIntervalMs } : {}),
    ...(SSF.addSubjects !== undefined ? { addSubjects: SSF.addSubjects } : {}),
    ...(rp.pep() ? { pep: rp.pep() } : {}),
    onEndSessions: (ids: string[], event: SignalEvent) => {
      for (const sid of ids) {
        endSession(sid);
        tell(sid, 'signed-out', { type: shortType(event.type), reason: event.payload.reason_user ?? event.payload.reason_admin ?? event.payload.reason ?? null });
      }
      console.log(`ssf: ${shortType(event.type)} ended ${ids.length} local session(s)`);
    },
  });
  r.on('*', async (event: SignalEvent) => {
    await remember(event);
    const entry: LoggedEvent = {
      id: ++sequence,
      at: new Date().toISOString(),
      type: event.type,
      family: familyOf(event.type),
      ended: event.ended,
      about: 'session',
      subject: [event.subject.person, event.subject.email, event.subject.idpSession && `IdP session ${event.subject.idpSession}`]
        .filter(Boolean).join(', '),
      members: event.payload,
      jti: event.jti,
    };
    if (event.type === EVENT.verification) {
      const asker = verificationsAsked.get(String(event.payload.state ?? ''));
      verificationsAsked.delete(String(event.payload.state ?? ''));
      if (asker) logFor(asker, { ...entry, about: 'stream' });
      console.log(`ssf: verification received${asker ? '' : ' (asked by no session here)'}`);
      return;
    }
    if (event.type === EVENT.streamUpdated) {
      streamStatus = { status: String(event.payload.status ?? ''), reason: event.payload.reason, at: entry.at };
      for (const sid of listeners.keys()) tell(sid, 'stream', streamStatus);
      return;
    }
    // An event that ended a session is not logged there: the session is gone, and its tab was told.
    if (!event.ended) for (const sid of event.sessions) logFor(sid, entry);
  });
  receiver = r;
  r.start().then(() => {
    receiverState = `polling stream ${r.stream?.stream_id} at ${SSF.transmitter}`;
  }, (err: Error) => {
    receiverState = `not running: ${err.message}`;
    receiver = undefined;
    console.warn(`ssf: the receiver did not start: ${err.message}`);
  });
}

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const mac = (value: string) => createHmac('sha256', SECRET).update(value).digest('base64url');

function sealed(value: unknown): string {
  const body = Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${body}.${mac(body)}`;
}

function unseal<T>(token: string | undefined): T | undefined {
  if (!token) return undefined;
  const [body, tag] = token.split('.');
  if (!body || !tag) return undefined;
  const want = Buffer.from(mac(body));
  const got = Buffer.from(tag);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return undefined;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString()) as T;
  } catch {
    return undefined;
  }
}

function cookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  }
  return out;
}

// Secure on an https deployment and on localhost, which browsers treat as a secure context; SameSite=None
// needs Secure, so the reply URL's cookies need one or the other.
const secureCookies = (() => {
  try {
    const reply = new URL(FILE.replyUrl ?? '');
    return reply.protocol === 'https:' || reply.hostname === 'localhost' || reply.hostname === '127.0.0.1';
  } catch {
    return true;
  }
})();

function cookie(name: string, value: string, opts: { path?: string; maxAge?: number; sameSite?: 'Lax' | 'None' }): string {
  return [`${name}=${encodeURIComponent(value)}`, `Path=${opts.path ?? '/'}`, 'HttpOnly', `SameSite=${opts.sameSite ?? 'Lax'}`,
    ...(secureCookies ? ['Secure'] : []), ...(opts.maxAge !== undefined ? [`Max-Age=${opts.maxAge}`] : [])].join('; ');
}

/** The accounts signed in to this browser, in the order they were added, expired ones dropped. */
function accountsOf(req: IncomingMessage): Array<{ sid: string; session: Session }> {
  return accountsOfSet(cookies(req).wsfed_caep_nodejs_sid);
}

function accountsOfSet(setId: string | undefined): Array<{ sid: string; session: Session }> {
  const out: Array<{ sid: string; session: Session }> = [];
  for (const sid of (setId && accountSets.get(setId)) || []) {
    const session = sessions.get(sid);
    if (!session) continue;
    if (session.expires <= Date.now()) {
      endSession(sid);
      void receiver?.untrack(sid);
      continue;
    }
    out.push({ sid, session });
  }
  return out;
}

/** The account a `/u/<a>/` URL names, if it is signed in to THIS browser's account set; else nothing. */
function accountOf(req: IncomingMessage, account: string): { sid: string; session: Session } | undefined {
  return accountsOf(req).find((x) => x.session.account === account);
}

const samePerson = (a: WsFedLogin, b: WsFedLogin) =>
  a.issuer === b.issuer && a.nameId === b.nameId && (a.nameIdFormat ?? '') === (b.nameIdFormat ?? '');

function send(res: ServerResponse, status: number, body: string | Buffer, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ...headers,
  });
  res.end(body);
}

function page(title: string, body: string, base?: string): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><link rel="stylesheet" href="/styles.css"></head>
<body><header><a href="/">wsfed-caep-nodejs demo</a>${siteNav(base)}</header><main>
${body}
</main><footer>A traditional web application signing in with WS-Federation through <a href="https://www.npmjs.com/package/wsfed-caep-nodejs">wsfed-caep-nodejs</a>.</footer></body>
</html>
`;
}

function member(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') {
    // A language map (reason_admin: { en: "..." }) reads best as its first value; anything else as JSON.
    const values = Object.values(value as Record<string, unknown>);
    if (values.length && values.every((v) => typeof v === 'string')) return values.join(' / ');
    return JSON.stringify(value);
  }
  return String(value);
}

function logItem(e: LoggedEvent): string {
  const members = Object.entries(e.members)
    .filter(([k]) => k !== 'subject')
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(member(v))}</td></tr>`).join('');
  const outcome = e.about === 'stream' ? 'about the stream: the verification this session asked for' : e.ended ? 'ended this session' : 'recorded; this session continues';
  return `<li class="log-item" data-id="${e.id}">
  <div class="log-top"><span class="badge ${e.family.toLowerCase()}">${e.family}</span> <strong>${esc(shortType(e.type))}</strong> <time>${esc(e.at)}</time></div>
  <p class="log-outcome${e.ended ? ' ended' : ''}">${esc(outcome)}</p>
  ${e.subject ? `<p><small>Subject: ${esc(e.subject)}</small></p>` : ''}
  ${members ? `<table class="facts members">${members}</table>` : ''}
  <p><small>jti ${esc(e.jti)}</small></p>
</li>`;
}

function eventsPanel(base: string, session: Session, notice?: string): string {
  const stream = receiver?.stream;
  const delivered = (stream?.events_delivered ?? []) as string[];
  const lastId = session.signals[0]?.id ?? 0;
  return `<section class="card">
<h2>Shared Signals stream</h2>
${notice ? `<p class="notice">${esc(notice)}</p>` : ''}
<table class="facts">
<tr><th>Receiver</th><td>${esc(receiverState)}</td></tr>
<tr><th>Stream status</th><td id="stream-status">${esc(streamStatus ? `${streamStatus.status} (${streamStatus.at})` : 'enabled')}</td></tr>
${stream ? `<tr><th>Stream</th><td>${esc(stream.stream_id)}<br><small>poll delivery (RFC 8936) at ${esc(stream.delivery?.endpoint_url)}</small></td></tr>
<tr><th>Authentication</th><td>mutual TLS with ${esc(receiverTls)}</td></tr>
<tr><th>Delivers</th><td>${delivered.map((t) => `<span class="badge ${familyOf(t).toLowerCase()}">${familyOf(t)}</span> ${esc(shortType(t))}`).join('<br>') || '(nothing yet)'}</td></tr>` : ''}
<tr><th>Ends this session on</th><td>session-revoked, account-disabled, account-purged, credential-compromise, sessions-revoked</td></tr>
</table>
${stream ? `<form method="post" action="${base}/signals/verify" class="inline" id="verify-form"><button type="submit">Request verification event</button></form>` : ''}
</section>
<section class="card">
<h2>Event log</h2>
<p><small>The CAEP and RISC events about this session or its person, newest first, and the verification events this session asked for. Each appears here within moments of the receiver getting it: <span id="live-state">connecting…</span></small></p>
<ol class="log" id="log" data-last-id="${lastId}">${session.signals.map((e) => logItem(e)).join('')}</ol>
<p class="empty" id="log-empty"${session.signals.length ? ' hidden' : ''}>No CAEP or RISC event about this session yet. At the identity provider, change this person's password (credential-change), sign them out (session-revoked), or disable them (account-disabled), and watch this tab.</p>
<form method="post" action="${base}/signals/clear" class="inline"><button type="submit" class="secondary">Clear this session's log</button></form>
</section>`;
}

/** The browser's accounts: switch between them, add another, sign one or all out. */
function accountBar(accounts: Array<{ session: Session }>, current: Session): string {
  const items = accounts.map(({ session: a }) => a === current
    ? `<li aria-current="true"><strong>${esc(usernameOf(a.login))}</strong></li>`
    : `<li><a href="/u/${esc(a.account)}/">${esc(usernameOf(a.login))}</a></li>`).join('');
  return `<nav class="accounts" aria-label="Accounts in this browser">
<span class="accounts-label">Signed in here:</span> <ul>${items}</ul>
<a class="button small" href="/login?add=1">Add another account</a>
${accounts.length > 1 ? '<form method="post" action="/logout" class="inline"><button type="submit" class="secondary small">Sign out of all accounts</button></form>' : ''}
<form method="post" action="/logout?idp=1" class="inline"><button type="submit" class="secondary small">Sign out here and at the identity provider</button></form>
</nav>`;
}

/** The same map GET /live-status and GET /pep-status report, or nothing when no PEP is configured. */
function pepForPage(rp: RelyingParty | undefined): unknown {
  if (!rp) return undefined;
  try {
    return statusMap(rp.pep());
  } catch (err) {
    console.warn(`pep status: ${err instanceof Error ? err.message : String(err)}`);
    return { error: 'status could not be read' };
  }
}

function home(session: Session | undefined, rp: RelyingParty | undefined, problem?: string, tab: Tab = 'identity', notice?: string,
  accounts: Array<{ session: Session }> = [], gone?: string): string {
  if (session) {
    const base = `/u/${session.account}`;
    const l = session.login;
    const rows = Object.entries(l.attributes).map(([name, values]) =>
      `<tr><th>${esc(l.attributeFriendlyNames[name] ?? name)}${l.attributeFriendlyNames[name] ? `<br><small>${esc(name)}</small>` : ''}</th><td>${values.map(esc).join('<br>')}</td></tr>`).join('');
    const identity = `<table class="facts">
<tr><th>NameID</th><td>${esc(l.nameId)}<br><small>${esc(l.nameIdFormat)}</small></td></tr>
<tr><th>Identity provider</th><td>${esc(l.issuer)}</td></tr>
<tr><th>Realm (audience)</th><td>${esc(l.realm)}</td></tr>
<tr><th>Token</th><td>SAML 2.0 assertion in a WS-Trust ${esc(l.trustVersion)} RequestSecurityTokenResponse</td></tr>
<tr><th>Authenticated</th><td>${esc(l.authnInstant.toISOString?.() ?? l.authnInstant)}<br><small>${esc(l.authnContextClassRef)}</small></td></tr>
<tr><th>Session index</th><td>${esc(l.sessionIndex)}</td></tr>
<tr><th>Assertion</th><td>${esc(l.assertionId)}<br><small>${l.encrypted ? 'arrived encrypted, decrypted with this relying party\'s key' : 'arrived in clear'}; signature verified; valid until ${esc(l.notOnOrAfter.toISOString?.() ?? l.notOnOrAfter)}</small></td></tr>
</table>
<h2>Claims</h2>
${rows ? `<table class="facts">${rows}</table>` : '<p>The identity provider released no claims.</p>'}`;
    const count = session.signals.length;
    const panel = tab === 'events' ? eventsPanel(base, session, notice) : tab === 'pep' ? policyPanel(pepForPage(rp)) : identity;
    return page('Signed in', `${userMenu(l)}<h1>Signed in as ${esc(usernameOf(l))}</h1>
${accountBar(accounts, session)}
${gone ? `<p class="notice">${esc(gone)}</p>` : ''}
${tabs(base, tab, count)}
<p id="signal-banner" class="problem" hidden></p>
<p id="signal-toast" class="notice" hidden></p>
<div role="tabpanel" id="panel" data-base="${base}" data-tab="${tab}" data-last-id="${session.signals[0]?.id ?? 0}">${panel}</div>
<form method="post" action="${base}/logout" class="inline"><button type="submit">Sign out of this account</button></form>
<script src="/app.js"></script>`, base);
  }
  return page('Sign in', `<h1>Sign in with WS-Federation</h1>
${problem ? `<p class="problem">${esc(problem)}</p>` : ''}
<p>The passive requestor profile: this application sends the browser to ${esc(rp?.idp.entityId ?? 'the identity provider')} with
<code>wa=wsignin1.0</code>, asking for a <strong>SAML 2.0 assertion</strong>, and the identity provider posts it back to the reply URL
inside a WS-Trust RequestSecurityTokenResponse.</p>
<p class="buttons"><a class="button primary" href="/login">Sign in with WS-Federation</a></p>
<p><a href="/FederationMetadata/2007-06/FederationMetadata.xml">This relying party's federation metadata</a></p>`);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolveBody, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('the request body is too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

interface Pending {
  ids: string[];
  /**
   * The browser's account set when the sign-in began, under the fresh id /login gave it. The reply URL
   * cannot read the `wsfed_caep_nodejs_sid` cookie itself: the sign-in response is a CROSS-SITE POST, on which a
   * SameSite=Lax cookie is not sent. This cookie is SameSite=None and sealed, so it carries the set across.
   */
  set?: string;
}

const GIF = Buffer.from('R0lGODlhAQABAAAAACH5BAEAAAAALAAAAAABAAEAAAI=', 'base64');

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://demo.invalid');
  const method = req.method ?? 'GET';

  if (url.pathname === '/healthz') return send(res, 200, 'ok', { 'content-type': 'text/plain' });
  if (url.pathname === '/live-status' && method === 'GET') {
    const who = accountsOf(req)[0]?.session.login;
    const pep = statusMap((await relyingParty().catch(() => undefined))?.pep());
    const body = {
      signedIn: Boolean(who),
      subject: who ? usernameOf(who) : null,
      receiver: receiverState,
      events: liveEvents.map((event) => ({ type: event.type, jti: event.jti })),
      ...(pep ? { pep } : {}),
    };
    return send(res, 200, JSON.stringify(body), { 'content-type': 'application/json', 'cache-control': 'no-store' });
  }
  if (url.pathname === '/styles.css') return send(res, 200, STYLES, { 'content-type': 'text/css; charset=utf-8', 'cache-control': 'max-age=300' });
  if (url.pathname === '/app.js') return send(res, 200, APP_JS, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'max-age=300' });

  // An account's own paths. `here` is that account in THIS browser's set, or nothing (signed out, or an
  // account id from another browser), and every one of them answers only about it.
  const scoped = /^\/u\/([A-Za-z0-9_-]{6,32})(\/.*)?$/.exec(url.pathname);
  const here = scoped ? accountOf(req, scoped[1]!) : undefined;
  const sub = scoped ? (scoped[2] ?? '/') : undefined;

  if (scoped && !here) {
    if (sub === '/api/signals') return send(res, 401, JSON.stringify({ signedIn: false }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    if (sub === '/events') return send(res, 204, '');
    // Never another account's page under this one's URL: back to the start, which says why.
    res.writeHead(303, { location: '/?gone=1', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (here && sub === '/events' && method === 'GET') {
    const sid = here.sid;
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
    // A reconnecting EventSource sends the last id it saw; the first connection says ?after=. Either way it
    // is sent what it missed of THIS session's log, oldest first, before anything new.
    const after = Number(req.headers['last-event-id'] ?? url.searchParams.get('after') ?? 0) || 0;
    res.write('retry: 2000\n\n');
    for (const e of [...here.session.signals].reverse()) if (e.id > after) res.write(`id: ${e.id}\nevent: signal\ndata: ${JSON.stringify(e)}\n\n`);
    if (streamStatus) res.write(`event: stream\ndata: ${JSON.stringify(streamStatus)}\n\n`);
    const set = listeners.get(sid) ?? new Set<ServerResponse>();
    set.add(res);
    listeners.set(sid, set);
    // A comment now and then keeps an idle connection open through proxies, and lets the server notice a
    // tab that went away.
    const keepAlive = setInterval(() => res.write(': keep-alive\n\n'), 20_000);
    req.on('close', () => {
      clearInterval(keepAlive);
      set.delete(res);
      if (!set.size) listeners.delete(sid);
    });
    return;
  }

  if (here && sub === '/api/signals' && method === 'GET') {
    const session = here.session;
    const json = { 'content-type': 'application/json', 'cache-control': 'no-store' };
    const after = Number(url.searchParams.get('after') ?? 0) || 0;
    const events = [...session.signals].reverse().filter((e) => e.id > after);
    return send(res, 200, JSON.stringify({ signedIn: true, events, lastId: session.signals[0]?.id ?? after, streamStatus: streamStatus ?? null }), json);
  }

  if (url.pathname === '/' && method === 'GET') {
    const first = accountsOf(req)[0];
    if (first) {
      const carried = url.searchParams.get('gone') ? '?gone=1' : url.searchParams.get('again') ? '?again=1' : '';
      res.writeHead(303, { location: `/u/${first.session.account}/${carried}`, 'cache-control': 'no-store' });
      res.end();
      return;
    }
  }

  if ((url.pathname === '/' || (here && sub === '/')) && method === 'GET') {
    const session = here?.session;
    let rp: RelyingParty | undefined;
    let problem: string | undefined;
    try {
      rp = await relyingParty();
    } catch (err) {
      problem = `The relying party is not configured yet: ${(err as Error).message}. Run the setup script (npm run configure-iya-sts).`;
    }
    const tab = chosenTab(url.searchParams.get('tab'));
    const notice = url.searchParams.get('verify') === 'sent'
      ? 'Asked for a verification event; it shows in the log within a few seconds.'
      : url.searchParams.get('verify') === 'failed' ? 'The identity provider refused the verification request; see the demo\'s log.' : undefined;
    const gone = url.searchParams.get('gone') ? 'The account you opened is no longer signed in here.'
      : url.searchParams.get('again') ? 'Another sign-in in this browser finished at the same moment, and this one was not kept. Sign in again to add that person.' : undefined;
    return send(res, 200, home(session, rp, gone && !session ? gone : problem, tab, notice, accountsOf(req), gone), session ? {
      'content-security-policy': "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    } : {});
  }

  if (url.pathname === '/FederationMetadata/2007-06/FederationMetadata.xml' && method === 'GET') {
    const rp = await relyingParty();
    return send(res, 200, rp.metadata(), { 'content-type': 'application/samlmetadata+xml' });
  }

  if (url.pathname === '/login' && method === 'GET') {
    const rp = await relyingParty();
    // Adding a person, or signing one in again: wfresh=0, so the identity provider authenticates someone
    // rather than signing the current person in again by single sign-on. WS-Federation has no subject
    // hint, so which account is the person's choice at the identity provider.
    const again = url.searchParams.get('account') ? accountOf(req, url.searchParams.get('account')!) : undefined;
    const add = url.searchParams.get('add') === '1';
    const request = rp.login({
      relayState: '/',
      ...(add || again ? { forceAuthn: true } : {}),
    });
    // Keep the last few outstanding ids, so two tabs signing in at once both succeed.
    const before = unseal<Pending>(cookies(req).wsfed_caep_nodejs_pending)?.ids ?? [];
    const setNow = cookies(req).wsfed_caep_nodejs_sid;
    // The browser's live set gets a fresh id before anyone signs in to it (see ACCOUNT SETS above).
    const set = setNow && accountSets.has(setNow) ? renewSet(setNow) : undefined;
    const setCookies = [cookie('wsfed_caep_nodejs_pending', sealed({ ids: [request.id, ...before].slice(0, 3), ...(set ? { set } : {}) }), { maxAge: 600, sameSite: 'None' })];
    if (set) {
      const maxAge = setMaxAge(set);
      setCookies.push(cookie('wsfed_caep_nodejs_sid', set, { maxAge }), cookie('wsfed_caep_nodejs_cleanup', sealed({ set }), { path: replyPath(rp), maxAge, sameSite: 'None' }));
    }
    res.writeHead(302, { location: request.url, 'set-cookie': setCookies, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
    res.end();
    return;
  }

  // The reply URL, for the identity provider's sign-out cleanup: loaded as a one-pixel image from its
  // sign-out page. It names no person, so every account in this browser is signed out of here, as iya-sts's
  // own wsignoutcleanup1.0 signs out all of them. The set comes from `wsfed_caep_nodejs_cleanup`, the one cookie a
  // cross-site image load carries; where a browser blocks it, CAEP session-revoked still ends the sessions.
  if (url.pathname === REPLY_PATH && (method === 'GET' || method === 'POST')) {
    const rp = await relyingParty();
    const body = method === 'POST' ? await readBody(req) : undefined;
    if (rp.isSignOutCleanup({ method, url: req.url ?? '/', body })) {
      const set = unseal<{ set: string }>(cookies(req).wsfed_caep_nodejs_cleanup)?.set ?? cookies(req).wsfed_caep_nodejs_sid;
      const ended = accountsOfSet(set);
      for (const { sid } of ended) {
        endSession(sid);
        await receiver?.untrack(sid);
        tell(sid, 'signed-out', { type: 'wsignoutcleanup1.0', reason: 'signed out at the identity provider' });
      }
      console.log(`wsignoutcleanup1.0: ${ended.length} account(s) signed out of this browser`);
      return send(res, 200, GIF, { 'content-type': 'image/gif', 'set-cookie': cookie('wsfed_caep_nodejs_cleanup', '', { path: replyPath(rp), maxAge: 0, sameSite: 'None' }) });
    }
    const pending = unseal<Pending>(cookies(req).wsfed_caep_nodejs_pending);
    const clearPending = cookie('wsfed_caep_nodejs_pending', '', { maxAge: 0, sameSite: 'None' });
    try {
      const login = await rp.handleReply({ method, url: req.url ?? '/', body }, { requestId: pending?.ids });
      // From here to the set-cookie below there is no await until the account set is written: two
      // sign-ins finishing at once each see the other's result, never a set the other has replaced.
      const ids = pending?.ids ?? [];
      // The other tabs' sign-ins are still outstanding: keep their ids, and drop only this one.
      const left = ids.filter((id) => id !== login.requestId);
      const pendingWith = (set: string | undefined) => left.length
        ? cookie('wsfed_caep_nodejs_pending', sealed({ ids: left, ...(set ? { set } : {}) }), { maxAge: 600, sameSite: 'None' })
        : clearPending;
      // The set this sign-in started from, while it is live. Nothing else is merged into.
      const live = pending?.set && accountSets.has(pending.set) ? pending.set : undefined;
      if (!live && siblingPlaced(ids)) {
        // Another sign-in from this browser created its first set a moment ago and this reply did not
        // see it yet. The browser keeps that one; this person is not signed in here.
        claimedRequests.delete(login.requestId ?? '');
        console.log(`sign-in of ${login.nameId} not kept: another sign-in in the same browser finished at the same moment`);
        res.writeHead(303, { location: '/?again=1', 'set-cookie': pendingWith(pending?.set), 'cache-control': 'no-store' });
        res.end();
        return;
      }
      // A set cookie the reply can see (`wsfed_caep_nodejs_sid` on a same-site POST; `wsfed_caep_nodejs_cleanup`, SameSite=None) that
      // names a live set other than the recorded one: planted, or changed by a sign-in started at the
      // same moment. It is neither joined nor replaced.
      const seen = [cookies(req).wsfed_caep_nodejs_sid, unseal<{ set: string }>(cookies(req).wsfed_caep_nodejs_cleanup)?.set];
      if (seen.some((x) => x && x !== live && accountSets.has(x))) {
        throw new Error('this browser\'s accounts changed while the sign-in was under way; start it again');
      }
      if (sessions.size >= MAX_SESSIONS) {
        for (const [k, s] of sessions) {
          if (s.expires > Date.now()) continue;
          endSession(k);
          void receiver?.untrack(k);
        }
      }
      if (sessions.size >= MAX_SESSIONS) throw new Error('too many sessions');
      const sid = randomBytes(32).toString('base64url');
      const until = Math.min(Date.now() + SESSION_MS, login.sessionNotOnOrAfter?.getTime() ?? Infinity);
      // Into the recorded set, or a new one. A person already in it is signed in again in their own place
      // (same account id, so their tabs keep their URL); anyone else is added.
      const setId = live ?? randomBytes(32).toString('base64url');
      // The browser's first set: its other outstanding requests are claimed, so a reply of theirs that
      // finishes before this response reaches the browser is not placed in a second set.
      if (!live) claim(ids, setId);
      const accounts = accountsOfSet(live);
      const existing = accounts.find((a) => samePerson(a.session.login, login));
      const account = existing?.session.account ?? randomBytes(9).toString('base64url');
      if (existing) endSession(existing.sid);
      const order = accounts.map((a) => (a.sid === existing?.sid ? sid : a.sid));
      if (!existing) order.push(sid);
      accountSets.set(setId, order);
      sessions.set(sid, { login, expires: until, signals: [], setId, account });
      if (existing) {
        await receiver?.untrack(existing.sid);
        tell(existing.sid, 'replaced', {});
      }
      await receiver?.track(sid, login, new Date(until));
      console.log(`signed in ${login.nameId} (assertion ${login.assertionId}, WS-Trust ${login.trustVersion}); ${order.length} account(s) in this browser`);
      const maxAge = setMaxAge(setId);
      res.writeHead(303, { location: `/u/${account}/`, 'set-cookie': [
        pendingWith(setId),
        cookie('wsfed_caep_nodejs_sid', setId, { maxAge }),
        cookie('wsfed_caep_nodejs_cleanup', sealed({ set: setId }), { path: replyPath(rp), maxAge, sameSite: 'None' }),
      ], 'cache-control': 'no-store' });
      res.end();
    } catch (err) {
      const what = err instanceof WsFedError ? `${err.code}: ${err.message}` : (err as Error).message;
      console.warn(`sign-in refused: ${what}`);
      // A demo shows the reason; a production application logs it and shows only that sign-in failed.
      send(res, 400, page('Sign-in failed', `<h1>Sign-in failed</h1><p class="problem">${esc(what)}</p><p><a href="/">Start again</a></p>`), { 'set-cookie': clearPending });
    }
    return;
  }

  if (here && sub === '/signals/verify' && method === 'POST') {
    let outcome = 'failed';
    const sid = here.sid;
    if (receiver?.stream) {
      try {
        const state = randomBytes(12).toString('base64url');
        verificationsAsked.set(state, sid);
        if (verificationsAsked.size > 1000) verificationsAsked.delete(verificationsAsked.keys().next().value!);
        await receiver.verify(state);
        outcome = 'sent';
      } catch (err) {
        console.warn(`ssf: verification request refused: ${(err as Error).message}`);
      }
    }
    if (String(req.headers.accept ?? '').includes('application/json')) {
      return send(res, outcome === 'sent' ? 202 : 502, JSON.stringify({ outcome }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    }
    res.writeHead(303, { location: `/u/${here.session.account}/?tab=events&verify=${outcome}`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (here && sub === '/signals/clear' && method === 'POST') {
    here.session.signals = [];
    res.writeHead(303, { location: `/u/${here.session.account}/?tab=events`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (here && sub === '/logout' && method === 'POST') {
    endSession(here.sid);
    await receiver?.untrack(here.sid);
    tell(here.sid, 'signed-out', {});
    res.writeHead(303, { location: '/', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (url.pathname === '/logout' && method === 'POST') {
    for (const { sid } of accountsOf(req)) {
      endSession(sid);
      await receiver?.untrack(sid);
      tell(sid, 'signed-out', {});
    }
    // ?idp=1: on to the identity provider's wsignout1.0, which ends its session and sends every relying
    // party it signed into (this one too) a wsignoutcleanup1.0.
    let location = '/';
    if (url.searchParams.get('idp') === '1') {
      const rp = await relyingParty();
      location = rp.logout({ reply: new URL('/', rp.config.replyUrl).href });
    }
    res.writeHead(303, { location, 'set-cookie': cookie('wsfed_caep_nodejs_sid', '', { maxAge: 0 }), 'cache-control': 'no-store' });
    res.end();
    return;
  }

  // The protected pages. Under /u/<a>/ they decide for THAT account; at the top level only when the
  // browser holds exactly one account, since any other choice would decide for someone the tab is not.
  const path = here ? sub! : scoped ? undefined : url.pathname;
  if (path === '/attribute-protected') {
    return enforce(req, res, { action: 'read', resourceType: 'attribute-protected', resourceId: 'attr1' }, here, path);
  }
  const order = path ? /^\/orders\/([^/]+)$/.exec(path) : null;
  if (order?.[1]) {
    const action = method === 'GET' || method === 'HEAD' ? 'read' : 'write';
    return enforce(req, res, { action, resourceType: 'order', resourceId: decodeURIComponent(order[1]) }, here, path!);
  }
  if ((url.pathname === '/pep-status' || (here && sub === '/pep-status')) && method === 'GET') {
    const answer = await pepStatusAnswer(
      accountsOf(req).length > 0,
      async () => statusMap((await relyingParty().catch(() => undefined))?.pep()),
    );
    return send(res, answer.status, answer.body, { 'content-type': answer.contentType, 'cache-control': 'no-store' });
  }

  send(res, 404, page('Not found', '<h1>Not found</h1>'));
}

/**
 * 401 when this browser has no signed-in account. Otherwise the PEP's status: 200 only for a Permit,
 * 403 for a Deny or any failure, a thrown one included (`protectedAnswer`). The account decided is the
 * one the `/u/<a>/` URL names; at the top level, the browser's only account. With several accounts and
 * no account in the URL, 300 and a link per account: nobody is decided for by guessing.
 */
async function enforce(req: IncomingMessage, res: ServerResponse, access: AccessRequest,
  scoped: { sid: string; session: Session } | undefined, path: string): Promise<void> {
  const all = scoped ? [scoped] : accountsOf(req);
  if (!all.length) return send(res, 401, page('Sign in', '<h1>Sign in</h1><p>Sign in to continue.</p>'));
  if (all.length > 1) {
    const links = all.map(({ session: a }) => `<li><a href="/u/${esc(a.account)}${esc(path)}">${esc(usernameOf(a.login))}</a></li>`).join('');
    return send(res, 300, page('Choose an account', `<h1>Choose an account</h1><p>Several people are signed in here. Open this page as:</p><ul>${links}</ul>`));
  }
  const who = all[0]!;
  const answer = await protectedAnswer(
    access,
    async () => (await relyingParty()).decideSession(receiver, who.sid, who.session.login, access),
    (err) => console.error(`the PEP could not decide ${access.action} on ${access.resourceType}: ${err instanceof Error ? err.stack ?? err.message : String(err)}`),
  );
  return send(res, answer.status, page(answer.title, `${userMenu(who.session.login)}${answer.html}`, `/u/${who.session.account}`));
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err: unknown) => {
    // A fixed message: the error's own text can carry internals, so it goes to the log only.
    const answer = internalErrorPage(err, (e) => console.error(e));
    if (!res.headersSent) send(res, answer.status, page(answer.title, answer.html));
    else res.end();
  });
});

function shutdown(): void {
  receiver?.stop();
  const pending = rpPromise;
  const finish = () => server.close(() => process.exit(0));
  if (!pending) {
    finish();
    return;
  }
  pending.then((rp) => { void rp.pep()?.stop(); }, () => undefined).finally(finish);
}

// A test that imports this file must not bind a port. The demo is the process started as this file.
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  server.listen(PORT, () => console.log(`wsfed-caep-nodejs demo on port ${PORT}, configuration ${CONFIG}`));
  for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, shutdown);
}
