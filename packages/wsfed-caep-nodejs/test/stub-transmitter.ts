// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A stub Shared Signals transmitter for the concurrency tests: discovery, one poll stream, Add Subject and
// Remove Subject (recorded in the order they ARRIVE, and answered after a delay the test sets, so two
// calls can be made to cross on the wire), and SETs the test queues, signed with the stub's own key.

import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kty: 'RSA', kid: 'k1', alg: 'RS256', use: 'sig' };

function jws(payload: object): string {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`;
}

export interface SubjectCallRecord { add: boolean; subject: Record<string, string>; arrived: number; answered: number }

export interface StubTransmitter {
  url: string;
  queue: Map<string, string>;
  /** Streams created. */
  readonly created: number;
  /** Poll requests received. */
  readonly polls: number;
  /** Add Subject and Remove Subject calls, in the order the transmitter APPLIED them (answered). */
  subjectCalls: SubjectCallRecord[];
  /** How long Add Subject and Remove Subject take to answer: a function of the call, in ms. */
  subjectDelay: (add: boolean, subject: Record<string, string>) => number;
  /** How long a poll takes to answer, in ms. */
  pollDelay: number;
  /** How long discovery takes to answer, in ms. */
  discoveryDelay: number;
  /** Whether a subject is subscribed now, by the calls applied so far. */
  subscribed(sub: string): boolean;
  close(): Promise<void>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function startTransmitter(): Promise<StubTransmitter> {
  const streams: Record<string, unknown>[] = [];
  let created = 0;
  let polls = 0;
  let base = '';
  let seq = 0;
  const stub = {
    queue: new Map<string, string>(),
    subjectCalls: [] as SubjectCallRecord[],
    subjectDelay: (_add: boolean, _subject: Record<string, string>) => 0,
    pollDelay: 0,
    discoveryDelay: 0,
  };
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', async () => {
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      if (url.pathname === '/.well-known/ssf-configuration') {
        await sleep(stub.discoveryDelay);
        return out(200, {
          issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
          add_subject_endpoint: `${base}/ssf/subjects:add`, remove_subject_endpoint: `${base}/ssf/subjects:remove`,
          delivery_methods_supported: ['urn:ietf:rfc:8936'],
        });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        const body = JSON.parse(text);
        created += 1;
        const s = { stream_id: `s${created}`, iss: base, delivery: { method: body.delivery.method, endpoint_url: `${base}/ssf/poll/s${created}` }, events_requested: body.events_requested, events_delivered: body.events_requested };
        streams.push(s);
        return out(201, s);
      }
      if (url.pathname === '/ssf/subjects:add' || url.pathname === '/ssf/subjects:remove') {
        const add = url.pathname.endsWith(':add');
        const body = JSON.parse(text);
        const arrived = ++seq;
        await sleep(stub.subjectDelay(add, body.subject));
        stub.subjectCalls.push({ add, subject: body.subject, arrived, answered: ++seq });
        return out(200, {});
      }
      if (url.pathname.startsWith('/ssf/poll/')) {
        polls += 1;
        const body = JSON.parse(text || '{}');
        for (const jti of body.ack ?? []) stub.queue.delete(jti);
        for (const jti of Object.keys(body.setErrs ?? {})) stub.queue.delete(jti);
        await sleep(stub.pollDelay);
        const sets = Object.fromEntries([...stub.queue].slice(0, body.maxEvents ?? 50));
        return out(200, { sets, moreAvailable: stub.queue.size > Object.keys(sets).length });
      }
      return out(404, { err: 'not found' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // Object.assign would read the getters once; defineProperties keeps them live.
  Object.defineProperties(stub, {
    created: { get: () => created },
    polls: { get: () => polls },
  });
  return Object.assign(stub, {
    url: base,
    subscribed(sub: string): boolean {
      let on = false;
      for (const c of stub.subjectCalls) if (c.subject.sub === sub) on = c.add;
      return on;
    },
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
  }) as StubTransmitter;
}

/** Queues one SET of `type` about `subId`; answers its jti. */
export function queueSet(stub: StubTransmitter, type: string, subId: object, extra: object = {}): string {
  const jti = randomUUID();
  stub.queue.set(jti, jws({ iss: stub.url, jti, iat: Math.floor(Date.now() / 1000), sub_id: subId, events: { [type]: { event_timestamp: 1, ...extra } } }));
  return jti;
}
