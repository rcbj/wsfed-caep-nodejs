// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The protected pages, rendered without starting the demo server.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { decisionPage, INTERNAL_ERROR, internalErrorPage, pepStatusAnswer, protectedAnswer, siteNav, userMenu, type PageDecision } from '../demo/access.ts';
import type { WsFedLogin } from '../packages/wsfed-caep-nodejs/src/index.ts';

const login = {
  nameId: 'urn:uuid:ada',
  attributes: { username: ['ada'] },
} as WsFedLogin;

function decision(kind: 'Permit' | 'Deny' | 'Unavailable', why: string): PageDecision {
  return { kind, why, isPermit: () => kind === 'Permit' };
}

describe('demo access pages', () => {
  it('names the order and the attribute page, and signs out from the account menu', () => {
    const nav = siteNav();
    assert.match(nav, /class="site-nav"/);
    assert.match(nav, /href="\/orders\/42">Order 42</);
    assert.match(nav, /href="\/attribute-protected">Attribute-protected</);
    const menu = userMenu(login);
    assert.match(menu, /class="acct-menu"/);
    assert.match(menu, /class="menu-name"[^>]*>ada</);
    assert.match(menu, /href="\/login\?add=1"/);
    assert.match(menu, /action="\/logout"/);
    assert.doesNotMatch(menu, /urn:uuid:ada/);
  });

  it('is 200 wording only for a permit, and 403 wording for a deny', () => {
    const order = { action: 'read', resourceType: 'order', resourceId: '42' };
    const permitted = decisionPage(order, decision('Permit', 'ok'));
    assert.match(permitted, /<h1>Order 42<\/h1>/);
    assert.match(permitted, /permitted/);
    const denied = decisionPage(order, decision('Deny', 'no acr'));
    assert.match(denied, /<h1>Not allowed<\/h1>/);
    assert.match(denied, /The PEP denied/);
    assert.doesNotMatch(denied, /could not decide/);
    const attribute = decisionPage(
      { action: 'read', resourceType: 'attribute-protected', resourceId: 'attr1' },
      decision('Permit', 'ok'),
    );
    assert.match(attribute, /<h1>Allowed<\/h1>/);
    assert.match(attribute, /attr1/);
    assert.match(attribute, /abc123/);
    const unavailable = decisionPage(order, decision('Unavailable', 'no policy'));
    assert.match(unavailable, /<h1>No decision<\/h1>/);
    assert.match(unavailable, /could not decide/);
  });
});

describe('a protected route that cannot decide', () => {
  const order = { action: 'read', resourceType: 'order', resourceId: '42' };

  it('is a 403 No decision when the PEP or relying party throws, and the page never shows the message', async () => {
    const logged: unknown[] = [];
    const answer = await protectedAnswer(order, async () => {
      throw new Error('ECONNREFUSED 10.0.0.7:8443 secret-detail');
    }, (err) => logged.push(err));
    assert.equal(answer.status, 403);
    assert.equal(answer.title, 'Not allowed');
    assert.match(answer.html, /<h1>No decision<\/h1>/);
    assert.match(answer.html, /could not decide/);
    assert.doesNotMatch(answer.html, /ECONNREFUSED|secret-detail|10\.0\.0\.7/);
    assert.equal(logged.length, 1);
    assert.match(String((logged[0] as Error).message), /secret-detail/);
  });

  it('is the decision\'s own status otherwise: 200 only for a permit', async () => {
    const permit = await protectedAnswer(order, async () => ({ ...decision('Permit', 'ok'), httpStatus: () => 200 }), () => undefined);
    assert.equal(permit.status, 200);
    assert.equal(permit.title, 'Allowed');
    const deny = await protectedAnswer(order, async () => ({ ...decision('Deny', 'no acr'), httpStatus: () => 403 }), () => undefined);
    assert.equal(deny.status, 403);
    assert.match(deny.html, /The PEP denied/);
    const unavailable = await protectedAnswer(order, async () => ({ ...decision('Unavailable', 'no policy'), httpStatus: () => 403 }), () => undefined);
    assert.equal(unavailable.status, 403);
    assert.match(unavailable.html, /<h1>No decision<\/h1>/);
  });
});

describe('the PEP status route', () => {
  it('is 401 signed out, and does not ask for the status', async () => {
    let asked = 0;
    const answer = await pepStatusAnswer(false, async () => {
      asked += 1;
      return { name: 'pep' };
    });
    assert.equal(answer.status, 401);
    assert.equal(asked, 0);
    assert.doesNotMatch(answer.body, /configured|pep/);
  });

  it('is the status signed in, or configured false without a PEP', async () => {
    const answer = await pepStatusAnswer(true, async () => ({ name: 'pep', mode: 'local' }));
    assert.equal(answer.status, 200);
    assert.equal(answer.contentType, 'application/json');
    assert.deepEqual(JSON.parse(answer.body), { name: 'pep', mode: 'local' });
    const none = await pepStatusAnswer(true, async () => undefined);
    assert.deepEqual(JSON.parse(none.body), { configured: false });
  });
});

describe('the catch-all error page', () => {
  it('is 500 with a fixed message, and the error goes to the log only', () => {
    const logged: unknown[] = [];
    const err = new Error('ENOENT: /etc/secret/rp.key');
    const answer = internalErrorPage(err, (e) => logged.push(e));
    assert.equal(answer.status, 500);
    assert.deepEqual(logged, [err]);
    for (const leaked of ['ENOENT', '/etc/secret', 'rp.key']) assert.equal(answer.html.includes(leaked), false, leaked);
    assert.ok(answer.html.includes(INTERNAL_ERROR));
  });

  it('is what the demo server catch-all answers, and the server shows no error message', () => {
    const source = readFileSync(new URL('../demo/server.ts', import.meta.url), 'utf8');
    const catchAll = source.slice(source.indexOf('http.createServer('));
    assert.match(catchAll, /internalErrorPage\(err,/);
    assert.doesNotMatch(catchAll.slice(0, catchAll.indexOf('function shutdown')), /err\.message/);
  });
});
