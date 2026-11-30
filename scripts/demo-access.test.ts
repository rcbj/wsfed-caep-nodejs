// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The protected pages, rendered without starting the demo server.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { decisionPage, siteNav, userMenu, type PageDecision } from '../demo/access.ts';
import type { WsFedLogin } from '../packages/wsfed-caep-nodejs/src/index.ts';

const login = {
  nameId: 'urn:uuid:ada',
  attributes: { username: ['ada'] },
} as WsFedLogin;

function decision(kind: 'permit' | 'deny' | 'unavailable', why: string): PageDecision {
  return { kind, why: () => why, isPermit: () => kind === 'permit' };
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
    const permitted = decisionPage(order, decision('permit', 'ok'));
    assert.match(permitted, /<h1>Order 42<\/h1>/);
    assert.match(permitted, /permitted/);
    const denied = decisionPage(order, decision('deny', 'no acr'));
    assert.match(denied, /<h1>Not allowed<\/h1>/);
    assert.match(denied, /The PEP denied/);
    assert.doesNotMatch(denied, /could not decide/);
    const attribute = decisionPage(
      { action: 'read', resourceType: 'attribute-protected', resourceId: 'attr1' },
      decision('permit', 'ok'),
    );
    assert.match(attribute, /<h1>Allowed<\/h1>/);
    assert.match(attribute, /attr1/);
    assert.match(attribute, /abc123/);
    const unavailable = decisionPage(order, decision('unavailable', 'no policy'));
    assert.match(unavailable, /<h1>No decision<\/h1>/);
    assert.match(unavailable, /could not decide/);
  });
});
