// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The demo's protected pages and account menu, apart from the HTTP server so a test can render them
// without listening. The status is the PEP's: 200 only for a Permit, 403 for a Deny and for Unavailable.

import { usernameOf, type WsFedLogin } from '../packages/wsfed-caep-nodejs/src/index.ts';

export interface PageAccess {
  action: string;
  resourceType: string;
  resourceId: string;
}

export interface PageDecision {
  kind: string;
  why(): string;
  isPermit(): boolean;
}

export const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** The top bar. The browser check clicks Order 42 and Attribute-protected by this accessible name. */
export function siteNav(): string {
  return `<nav class="site-nav"><a href="/">Home</a> <a href="/orders/42">Order 42</a> <a href="/attribute-protected">Attribute-protected</a></nav>`;
}

/**
 * The protected page's heading and explanation. A permit on an order is Order plus the id.
 * A deny says the PEP denied it. Unavailable says the PEP could not decide.
 */
export function decisionPage(access: PageAccess, decision: PageDecision): string {
  let heading: string;
  let detail: string;
  if (decision.isPermit()) {
    if (access.resourceType === 'order') {
      heading = `Order ${access.resourceId}`;
      detail = `The PEP permitted <code>${esc(access.action)}</code>.`;
    } else {
      heading = 'Allowed';
      detail = 'The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.';
    }
  } else if (decision.kind === 'deny') {
    heading = 'Not allowed';
    detail = access.resourceType === 'order'
      ? `The PEP denied <code>${esc(access.action)}</code> on order ${esc(access.resourceId)}: ${esc(decision.why())}`
      : `The PEP denied it: ${esc(decision.why())}`;
  } else {
    heading = 'No decision';
    detail = `The PEP could not decide: ${esc(decision.why())}`;
  }
  return `<h1>${esc(heading)}</h1><p>${detail}</p>`;
}

/** The account menu: the signed-in name, another account (wfresh=0), and sign-out of every account. */
export function userMenu(login: WsFedLogin): string {
  const name = usernameOf(login);
  let initial = '?';
  for (const char of name) {
    if (/^[\p{L}\p{N}]$/u.test(char)) {
      initial = char.toUpperCase();
      break;
    }
  }
  const shown = esc(name);
  return `<details class="acct-menu"><summary aria-label="Account menu"><span class="avatar" aria-hidden="true">${esc(initial)}</span><span class="menu-name" title="${shown}">${shown}</span><span class="caret" aria-hidden="true">▾</span></summary><div class="menu" role="menu"><p class="menu-head">Signed in</p><a class="menu-row" role="menuitem" href="/login?add=1">Sign in with another account</a><p class="muted small menu-note">The identity provider asks who you are, even if it already knows (<code>wfresh=0</code>).</p><form method="post" action="/logout"><button class="menu-row" type="submit" role="menuitem">Sign out ${shown}</button></form></div></details>`;
}
