// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The demo's protected pages and account menu, apart from the HTTP server so a test can render them
// without listening. The status is the PEP's: 200 only for a Permit, 403 for a Deny and for Unavailable.

import { usernameOf, type Decision, type WsFedLogin } from '../packages/wsfed-caep-nodejs/src/index.ts';

export interface PageAccess {
  action: string;
  resourceType: string;
  resourceId: string;
}

/** What a page reads of the package's Decision. */
export type PageDecision = Pick<Decision, 'kind' | 'why' | 'isPermit'>;

export const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/**
 * The top bar. The browser check clicks Order 42 and Attribute-protected by this accessible name. On an
 * account's own page (`base` is `/u/<a>`) the links are that account's, so a tab decides for the person
 * it shows, not for whoever signed in first.
 */
export function siteNav(base = ''): string {
  const b = esc(base);
  return `<nav class="site-nav"><a href="/">Home</a> <a href="${b}/orders/42">Order 42</a> <a href="${b}/attribute-protected">Attribute-protected</a></nav>`;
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
  } else if (decision.kind === 'Deny') {
    heading = 'Not allowed';
    detail = access.resourceType === 'order'
      ? `The PEP denied <code>${esc(access.action)}</code> on order ${esc(access.resourceId)}: ${esc(decision.why)}`
      : `The PEP denied it: ${esc(decision.why)}`;
  } else {
    heading = 'No decision';
    detail = `The PEP could not decide: ${esc(decision.why)}`;
  }
  return `<h1>${esc(heading)}</h1><p>${detail}</p>`;
}

/** What a protected route answers: the status, the page title and the page body. */
export interface ProtectedAnswer {
  status: number;
  title: string;
  html: string;
}

/** The reason a failed decision shows. The real one goes to the log, never to the page. */
export const FAILED_DECISION = 'the PEP or the relying party failed; the reason is in this application\'s log';

/**
 * Decides one protected route. `decide` builds the relying party and asks the PEP. A failure there
 * (the relying party could not be built, the PEP threw) is a decision that could not be made: 403,
 * heading No decision, and the error's message goes to `log` and not to the page. Every PEP failure
 * is a 403, never a 500 a client might retry into a different answer.
 */
export async function protectedAnswer(
  access: PageAccess,
  decide: () => Promise<PageDecision & { httpStatus(): number }>,
  log: (err: unknown) => void,
): Promise<ProtectedAnswer> {
  let decision: PageDecision & { httpStatus(): number };
  try {
    decision = await decide();
  } catch (err) {
    log(err);
    const failed: PageDecision = { kind: 'Unavailable', why: FAILED_DECISION, isPermit: () => false };
    return { status: 403, title: 'Not allowed', html: decisionPage(access, failed) };
  }
  const permitted = decision.isPermit();
  return { status: permitted ? decision.httpStatus() : 403, title: permitted ? 'Allowed' : 'Not allowed', html: decisionPage(access, decision) };
}

/**
 * `GET /pep-status`. For a signed-in browser only, like the page that shows it (wsfed-caep-rust's
 * demo.rs): 401 otherwise, and the relying party is not asked. Signed in, the PEP's status, or
 * `{"configured":false}` without one. Nothing in it is secret.
 */
export async function pepStatusAnswer(
  signedIn: boolean,
  status: () => Promise<unknown>,
): Promise<{ status: number; contentType: string; body: string }> {
  if (!signedIn) return { status: 401, contentType: 'text/plain; charset=utf-8', body: 'sign in first' };
  const pep = await status();
  return { status: 200, contentType: 'application/json', body: JSON.stringify(pep ?? { configured: false }) };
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

/** What the catch-all shows for an error nothing else handled. The error itself goes to the log. */
export const INTERNAL_ERROR = 'The application could not handle this request. The reason is in its log.';

/**
 * The page for an error nothing else handled: 500 with a fixed message. The error is logged, never
 * shown, because its message can carry internals (paths, configuration, a peer's answer).
 */
export function internalErrorPage(err: unknown, log: (err: unknown) => void): { status: number; title: string; html: string } {
  log(err);
  return { status: 500, title: 'Error', html: `<h1>Something went wrong</h1><p class="problem">${esc(INTERNAL_ERROR)}</p><p><a href="/">Home</a></p>` };
}
