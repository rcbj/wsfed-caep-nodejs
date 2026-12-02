// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// `node --import ./scripts/demo-src-hooks.mjs demo/server.ts` runs the demo against the library's
// TypeScript sources instead of its build, so a test can start the demo before `npm run build`.

import { registerHooks } from 'node:module';

const SOURCE = new URL('../packages/wsfed-caep-nodejs/src/index.ts', import.meta.url).href;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'wsfed-caep-nodejs') return { url: SOURCE, shortCircuit: true, format: 'module-typescript' };
    return nextResolve(specifier, context);
  },
});
