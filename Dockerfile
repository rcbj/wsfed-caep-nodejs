# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# `docker build --target test` runs the suite in the Node image. That stage is not a parent of the
# demo image, so `docker build .` and `docker compose build` do not run it.
# The demo image compiles the library, then keeps the compiled library, its runtime dependencies
# (jose, xml-crypto, xml-encryption and @xmldom/xmldom, and iya-pep, the optional peer the demo's package.json pins to a commit),
# the demo (Node runs server.ts as it is), and the sources `node scripts/configure-iya-sts.ts` needs.
# The iya-sts listener CA trust chain IS in the image: idpCa's file, demo/generated/idp-ca.pem, which
# the install script (scripts/configure-iya-sts.ts) wrote before the build. The key pair and both
# metadata documents are NOT: compose mounts demo/generated at /app/demo/generated, and the live
# sign-in mounts them one file each.
# 24.22.1: the 21 October 2026 security release, which fixes HTTP2Shell / Node2Shell (CVE-2026-111497).
FROM node:26.15.1-alpine AS test
WORKDIR /src
COPY package.json package-lock.json VERSION ./
COPY packages/wsfed-caep-nodejs/package.json packages/wsfed-caep-nodejs/
COPY demo/package.json demo/
RUN npm ci --workspaces --include-workspace-root --ignore-scripts
# scripts/trust-chain.test.ts makes a four-certificate chain with openssl.
RUN apk add --no-cache openssl
COPY packages/wsfed-caep-nodejs packages/wsfed-caep-nodejs
COPY scripts scripts
# demo/server.ts is read by one test (its catch-all shows no error message) and run by another
# (scripts/demo-concurrency.test.ts starts it against the stub identity provider), which needs its pages.
COPY demo/wsfed.json demo/access.ts demo/server.ts demo/sections.ts demo/
COPY demo/public demo/public
# npm test runs the TypeScript sources. The build, then the CommonJS and ESM loads and the
# syntax check of examples/node-http.mjs, are what the push workflow used to do on the runner.
RUN node scripts/ensure-iya-pep.mjs && npm test \
 && npm run build \
 && node -e "const { RelyingParty, WsFedError } = require('./packages/wsfed-caep-nodejs'); if (typeof RelyingParty !== 'function' || typeof WsFedError !== 'function') throw new Error('require() failed');" \
 && node --input-type=module -e "import { RelyingParty } from './packages/wsfed-caep-nodejs/dist/index.js'; if (typeof RelyingParty !== 'function') throw new Error('import failed');" \
 && node --check packages/wsfed-caep-nodejs/examples/node-http.mjs \
 && node scripts/version.mjs --check-manifests

FROM node:26.15.1-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/wsfed-caep-nodejs/package.json packages/wsfed-caep-nodejs/
COPY demo/package.json demo/
RUN npm ci --workspaces --include-workspace-root --ignore-scripts
# iya-pep's dist: --ignore-scripts skipped its prepare. This builds the commit the lockfile pins,
# and the runtime stage copies dist alone; no other package's install scripts run. It comes before
# the library's build, which reads the package's types (the Decision it re-exports).
COPY scripts/ensure-iya-pep.mjs scripts/
RUN node scripts/ensure-iya-pep.mjs && test -f node_modules/iya-pep/dist/index.js
COPY packages/wsfed-caep-nodejs/tsconfig.json packages/wsfed-caep-nodejs/
COPY packages/wsfed-caep-nodejs/src packages/wsfed-caep-nodejs/src
RUN npm run build -w packages/wsfed-caep-nodejs

FROM node:26.15.1-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/wsfed-caep-nodejs/package.json packages/wsfed-caep-nodejs/
COPY demo/package.json demo/
RUN npm ci --omit=dev --workspaces --include-workspace-root --ignore-scripts && npm cache clean --force
COPY --from=build /src/packages/wsfed-caep-nodejs/dist packages/wsfed-caep-nodejs/dist
COPY --from=build /src/node_modules/iya-pep/dist node_modules/iya-pep/dist
COPY scripts/redirects.mjs scripts/trust-chain.mjs scripts/configure-iya-sts.ts scripts/
COPY packages/wsfed-caep-nodejs/src packages/wsfed-caep-nodejs/src
# The demo, and with it idpCa's file: demo/generated/idp-ca.pem, the iya-sts listener CA trust chain
# scripts/configure-iya-sts.ts saved. The image trusts that iya-sts with no bind mount and no fetch.
# Rebuild after running the install script against a different iya-sts.
# .dockerignore admits that one file from demo/generated (never the key, the certificate or the
# metadata), and keeps out node_modules. A COPY of the demo DIRECTORY succeeds with or without the
# chain, so a fresh clone and CI still build; naming the file, or a glob that matches nothing, fails
# the build in both builders. It comes last, so a new chain rebuilds nothing else.
COPY demo demo
# The install script, run in this image, makes the PEP key and decrypts the realm-issued
# Shared Signals client key. Both use openssl. The password never appears on the command line.
RUN apk add --no-cache openssl
USER node
EXPOSE 3000
# PORT defaults to 3000 so a run that does not set it (the CI demo job) is still healthy.
# Compose passes PORT and overrides this. The shell form expands it; EXPOSE does not, so it stays 3000.
ENV PORT=3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz >/dev/null || exit 1
CMD ["node", "demo/server.ts"]
