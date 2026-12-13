#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// wsfed-caep-nodejs's command line: the two things a relying party may need before its first sign-in.
//
//   wsfed-caep-nodejs generate-keys --config wsfed.json [--cn name] [--days n] [--bits n] [--type t] [--force]
//   wsfed-caep-nodejs generate-keys --key rp.key --cert rp.crt --cn name
//   wsfed-caep-nodejs metadata --config wsfed.json [--out rp-metadata.xml]

import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolveConfig, type WsFedConfig } from './config.ts';
import { RelyingParty } from './relying-party.ts';
import { KEY_TYPES, createSelfSignedKeyPair, type KeyType } from './x509.ts';

export const USAGE = `Usage:
  wsfed-caep-nodejs generate-keys --config <wsfed.json> [--cn <name>] [--days <n>] [--bits <n>] [--type <type>] [--force]
  wsfed-caep-nodejs generate-keys --key <file> --cert <file> [--cn <name>] [--days <n>] [--bits <n>] [--type <type>] [--force]
      A new key and a certificate, written where the configuration's privateKey and certificate point
      (or to --key and --cert). Refuses to replace existing files without --force. --type is rsa (the
      default; --bits 2048, 3072 or 4096), ec-p256, ec-p384, ec-p521 (ECDH-ES; iya-sts refuses EC
      encryption keys in metadata until rcbj/iya-sts#2710), or ml-kem-512, ml-kem-768, ml-kem-1024
      (its certificate is signed by a throwaway RSA key). The key decrypts encrypted assertions, and an
      RSA or EC key can authenticate the Shared Signals receiver (mutual TLS); WS-Federation itself
      signs nothing. The common name defaults to one naming the realm.

  wsfed-caep-nodejs metadata --config <wsfed.json> [--out <file>]
      This relying party's federation metadata, from the configuration (and its certificate, when it
      has one): give it to the identity provider. Written to --out, or to standard output.`;

type Args = Record<string, string | true>;

export function parseArgs(argv: readonly string[]): { command: string | undefined; args: Args } {
  const [command, ...rest] = argv;
  const args: Args = {};
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i]!;
    if (!a.startsWith('--')) throw new Error(`unexpected argument ${a}\n\n${USAGE}`);
    const key = a.slice(2);
    if (key === 'force' || key === 'help') {
      args[key] = true;
    } else {
      const v = rest[i + 1];
      if (v === undefined || v.startsWith('--')) throw new Error(`--${key} needs a value\n\n${USAGE}`);
      args[key] = v;
      i += 1;
    }
  }
  return { command, args };
}

const str = (v: string | true | undefined) => (typeof v === 'string' ? v : undefined);

/** Where generate-keys writes, from --key/--cert or from the configuration file's own paths. */
export function keyPaths(args: Args): { key: string; cert: string; commonName: string } {
  const configPath = str(args.config);
  let key = str(args.key);
  let cert = str(args.cert);
  let commonName = str(args.cn);
  if (configPath) {
    const raw = JSON.parse(readFileSync(configPath, 'utf8')) as Partial<WsFedConfig>;
    const base = dirname(resolve(configPath));
    const at = (p: string | undefined, what: string) => {
      if (!p || p.includes('-----BEGIN ')) throw new Error(`${configPath}'s ${what} must be a file path for generate-keys to write to`);
      return isAbsolute(p) ? p : resolve(base, p);
    };
    key ??= at(raw.privateKey, 'privateKey');
    cert ??= at(raw.certificate, 'certificate');
    // Named after this relying party, not its host: two applications on one host would otherwise make two
    // certificates with one name, and a truststore holding both can match the wrong one (rcbj/iya-sts#1242).
    if (!commonName && raw.realm) commonName = `wsfed-caep-nodejs relying party ${raw.realm}`.slice(0, 64);
  }
  if (!key || !cert) throw new Error(`generate-keys needs --config, or --key and --cert\n\n${USAGE}`);
  return { key: resolve(key), cert: resolve(cert), commonName: commonName ?? 'wsfed-caep-nodejs relying party' };
}

export async function main(argv: readonly string[] = process.argv.slice(2), out: (s: string) => void = (s) => process.stdout.write(s)): Promise<void> {
  const { command, args } = parseArgs(argv);
  if (!command || args.help || command === 'help') {
    out(`${USAGE}\n`);
    return;
  }
  if (command === 'generate-keys') {
    const { key, cert, commonName } = keyPaths(args);
    if (!args.force && (existsSync(key) || existsSync(cert))) {
      throw new Error(`${existsSync(key) ? key : cert} already exists; pass --force to replace the key pair.\n`
        + 'Replacing it means giving the identity provider the new metadata before it next encrypts to this relying party.');
    }
    const days = str(args.days) ? Number(args.days) : undefined;
    const bits = str(args.bits) ? Number(args.bits) : undefined;
    if (days !== undefined && !(Number.isInteger(days) && days > 0)) throw new Error('--days must be a positive whole number');
    if (bits !== undefined && ![2048, 3072, 4096].includes(bits)) throw new Error('--bits must be 2048, 3072 or 4096');
    const type = str(args.type) ? String(args.type) : 'rsa';
    if (!(KEY_TYPES as readonly string[]).includes(type)) throw new Error(`--type must be one of ${KEY_TYPES.join(', ')}`);
    if (bits !== undefined && type !== 'rsa') throw new Error('--bits is for an RSA key');
    const pair = createSelfSignedKeyPair({ commonName, type: type as KeyType, ...(days ? { days } : {}), ...(bits ? { bits } : {}) });
    mkdirSync(dirname(key), { recursive: true });
    mkdirSync(dirname(cert), { recursive: true });
    writeFileSync(key, pair.privateKeyPem, { mode: 0o600 });
    writeFileSync(cert, pair.certificatePem, { mode: 0o644 });
    out(`Wrote the private key  ${key} (mode 600)\n`);
    out(`Wrote the certificate  ${cert}\n`);
    out(`  subject   CN=${commonName}\n  valid to  ${pair.certificate.validTo}\n  sha256    ${pair.certificate.fingerprint256}\n`);
    return;
  }
  if (command === 'metadata') {
    const configPath = str(args.config);
    if (!configPath) throw new Error(`metadata needs --config\n\n${USAGE}`);
    // The metadata needs only this relying party's half of the configuration: the identity provider's
    // metadata and TLS root are neither read nor fetched, so this runs before they exist.
    const raw = JSON.parse(readFileSync(configPath, 'utf8')) as WsFedConfig;
    delete raw.idpCa;
    const xml = new RelyingParty(resolveConfig(raw, dirname(resolve(configPath))), undefined).metadata();
    const target = str(args.out);
    if (target) {
      mkdirSync(dirname(resolve(target)), { recursive: true });
      writeFileSync(target, xml);
      out(`Wrote the relying party metadata to ${resolve(target)}\n`);
    } else {
      out(xml);
    }
    return;
  }
  throw new Error(`unknown command ${command}\n\n${USAGE}`);
}

// Run when this file is the program: compared by REAL path, because npm starts a package's bin through
// a symlink in node_modules/.bin, which is not this file's path.
function isMain(): boolean {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(new URL(import.meta.url))).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  main().catch((err: Error) => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
}
