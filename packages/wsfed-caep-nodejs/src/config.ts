// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The configuration: three settings are required (the realm, the reply URL and the identity provider's
// metadata); everything else the relying party needs is in that metadata. A WS-Federation sign-in request
// is not signed, so a key pair is optional: it is what an encrypted assertion is decrypted with, what the
// relying party's metadata publishes as its encryption key, and what the Shared Signals receiver can
// present as a TLS client certificate when `ssf.clientCertificate` is absent. `signals` defaults to on.
// `false` tells the application not to start that receiver. Sign-in does not read it. The relying party
// does not start a receiver by itself. A `pep` section, off unless present, is the embedded PEP; its
// assertion key is a path the PEP reads, and it must not be this relying party's key.

import { createPrivateKey, X509Certificate, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { decryptionKeyProblem } from './encryption.ts';
import { WsFedError } from './errors.ts';

/**
 * The configuration, as a JSON file holds it. File paths are relative to the file.
 *
 * ```json
 * {
 *   "realm": "https://app.example.com/",
 *   "replyUrl": "https://app.example.com/wsfed",
 *   "idpMetadata": "https://idp.example.com/FederationMetadata/2007-06/FederationMetadata.xml"
 * }
 * ```
 */
export interface WsFedConfig {
  /** This relying party's realm: the `wtrealm` it sends, the audience its assertions must name, and its metadata's entityID. */
  realm: string;
  /** The reply URL (`wreply`): where the identity provider posts the sign-in response, and sends `wsignoutcleanup1.0`. */
  replyUrl: string;
  /** The identity provider's federation metadata: an http(s) URL, a file path, or the XML itself. */
  idpMetadata: string;

  /**
   * The private key encrypted assertions are decrypted with: a PEM file path, or the PEM. RSA (2048 bits
   * or more; RSA-OAEP), EC P-256/P-384/P-521 (ECDH-ES), or ML-KEM-512/768/1024. Required with
   * `wantAssertionsEncrypted`. iya-sts refuses SP metadata with an EC encryption key until
   * rcbj/iya-sts#2710.
   */
  privateKey?: string;
  /** The certificate for that key: a PEM file path, or the PEM. Published in the metadata as the encryption key. */
  certificate?: string;
  /** PEM certificate(s) to trust for TLS to the identity provider (the metadata URL), beyond node's own store: a file path or the PEM. */
  idpCa?: string;
  /** For metadata that is an aggregate: the identity provider's entityID. */
  idpEntityId?: string;
  /** How far the two clocks may disagree, in seconds. Default 60. */
  clockSkewSeconds?: number;
  /** Refuse an assertion that is not encrypted to this relying party's key. Default false. */
  wantAssertionsEncrypted?: boolean;
  /**
   * Accept AES-CBC encrypted content (unauthenticated; xmlenc#aes128-cbc, aes192-cbc, aes256-cbc).
   * Default false: only AES-GCM is decrypted.
   */
  allowCbcEncryption?: boolean;
  /** Accept a sign-in response nobody asked for (identity-provider-initiated sign-in). Default false. */
  allowUnsolicited?: boolean;
  /**
   * Ask for a SAML 2.0 assertion with a `wreq` RequestSecurityToken naming its TokenType. Default true.
   * Turn it off only for an identity provider that refuses `wreq` and is configured to issue SAML 2.0 to
   * this realm by itself; the response is checked to hold a SAML 2.0 assertion either way.
   */
  requestTokenType?: boolean;
  /**
   * Receive CAEP and RISC. Default true. `false` turns them off: sign-in is unchanged, and the
   * application should not start a Shared Signals receiver or require transmitter metadata. The
   * relying party does not start a receiver by itself.
   */
  signals?: boolean;
  /**
   * The Shared Signals receiver's own TLS identity, when it is not the relying party's key pair.
   * `clientCertificate` and `clientKey` go together: a PEM or a file path (`file:` or relative to
   * the configuration). The receiver presents them at the transmitter. Other members (`transmitter`,
   * `addSubjects`, `pollIntervalMs`) are the application's.
   */
  ssf?: {
    clientCertificate?: string;
    clientKey?: string;
    [key: string]: unknown;
  };
  /**
   * The embedded PEP. Off unless present. `assertionKey` is a PEM, a `file:` path or a path relative
   * to the configuration; the path is made absolute here and the PEP reads the file. `pdpUrl` defaults
   * to the identity provider's entityID and `application` to the realm, applied when the PEP is built.
   */
  pep?: Record<string, unknown>;
}

/** The configuration with its files read and its defaults filled in. */
export interface ResolvedConfig {
  realm: string;
  replyUrl: string;
  idpMetadata: string;
  privateKey?: KeyObject;
  certificate?: X509Certificate;
  idpCa?: string;
  idpEntityId?: string;
  clockSkewMs: number;
  wantAssertionsEncrypted: boolean;
  allowCbcEncryption: boolean;
  allowUnsolicited: boolean;
  requestTokenType: boolean;
  /**
   * Present only when CAEP and RISC are off. Omitted when on (the default, and an explicit true),
   * so a configuration that leaves `signals` out still compares equal. Callers test `signals !== false`.
   */
  signals?: false;
  /** The receiver's TLS client certificate, PEM, when `ssf.clientCertificate` is set. */
  ssfClientCertificate?: string;
  /** The receiver's TLS client key, PEM, when `ssf.clientKey` is set. */
  ssfClientKey?: string;
  /**
   * The `pep` section, with `assertionKey`'s `file:` prefix removed and a relative path made absolute.
   * The key file is not read here. Absent when the configuration has no `pep` section.
   */
  pep?: Record<string, unknown>;
}

/** The receiver's TLS client identity: `ssf.clientCertificate` and `ssf.clientKey`, else the relying party's key pair. */
export function ssfTlsClient(config: ResolvedConfig): { cert: string; key: string } | undefined {
  if (config.ssfClientCertificate && config.ssfClientKey) return { cert: config.ssfClientCertificate, key: config.ssfClientKey };
  // An ML-KEM key cannot sign a TLS handshake, so it is no client identity.
  if (config.certificate && config.privateKey && ['rsa', 'ec'].includes(config.privateKey.asymmetricKeyType ?? '')) {
    const exported: string | NodeJS.ArrayBufferView = config.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const key = typeof exported === 'string' ? exported : Buffer.from(exported).toString('utf8');
    return { cert: config.certificate.toString(), key };
  }
  return undefined;
}

const looksLikePem = (v: string) => v.includes('-----BEGIN ');

function material(value: string, baseDir: string, what: string): string {
  const text = value.startsWith('file:') ? value.slice('file:'.length) : value;
  if (looksLikePem(text)) return text;
  const path = isAbsolute(text) ? text : resolve(baseDir, text);
  try {
    return readFileSync(path, 'utf8');
  } catch (err) {
    throw new WsFedError('config', `${what} is neither a PEM nor a readable file (${path})`, { cause: err });
  }
}

function absoluteUrl(value: unknown, what: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new WsFedError('config', `${what} is required`);
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('not http(s)');
  } catch {
    throw new WsFedError('config', `${what} must be an absolute http(s) URL, not ${value}`);
  }
  return value;
}

function flag(value: unknown, dflt: boolean, what: string): boolean {
  if (value === undefined || value === null) return dflt;
  if (typeof value !== 'boolean') throw new WsFedError('config', `${what} must be true or false`);
  return value;
}

/** Checks a configuration and reads its key, certificate and CA files, relative to `baseDir`. */
export function resolveConfig(config: WsFedConfig, baseDir = process.cwd()): ResolvedConfig {
  if (!config || typeof config !== 'object') throw new WsFedError('config', 'the configuration must be an object');
  const realm = config.realm;
  if (typeof realm !== 'string' || !realm.trim()) throw new WsFedError('config', 'realm is required');
  const replyUrl = absoluteUrl(config.replyUrl, 'replyUrl');
  if (typeof config.idpMetadata !== 'string' || !config.idpMetadata.trim()) throw new WsFedError('config', 'idpMetadata is required');
  let idpMetadata = config.idpMetadata.trim();
  if (!/^https?:\/\//.test(idpMetadata) && !idpMetadata.startsWith('<')) {
    idpMetadata = isAbsolute(idpMetadata) ? idpMetadata : resolve(baseDir, idpMetadata);
  }
  const skew = config.clockSkewSeconds ?? 60;
  if (typeof skew !== 'number' || !Number.isFinite(skew) || skew < 0 || skew > 600) {
    throw new WsFedError('config', 'clockSkewSeconds must be a number from 0 to 600');
  }
  const signals = flag(config.signals, true, 'signals');
  const out: ResolvedConfig = {
    realm,
    replyUrl,
    idpMetadata,
    clockSkewMs: skew * 1000,
    wantAssertionsEncrypted: flag(config.wantAssertionsEncrypted, false, 'wantAssertionsEncrypted'),
    allowCbcEncryption: flag(config.allowCbcEncryption, false, 'allowCbcEncryption'),
    allowUnsolicited: flag(config.allowUnsolicited, false, 'allowUnsolicited'),
    requestTokenType: flag(config.requestTokenType, true, 'requestTokenType'),
  };
  if (!signals) out.signals = false;

  if ((config.privateKey === undefined) !== (config.certificate === undefined)) {
    throw new WsFedError('config', 'privateKey and certificate go together: give both or neither');
  }
  if (config.privateKey !== undefined && config.certificate !== undefined) {
    let privateKey: KeyObject;
    let certificate: X509Certificate;
    try {
      privateKey = createPrivateKey(material(config.privateKey, baseDir, 'privateKey'));
      certificate = new X509Certificate(material(config.certificate, baseDir, 'certificate'));
    } catch (err) {
      if (err instanceof WsFedError) throw err;
      throw new WsFedError('config', `the private key or certificate cannot be read: ${(err as Error).message}`, { cause: err });
    }
    const problem = decryptionKeyProblem(privateKey);
    if (problem) throw new WsFedError('config', `privateKey cannot decrypt assertions: ${problem}`);
    if (!certificate.checkPrivateKey(privateKey)) throw new WsFedError('config', 'the certificate is not for the private key');
    out.privateKey = privateKey;
    out.certificate = certificate;
  } else if (out.wantAssertionsEncrypted) {
    throw new WsFedError('config', 'wantAssertionsEncrypted needs privateKey and certificate: the assertion is encrypted to them');
  }
  if (config.idpCa) out.idpCa = material(config.idpCa, baseDir, 'idpCa');
  if (config.idpEntityId) out.idpEntityId = config.idpEntityId;
  if (config.ssf !== undefined && config.ssf !== null) {
    if (typeof config.ssf !== 'object' || Array.isArray(config.ssf)) throw new WsFedError('config', 'ssf must be an object');
    const cert = ssfText(config.ssf, 'clientCertificate');
    const key = ssfText(config.ssf, 'clientKey');
    if (cert !== undefined || key !== undefined) {
      if (cert === undefined || key === undefined) {
        throw new WsFedError('config', 'ssf.clientCertificate and ssf.clientKey go together: give both or neither');
      }
      const certPem = material(cert, baseDir, 'ssf.clientCertificate');
      const keyPem = material(key, baseDir, 'ssf.clientKey');
      const problem = clientIdentityProblem(certPem, keyPem);
      if (problem) throw new WsFedError('config', `ssf.clientCertificate and ssf.clientKey are not a TLS client identity: ${problem}`);
      out.ssfClientCertificate = certPem;
      out.ssfClientKey = keyPem;
    }
  }
  if (config.pep !== undefined && config.pep !== null) {
    if (typeof config.pep !== 'object' || Array.isArray(config.pep)) throw new WsFedError('config', 'pep must be an object');
    const section: Record<string, unknown> = { ...config.pep };
    if (typeof section.assertionKey === 'string') section.assertionKey = assertionKeyPath(section.assertionKey, baseDir);
    out.pep = section;
  }
  hideSecrets(out);
  return out;
}

/**
 * The client key PEM stays readable as `config.ssfClientKey`, and is shown as `[redacted]` by
 * util.inspect, JSON.stringify and String().
 */
function hideSecrets(out: ResolvedConfig): void {
  const shown = (): Record<string, unknown> => ({ ...out, ...(out.ssfClientKey !== undefined ? { ssfClientKey: '[redacted]' } : {}) });
  Object.defineProperty(out, 'toJSON', { value: shown, enumerable: false });
  Object.defineProperty(out, 'toString', { value: () => '[ResolvedConfig]', enumerable: false });
  Object.defineProperty(out, Symbol.for('nodejs.util.inspect.custom'), {
    value: (_depth: number, options: object, inspect: (v: unknown, o: object) => string) => inspect(shown(), options),
    enumerable: false,
  });
}

function ssfText(ssf: Record<string, unknown>, name: string): string | undefined {
  if (!Object.hasOwn(ssf, name) || ssf[name] === undefined || ssf[name] === null) return undefined;
  if (typeof ssf[name] !== 'string' || !(ssf[name] as string).trim()) {
    throw new WsFedError('config', `ssf.${name} must be a PEM or a file path`);
  }
  return (ssf[name] as string).trim();
}

/** `file:` dropped; a relative path is taken from the configuration's directory. The PEP reads the file. */
function assertionKeyPath(key: string, baseDir: string): string {
  const path = key.startsWith('file:') ? key.slice('file:'.length) : key;
  if (!path || path.includes('-----BEGIN ') || isAbsolute(path)) return path;
  return resolve(baseDir, path);
}

const PEM_CERT_BEGIN = '-----BEGIN CERTIFICATE-----';
const PEM_CERT_END = '-----END CERTIFICATE-----';

/**
 * Why `cert` (a PEM chain, leaf first) and `key` cannot be a TLS client identity, or undefined when
 * they can. The same check the first connection would make, at configuration time.
 */
function clientIdentityProblem(cert: string, key: string): string | undefined {
  // The leaf is the first block. indexOf, not a lazy regex: a regex over a configuration value
  // made of many BEGIN lines and no END is polynomial (CodeQL js/polynomial-redos).
  const begin = cert.indexOf(PEM_CERT_BEGIN);
  const end = begin < 0 ? -1 : cert.indexOf(PEM_CERT_END, begin + PEM_CERT_BEGIN.length);
  if (end < 0) return 'the certificate holds no CERTIFICATE block';
  try {
    const privateKey = createPrivateKey(key);
    const leaf = new X509Certificate(cert.slice(begin, end + PEM_CERT_END.length));
    if (!leaf.checkPrivateKey(privateKey)) return 'the private key does not match the certificate';
    return undefined;
  } catch (err) {
    const message = (err as Error).message;
    return message?.trim() ? message : 'the client key cannot be read';
  }
}

/** Reads a configuration file (JSON). Paths in it are relative to the file. `overrides` win over the file. */
export function readConfigFile(path: string, overrides: Partial<WsFedConfig> = {}): ResolvedConfig {
  let parsed: WsFedConfig;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as WsFedConfig;
  } catch (err) {
    throw new WsFedError('config', `${path} cannot be read as JSON: ${(err as Error).message}`, { cause: err });
  }
  const defined = Object.fromEntries(Object.entries(overrides).filter(([, v]) => v !== undefined));
  return resolveConfig({ ...parsed, ...defined }, dirname(resolve(path)));
}
