// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded iya-sts PEP (iya-sts #1206, this repository's #49). The engine is the shared
// `iya-pep` package. This file only wires it in: the `pep` section's defaults, a key that is not
// one this library already uses, and a validated sign-in as the PEP's subject. The package is
// imported only when a configuration has a `pep` section, so a relying party without one never
// loads it.

import { createHash, createPrivateKey, type KeyObject } from 'node:crypto';
import type { ResolvedConfig } from './config.ts';
import { WsFedError } from './errors.ts';
import type { WsFedLogin } from './token.ts';

/** The event a local PEP, or a central one with a Permit cache, asks the stream for. */
export const POLICIES_CHANGED_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';

/**
 * The claim iya-sts puts the person's username in (its directory's canonical uid). It is the PEP
 * subject id. `nameidentifier` is the opaque `sub` and is never the id.
 */
export const NAME_CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name';
/** The claim that says how the person authenticated. Its values are `amr`. */
export const AUTHENTICATION_METHOD_CLAIM = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod';

/** What the receiver tells the PEP about its stream. */
export type EventStreamState = 'none' | 'requested' | 'excluded' | 'down';

/** One access, as `decide` takes it. */
export interface AccessRequest {
  /** `read`, `write`, or whatever the policy's action id is. */
  action: string;
  /** The resource type, e.g. `order`. */
  resourceType: string;
  /** The resource id, e.g. `42`. */
  resourceId: string;
}

/**
 * A decision. A Permit is the only yes. A Deny and an Unavailable are both a no.
 * `httpStatus()` is 200 for a Permit and 403 for everything else.
 */
export interface PepDecision {
  readonly kind: 'permit' | 'deny' | 'unavailable';
  why(): string;
  isPermit(): boolean;
  httpStatus(): number;
  obligations(): readonly unknown[];
  advice(): readonly unknown[];
}

/** The slice of `iya-pep` this library calls. A test can pass the same shape. */
export interface PolicyPep {
  keyThumbprint(): string;
  config(): PepView;
  start(): void | Promise<void>;
  stop(): void | Promise<void>;
  decide(subject: unknown, access: unknown): unknown | Promise<unknown>;
  onPolicyEvent(payload: unknown): void;
  setEventStream(state: EventStreamState): void;
  status(): unknown;
}

/** What {@link wantsEvents} and the application subject read from `pep.config()`. */
export interface PepView {
  mode?: unknown;
  permitCacheMs?: number;
  permit_cache_ms?: number;
  application?: string;
}

function decision(kind: PepDecision['kind'], why: string, obligations: readonly unknown[] = [], advice: readonly unknown[] = []): PepDecision {
  return {
    kind,
    why: () => why,
    isPermit: () => kind === 'permit',
    httpStatus: () => (kind === 'permit' ? 200 : 403),
    obligations: () => obligations,
    advice: () => advice,
  };
}

/** A Deny that did not ask the engine. */
export function deny(why: string): PepDecision {
  return decision('deny', why);
}

/** No decision could be made. Fail closed. */
export function unavailable(why: string): PepDecision {
  return decision('unavailable', why);
}

/** A Permit. Tests use it to pin `httpStatus()` at 200 only for this kind. */
export function permit(obligations: readonly unknown[] = [], advice: readonly unknown[] = []): PepDecision {
  return decision('permit', '', obligations, advice);
}

function kindOf(raw: unknown): PepDecision['kind'] {
  if (!raw || typeof raw !== 'object') return 'unavailable';
  const value = raw as { kind?: unknown; isPermit?: () => boolean };
  const named = typeof value.kind === 'function' ? (value.kind as () => unknown)() : value.kind;
  const text = String(named ?? '').toLowerCase();
  if (text === 'permit' || text.endsWith('.permit')) return 'permit';
  if (text === 'deny' || text.endsWith('.deny')) return 'deny';
  if (text === 'unavailable' || text.endsWith('.unavailable')) return 'unavailable';
  if (typeof value.isPermit === 'function' && value.isPermit()) return 'permit';
  return 'unavailable';
}

/** An engine decision, or one of ours, with `httpStatus()` 200 only for a Permit. */
export function asDecision(raw: unknown): PepDecision {
  if (raw && typeof raw === 'object' && typeof (raw as PepDecision).httpStatus === 'function' && typeof (raw as PepDecision).kind === 'string') {
    const own = raw as PepDecision;
    if (own.kind === 'permit' || own.kind === 'deny' || own.kind === 'unavailable') return own;
  }
  const kind = kindOf(raw);
  const why = raw && typeof raw === 'object' && typeof (raw as { why?: unknown }).why === 'function'
    ? String((raw as { why: () => unknown }).why() ?? '')
    : raw && typeof raw === 'object' && typeof (raw as { why?: unknown }).why === 'string' ? (raw as { why: string }).why : '';
  const list = (name: string) => {
    if (!raw || typeof raw !== 'object') return [];
    const value = (raw as Record<string, unknown>)[name];
    if (typeof value === 'function') {
      const called = (value as () => unknown)();
      return Array.isArray(called) ? called : [];
    }
    return Array.isArray(value) ? value : [];
  };
  return decision(kind, why, list('obligations'), list('advice'));
}

/** The RFC 7638 JWK thumbprint of a private key's public half, or undefined for a key the PEP cannot use. */
export function jwkThumbprint(key: KeyObject): string | undefined {
  let jwk: Record<string, unknown>;
  try {
    jwk = key.export({ format: 'jwk' }) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const text = (name: string) => (typeof jwk[name] === 'string' ? jwk[name] as string : undefined);
  let members: Record<string, string> | undefined;
  if (jwk.kty === 'RSA' && text('n') && text('e')) members = { e: text('e')!, kty: 'RSA', n: text('n')! };
  else if (jwk.kty === 'EC' && text('crv') && text('x') && text('y')) members = { crv: text('crv')!, kty: 'EC', x: text('x')!, y: text('y')! };
  if (!members) return undefined;
  return createHash('sha256').update(JSON.stringify(members)).digest('base64url');
}

/** The thumbprint of a PEM private key, or undefined when it cannot be read. */
export function pemThumbprint(pem: string): string | undefined {
  try {
    return jwkThumbprint(createPrivateKey(pem));
  } catch {
    return undefined;
  }
}

/** Whether a receiver given this PEP asks for `pep-policies-changed`. */
export function wantsEvents(pep: { config(): PepView }): boolean {
  const section = pep.config() ?? {};
  const modeValue = section.mode;
  const mode = String(modeValue && typeof modeValue === 'object' && typeof (modeValue as { asString?: () => unknown }).asString === 'function'
    ? (modeValue as { asString: () => unknown }).asString()
    : modeValue ?? '').toLowerCase();
  const cache = Number(section.permitCacheMs ?? section.permit_cache_ms ?? 0);
  return mode === 'local' || (Number.isFinite(cache) && cache > 0);
}

function segment(text: string | undefined): text is string {
  if (!text || text.length > 64) return false;
  return /^[A-Za-z0-9_$@:-]+$/.test(text);
}

/**
 * An attribute's property name: its FriendlyName, else the last segment of its Name, when it is one
 * the catalogue can declare (`[A-Za-z0-9_$@:-]`, 1 to 64). A dot is not in that set, so an OID with
 * no usable segment is left out.
 */
export function propertyName(name: string, friendly: string | undefined): string | undefined {
  if (segment(friendly)) return friendly;
  const last = name.includes('/') ? name.slice(name.lastIndexOf('/') + 1) : name;
  return segment(last) ? last : undefined;
}

function propertyValue(values: readonly string[] | undefined): unknown {
  if (!values?.length) return undefined;
  const kept = values.filter((value) => value !== '');
  if (!kept.length) return undefined;
  return kept.length === 1 ? kept[0] : kept;
}

/** The subject id and properties for a validated sign-in. No request header is read. */
export function subjectOf(login: WsFedLogin): { id: string; properties: Record<string, unknown> } {
  const properties: Record<string, unknown> = {};
  const attributes = login.attributes ?? {};
  for (const name of Object.keys(attributes).sort()) {
    const key = propertyName(name, login.attributeFriendlyNames?.[name]);
    if (!key || Object.hasOwn(properties, key)) continue;
    const value = propertyValue(attributes[name]);
    if (value !== undefined) properties[key] = value;
  }
  if (login.authnContextClassRef) properties.acr = login.authnContextClassRef;
  const methods = (attributes[AUTHENTICATION_METHOD_CLAIM] ?? []).filter((value) => value !== '');
  if (methods.length) properties.amr = methods;
  if (login.authnInstant) properties.auth_time = Math.floor(login.authnInstant.getTime() / 1000);
  const username = (attributes[NAME_CLAIM] ?? []).find((value) => value.trim() !== '');
  return { id: username ?? login.nameId ?? '', properties };
}

/**
 * A display name for the demo: `username`, `upn`, `name`, then `preferred_username`, matched on the
 * FriendlyName or the claim URI's last segment, without case. The NameID is the fallback. The
 * opaque `nameidentifier` is not a username.
 */
export function usernameOf(login: Pick<WsFedLogin, 'nameId' | 'attributes' | 'attributeFriendlyNames'>): string {
  const wanted = ['username', 'upn', 'name', 'preferred_username'];
  const attributes = login.attributes ?? {};
  for (const want of wanted) {
    for (const [name, values] of Object.entries(attributes)) {
      const friendly = login.attributeFriendlyNames?.[name]?.toLowerCase();
      const last = (name.includes('/') ? name.slice(name.lastIndexOf('/') + 1) : name).toLowerCase();
      if (friendly !== want && last !== want) continue;
      const value = values.find((item) => item !== '');
      if (value) return value;
    }
  }
  return login.nameId;
}

/**
 * The `pep` section the engine is built from. The library's own `signals` and `idpCa` fill what the
 * section leaves out. `pdpUrl` and `application` are the engine's defaults (the issuer and the realm).
 */
export function pepSection(config: ResolvedConfig): Record<string, unknown> | undefined {
  if (!config.pep) return undefined;
  const section: Record<string, unknown> = { ...config.pep };
  if (!Object.hasOwn(section, 'signals')) section.signals = config.signals !== false;
  if (!Object.hasOwn(section, 'tlsCa') && config.idpCa?.includes('-----BEGIN')) section.tlsCa = config.idpCa;
  return section;
}

type FromJson = (section: unknown, defaultPdpUrl: string, defaultApplication: string) => unknown;
type UserFn = (id: string, properties: Record<string, unknown>) => unknown;
type AccessFn = (action: string, resourceType: string, resourceId: string) => unknown;

/**
 * The package exports `create` / `Pep.create`, `fromJson`, `user` and `access`.
 * `PepConfig.fromJson`, `Subject.user` and `Access.of` are the same calls under the earlier names.
 */
interface PepModule {
  Pep?: { create?: (config: unknown) => unknown };
  create?: (config: unknown) => unknown;
  PepConfig?: { fromJson?: FromJson };
  fromJson?: FromJson;
  Subject?: { user?: UserFn };
  user?: UserFn;
  Access?: { of?: AccessFn };
  access?: AccessFn;
}

function fromJsonOf(engine: PepModule): FromJson | undefined {
  const named = engine.PepConfig?.fromJson ?? engine.fromJson;
  return typeof named === 'function' ? named : undefined;
}

function createOf(engine: PepModule): ((config: unknown) => unknown) | undefined {
  const named = engine.Pep?.create ?? engine.create;
  return typeof named === 'function' ? named : undefined;
}

let loaded: Promise<PepModule> | undefined;

/** The `iya-pep` package, loaded once. Throws a config error when it cannot be fetched or has no engine. */
export function loadPep(): Promise<PepModule> {
  // A non-literal specifier: tsc does not resolve iya-pep, so this library builds where the package
  // has no compiled types (the demo image installs it with --ignore-scripts, which skips its
  // `prepare`). PepModule above is the slice this file calls. The import runs only for a pep section.
  const specifier = 'iya-pep';
  loaded ??= import(specifier).then((mod) => {
    const engine = mod as PepModule;
    if (!createOf(engine) || !fromJsonOf(engine)) {
      throw new WsFedError('config', 'iya-pep is installed but does not export Pep.create and PepConfig.fromJson');
    }
    return engine;
  }).catch((err: unknown) => {
    loaded = undefined;
    if (err instanceof WsFedError) throw err;
    throw new WsFedError('config', 'iya-pep could not be loaded; the pep section needs the iya-pep package (github:rcbj/iya-pep-nodejs#develop)', { cause: err });
  });
  return loaded;
}

function detail(err: unknown): string {
  if (err && typeof err === 'object' && typeof (err as { detail?: unknown }).detail === 'string') return (err as { detail: string }).detail;
  return err instanceof Error ? err.message : String(err);
}

function call(target: unknown, names: readonly string[], args: readonly unknown[]): unknown {
  if (!target || typeof target !== 'object') return undefined;
  const record = target as Record<string, unknown>;
  for (const name of names) {
    if (typeof record[name] === 'function') return (record[name] as (...xs: unknown[]) => unknown)(...args);
  }
  return undefined;
}

/** `config()` on the wrapper. The package keeps the configuration on the object; a test double may use a method. */
function configView(raw: object): PepView {
  const value = (raw as { config?: unknown }).config;
  const called = typeof value === 'function' ? (value as () => unknown)() : value;
  return called && typeof called === 'object' ? called as PepView : {};
}

function wrap(raw: object): PolicyPep {
  return {
    keyThumbprint: () => String(call(raw, ['keyThumbprint', 'key_thumbprint'], []) ?? ''),
    config: () => configView(raw),
    start: () => call(raw, ['start'], []) as void | Promise<void>,
    stop: () => call(raw, ['stop'], []) as void | Promise<void>,
    decide: (subject, access) => call(raw, ['decide'], [subject, access]),
    onPolicyEvent: (payload) => { call(raw, ['onPolicyEvent', 'on_policy_event'], [payload]); },
    setEventStream: (state) => { call(raw, ['setEventStream', 'set_event_stream'], [state]); },
    status: () => call(raw, ['status'], []),
  };
}

/**
 * Builds the PEP from the configuration's `pep` section, or undefined when there is none.
 * `issuer` is the identity provider's entityID, the default `pdpUrl`. Does not start it.
 * Refuses a key that is the relying party's `privateKey`.
 */
export async function buildPep(config: ResolvedConfig, issuer: string): Promise<PolicyPep | undefined> {
  const section = pepSection(config);
  if (!section) return undefined;
  const engine = await loadPep();
  let pepConfig: unknown;
  try {
    pepConfig = fromJsonOf(engine)!(section, issuer, config.realm);
  } catch (err) {
    throw new WsFedError('config', detail(err), { cause: err });
  }
  let created: unknown;
  try {
    created = await createOf(engine)!(pepConfig);
  } catch (err) {
    throw new WsFedError('config', detail(err), { cause: err });
  }
  if (!created || typeof created !== 'object') throw new WsFedError('config', 'iya-pep Pep.create did not return a PEP');
  const pep = wrap(created);
  if (config.privateKey) {
    const thumbprint = jwkThumbprint(config.privateKey);
    const pepKey = pep.keyThumbprint();
    if (thumbprint && pepKey && thumbprint === pepKey) {
      throw new WsFedError('config', 'pep.assertionKey is the relying party\'s privateKey (its signing and decryption key); the PEP needs a key of its own');
    }
  }
  // Keep the engine module on the wrapper so decide() can build Subject and Access.
  (pep as PolicyPep & { engine?: PepModule }).engine = engine;
  return pep;
}

/** Asks the PEP, or answers Unavailable when none is configured. Never throws. */
export async function ask(pep: PolicyPep | undefined, login: WsFedLogin, access: AccessRequest): Promise<PepDecision> {
  if (!pep) return unavailable('no pep section is configured');
  try {
    const engine = (pep as PolicyPep & { engine?: PepModule }).engine;
    const subject = subjectOf(login);
    const user = engine?.Subject?.user ?? engine?.user;
    const accessOf = engine?.Access?.of ?? engine?.access;
    const handedSubject = typeof user === 'function' ? user(subject.id, subject.properties) : subject;
    const handedAccess = typeof accessOf === 'function' ? accessOf(access.action, access.resourceType, access.resourceId) : access;
    return asDecision(await pep.decide(handedSubject, handedAccess));
  } catch (err) {
    return unavailable(err instanceof Error && err.message ? err.message : 'the decision failed');
  }
}

const STATUS_FIELDS = [
  'name', 'mode', 'application', 'registered', 'running', 'holdsPolicy', 'policyCount', 'syncToken',
  'decisions', 'allowed', 'refused', 'unavailable', 'keyThumbprint', 'lastError', 'pdpUrl',
  'eventStream', 'eventsReceived', 'policyEvents', 'catalogueSubjectProperties',
] as const;

function statusValue(status: Record<string, unknown>, name: string): unknown {
  const value = status[name];
  if (value && typeof value === 'object' && typeof (value as { asString?: () => unknown }).asString === 'function') {
    return (value as { asString: () => unknown }).asString();
  }
  return value ?? null;
}

/** `pep.status()` as a map a health page can write. It holds no secret. */
export function statusMap(pep: PolicyPep | undefined): Record<string, unknown> | undefined {
  if (!pep) return undefined;
  try {
    const status = pep.status();
    if (!status || typeof status !== 'object') return { error: 'status could not be read' };
    const record = status as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const name of STATUS_FIELDS) out[name] = statusValue(record, name);
    return out;
  } catch {
    return { error: 'status could not be read' };
  }
}
