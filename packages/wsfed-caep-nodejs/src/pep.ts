// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded iya-sts PEP (iya-sts #1206, this repository's #49). The engine is the shared
// `iya-pep` package. This file only wires it in: the `pep` section's defaults, a key that is not
// one this library already uses, and a validated sign-in as the PEP's subject. The package is
// imported only when a configuration has a `pep` section, so a relying party without one never
// loads it. It is an OPTIONAL peer dependency pinned to a commit (IYA_PEP_SPEC), as the Rust
// library's `pep` feature is optional and pinned: without it installed the library works, and a
// `pep` section is refused at load. Every decision is the package's own `Decision` instance. Its
// type is restated below rather than imported in any exported declaration, because a consumer
// without the optional package type-checks this library's .d.ts files too; the compile-time checks
// at the end of this file hold the two types equal. `wsfed-caep-nodejs/pep` (pep-package.ts)
// re-exports the package's class itself.

import { createHash, createPrivateKey, type KeyObject } from 'node:crypto';
import type * as IyaPep from 'iya-pep';
import type { ResolvedConfig } from './config.ts';
import { WsFedError } from './errors.ts';
import type { WsFedLogin } from './token.ts';

/** The commit of iya-pep this library is built and tested with; package.json's peer dependency names it. */
export const IYA_PEP_SPEC = 'github:rcbj/iya-pep-nodejs#7311fb53d119d3243705b7b8b03693e21881ab34';

/** The refusal of a `pep` section when the package is not installed. */
export const NOT_INSTALLED = `pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install ${IYA_PEP_SPEC}`;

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

/** One access, as `decide` takes it. The names are the AuthZEN ones, in camelCase. */
export interface AccessRequest {
  /** `read`, `write`, or whatever the policy's action id is. */
  action: string;
  /** The resource type, e.g. `order`. */
  resourceType: string;
  /** The resource id, e.g. `42`. */
  resourceId: string;
  /** The AuthZEN action's properties. */
  actionProperties?: Record<string, unknown>;
  /** The AuthZEN resource's properties. */
  resourceProperties?: Record<string, unknown>;
  /** Further AuthZEN context. The package overwrites `application` and `supported_obligations`. */
  context?: Record<string, unknown>;
}

/** A JSON value, as the iya-pep package types one. */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** An obligation or advice on a Permit: the iya-pep package's `Obligation`. */
export interface Obligation {
  id: string;
  /** The Obligations Profile type, or `custom`; for an XACML advice, its id. */
  kind: string;
  properties: { [key: string]: Json };
}

/**
 * The decision: an instance of the iya-pep package's `Decision`, whose type this restates (the
 * checks at the end of this file hold them equal). `kind` is `Permit`, `Deny` or `Unavailable`,
 * and `httpStatus()` is 200 only for a Permit. `PepDecision` is the name this library used before.
 */
export interface Decision {
  readonly kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly obligations: Obligation[];
  readonly advice: Obligation[];
  readonly why: string;
  isPermit(): boolean;
  httpStatus(): number;
}
export type PepDecision = Decision;

/** The slice of `iya-pep`'s `Pep` this library calls. A test can pass the same shape. */
export interface PolicyPep {
  keyThumbprint(): string;
  config(): PepView;
  start(): void | Promise<void>;
  stop(): void | Promise<void>;
  decide(subject: unknown, access: unknown): Decision | Promise<Decision>;
  onPolicyEvent(payload: unknown): void;
  setEventStream(state: EventStreamState): void;
  status(): unknown;
}

/** What {@link wantsEvents} and the application subject read from `pep.config()`. */
export interface PepView {
  mode?: unknown;
  permitCacheMs?: number;
  application?: string;
}

/**
 * A decision of the package's shape, for the one case the package cannot make it: no `pep` section
 * is configured and iya-pep is not installed.
 */
function standIn(kind: 'Deny' | 'Unavailable', why: string): Decision {
  return Object.freeze({
    kind,
    why,
    obligations: [],
    advice: [],
    isPermit: () => false,
    httpStatus: () => 403,
  });
}

async function decisionClass(): Promise<typeof IyaPep.Decision | undefined> {
  try {
    return (await loadPep()).Decision;
  } catch {
    return undefined;
  }
}

/** A Deny that did not ask the engine: the package's `Decision.deny`. */
export async function deny(why: string): Promise<Decision> {
  return (await decisionClass())?.deny(why) ?? standIn('Deny', why);
}

/** No decision could be made. Fail closed: the package's `Decision.unavailable`. */
export async function unavailable(why: string): Promise<Decision> {
  return (await decisionClass())?.unavailable(why) ?? standIn('Unavailable', why);
}

/** A Permit, the package's `Decision.permit`. Needs the package; tests pin `httpStatus()` 200 with it. */
export async function permit(obligations: Obligation[] = [], advice: Obligation[] = []): Promise<Decision> {
  return (await loadPep()).Decision.permit(obligations, advice);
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
  const mode = String(section.mode ?? '').toLowerCase();
  const cache = Number(section.permitCacheMs ?? 0);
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

/** The package, as this file calls it. */
type PepModule = typeof IyaPep;

let loaded: Promise<PepModule> | undefined;

/**
 * The `iya-pep` package, loaded once. Throws a config error naming how to install it when it is
 * not installed, and a config error when it cannot be loaded.
 */
function loadPep(): Promise<PepModule> {
  // A non-literal specifier, so the import is the runtime's and nothing resolves it at load. The
  // import runs only for a pep section (or a decision made without a PEP, which falls back).
  const specifier = 'iya-pep';
  loaded ??= (import(specifier) as Promise<PepModule>).then((engine) => {
    if (typeof engine.create !== 'function' || typeof engine.fromJson !== 'function' || typeof engine.Decision !== 'function') {
      throw new WsFedError('config', 'iya-pep is installed but does not export create, fromJson and Decision');
    }
    return engine;
  }).catch((err: unknown) => {
    loaded = undefined;
    if (err instanceof WsFedError) throw err;
    const code = (err as { code?: unknown } | undefined)?.code;
    if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND') {
      throw new WsFedError('config', NOT_INSTALLED, { cause: err });
    }
    throw new WsFedError('config', `iya-pep could not be loaded: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
  });
  return loaded;
}

function detail(err: unknown): string {
  if (err && typeof err === 'object' && typeof (err as { detail?: unknown }).detail === 'string') return (err as { detail: string }).detail;
  return err instanceof Error ? err.message : String(err);
}

/** The library's view of the package's `Pep`. `config` is a field there, a method here. */
function wrap(raw: IyaPep.Pep): PolicyPep {
  return {
    keyThumbprint: () => raw.keyThumbprint(),
    config: () => raw.config,
    start: () => raw.start(),
    stop: () => raw.stop(),
    decide: (subject, access) => raw.decide(subject as IyaPep.Subject, access as IyaPep.Access),
    onPolicyEvent: (payload) => { raw.onPolicyEvent(payload as Parameters<IyaPep.Pep['onPolicyEvent']>[0]); },
    setEventStream: (state) => { raw.setEventStream(state); },
    status: () => raw.status(),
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
    pepConfig = engine.fromJson(section as Parameters<PepModule['fromJson']>[0], issuer, config.realm);
  } catch (err) {
    throw new WsFedError('config', detail(err), { cause: err });
  }
  let created: IyaPep.Pep;
  try {
    created = engine.create(pepConfig as IyaPep.PepConfig);
  } catch (err) {
    throw new WsFedError('config', detail(err), { cause: err });
  }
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

/** The package's Access for a request: every AuthZEN member, the properties and context copied. */
function accessOf(engine: PepModule, request: AccessRequest): IyaPep.Access {
  const access = engine.access(request.action, request.resourceType, request.resourceId);
  if (request.actionProperties) access.actionProperties = { ...request.actionProperties } as IyaPep.Access['actionProperties'];
  if (request.resourceProperties) access.resourceProperties = { ...request.resourceProperties } as IyaPep.Access['resourceProperties'];
  if (request.context) access.context = { ...request.context } as IyaPep.Access['context'];
  return access;
}

/** Asks the PEP, or answers Unavailable when none is configured. Never throws. */
export async function ask(pep: PolicyPep | undefined, login: WsFedLogin, access: AccessRequest): Promise<Decision> {
  if (!pep) return unavailable('no pep section is configured');
  try {
    const engine = (pep as PolicyPep & { engine?: PepModule }).engine ?? await loadPep();
    const subject = subjectOf(login);
    const handedSubject = engine.user(subject.id, subject.properties as IyaPep.Subject['properties']);
    const decided = await pep.decide(handedSubject, accessOf(engine, access));
    // The package's decide never throws and always answers a Decision. Anything else is a fault.
    return decided instanceof engine.Decision ? decided : engine.Decision.unavailable('the PEP gave no decision');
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
  return status[name] ?? null;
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

// The restated types are the package's: each is assignable to the other, or the build fails.
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const decisionIsThePackages: Same<Decision, IyaPep.Decision> = true;
const obligationIsThePackages: Same<Obligation, IyaPep.Obligation> = true;
void decisionIsThePackages;
void obligationIsThePackages;
