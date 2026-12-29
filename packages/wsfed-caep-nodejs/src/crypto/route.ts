// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// From a row's provider (src/crypto/algorithms.ts) to the implementation of the interface
// (src/crypto/providers.ts). This and the table are all a caller needs; neither is mutated after load.

import type { KeyObject } from 'node:crypto';
import { providerOf, type Provider, type RowKind } from './algorithms.ts';
import { iyaJose } from './iya/jws.ts';
import { iyaDigestMethod, iyaSignatureMethod } from './iya/xmldsig.ts';
import { iyaDecrypt } from './iya/xmlenc.ts';
import type { JoseProvider, XmlProvider } from './providers.ts';
import { standardJose, standardXml } from './standard.ts';

const iyaXml: XmlProvider = {
  signatureMethod: iyaSignatureMethod,
  digestMethod: iyaDigestMethod,
  decrypt: (data: Element, encryptedKey: Element, key: KeyObject, options: { allowCbc: boolean }) => iyaDecrypt(data, encryptedKey, key, options),
};

const JOSE: Readonly<Record<Provider, JoseProvider>> = Object.freeze({ standard: standardJose, iya: iyaJose });
const XML: Readonly<Record<Provider, XmlProvider>> = Object.freeze({ standard: standardXml, iya: iyaXml });

export function joseProvider(provider: Provider): JoseProvider {
  return JOSE[provider];
}

export function xmlProvider(provider: Provider): XmlProvider {
  return XML[provider];
}

/** The provider of a row that must exist: a caller has already refused anything not in the table. */
export function routeOf(kind: RowKind, id: string): Provider {
  const provider = providerOf(kind, id);
  if (!provider) throw new Error(`${id} is not in the algorithm table`);
  return provider;
}
