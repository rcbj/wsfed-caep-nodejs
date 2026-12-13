---
title: wsfed-caep-nodejs
---

# wsfed-caep-nodejs

A **WS-Federation relying party** for **server-side** Node.js applications: the traditional web application that renders its pages on the server and keeps its session there. It covers:

- **The passive requestor profile** of WS-Federation 1.2: `wsignin1.0` (with `wfresh`, `wauth`, `whr`), the response POSTed to the reply URL, `wsignout1.0` and `wsignoutcleanup1.0`.
- **SAML 2.0 assertions**, asked for with a `wreq` RequestSecurityToken, in either WS-Trust shape (February 2005, or 1.3 in a collection). A SAML 1.1 token is refused.
- **Strict validation**: the assertion's signature always required, verified only against the identity provider's metadata certificates (every method under [Signature algorithms](#signature-algorithms)) and read from what was signed (no signature wrapping); audience, recipient, time window, `wctx` correlation, and each assertion accepted once.
- **Encryption**: `EncryptedAssertion`, AD FS's bare `EncryptedData`, `EncryptedID` and `EncryptedAttribute` decrypted with `node:crypto`; the exact algorithms are under [Encryption algorithms](#encryption-algorithms).
- **Federation metadata both ways**: this relying party's written from its configuration, the identity provider's read from a file or a URL.
- **CAEP and RISC**: an OpenID Shared Signals receiver that ends the application's sessions when the identity provider revokes a session or disables an account, whether or not the browser is open. `"signals": false` turns this off. The default is on. Sign-in is unchanged. The relying party does not start a receiver; the application, and the demo, should not start one when the flag is false.
- **An embedded remote PEP**: ask iya-sts whether this sign-in may read or write a resource. `httpStatus()` is 200 only for a Permit. See [Using the remote PEP](remote-pep.md).

It is TypeScript and works from JavaScript, needs no web framework, and depends on [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) (an optional peer dependency pinned to a commit, loaded only for a `pep` section). It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/ws-federation.html)'s WS-Federation identity provider.

## Install

```sh
npm install wsfed-caep-nodejs
```

## Plain http is for loopback only

The library fetches the identity provider's federation metadata (when `idpMetadata` is a URL) and calls the Shared Signals transmitter (configuration, JWKS, stream and poll). Each of these uses https. A plain `http://` URL is refused before any connection, with a `WsFedError` of that fetch's code (`metadata`, `ssf`) naming only the scheme and host, unless the host is loopback: `127.0.0.0/8`, `::1` or `localhost`. A URL with userinfo is never treated as loopback, and a URL with whitespace or a control character is refused. There is no setting to allow it. Your own realm and reply URL may be http; they are never fetched.

## Signature algorithms

### Verified

Everything this library verifies, by its exact identifier. An algorithm not in these tables is refused.

#### JWS

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens | `crv` P-256; signature `r \|\| s`, 64 octets |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens | `crv` P-384; signature `r \|\| s`, 96 octets |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens | `crv` P-521; signature `r \|\| s`, 132 octets |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens | `crv` secp256k1; signature `r \|\| s`, 64 octets |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 or Ed448 | Security Event Tokens | the key's `crv` decides which; an OKP key on another curve is not a candidate |
| `Ed25519` | EdDSA on Ed25519, fully specified (RFC 9864) | Security Event Tokens | `crv` Ed25519 only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key (RFC 9964) whose `alg` is ML-DSA-44 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-65 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-87 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHA2-128s; draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHAKE-128s; draft name |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 and Ed25519 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 and Ed25519 | Security Event Tokens | -03 name (dropped from -07) |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 and Ed448 | Security Event Tokens | -03 name (dropped from -07) |

#### XML Signature

| Algorithm (SignatureMethod URI) | Kind | Verified on | Notes |
|---|---|---|---|
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | RSA PKCS#1 v1.5, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | RSA PKCS#1 v1.5, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | RSA PKCS#1 v1.5, SHA-512 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | ECDSA, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | ECDSA, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | ML-DSA-44 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-44 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | ML-DSA-65 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-65 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | ML-DSA-87 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-87 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (FIPS 205), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | SLH-DSA-SHA2-128s certificate key (RFC 9909) |

- **XML keys.** The identity provider's certificates come from its metadata, never from the message. A metadata certificate may hold an RSA key (2048 bits or more), an EC key on P-256, P-384 or P-521, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, or an SLH-DSA-SHA2-128s key; each method runs only with a key of its own kind. Digests: SHA-256, SHA-384, SHA-512.
- **The `http://www.w3.org/2026/08/xmldsig-more#` URIs** are those of draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change.
- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 encoding (ECDSA public key `0x04 || x || y`, DER signature) and the -03 encoding (`x || y`, `r || s`) are both accepted. Both halves must verify; the ML-DSA half uses the algorithm's label as its FIPS 204 context. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names, not in -07. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the SLH-DSA and composite names are draft names and may change.
- **JWS keys.** The key is chosen by `kid` from the transmitter's JWKS, never from the token, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an AKP key's `alg` (required). A key whose `use` is not `sig` is not a candidate. RSA keys under 2048 bits are refused.
- **Refused.** `alg` `none`; HS256, HS384 and HS512 (a transmitter signs with its private key); a JWS header with `crit`; XML Signature with SHA-1 (rsa-sha1, ecdsa-sha1, a SHA-1 digest), HMAC or DSA.
- **Runtime.** Every signature is checked with `node:crypto` and the OpenSSL 3.5 bundled with Node.js; no other cryptography library. `xml-crypto` (MIT) and `@xmldom/xmldom` (MIT) parse and canonicalize the XML, with xml-crypto's own signature methods replaced by this library's (`src/xml-algorithms.ts`). **Node.js 24.22.1 or later** (`engines` `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497). Every signature algorithm works from Node.js 24.8.0 (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite on 24.22.1 as well as in the Node 26.13.1 image.
- **iya-sts ECDSA (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a RequestSecurityTokenResponse (in WS-Federation it always is), because iya-sts omits the exclusive canonicalization transform. This library follows XML Signature and does not work around it.
- **Interop.** Every algorithm above is verified against vectors made by iya-sts's own signer, in `packages/wsfed-caep-nodejs/test/fixtures/sig-interop`: `packages/wsfed-caep-nodejs/test/sig-interop.test.ts` (JWS, also through the SET receiver) and `packages/wsfed-caep-nodejs/test/sig-interop-xml.test.ts` (XML Signature). Each fails if an algorithm on the library's list has no passing vector.

### Signed by the library

This library signs nothing in WS-Federation. A `wsignin1.0` or `wsignout1.0` request is a plain URL (the passive requestor profile has no request signature), and the relying party's federation metadata (`writeRpMetadata`) is not signed. Its key pair is for decryption and, optionally, for TLS.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| The certificate made by `createSelfSignedKeyPair` and `npx wsfed-caep-nodejs generate-keys` (`src/x509.ts`) | `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) for an RSA key, self-signed; `ecdsa-with-SHA256` / `-SHA384` / `-SHA512` (1.2.840.10045.4.3.2 / .3 / .4) for EC P-256 / P-384 / P-521, self-signed; for an ML-KEM key, which cannot sign, `sha256WithRSAEncryption` by a throwaway RSA-3072 key that is discarded (issuer `<cn> issuer`) | `rsa` | `--type rsa` (3072 bits by default; `--bits` 2048, 3072 or 4096; keyUsage `digitalSignature`, `keyEncipherment`), `ec-p256`, `ec-p384`, `ec-p521` (keyUsage `digitalSignature`, `keyAgreement`), `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` (keyUsage `keyEncipherment`, RFC 9935) | `--type`, `--bits` / `type`, `bits` |
| The Shared Signals receiver's mutual TLS (`ssf.clientCertificate` and `ssf.clientKey`, else the relying party's key pair when it is RSA or EC) | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL) with the scheme TLS negotiates; the library itself signs nothing | — | the certificate's key (EC P-256 from the realm's TLS client CA in the demo, or the RSA or EC key pair; an ML-KEM key pair is no TLS identity) | `ssf.clientCertificate`, `ssf.clientKey` |

The embedded PEP's RFC 7523 assertion and DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

The library decrypts; it never encrypts. Everything is `node:crypto` (`decryptElement` in `src/encryption.ts`), with the relying party's `privateKey`, whose type picks the key management:

| `privateKey` | Key management accepted | Refused when the configuration is read |
|---|---|---|
| RSA, 2048 bits or more | RSA-OAEP key transport: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (SHA-1, MGF1-SHA-1), `http://www.w3.org/2009/xmlenc11#rsa-oaep` with `DigestMethod` `http://www.w3.org/2000/09/xmldsig#sha1` (the default), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`, and `xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default), `#mgf1sha256`, `#mgf1sha384` or `#mgf1sha512`, the two chosen independently (OAEP is decoded by the library over the raw RSA result); `OAEPparams` is the label | RSA under 2048 bits |
| EC P-256, P-384 or P-521 (named by the key's OID) | `http://www.w3.org/2009/xmlenc11#ECDH-ES` key agreement (`xenc:AgreementMethod` in the `EncryptedKey`'s `KeyInfo`; the originator's `dsig11:ECKeyValue` must be on the key's curve), `http://www.w3.org/2009/xmlenc11#ConcatKDF` with `DigestMethod` SHA-256, SHA-384 or SHA-512 (`AlgorithmID`, `PartyUInfo`, `PartyVInfo`, `SuppPubInfo`, `SuppPrivInfo` as XML Encryption 1.1 defines them), and the derived key unwrapping the content key with `http://www.w3.org/2001/04/xmlenc#kw-aes128`, `#kw-aes192` or `#kw-aes256` (RFC 3394) | any other curve (secp256k1, brainpool) |
| ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (FIPS 203; certificate SPKI `id-alg-ml-kem-*`, RFC 9935) | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` (the key's own), with `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`: the shared secret from decapsulating the `CipherValue` (which must be the parameter set's ciphertext length) is the HKDF input key, `HKDFParams` `PRF` `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256` (what iya-sts writes), `#hmac-sha384` or `#hmac-sha512`, `Salt` (absent: zeros), `Info`, and `KeyLength`, which must be the content cipher's key length; the HKDF output is the content key (nothing is wrapped). This is iya-sts's form (draft-eastlake-rfc9231bis-xmlsec-uris; XML Encryption 1.1 has no KEM) | — |
| anything else (Ed25519, X25519, ML-DSA, DSA) | — | refused |

**Decrypted (received).** The decrypted assertion must still carry its own valid signature. No JWE is decrypted: a Security Event Token must be a compact JWS.

| What | Content encryption | Refused | Config |
|---|---|---|---|
| An `EncryptedAssertion` in the `RequestedSecurityToken`, or a bare `xenc:EncryptedData` there (how AD FS encrypts a WS-Federation token); an `EncryptedID` in the assertion's `Subject`; an `EncryptedAttribute` in an `AttributeStatement`. The `EncryptedKey` may be in the `EncryptedData`'s `KeyInfo` or beside it; when there are several, the first that opens with this key is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag). With `allowCbcEncryption`: `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-byte IV; XML Encryption padding: only the last octet, the pad length 1 to 16, is read, the other pad octets may be anything). The content key must be the cipher's length | AES-CBC unless `allowCbcEncryption` is on (it is unauthenticated); RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`); a key management that is not the key's type; DH; 3DES (`tripledes-cbc`); any other URI | `privateKey` and `certificate` (both or neither). `wantAssertionsEncrypted` (default `false`) refuses an assertion that is not encrypted. `allowCbcEncryption` (default `false`). Something encrypted with no `privateKey` configured fails with `decryption` |

**One error.** Every decryption failure (a wrong key, a key of the wrong type, a bad tag, bad CBC padding, an unknown algorithm, CBC without the opt-in) is the same `WsFedError` with code `decryption` and the message `the encrypted XML could not be decrypted` (`DECRYPTION_FAILED`), so that a sender learns nothing about why; the reason is the error's `cause`, for the relying party's own log.

**Encrypted (sent):** nothing.

**Published:** with a key pair, `writeRpMetadata` puts the certificate in `<md:KeyDescriptor use="encryption">` with exactly what the library accepts with that key (`encryptionMethods`): `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `#aes192-gcm`, `#aes128-gcm`, then, with `allowCbcEncryption` only, `http://www.w3.org/2001/04/xmlenc#aes256-cbc`, `#aes192-cbc`, `#aes128-cbc`, then, for RSA, `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`; for EC, `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2001/04/xmlenc#kw-aes256`, `#kw-aes192`, `#kw-aes128`; for ML-KEM, the key's `http://www.w3.org/2026/08/xmldsig-more#ml-kem-*`. iya-sts ignores `md:EncryptionMethod` and chooses by the certificate's key type.

**With iya-sts.** iya-sts encrypts to the metadata's encryption certificate: AES-256-GCM (default) or AES-128-GCM content; RSA-OAEP for an RSA key, ML-KEM with HKDF-SHA256 for an ML-KEM key. **An EC encryption key in the metadata makes iya-sts refuse the whole metadata until [rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)**: with an EC key, have the operator set the realm's `samlEncryptionCertificate` for this relying party instead of importing the metadata (iya-sts then encrypts by ECDH-ES, which this library decrypts). To make an ML-KEM key pair: `npx wsfed-caep-nodejs generate-keys --config wsfed.json --type ml-kem-768`; or with OpenSSL 3.5, `openssl genpkey -algorithm ML-KEM-768 -out rp.key`, `openssl pkey -in rp.key -pubout -out rp.pub`, then a certificate for it signed by any CA key, for example a throwaway RSA one: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key`, `openssl req -new -x509 -key ca.key -subj /CN=ca -out ca.crt`, `openssl x509 -new -force_pubkey rp.pub -subj /CN=rp -CA ca.crt -CAkey ca.key -ext keyUsage=critical,keyEncipherment -days 1095 -out rp.crt`. `test/xmlenc.test.ts` decrypts every assertion iya-sts made for the vectors in `test/fixtures/outbound-xmlenc` (ML-KEM-512/768/1024, RSA-OAEP both forms, ECDH-ES P-256) and every key management and content cipher above, and fails if one has no passing test.

TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** the `wctx` request id, 20 random bytes from `node:crypto` `randomBytes`; Reference digests `sha256`, `sha384`, `sha512` (SHA-1 refused) in XML signature verification; the PEP-key check's RFC 7638 SHA-256 thumbprint; the generated certificate's subjectKeyIdentifier, SHA-1 of the public key (RFC 5280 method 1, an identifier, not a signature).

## Where to read

- **[Server-side guide](guide.md):** configuration, registration, the login route, the reply URL, sign-out and the session, step by step.
- **[Handling CAEP and RISC events](signals.md):** every CAEP and RISC event type, what it carries, what the receiver does by default, and a handler for each.
- **[Configuration and API reference](reference.md):** every setting, the protocol, what is checked, encryption, errors and the API.
- **[TypeScript API](api/)** (TypeDoc), generated from the source.
- **[Setting up iya-sts](configure.md):** registering the relying party, and reading iya-sts's federation metadata into the library.
- **[Using the remote PEP](remote-pep.md):** the embedded PEP, its key, and the demo's protected pages.
- **[Running the demo](demo.md):** a complete application in one container.
- **[Development and releases](development.md):** tests, CI, branches and versions.

## Quick look

```ts
import { RelyingParty } from 'wsfed-caep-nodejs';

const rp = await RelyingParty.fromFile('wsfed.json');

// /login
const request = rp.login({ relayState: '/' });       // keep request.id with the browser
// redirect to request.url

// POST /wsfed (the reply URL)
const who = await rp.handleReply({ method, url, body }, { requestId });
console.log(who.nameId, who.attributes, who.sessionIndex);
```

From JavaScript: `const { RelyingParty } = require('wsfed-caep-nodejs')`, or the same `import`.

The configuration is three lines:

```json
{
  "realm": "https://app.example.com/",
  "replyUrl": "https://app.example.com/wsfed",
  "idpMetadata": "https://idp.example.com/FederationMetadata/2007-06/FederationMetadata.xml"
}
```
