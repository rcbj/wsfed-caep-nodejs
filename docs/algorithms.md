---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

Everything this library verifies, by its exact identifier. An algorithm not in these tables is refused.

#### JWS

| Algorithm | Kind | Verified on | Notes | Provider |
|---|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more | jose |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more | jose |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more | jose |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length | jose |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length | jose |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length | jose |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens | `crv` P-256; signature `r \|\| s`, 64 octets | jose |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens | `crv` P-384; signature `r \|\| s`, 96 octets | jose |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens | `crv` P-521; signature `r \|\| s`, 132 octets | jose |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens | `crv` secp256k1; signature `r \|\| s`, 64 octets | `iya` |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 or Ed448 | Security Event Tokens | the key's `crv` decides which; an OKP key on another curve is not a candidate | jose (Ed25519 key); `iya` (Ed448 key) |
| `Ed25519` | EdDSA on Ed25519, fully specified (RFC 9864) | Security Event Tokens | `crv` Ed25519 only | jose |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key (RFC 9964) whose `alg` is ML-DSA-44 | `iya` (jose verifies it; waits for Node.js to mark Web Cryptography ML-DSA stable) |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-65 | `iya` (jose verifies it; waits for Node.js to mark Web Cryptography ML-DSA stable) |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-87 | `iya` (jose verifies it; waits for Node.js to mark Web Cryptography ML-DSA stable) |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHA2-128s; draft name | `iya` |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHAKE-128s; draft name | `iya` |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name | `iya` |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name | `iya` |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name | `iya` |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name | `iya` |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 and Ed25519 | Security Event Tokens | -07 and -03; draft name | `iya` |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 and Ed25519 | Security Event Tokens | -03 name (dropped from -07) | `iya` |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 and Ed448 | Security Event Tokens | -03 name (dropped from -07) | `iya` |

#### XML Signature

| Algorithm (SignatureMethod URI) | Kind | Verified on | Notes | Provider |
|---|---|---|---|---|
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | RSA PKCS#1 v1.5, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more | xml-crypto |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | RSA PKCS#1 v1.5, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more | `iya` |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | RSA PKCS#1 v1.5, SHA-512 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | RSA certificate key of 2048 bits or more | xml-crypto |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | ECDSA, SHA-256 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read | `iya` |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | ECDSA, SHA-384 (RFC 9231) | the SAML 2.0 assertion in the sign-in response (enveloped signature) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read | `iya` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | ML-DSA-44 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-44 certificate key (RFC 9881) | `iya` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | ML-DSA-65 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-65 certificate key (RFC 9881) | `iya` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | ML-DSA-87 (FIPS 204), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | ML-DSA-87 certificate key (RFC 9881) | `iya` |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (FIPS 205), pure, empty context | the SAML 2.0 assertion in the sign-in response (enveloped signature) | SLH-DSA-SHA2-128s certificate key (RFC 9909) | `iya` |

- **XML keys.** The identity provider's certificates come from its metadata, never from the message. A metadata certificate may hold an RSA key (2048 bits or more), an EC key on P-256, P-384 or P-521, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, or an SLH-DSA-SHA2-128s key; each method runs only with a key of its own kind. Digests: SHA-256, SHA-384, SHA-512.
- **The `http://www.w3.org/2026/08/xmldsig-more#` URIs** are those of draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change.
- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 encoding (ECDSA public key `0x04 || x || y`, DER signature) and the -03 encoding (`x || y`, `r || s`) are both accepted. Both halves must verify; the ML-DSA half uses the algorithm's label as its FIPS 204 context. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names, not in -07. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the SLH-DSA and composite names are draft names and may change.
- **JWS keys.** The key is chosen by `kid` from the transmitter's JWKS, never from the token, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an AKP key's `alg` (required). A key whose `use` is not `sig` is not a candidate. RSA keys under 2048 bits are refused. Base64url is decoded strictly (no padding, nothing outside the alphabet, no non-zero unused trailing bits) in the header, the payload, the signature and every key member (`n`, `e`, `x`, `y`, `pub`).
- **Refused.** `alg` `none`; HS256, HS384 and HS512 (a transmitter signs with its private key); a JWS header with `crit`; XML Signature with SHA-1 (rsa-sha1, ecdsa-sha1, a SHA-1 digest), HMAC or DSA.
- **Providers.** The last column is the algorithm's provider, chosen by one table, `src/crypto/algorithms.ts`. A maintained library does the cryptography wherever a released version supports the algorithm: [`jose`](https://github.com/panva/jose) (MIT, 6.3.1 or later) for JWS, [`xml-crypto`](https://github.com/node-saml/xml-crypto) (MIT, 6.4.0 or later) for XML Signature methods and digests (SHA-256 and SHA-512 digests are its own; SHA-384 is `iya`). `iya` is this library's own `node:crypto` code (`src/crypto/iya/`), kept for what no released library version supports yet: post-quantum and composite algorithms, secp256k1, Ed448, ML-DSA in JWS (jose 6.3.1 verifies it, on Node.js's Web Cryptography ML-DSA, which Node.js still marks experimental; `test/algorithm-table.test.ts` keeps jose's result on those vectors checked), and the XML Signature methods xml-crypto lacks, which it registers through xml-crypto's `SignatureAlgorithms` and `HashAlgorithms`. jose has no such extension point, so the receiver dispatches on the protected header's `alg` before calling it. The policy above (key choice, key sizes, the refusals, the error a caller sees, and the checks against signature wrapping) is the library's own and is the same for both providers. `test/algorithm-table.test.ts` lists every `iya` row with the library release expected to take it; moving one is a one-word change in the table once that release passes the row's interop vectors.
- **Runtime.** Both providers run on `node:crypto` and the OpenSSL 3.5 bundled with Node.js (jose through Node.js's Web Cryptography). `@xmldom/xmldom` (MIT) parses the XML and xml-crypto canonicalizes it. **Node.js 24.22.1 or later** (`engines` `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497). Every signature algorithm works from Node.js 24.8.0 (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite on 24.22.1 as well as in the Node 26.13.1 image.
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

The library decrypts; it never encrypts. `decryptElement` in `src/encryption.ts` decides what is accepted, with the relying party's `privateKey`, whose type picks the key management. The decryption itself is [`xml-encryption`](https://github.com/auth0/node-xml-encryption) (MIT, 6.0.2 or later) when both the key transport and the content cipher are its rows: RSA-OAEP (`rsa-oaep-mgf1p` or `xmlenc11#rsa-oaep`) with a SHA-1, SHA-256 or SHA-512 `DigestMethod` and any MGF1 hash, and AES-128-GCM or AES-256-GCM. Everything else is `iya`, this library's own `node:crypto` code (`src/crypto/iya/xmlenc.ts`), for both the key and the content: ECDH-ES with ConcatKDF, ML-KEM with HKDF, an OAEP SHA-384 digest, AES-192, and AES-CBC (xml-encryption 6.0.2 decrypts CBC only with its insecure-algorithm check turned off, which this library never does). xml-encryption decrypts key and content in one call and is not pluggable, so the library dispatches on the `EncryptedKey`'s and the `EncryptedData`'s method URIs, and gives xml-encryption an `EncryptedData` and `EncryptedKey` rebuilt from the validated elements. A child with the local name of an XML Encryption element (`EncryptionMethod`, `DigestMethod`, `MGF`, `OAEPparams`, `CipherData`, `CipherValue`, …) in another namespace is refused. The one table that chooses is `src/crypto/algorithms.ts`.

| `privateKey` | Key management accepted | Refused when the configuration is read |
|---|---|---|
| RSA, 2048 bits or more | RSA-OAEP key transport: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (SHA-1, MGF1-SHA-1), `http://www.w3.org/2009/xmlenc11#rsa-oaep` with `DigestMethod` `http://www.w3.org/2000/09/xmldsig#sha1` (the default), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`, and `xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default), `#mgf1sha256`, `#mgf1sha384` or `#mgf1sha512`, the two chosen independently; `OAEPparams` is the label; an `xenc11:MGF` under `rsa-oaep-mgf1p`, which fixes MGF1 to SHA-1, is refused | RSA under 2048 bits |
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
