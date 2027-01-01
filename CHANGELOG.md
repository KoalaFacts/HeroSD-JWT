# Changelog

## [Unreleased]

## [3.0.0] - 2027-01-01

- [Upgrade guidance for the 3.0.0 release](docs/users/upgrading-to-3.0.md).

### Breaking Changes

- **Removed `VerificationKeyType.Either`**: only `VerificationKeyType.Symmetric` and `VerificationKeyType.Asymmetric` are valid; `default(0)` fails closed.
- **Strict RFC 7800 `cnf.jwk` JSON objects**: removed the legacy Base64-encoded JWK string format.
- **Decoupled `ExpectedKeyBindingAudience`**: required whenever key binding is enabled or validated, with no fallback to issuer `ExpectedAudience` / `ExpectedAudiences`.
- **Canonical unpadded Base64Url only**: removed permissive padded/non-canonical Base64Url aliases from `Base64UrlEncoder`, `Digest`, and `DigestValidator`.
- **RFC 8032 Ed25519 key generation**: `GenerateEd25519KeyPair()` now returns a 32-byte seed and 32-byte raw public key.
- **100% Native AOT (reflection fallback removed)**: removed `JsonSerializer.SerializeToElement` fallback from `JwtSigner.WriteValue`; use `SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>)`, primitives, `Dictionary<string, object>`, `IEnumerable`, `JsonElement`, or `JsonNode`.
- **Unified `Constants.ReservedClaims` & sealed concrete types**: `Constants.ReservedClaims` is now `IReadOnlyCollection<string>` across all 6 core TFMs (with `Constants.IsReservedClaim`), `CompatibilitySuppressions.xml` has been removed, and hot-path concrete classes are `sealed` (`SdJwtVerifier` remains unsealed for custom subclasses).
- **`ValueTask<VerificationResult>` on async verification**: `ISdJwtVerifierAsync` and `SdJwtVerificationExtensions` async methods return `ValueTask<VerificationResult>` instead of `Task<VerificationResult>`.
- **Duplicate disclosures rejected for direct callers**: `DisclosureClaimPathMapper.BuildClaimPathMapping` throws `MalformedDisclosureException` when encountering duplicate disclosures.

### Added

- **Target frameworks (`.NET Standard 2.0/2.1` through `.NET 11`)**: `HeroSD-JWT` targets `netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0`; `HeroSD-JWT.AspNetCore` targets `net8.0;net9.0;net10.0;net11.0` (with `<IsAotCompatible>true</IsAotCompatible>` on both packages for `.NET 8–11`).
- **Reusable zero-allocation key handles**: added `SdJwtSigningKey` and `SdJwtVerificationKey` (`FromHmac`, `FromRsa`, `FromEcdsa`, `FromEd25519`, and `FromMlDsa` on `.NET 10+`), integrated across `JwtSigner`, `KeyBindingGenerator`, `SdJwtIssuerBuilder.SignWith(...)`, `SignatureValidator`, `KeyBindingValidator`, and `SdJwtVerifier`.
- **Zero-allocation Span `kid` resolver & Base64Url helpers**: added `VerificationKeyResolver(ReadOnlySpan<char>)`, promoted `Base64UrlEncoder.TryDecodeBytes` to `public static`, and added `TryEncode`, `GetEncodedLength`, and `GetMaxDecodedLength`.
- **AOT-safe typed claim builder & fluent signing helpers**: added `SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>)`, `SignWith`, `SignWithHmacSha384/512`, `SignWithRsaPss`, `SignWithEcdsaP384/P521`, `SignWithMlDsa65/87`, and `ClearSigningKey()`.
- **Explicit key zeroization**: added `KeyPair.ZeroPrivateKey()` and `SdJwtIssuerBuilder.ClearSigningKey()`.
- **RFC 9901 alignment**: updated specification references and docs to finalized IETF RFC 9901 and added dual-package lockstep release support (`HeroSD-JWT` + `HeroSD-JWT.AspNetCore`).

### Security

- **Lock-free ref-counted key-handle disposal**: replaced simple `_disposed` flags in `SdJwtSigningKey` and `SdJwtVerificationKey` with a lock-free, zero-allocation reference-counted disposal gate (`EnterUse`/`ExitUse`/`ReleaseResources`), preventing concurrent `Dispose()` vs `TrySign`/`Verify` teardown races.
- **Constant-time KB-JWT validation & buffer zeroization**: replaced `sd_hash` and `nonce` string equality in `KeyBindingValidator` with zero-allocation `CryptographicOperations.FixedTimeEquals` over UTF-8 bytes, zeroized stack-allocated salt buffers in `DisclosureGenerator`, and zeroized pooled `ArrayPool<byte>.Shared` buffers across `PooledByteBufferWriter`, `Base64UrlEncoder`, `JwtSigner`, `KeyBindingGenerator`, `KeyBindingValidator`, `SignatureValidator`, `DigestCalculator`, and `SdJwtVerifier`.
- **Strict JSON/JOSE & RFC 7800/8705/9449 guardrails**: hardened `JoseHeaderReader` with recursive nested duplicate-key and unpaired UTF-16 surrogate validation; added recursive `JsonObjectMemberGuard` validation in `SdJwtAuthenticationHandler.MapAllClaimsToPrincipal`; rejected conflicting `cnf` `kid`, `jkt`, and `x5t#S256` alongside `jwk`; enforced strict `ExpectedHashAlgorithm` enum validation and `key.KeyType == ExpectedKeyType` on handle verification.
- **Hardened DoS, replay, revocation & HTTP challenge boundaries**: eliminated the 10 MB allocation DoS path in `EcPublicKeyConverter.FromJwk` (and fixed unpaired UTF-16 surrogates leaking `InvalidOperationException` instead of `ArgumentException`); upgraded `DistributedRevocationStore` to collision-proof length-prefixed `v2` keys; added bounded capacity (`DEFAULT_MAX_ENTRIES = 100_000`), expired-entry eviction, length limits, and `Dispose()` clearing to `InMemoryJtiCache` / `InMemoryRevocationStore`; enforced strict RFC 9110 printable ASCII (`0x20..0x7E`) for `WWW-Authenticate` `realm` values in `SdJwtAuthenticationHandler.HandleChallengeAsync`.
- **Fail-fast disposal & direct-caller checks**: added `ThrowIfDisposed()` checks across verifiers/validators/signers/builders (propagating `ObjectDisposedException` cleanly), fixed `SdJwtIssuerBuilder` handle-override behavior, and tightened `KeyBindingValidator` validation for blank `expectedAudience`.
- **Chaos & property-based security suites**: added `SdJwtChaosSecurityTests`, `AspNetCoreChaosSecurityTests`, `V3SecurityHardeningAndZeroizationTests`, and deepened CsCheck `SdJwtPropertyFuzzTests` covering malformed key imports, JWK/SPKI chaos, wire-format/separator floods, fault injection, concurrent disposal races, replay storms, and hostile HTTP headers.

### Performance & Native AOT

- **Single-pass zero-allocation parsing & verification**: added `CompactJwtSplitter.TryFindSeparators`, pure-span RFC 4648 lookup decoding in `Base64UrlEncoder`, `JoseHeaderReader` (`Utf8JsonReader` with stack-tracked duplicate detection), and single-pass `Utf8JsonReader` payload validation in `KeyBindingValidator`, eliminating duplicate parses and LINQ allocations across hot paths.
- **Zero-allocation digest, pooling & signing paths**: added `PooledByteBufferWriter`, value-type `Base64UrlEncoder.PooledUtf8Lease`, stack-allocated SHA-256/384/512 digest comparison and small-batch digest validation, cached kid-less JWT headers, `ReadOnlySpan<byte>` internal crypto APIs, and unified zero-allocation `CryptoKeyConverter` P-256 coordinate/SPKI validation via `HeroCrypt`.
- **Typed crypto error discrimination**: replaced English exception-message matching in `CryptoBackend` with `HeroCrypt.Operations.KeyFormatException` and `KeyValidationFailureReason`.
- **Dual-package Native AOT smoke gate**: verified both `HeroSD-JWT` and `HeroSD-JWT.AspNetCore` with `PublishAot=true` and `TreatWarningsAsErrors=true` in CI and release workflows.

### Dependencies & CI

- **Upgraded `HeroCrypt` to `1.5.0`**: delegates HMAC, RSA, ECDSA, Ed25519, key generation, and `.NET 10+` ML-DSA-65/87 operations to `HeroCrypt 1.5.0` (Apache-2.0), retiring vendored Chaos.NaCl Ed25519 and `Asn1KeyExtensions.cs`; uses official Microsoft BCL polyfills on `.NET 8.0` and `.NET Standard 2.0/2.1` (`net9.0`–`net11.0` add no extra dependencies beyond `HeroCrypt`).
- **Strict pinning across workflows, runners, SDKs & tools**: replaced all floating `*-latest` runner labels with `ubuntu-26.04`, `windows-2025`, and `macos-26`; pinned action commit SHAs, GA .NET SDKs (`11.0.100`), MSDO `.NET 6.0.428`, `Microsoft.Sbom.DotNetTool` `4.1.13`, and Node.js `24.22.1`, enforced by `.github/scripts/tests/ci_pinning.test.ts`.
- **TypeScript-only CI automation**: migrated all 7 automation scripts and 9 test suites under `.github/scripts/` from shell/Python to zero-dependency native TypeScript (`.ts`, `node --test`) and enforced the no-`.py`/`.sh` policy via `ci_pinning.test.ts`.
- **Dual-package release, security & SBOM pipelines**: updated `ci.yml`, `create-release.yml`, `publish-nuget.yml`, and `scan-security.yml` for lockstep dual-package pack/publish, 4-asset SHA-256 verification, 20 SBOMs, and cross-TFM security scanning.

## [2.0.0] - 2026-10-29

- [Upgrade guidance for the 2.0.0 release](docs/users/upgrading-to-2.0.md).

- Align ECDSA handling with JWS spec: ES256/384/512 signatures are emitted as JOSE raw R||S and verifiers accept JOSE format.
- Signature verification hardening: Algorithm/key-type guardrails with default `ExpectedKeyType` tightened to `Asymmetric` (set to `Symmetric` for HS*).
- Added builder hook `.WithExpectedKeyType(...)` for configuring key-type policy via `SdJwtVerifierBuilder`.
- Added async verification APIs (`ISdJwtVerifierAsync`) so replay protection and revocation checks no longer block when using async caches/stores.
- ASP.NET handler now prefers async verification when available; in-memory revocation cleanup loop moved to non-blocking `PeriodicTimer`.
- Multi-audience verification: configure multiple expected audiences via `ExpectedAudiences`/`WithExpectedAudiences(...)` with matching enforcement for key binding JWTs.
- Key resolver robustness: verifier now rejects empty/too-long/non-printable `kid` values before calling the resolver or revocation checks, surfacing dedicated key ID error codes (also in Try* flows).

## [1.1.7] - 2025-11-20

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.7) for details.


## [1.1.6] - 2025-11-20

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.6) for details.


## [1.1.5] - 2025-11-20

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.5) for details.


## [1.1.4] - 2025-11-20

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.4) for details.


## [1.1.3] - 2025-11-14

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.3) for details.


## [1.1.2] - 2025-11-14

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.2) for details.


All notable changes to this project are documented in the [GitHub Releases](https://github.com/KoalaFacts/HeroSD-JWT/releases) page.

## [1.1.1] - 2025-11-14

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.1) for details.

## [1.1.0] - 2025-11-14

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.1.0) for details.

## [1.0.7] - 2025-11-03

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.0.7) for details.

## [1.0.0] - 2025-01-21

See [GitHub Release](https://github.com/KoalaFacts/HeroSD-JWT/releases/tag/v1.0.0) for details.

