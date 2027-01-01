# Changelog

## [Unreleased]

- **HeroCrypt 1.5.0 Upgrade & Lock-Free Handle Disposal Hardening**:
  - Upgraded `HeroCrypt` `1.4.0` → `1.5.0` across all 6 core target frameworks (`netstandard2.0`, `netstandard2.1`, `net8.0`–`net11.0`) and refreshed all `packages.lock.json` lockfiles.
  - Replaced simple `_disposed` flags in `SdJwtSigningKey` and `SdJwtVerificationKey` with a lock-free, zero-allocation reference-counted disposal gate (`EnterUse`/`ExitUse`/`ReleaseResources`), preventing concurrent `Dispose()` vs `TrySign`/`Verify` teardown races (eliminating the `EcdsaKeyHandle` `NullReferenceException` caught by `SdJwtChaosSecurityTests` on Linux).

- **TypeScript-Only CI Scripts & Cross-Platform CI Green Fixes**:
  - Standardized all repository automation scripts and tests under `.github/scripts/` on zero-dependency Node.js `24.22.1` native TypeScript (`.ts`, `node --test`), pinned via `.github/actions/setup-node/action.yml` (`actions/setup-node` `v7.2.0` SHA), enforced by `ci_pinning.test.ts`, and documented in `CLAUDE.md` and `.github/workflows/README.md`.
  - Migrated all 7 scripts (`verify_release_asset_hashes`, `smoke_nuget_package`, `smoke_native_aot`, `validate_benchmark_baseline`, `prepare_benchmark_comparison`, `collect_benchmark_reports`, `validate_benchmark_publication`) and all 9 test suites from `.sh`/`.py` to `.ts`, removing all legacy shell and Python scripts.
  - Fixed missing `using Microsoft.AspNetCore.Authentication;` in both `smoke_nuget_package.ts` and `smoke_native_aot.ts` ASP.NET Core consumer smoke tests, added `/*lang=json,strict*/` annotations in `SdJwtChaosSecurityTests.cs` (`JSON002` / `dotnet format`), and scoped OS/runtime-specific handle allocation budgets in `V3KeyHandlesAndZeroAllocTests.cs` and `V3RedTeamSecurityHardeningTests.cs` (retaining strict `0 B/call` for HMAC/Ed25519 everywhere and `0 B` RSA / `<= 256 B` ECDSA on Windows `.NET 9+`).

- **CI, Runner Image, SDK, Tool & Dependency Pinning**:
  - Replaced all floating `*-latest` GitHub-hosted runner labels across all 6 workflows with pinned `ubuntu-26.04`, `windows-2025`, and `macos-26` (including the Codecov upload condition in `ci.yml`).
  - Aligned `.github/actions/setup-dotnet-sdks/action.yml` to `actions/setup-dotnet` `v6.1.0` SHA (`0f4a354dd5547a28c70b7853dbd95d5b67886e73`), pinned `.NET 6.0` MSDO SDK in `scan-security.yml` to `6.0.428`, and pinned `Microsoft.Sbom.DotNetTool` in `create-release.yml` to `4.1.13`.
  - Pinned container images, runner labels, SDK versions, and GitHub Actions examples in `docs/operations/deployment.md`, and documented the policy in `.github/workflows/README.md`.
  - Added automated pinning regression guard `.github/scripts/tests/test_ci_pinning.py` executed in `ci.yml` (`code-quality`).

- **v3.0.0 Chaos Security Simulation Suite & Discovered Hardening**:
  - Added deterministic CsCheck and HTTP chaos security suites (`SdJwtChaosSecurityTests` and `AspNetCoreChaosSecurityTests`) covering malformed/truncated/mutated key-handle imports (HMAC, RSA, ECDSA P-256/P-384/P-521, Ed25519, ML-DSA), adversarial JWK/SPKI conversion, wire-format/separator-flood/cross-algorithm inputs across all verifier/signature/KB/path-mapper entrypoints, hostile resolver/cache/revocation fault injection with secret-redaction checks, concurrent handle use-vs-disposal races, 16-way `InMemoryJtiCache` replay storms, monotonic `InMemoryRevocationStore` revoke/cleanup/dispose races, and hostile ASP.NET Core `Authorization`/`Host` headers.
  - Fixed a real chaos-discovered exception leak in `EcPublicKeyConverter.FromJwk` (`EnsureCoordinateWithinLimit`) where an unpaired UTF-16 surrogate in `x`/`y` leaked `InvalidOperationException` instead of `ArgumentException`, with a dedicated regression test.
  - Hardened `SdJwtAuthenticationHandler.HandleChallengeAsync` to enforce strict RFC 9110 printable ASCII (`0x20..0x7E`) for emitted `WWW-Authenticate` `realm` values, omitting `realm` when `Host` contains control chars, DEL (`0x7F`), or non-ASCII characters.

- **v3.0.0 Red-Team Security Hardening**:
  - Replaced `KeyBindingValidator` `sd_hash` and `nonce` string equality with zero-allocation `CryptographicOperations.FixedTimeEquals` over UTF-8 bytes (including escaped JSON strings and zeroed overflow pooled buffers), and zeroized pooled `signingInput` / `signature` buffers across `KeyBindingValidator` and `SignatureValidator`.
  - Eliminated the 10 MB allocation DoS path in `EcPublicKeyConverter.FromJwk` when `x`/`y` coordinates exceed 32 bytes (zero-alloc canonical validation + `GetMaxDecodedLength`).
  - Expanded RFC 7800/8705/9449 `cnf` exclusivity checks in `SdJwtVerifier` to reject conflicting `kid`, `jkt`, and `x5t#S256` alongside `jwk`.
  - Upgraded `DistributedRevocationStore` keys to collision-proof, culture-independent length-prefixed `v2` keys matching `DistributedJtiCache`, with `Constants.MAX_JWT_SIZE_BYTES` identifier length bounds.
  - Added bounded capacity (`DEFAULT_MAX_ENTRIES = 100_000` and `InMemoryRevocationStore(int maxEntries)`), inline expired-JTI eviction before rejecting new entries at capacity, identifier length bounds, and dictionary clearing on `Dispose()`.
  - Hardened `ExpectedHashAlgorithm` validation to fail closed on undefined enum values in `SdJwtVerificationOptions.Validate()` and `SdJwtVerifier`.
  - Added recursive `JsonObjectMemberGuard` defense-in-depth validation in `SdJwtAuthenticationHandler.MapAllClaimsToPrincipal`, and zeroed stack-allocated salt buffers in `DisclosureGenerator`.

- **v3.0.0 Consolidation Steps 3 & 4 (Dual-Package AOT Smoke, Release/Security Workflows & Docs Alignment)**:
  - Extended `smoke_native_aot.sh` with `TreatWarningsAsErrors=true`, `WithClaim<T>(..., JsonTypeInfo<T>)`, reusable `SdJwtSigningKey`/`SdJwtVerificationKey` handles, Span `kid` resolver, zeroization APIs, and a full `HeroSD-JWT.AspNetCore` `PublishAot=true` consumer (`WebApplication.CreateSlimBuilder`, DI, auth scheme options, atomic replay & revocation).
  - Updated `smoke_nuget_package.sh` (kept transitively pinned `System.Formats.Asn1` on `netstandard2.0`/`2.1`; added 4-TFM `HeroSD-JWT.AspNetCore` nuspec & install verification), `verify_release_asset_hashes.sh`, and `test_release_asset_integrity.sh` for 4-asset integrity checks.
  - Updated `ci.yml` (`3.0.0-ci` dual-package smoke + AOT), `create-release.yml` (dual-package pack, Native AOT release gate, 4 SHA-256 digests, 20 SBOMs, v3.0 migration notes), `publish-nuget.yml` (dual-package provenance & publish), and `scan-security.yml` (`netstandard2.0`/`2.1` + `.NET 8.0–11.0` audit and dual-package BinSkim/CredScan).
  - Fixed `ExpectedKeyType = VerificationKeyType.Symmetric` in `AspNetCoreIntegrationExample` and `MultiTenantAuthExample`; added `docs/users/upgrading-to-3.0.md`; aligned `README.md`, `SECURITY.md`, `CLAUDE.md`, `publishing-guide.md`, `versioning-policy.md`, `.github/workflows/README.md`, and `docs/README.md`; marked `production-readiness.md` and `roadmap.md` as historical archives.

- **v3.0.0 Consolidation Step 2 (Security Boundary Hardening, Zeroization & Deepened Fuzzing)**:
  - Hardened `JoseHeaderReader` with zero-allocation recursive validation for nested duplicate member names and escaped unpaired UTF-16 surrogates, plus UTF-8 char-count `kid` checks so multi-byte non-ASCII `kid` values (`<= 256` chars) report `KeyIdInvalidCharacters` instead of `KeyIdTooLong`.
  - Tightened `KeyBindingValidator` direct-caller validation (`string.IsNullOrWhiteSpace(expectedAudience)`) and fail-fast `ThrowIfDisposed()` checks across `SdJwtVerifier`, `SignatureValidator`, `KeyBindingValidator`, `JwtSigner`, `KeyBindingGenerator`, and `SdJwtIssuerBuilder`.
  - Made `SdJwtSigningKey`/`SdJwtVerificationKey` disposal thread-safe (`Interlocked`/`Volatile`), enforced `KeyType == ExpectedKeyType` (`AlgorithmConfusion`) on handle-based verification, propagated `ObjectDisposedException` cleanly instead of misclassifying as `InvalidSignature`, and reordered zero-alloc base64url checks before length checks on resolver paths.
  - Fixed `SdJwtIssuerBuilder` handle-override bug when switching from `SignWith(SdJwtSigningKey)` to raw `byte[]` `SignWith*`, added `SdJwtIssuerBuilder.ClearSigningKey()` and `KeyPair.ZeroPrivateKey()`, and zeroized sensitive written slices before returning `ArrayPool<byte>.Shared` buffers in `PooledByteBufferWriter`, `Base64UrlEncoder`, `JwtSigner`, `KeyBindingGenerator`, `DigestCalculator`, and `SdJwtVerifier`.
  - Updated `DisclosureClaimPathMapper.BuildClaimPathMapping` to reject duplicate disclosures with `MalformedDisclosureException` for direct callers.
  - Added `V3SecurityHardeningAndZeroizationTests` and deepened CsCheck fuzzing in `SdJwtPropertyFuzzTests` (escaped/nested JOSE headers, malicious KB-JWT payloads, and chained `_sd` disclosures up to excessive depth `65–75`).

- **v3.0.0 Wave B (Reusable Zero-Alloc Key Handles, `Utf8JsonReader` KB-JWT, Span `kid` Resolver & `ValueTask`)**:
  - Added reusable `SdJwtSigningKey` / `SdJwtVerificationKey` handles wrapping `HeroCrypt 1.4.0` `RsaKeyHandle`, `EcdsaKeyHandle`, `MLDsaKeyHandle` (and zeroized symmetric/seed bytes), wired into `JwtSigner`, `KeyBindingGenerator`, `SdJwtIssuerBuilder.SignWith(...)`, `SignatureValidator`, `KeyBindingValidator`, and `SdJwtVerifier`.
  - Added zero-allocation `VerificationKeyResolver(ReadOnlySpan<char>)` with span-based `kid` extraction in `JoseHeaderReader` and span-based `KeyIdValidator` / `KeyIdGuard` (0 B/call for HS256/RS256/EdDSA handle & `kid`-resolved verification).
  - Replaced `JsonDocument.Parse` inside `KeyBindingValidator` with a single-pass `Utf8JsonReader` payload validator (with `NumericDateParser.TryParseUnixTicks(ref Utf8JsonReader, ...)`, recursive duplicate-key and lone-surrogate checks).
  - Promoted `Base64UrlEncoder.TryDecodeBytes` to `public static` and added `TryEncode`, `GetEncodedLength`, and `GetMaxDecodedLength`.
  - **Breaking:** Changed `ISdJwtVerifierAsync` and `SdJwtVerificationExtensions` async methods to return `ValueTask<VerificationResult>`.
  - Sealed hot-path concrete classes (`JwtSigner`, `KeyGenerator`, `EcPublicKeyConverter`, `SignatureValidator`, `DigestValidator`, `KeyBindingGenerator`, `KeyBindingValidator`, `ClaimValidator`, `DisclosureGenerator`, `DigestCalculator`, `DecoyDigestGenerator`, `DisclosureParser`, `DisclosureClaimPathMapper`, `SdJwtPresenter`, `SdJwtIssuer`, `SdJwtIssuerBuilder`, `SdJwtVerifierBuilder`).
- **v3.0.0 Wave C (`HeroCrypt 1.4.0` deep integration & CI lockfile/benchmark fix)**:
  - Upgraded `HeroCrypt` `1.3.0` → `1.4.0` across all 6 core TFMs and refreshed all `packages.lock.json` files (including missing `Microsoft.NET.ILLink.Tasks` entries in `HeroSdJwt.AspNetCore/packages.lock.json` introduced by `<IsAotCompatible>true</IsAotCompatible>`).
  - Replaced temporary `ECDsa.ImportParameters` on-curve checks in `CryptoBackend` / `EcPublicKeyConverter` and `#if NETSTANDARD` split in `SdJwtVerifier` with unified zero-allocation `CryptoKeyConverter.TryExtractEcdsaPublicKeyCoordinates` / `EncodeEcdsaSubjectPublicKeyInfo` (**0 B/op** coordinate extraction/encoding with native affine NIST P-256 curve validation).
  - Replaced curve re-probing (`TryDetectEcKeySizeBits`) with `KeyFormatException.ActualKeySizeBits`.
  - Added `ExpectedKeyBindingAudience` in `VerificationBenchmarks.cs` for `v3.0.0` KB-JWT decoupling.
- **v3.0.0 Wave A (Security-First & 100% Native AOT)**:
  - **Breaking:** Removed `VerificationKeyType.Either` (only `Symmetric` and `Asymmetric` are valid; `default(0)` fails closed).
  - **Breaking:** Enforced strict RFC 7800 `cnf.jwk` JSON objects (removed legacy Base64 string key format).
  - **Breaking:** Decoupled `ExpectedKeyBindingAudience` — required whenever key binding is enabled or validated, with no fallback to issuer `ExpectedAudience`/`ExpectedAudiences`.
  - **Breaking:** Removed permissive padded/non-canonical Base64Url aliases from `Base64UrlEncoder`, `Digest`, and `DigestValidator` (strict canonical RFC 4648 everywhere, 0 B failure path).
  - **Breaking:** Standardized `GenerateEd25519KeyPair()` to return RFC 8032 32-byte seed + 32-byte raw public key.
  - **Breaking:** Removed the last reflection serialization fallback (`IL2026`/`IL3050` `JsonSerializer.SerializeToElement`) in `JwtSigner.WriteValue`; added AOT-safe `SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>)`.
  - **Breaking:** Unified `Constants.ReservedClaims` as `IReadOnlyCollection<string>` across all 6 TFMs (exposed `Constants.IsReservedClaim`) and deleted `CompatibilitySuppressions.xml`.
  - Enabled `<IsAotCompatible>true</IsAotCompatible>` on `HeroSdJwt.AspNetCore` (0 trim/AOT warnings).
- RSI Cycle 10 (typed `HeroCrypt` error discrimination & dead JOSE cleanup): replaced English substring matching in `CryptoBackend` (`IsRsaKeyTooSmall`, `IsCurveMismatch`, `IsEcCurveMismatch`, and `VerifyEd25519` non-canonical point handling) with `HeroCrypt.Operations.KeyFormatException` and `KeyValidationFailureReason` (`WeakKeySize`, `CurveMismatch`, `NonCanonicalPoint`); removed dead `JoseHeaderGuard.cs` and unused `SdJwtVerifier.IsKeyBindingJwtType(JsonElement)`; expanded `CryptoBackendContractTests` with `TrySign*` parity, non-canonical Ed25519 point handling, and off-curve P-256 `(0, 0)` SPKI rejection tests.
- RSI Cycle 9 (`HeroCrypt 1.3.0` `TrySign*`, zero-allocation `Utf8JsonReader` JOSE header, and single-pass verification): upgraded `HeroCrypt` `1.2.0` → `1.3.0` across all 6 core TFMs (`netstandard2.0`–`net11.0`), retired `Asn1KeyExtensions.cs` (and direct `System.Formats.Asn1` reference) in favor of `HeroCrypt.Crypto.ExtractEcdsaPublicKeyCoordinates` / `EncodeEcdsaSubjectPublicKeyInfo`, and wired `JwtSigner` / `KeyBindingGenerator` to zero-allocation `TrySign*` stack/pooled buffers; added `Base64UrlEncoder.TryDecodeUtf8Bytes` and `JoseHeaderReader` (`Utf8JsonReader` with stack-tracked duplicate-key detection and full `JoseHeaderGuard` parity), making direct `HS256`/`HS384`/`HS512` verification allocate **0 bytes** and eliminating the duplicate JOSE header decode/parse inside `SdJwtVerifier` (`VerifyPreValidatedJwtSignature`); removed LINQ allocations in `ClaimPath` and `NestedClaimProcessor`.
- RSI Cycle 8 (AOT + zero-allocation hot paths): added `PooledByteBufferWriter` (single-slot `[ThreadStatic]` shell over `ArrayPool<byte>.Shared`) and value-type `Base64UrlEncoder.PooledUtf8Lease` / `DecodeUtf8Pooled`; pooled `Base64UrlEncoder.Encode(string)` and `DigestCalculator.ComputeHashBytes` overflow buffers; made `DigestValidator.ValidateDigest`, small-batch `ValidateAllDigests` (`< 8`), and `ContainsAnyMatchingDigest` (`< 8`) allocate **0 bytes** on the managed heap; switched all `CryptoBackend` `Sign*`/`Verify*` internal APIs to `ReadOnlySpan<byte>` across `netstandard2.0`–`net11.0`; cached standard kid-less JWT headers in `JwtSigner` and unified stack/pooled signing-input & signature verification in `SignatureValidator` (with UTF-8 `ValueEquals` interned algorithm matching) and `KeyBindingGenerator`/`KeyBindingValidator` (eliminating single-audience array allocation); pooled UTF-8/JSON buffers across `Disclosure`, `DisclosureParser`, `ExtensionsToVerificationResult`, `DisclosureClaimPathMapper`, `SdJwtPresenter`, `SdJwtVerifier`, and `SdJwtAuthenticationHandler` (also eliminating `TokenScheme + " "` and `host.Any(...)` allocations).
- RSI Cycle 7 (CI cross-platform green & `.NET 8` zero-allocation Base64Url): replaced `Microsoft.Bcl.Memory`'s allocating `Base64Url.DecodeFromChars` calls inside `Base64UrlEncoder.TryDecodeBytes` / `TryDecodeBytesForDigestComparison` with a pure-span 128-entry RFC 4648 lookup decoder with strict canonical unused-bit checks (fixing 24 KiB allocations in `Digest.Equals`/`GetHashCode` on `net8.0` and `netstandard2.x`); added a pre-encoded explicit-parameter P-256 SPKI DER fixture for macOS in `RsiCycle1SecurityHardeningTests`; updated `NetStandardInteropTests`'s collectible `AssemblyLoadContext` to resolve in-box BCL assemblies from the host runtime (preventing a duplicate `System.Buffers.ArrayPoolEventSource` with the same GUID from disabling `EventListener` tracking) and restricted lifetime test listeners to the host `ArrayPoolEventSource`.
- RSI Cycle 6 (span hot paths & fluent signing API): added `CompactJwtSplitter.TryFindSeparators`, `Base64UrlEncoder.DecodeBytes/DecodeUtf8Bytes(ReadOnlySpan<char>)`, and stack-friendly `Base64UrlEncoder.TryDecodeBytes`; eliminated JWT split/substring and duplicate header-parse overhead across `SignatureValidator` (including `KeyResolver` path), `KeyBindingValidator`, `SdJwtVerifier`, `SdJwtPresenter`, `DisclosureClaimPathMapper`, and `SdJwtAuthenticationHandler`; reused static marker byte arrays in `DistributedJtiCache` / `DistributedRevocationStore`; removed unused `.NET Standard` HMAC polyfills; completed `SdJwtIssuerBuilder` fluent signing helpers (`SignWith`, `SignWithHmacSha384/512`, `SignWithRsaPss`, `SignWithEcdsaP384/P521`, `SignWithMlDsa65/87`).
- HeroCrypt 1.2.0 integration: `CryptoBackend` now delegates key generation, HMAC, RSA, ECDSA, Ed25519, and `.NET 10+` NIST FIPS 204 ML-DSA-65/87 operations to the `HeroCrypt` (`1.2.0`, Apache-2.0) NuGet package across all 6 core target frameworks (`netstandard2.0`–`net11.0`). Retired the vendored Chaos.NaCl Ed25519 copy (`src/HeroSdJwt/Internal/Ed25519/`) and trimmed `.NET Standard` `Asn1KeyExtensions` to the minimal `ECDsa` SPKI codec needed by `EcPublicKeyConverter`/`SdJwtVerifier`.
- Performance & fuzz testing: stack-allocated SHA-256/384/512 decoding in `Digest.Equals`/`GetHashCode` (zero heap allocation), switched JSON parsing paths from `DecodeString` to validated `DecodeUtf8Bytes` (`ReadOnlyMemory<byte>`), pooled `sd_hash` UTF-8 encoding with `ArrayPool<byte>.Shared` + stackalloc hashing, and added `HotPathAllocationTests` and CsCheck `SdJwtPropertyFuzzTests`.
- Native AOT & RFC 9901: eliminated internal `JsonSerializer.SerializeToElement` calls from `SdJwtIssuer` and `NestedClaimProcessor` (routing built-in claim types, `JsonNode`, `IReadOnlyDictionary`, `Guid`, `DateTime`, `DateTimeOffset`, `Uri`, and nested objects through `JwtSigner`'s `Utf8JsonWriter` path), added Native AOT consumer smoke CI (`native-aot-smoke`), and updated specification references from the draft to RFC 9901.
- .NET Standard 2.0/2.1: `HeroSD-JWT` adds `netstandard2.0` and `netstandard2.1` targets (spanning `.NET Standard 2.0/2.1` through `.NET 8–11`), backed by official Microsoft BCL polyfills (`Microsoft.Bcl.Memory`, `Microsoft.Bcl.TimeProvider`, `System.Formats.Asn1`, `System.Text.Json` 10.0.16) and managed DER ASN.1 SPKI/PKCS#8 RSA & ECDSA codecs. `net9.0`–`net11.0` remain dependency-free.
- .NET 11: both packages add the `net11.0` target (.NET 11 GA, 2026-11-10); CI and integration matrices run net11.0. Source builds pin the GA SDK 11.0.100. Benchmarks stay on net8.0–net10.0: the benchmark evidence pipeline pins BenchmarkDotNet 0.15.8, which does not run on .NET 11.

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

