# Changelog

## [Unreleased]

## [3.2.0] - 2027-01-02

Strict SemVer minor release: **zero breaking changes** and **zero new NuGet dependencies** across both `HeroSD-JWT` (`netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0`) and `HeroSD-JWT.AspNetCore` (`net8.0;net9.0;net10.0;net11.0`), remaining 100% Native AOT compatible.

- [JSON Serialization, x5c, ASP.NET Core VC, and Observability guide](docs/users/json-serialization-x5c-observability.md).

### Added

- **RFC 9901 §8 SD-JWT JSON Serialization** (`HeroSdJwt.Serialization`):
  - Added `SdJwtJsonSerializer`, `SdJwtJsonDocument`, `SdJwtJsonSignature`, `SdJwtJsonFormat`, and `SdJwtJsonSerializationOptions` supporting Flattened (§8.2) and General multi-signature (§8.1) serialization, parsing, `CreateGeneral` / `AddSignature` (via internal `JwtSigner.SignExistingPayload`), `ToPresentation` / `ToCompactPresentation`, and single-key, multi-key, and `VerificationKeyResolver` verification.
- **JOSE `x5c` X.509 Certificate Chains** (`HeroSdJwt.VerifiableCredentials`):
  - Added `SdJwtIssuerBuilder.WithX509CertificateChain` overloads (`X509Certificate2` and DER `byte[]`), `JoseHeaderReader` `x5c` extraction, zero-dependency ASN.1 DER SPKI/SAN parser (`X509DerHelper`), `X5cCertificateValidator`, `X5cValidationOptions`, `X5cValidationResult`, and `SdJwtVcVerifier.VerifyWithX5cAsync` / `TryVerifyWithX5cAsync`.
- **ASP.NET Core JWKS, `AsyncKeyResolver` & SD-JWT VC Authentication** (`HeroSdJwt.AspNetCore.Authentication`):
  - Extended `SdJwtAuthenticationOptions` with `UseJwksKeyResolver`, `AsyncKeyResolver`, and `VerifiableCredential`, integrating DI-registered `IJwksKeyResolver`, `IStatusListProvider`, and `x5c` chain validation inside `SdJwtAuthenticationHandler` without changing its constructor signature.
- **Zero-Dependency BCL Observability** (`HeroSdJwt.Diagnostics`):
  - Added `SdJwtTelemetry` exposing `METER_NAME = "HeroSdJwt"`, `ACTIVITY_SOURCE_NAME = "HeroSdJwt"`, inbox `Meter` and `ActivitySource` on `.NET 8+` with 6 instruments (`herosdjwt.verification.total`, `herosdjwt.verification.duration`, `herosdjwt.jwks.cache`, `herosdjwt.statuslist.cache`, `herosdjwt.statuslist.checks`, `herosdjwt.x5c.validations`), and zero-overhead no-op stubs on `.NET Standard 2.0/2.1`.
  - Refreshed `docs/contributors/roadmap.md` to reflect shipped v3.0–v3.2 milestones and future direction.

### Security

- **JSON Serialization fail-closed validation**: rejects mixed Flattened/General structures, misplaced top-level `disclosures` or `kb_jwt`, recursive duplicate/invalid JSON member names, duplicate `header.disclosures` across signature entries, and unverified signatures in multi-signature General documents.
- **`x5c` chain hardening**: defaults to explicit root pinning (`X509ChainTrustMode.CustomRootTrust` on `.NET 8+`, `ExtraStore` + `CryptographicOperations.FixedTimeEquals` terminal root check on `netstandard2.0/2.1`), rejects CA leaf certificates (`BasicConstraints CA=true`), missing `DigitalSignature` KeyUsage, self-signed leaf certificates, wildcard DNS SANs by default, oversized chains/certificates, and enforces issuer URI/DNS SAN binding with RFC 3986 `AbsoluteUri` trailing-slash normalization.
- **ASP.NET Core VC & `kid` hardening**: locks `SdJwtVcVerificationOptions.CoreOptions` to scheme `VerificationOptions` in VC mode and pre-validates `kid` via `JoseHeaderReader` + `KeyIdGuard.EnsureValid` before invoking resolvers.

### Performance

- Added zero-allocation `TryPreflightPresentationSpan` across all 4 `ReadOnlySpan<char>` verification overloads on `SdJwtVerifier` (rejecting oversized payloads, invalid `~` framing, malformed compact JWTs, non-canonical Base64Url payloads, and excessive disclosure slots before allocating a `string`) and pre-sized the parsed disclosures list.

## [3.1.0] - 2027-01-02

Strict SemVer minor release: **zero breaking changes** and **zero new NuGet dependencies** across both `HeroSD-JWT` (`netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0`) and `HeroSD-JWT.AspNetCore` (`net8.0;net9.0;net10.0;net11.0`), remaining 100% Native AOT compatible.

- [SD-JWT VC, Token Status List, and JWKS guide](docs/users/sd-jwt-vc-and-jwks.md).

### Added

- **SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc`) & Token Status List (`draft-ietf-oauth-status-list`)** (`HeroSdJwt.VerifiableCredentials`):
  - Added `SdJwtVcConstants`, `TokenStatus` / `TokenStatusKind` (`Valid`, `Invalid`, `Suspended`, `ApplicationSpecific`), `StatusListReference`, `IStatusListProvider`, `StatusListToken`, `StatusListTokenParser`, `StatusListValidationOptions`, `SdJwtVcVerificationOptions`, `SdJwtVcVerificationResult`, and `SdJwtVcVerifier`.
  - Added `StatusListBitstring` supporting 1, 2, 4, and 8-bit LSB-first bitstrings with zero-allocation lookup, zip-bomb decompression limits (default 64 KiB compressed / 1 MiB decompressed), and RFC 1950 ZLib decompression across all 6 core TFMs (explicitly verifying the 4-byte big-endian Adler-32 trailer on both `netstandard2.0/2.1` `DeflateStream` and `net8+` `ZLibStream` paths).
  - Added additive JOSE `typ` header support on `JoseHeaderReader`, `JwtSigner.CreateJwt(..., mediaType)` (preserving the cached `"JWT"` fast path), `SdJwtIssuer`, and fluent `SdJwtIssuerBuilder` helpers (`WithMediaType`, `WithVerifiableCredentialType`, `WithStatusListReference`).
  - Added `HttpStatusListProvider`, `HttpStatusListProviderOptions`, and `AddSdJwtHttpStatusListProvider(...)` in `HeroSD-JWT.AspNetCore` reusing `JwksUriGuard` (SSRF/private-IP/DNS-rebinding protection, redirects disabled, bounded streaming reads, single-flight coalescing per URI, and `TimeProvider`-driven `Cache-Control` caching).
- **RFC 7517 JWKS parser & ASP.NET Core auto-rotating resolver**:
  - Added `JwksParser`, `JwksParserOptions`, `JwksDocument` (using `AlternateLookup<ReadOnlySpan<char>>` on `.NET 9+`), `JwkKeyEntry`, and zero-dependency `DerSpkiEncoder` (`HeroSdJwt.Cryptography.Jwks`) supporting EC P-256/P-384/P-521, RSA, and Ed25519 keys across all 6 core TFMs.
  - Added `IJwksKeyResolver`, `JwksKeyResolver`, `JwksKeyResolverOptions`, `JwksUriGuard`, and `AddSdJwtJwksKeyResolver(...)` in `HeroSD-JWT.AspNetCore` with single-flight refresh, `Cache-Control: max-age` clamping, unknown-`kid` refresh rate limiting, bounded streaming reads, redirects disabled, and deferred snapshot disposal.
- **Hot-path Span & formatting APIs**:
  - Added 4 `ReadOnlySpan<char>` verification overloads on `SdJwtVerifier` (`VerifyPresentation` / `TryVerifyPresentation` × `SdJwtVerificationKey` / `byte[]`) with pre-allocation size guards and `ThrowIfDisposed()`.
  - Added `SdJwtPresenter.GetFormattedPresentationLength` and `TryFormatPresentation(..., Span<char>, out int)`.
  - Added `benchmarks/HeroSdJwt.Benchmarks/HandleAndSpanBenchmarks.cs` and scoped `perform-benchmarks.yml` to preserve existing `gh-pages` benchmark history.

### Security

- **SD-JWT VC & Status List fail-closed invariants**: rejects missing/non-string or selectively disclosed `vct`, `vct#integrity`, and `status` claims; enforces strict JOSE `typ` matching (`dc+sd-jwt` default, `vc+sd-jwt` opt-in via `AllowLegacyMediaType`); compares `vct#integrity` SRI digests with `CryptographicOperations.FixedTimeEquals`; binds status list `sub` URI and `iss` issuer; fails closed on `Invalid`, `Suspended`, unknown non-zero status codes, out-of-range indices, truncated/corrupt ZLib Adler-32 trailers, preset dictionaries (`FDICT`), and duplicate JSON property names; validates `kid` via `KeyIdGuard.EnsureValid` prior to invoking `VerificationKeyResolver`.
- **JWKS hardening**: rejects private key parameters (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`), rejects symmetric `oct` keys by default, rejects duplicate `kid`, recursive duplicate/invalid JSON member names, curve/algorithm mismatches, weak RSA keys, and off-curve EC points; blocks SSRF, private/link-local/CGNAT/ULA/IPv4-mapped addresses, and DNS rebinding in both `JwksKeyResolver` and `HttpStatusListProvider` via `JwksUriGuard`.

### Performance

- Pre-sized `DisclosureClaimPathMapper` dictionaries and lazily allocated `seenDigests`; reused `DisclosureClaimPathMapper.Shared` in `ExtractDisclosedClaimsWithProvenance`.
- Verified `HandleAndSpanBenchmarks` on `net10.0` alongside existing CI baseline benchmarks.

## [3.0.0] - 2027-01-01

- [Upgrade guidance for the 3.0.0 release](docs/users/upgrading-to-3.0.md).

### Breaking Changes

- **Removed `VerificationKeyType.Either`**: only `VerificationKeyType.Symmetric` and `VerificationKeyType.Asymmetric` are valid; `default(0)` fails closed.
- **`SignatureValidator.VerifyJwtSignature` defaults to `VerificationKeyType.Asymmetric`**: direct callers verifying HMAC tokens (`HS*`) must explicitly pass `VerificationKeyType.Symmetric` (blocks CVE-2015-9235 algorithm/key confusion).
- **`ReplayProtectionOptions.Enabled` defaults to `true`**: replay protection is now opt-out rather than opt-in when replay protection services are registered.
- **`IAtomicRevocationCache.SetPermanentAsync`**: custom distributed revocation cache implementations must implement `SetPermanentAsync` for non-expiring key/user revocations (constructor fails fast without `IAtomicRevocationCache`).
- **Strict key-binding option validation**: `ExpectedKeyBindingAudience` and `ExpectedNonce` are rejected when `RequireKeyBinding` is `false`; `ExpectedIssuer`, `ExpectedAudience`, `ExpectedKeyBindingAudience`, and `ExpectedNonce` reject empty/whitespace values.
- **RFC 9901 §6.2 inline intermediate nested objects**: `NestedClaimProcessor` keeps depth≥2 intermediate objects inline when not directly requested and always CSPRNG-shuffles nested `_sd` arrays.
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
- **Fail-fast disposal & direct-caller checks**: added `ThrowIfDisposed()` checks across verifiers/validators/signers/builders (propagating `ObjectDisposedException` cleanly across all `TryVerifyPresentation*` methods), fixed `SdJwtIssuerBuilder` handle-override behavior (plus `IDisposable` and single-pass snapshot), and tightened `KeyBindingValidator` validation for blank `expectedAudience` (with explicit `ClockSkew` propagation from `SdJwtVerifier`).
- **Deep red-team security audit (Wave 1 — core & ASP.NET Core)**: rejected reserved claims at root (`Constants.IsReservedClaim`), `cnf._sd`, and empty-string root SD controls in `DisclosureClaimPathMapper`; enforced structural claim-path provenance in `VerificationResult`, `ExtensionsToVerificationResult`, and `SdJwtAuthenticationHandler` (preventing nested/array flattening confusion and oversized Authorization headers); blocked `alg="none"` (case-insensitive) and `HS*`/SPKI confusion in `SignatureValidator` and `SdJwtVerifier`; checked duplicate disclosures before remote `keyResolver`; replaced `ConcurrentDictionary` disposal race in `InMemoryRevocationStore` with synchronized state and upgraded `InMemoryJtiCache` to bounded min-heap eviction (`PriorityQueue` on `net8+`); added unconditional buffer zeroization in `Base64UrlEncoder`, `PooledByteBufferWriter`, `JwtSigner`, and `NetStandard20Polyfills`, CSPRNG-seeded `HashCode`, RFC 7518 min HMAC key length, ML-DSA `0x30` DER check, and CSPRNG shuffling of top-level `_sd`.
- **Chaos & property-based security suites**: added `SdJwtChaosSecurityTests`, `AspNetCoreChaosSecurityTests`, `V3SecurityHardeningAndZeroizationTests`, `V3DeepSecurityAuditTests`, and `AspNetCoreDeepSecurityAuditTests`, and deepened CsCheck `SdJwtPropertyFuzzTests` covering malformed key imports, JWK/SPKI chaos, wire-format/separator floods, fault injection, concurrent disposal races, replay storms, and hostile HTTP headers.

### Performance & Native AOT

- **Single-pass zero-allocation parsing & verification**: added `CompactJwtSplitter.TryFindSeparators`, pure-span RFC 4648 lookup decoding in `Base64UrlEncoder`, `JoseHeaderReader` (`Utf8JsonReader` with stack-tracked duplicate detection), and single-pass `Utf8JsonReader` payload validation in `KeyBindingValidator`, eliminating duplicate parses and LINQ allocations across hot paths.
- **Zero-allocation digest, pooling & signing paths**: added `PooledByteBufferWriter`, value-type `Base64UrlEncoder.PooledUtf8Lease`, stack-allocated SHA-256/384/512 digest comparison and small-batch digest validation, cached kid-less JWT headers, `ReadOnlySpan<byte>` internal crypto APIs, and unified zero-allocation `CryptoKeyConverter` P-256 coordinate/SPKI validation via `HeroCrypt`.
- **Typed crypto error discrimination**: replaced English exception-message matching in `CryptoBackend` with `HeroCrypt.Operations.KeyFormatException` and `KeyValidationFailureReason`.
- **Dual-package Native AOT smoke gate**: verified both `HeroSD-JWT` and `HeroSD-JWT.AspNetCore` with `PublishAot=true` and `TreatWarningsAsErrors=true` in CI and release workflows.

### Dependencies & CI

- **Upgraded `HeroCrypt` to `1.6.0`**: delegates HMAC, RSA, ECDSA, Ed25519, key generation, and `.NET 10+` ML-DSA-65/87 operations to `HeroCrypt 1.6.0` (Apache-2.0, including lock-free reference-counted disposal protection on `RsaKeyHandle`, `EcdsaKeyHandle`, and `MLDsaKeyHandle`, plus SIMD-accelerated `0 B/op` managed ML-DSA), retiring vendored Chaos.NaCl Ed25519 and `Asn1KeyExtensions.cs`; uses official Microsoft BCL polyfills on `.NET 8.0` and `.NET Standard 2.0/2.1` (`net9.0`–`net11.0` add no extra dependencies beyond `HeroCrypt`).
- **Strict pinning across workflows, runners, SDKs & tools**: replaced all floating `*-latest` runner labels with `ubuntu-26.04`, `windows-2025`, and `macos-26`; pinned action commit SHAs, GA .NET SDKs (`11.0.100`), MSDO `.NET 6.0.428`, `Microsoft.Sbom.DotNetTool` `4.1.13`, and Node.js `24.22.1`, enforced by `.github/scripts/tests/ci_pinning.test.ts`.
- **TypeScript-only CI automation**: migrated all 7 automation scripts and 9 test suites under `.github/scripts/` from shell/Python to zero-dependency native TypeScript (`.ts`, `node --test`) and enforced the no-`.py`/`.sh` policy via `ci_pinning.test.ts`.
- **Dual-package release, security & SBOM pipelines**: updated `ci.yml`, `create-release.yml`, `publish-nuget.yml`, `perform-benchmarks.yml`, `run-integrations.yml`, and `scan-security.yml` for lockstep dual-package pack/publish, 4-asset strict allow-list + non-symlink SHA-256 verification, required numeric `release_run_id` on manual publishes, least-privilege job-scoped permissions, `persist-credentials: false`, env-passed shell inputs, XML-escaped `<packageSourceMapping>` smoke configs, 20 SBOMs, and cross-TFM security scanning.
- **Build-time NuGet audit & source mapping**: enabled `<NuGetAudit>true</NuGetAudit>` (`all` / `low` with `NU1901`–`NU1904` as errors) in `Directory.Build.props`, added root `NuGet.Config` with `<packageSourceMapping>`, aligned `Microsoft.Bcl.Memory` to `10.0.16` on `net8.0`, and hardened sample apps behind `IsDevelopment()` and restricted `AllowedHosts`.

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

