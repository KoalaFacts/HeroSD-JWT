# HeroSD-JWT Architecture & Roadmap

This document defines the long-term direction of **HeroSD-JWT** across the v3.x series and beyond.

## North Star

> **Become the de facto .NET production engine for IETF RFC 9901 (SD-JWT) and SD-JWT VC** through three non-negotiable pillars:
> 1. **Authoritative conformance & cross-ecosystem interop** — official IETF test vectors and wire-level compatibility verified continuously in CI.
> 2. **True end-to-end zero-allocation performance** — `ReadOnlySpan<char>` / UTF-8 hot paths backed by reproducible BenchmarkDotNet data.
> 3. **Zero-friction production readiness** — seamless issuance, discovery, status checking, distributed replay/revocation, and observability without bloating the core package.

Every milestone strictly preserves **zero core dependency bloat** (`HeroCrypt` only on `.NET 9–11`), **100% Native AOT** (zero `IL2026`/`IL3050` suppressions), and **security-first fail-closed defaults**.

## Shipped Milestones

### v3.0.0 — Security-First, 100% Native AOT Foundation
- **RFC 9901 compliance** across all 6 core TFMs (`netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0`) and 4 ASP.NET Core TFMs (`net8.0;net9.0;net10.0;net11.0`).
- **HeroCrypt 1.6.0** integration with lock-free reference-counted handle disposal (`SdJwtSigningKey` / `SdJwtVerificationKey`) and SIMD-accelerated ML-DSA-65/87 on `.NET 10+`.
- **100% Native AOT**: zero reflection JSON fallback, zero `IL2026`/`IL3050` suppressions, dual-package `PublishAot=true` smoke tests.
- **Security hardening**: default `VerificationKeyType.Asymmetric`, mandatory decoupled `ExpectedKeyBindingAudience`, atomic replay/revocation contracts (`IAtomicDistributedCache` / `IAtomicRevocationCache`), unconditional buffer zeroization, and strict `NU1901`–`NU1904` NuGet auditing.
- **TypeScript-only CI/CD**: pinned GitHub Actions SHAs, runners, SDKs, and Node.js 24 scripts (no `.py`/`.sh` files).

### v3.1.0 — SD-JWT VC, Token Status List & JWKS
- **Hot-path Span APIs**: `SdJwtVerifier` `ReadOnlySpan<char>` overloads, `SdJwtPresenter.TryFormatPresentation`, pre-sized `DisclosureClaimPathMapper`, and `HandleAndSpanBenchmarks`.
- **RFC 7517 JWKS**: zero-dependency `JwksParser` / `JwksDocument` / `DerSpkiEncoder` and ASP.NET Core `AddSdJwtJwksKeyResolver(...)` with single-flight refresh, `Cache-Control: max-age` clamping, unknown-`kid` rate limiting, and `JwksUriGuard` SSRF/DNS-rebinding protection.
- **SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc`) & Token Status List (`draft-ietf-oauth-status-list`)**: `dc+sd-jwt` (opt-in legacy `vc+sd-jwt`), non-selective `vct`, constant-time `vct#integrity`, 1/2/4/8-bit ZLib bitstrings with zip-bomb caps and explicit Adler-32 trailer verification across all 6 core TFMs, and hardened `AddSdJwtHttpStatusListProvider(...)`.

### v3.2.0 — JSON Serialization, `x5c`, ASP.NET Core Integration & Observability
- **RFC 9901 §8 JSON Serialization** (`HeroSdJwt.Serialization`): Flattened and General multi-signature serialization, parsing, `CreateGeneral`/`AddSignature`, and fail-closed multi-key / `VerificationKeyResolver` verification.
- **JOSE `x5c` X.509 certificate chain validation**: zero-dependency pure ASN.1 DER TLV `subjectPublicKeyInfo` and SAN (`2.5.29.17`) parser, explicit root pinning (`CustomRootTrust` on `net8+`, strict terminal root check on `netstandard2.0/2.1`), CA/KeyUsage/self-signed rejection, RFC 3986 `AbsoluteUri` issuer SAN binding, and `SdJwtVcVerifier.VerifyWithX5cAsync`.
- **ASP.NET Core authentication integration**: `UseJwksKeyResolver`, `AsyncKeyResolver`, and `VerifiableCredential` (with DI `IStatusListProvider` and `x5c`) wired directly into `SdJwtAuthenticationHandler`.
- **Zero-dependency BCL observability & Span preflight RSI**: `SdJwtTelemetry` (`Meter` + `ActivitySource` on `net8+`, zero-overhead no-ops on `netstandard2.0/2.1`) and zero-allocation `ReadOnlySpan<char>` presentation framing preflight in `SdJwtVerifier`.
- **NuGet storefront overhaul**: 30-second quick start, capability matrix, dedicated `HeroSD-JWT.AspNetCore` README, updated metadata/tags, and absolute GitHub URLs.

## Planned Waves

### Wave 1 — v3.3.0 (Conformance, True Zero-Allocation & VC Discovery)
Strict SemVer minor release: **zero breaking changes** and **zero new NuGet dependencies**.

- **Milestone 1 — Official IETF Conformance & Cross-Ecosystem Interop Suite**:
  - Normative RFC 9901 §4.2.1 / §4.2.2 / §4.3 / §6 / §7 / §8 test vectors (exact wire disclosures, whitespace-verbatim hashing, nested/recursive `_sd`, decoy digests, `sd_hash` binding, rejection cases, and Flattened/General JSON interop).
  - Normative Token Status List (`draft-ietf-oauth-status-list` / RFC 10100) §4.1 bitstring vectors (`bits=1` `eNrbuRgAAhcBXQ`, `bits=2` `eNo76fITAAPfAgc`, `bits=4/8` LSB-first), `dc+sd-jwt` vs legacy `vc+sd-jwt`, `vct#integrity` SRI, and external RFC 7517 JWKS verification.
- **Milestone 2 — End-to-End Zero-Allocation `ReadOnlySpan<char>` Verifier Core**:
  - Eliminate the remaining `presentation.ToString()` bridge and intermediate `string[]` component allocations after preflight on `SdJwtVerifier` span overloads.
  - Publish reproducible BenchmarkDotNet latency and allocation figures in `README.md`.
- **Milestone 3 — SD-JWT VC Issuer Metadata Discovery (`draft-ietf-oauth-sd-jwt-vc` §5)**:
  - Core `JwtVcIssuerMetadataParser`, `JwtVcIssuerMetadataUriBuilder` (`/.well-known/jwt-vc-issuer`), and `SdJwtVcIntegrity.VerifyIntegrity` byte-hash verification.
  - SSRF-hardened ASP.NET Core `HttpJwtVcIssuerMetadataProvider` reusing `JwksUriGuard`.
- **Milestone 4 — v3.3.0 Release Readiness**:
  - Documentation updates, CI verification, tag release, and isolated-cache live NuGet.org Native AOT smoke tests.

### Wave 2 — v3.4.0 (Production Last-Mile Ecosystem — Opt-In Packages)
Delivered as separate opt-in packages to keep `HeroSD-JWT` and `HeroSD-JWT.AspNetCore` lean.

- **Official Atomic Redis Adapter** (e.g., `HeroSD-JWT.Caching.StackExchangeRedis`): AOT-compatible implementation of `IAtomicDistributedCache` and `IAtomicRevocationCache` with atomic `SET NX PX` and monotonic TTL extension scripts.
- **OpenID4VP 1.0 / DCQL Selective-Disclosure Matcher**: query-driven minimal disclosure selection for holders and policy verification helpers for verifiers.

### Wave 3 — Long-Term Evolution
- **Final RFC alignment**: track `sd-jwt-vc` and `status-list` completion as IETF RFCs with additive, non-breaking updates.
- **Post-quantum JOSE/COSE alignment**: evolve `ML-DSA` and future algorithm profiles alongside IETF standards and `HeroCrypt`.
- **Continuous security assurance**: retain red-team security audits and CsCheck chaos fuzzing as release gates on every minor version.
