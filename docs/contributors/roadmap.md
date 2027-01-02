# HeroSD-JWT Architecture & Roadmap

This document tracks the current state of **HeroSD-JWT** across the v3.x series and candidate improvements for future releases.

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

## Future Candidates (v3.3+)

- **Zero-allocation end-to-end `ReadOnlySpan<char>` verifier core**: eliminate the remaining `presentation.ToString()` bridge after preflight on `SdJwtVerifier` span overloads.
- **OpenID4VP / OpenID4VCI interoperability helpers**: optional profile presets for common credential presentation policies.
- **Strongly typed `KeyId` value object** (additive opt-in overload alongside existing `string` APIs).
- **Optional `HeroCrypt` algorithm expansions** (e.g., additional post-quantum or COSE profiles as finalized by IETF and `HeroCrypt`).
