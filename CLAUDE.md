# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

HeroSD-JWT is a .NET library implementing **SD-JWT** (Selective Disclosure for JSON Web Tokens) per the IETF [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html) spec. It lets an issuer mint credentials whose individual claims can be selectively revealed by a holder and cryptographically verified by a verifier, without disclosing the rest.

Two shipped packages:
- **`HeroSdJwt`** (`src/HeroSdJwt`) — the core library. Multi-targets `netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0` (`.NET Standard 2.0/2.1` through `.NET 8–11`). Uses `HeroCrypt` `1.6.0` (Apache-2.0) on all TFMs (`net9.0–net11.0` add no other dependencies; `net8.0` adds `Microsoft.Bcl.Memory`, and `netstandard2.0`/`netstandard2.1` add `Microsoft.Bcl.Memory`, `Microsoft.Bcl.TimeProvider`, `System.Formats.Asn1` [transitively pinned via CPM], and `System.Text.Json`). `<IsAotCompatible>true</IsAotCompatible>` on `net8.0–net11.0`.
- **`HeroSdJwt.AspNetCore`** (`src/HeroSdJwt.AspNetCore`) — DI registration, an authentication handler, and distributed (`IDistributedCache`-backed) replay-protection / revocation adapters. Multi-targets `net8.0;net9.0;net10.0;net11.0`. `<IsAotCompatible>true</IsAotCompatible>` on all TFMs. Both packages ship in lockstep from v3.0.0 onward.

## Build, Test, Format

The solution uses the modern `.slnx` format (`HeroSD-JWT.slnx`).

```bash
dotnet restore HeroSD-JWT.slnx
dotnet build HeroSD-JWT.slnx --configuration Release
dotnet test                                   # all tests, all target frameworks
dotnet test --framework net11.0               # single TFM (much faster while iterating)
dotnet format --verify-no-changes             # CI fails the build if this reports changes
```

Run a single test or a subset by fully-qualified name (see test note below — trait/category filters do **not** work here):

```bash
dotnet test --filter "FullyQualifiedName~AlgorithmSecurityTests"
dotnet test --filter "FullyQualifiedName~SdJwtVerifierTests.Should_RejectNoneAlgorithm"
```

Run benchmarks (BenchmarkDotNet — requires Release):

```bash
dotnet run -c Release --project benchmarks/HeroSdJwt.Benchmarks -- --filter '*'
```

### Build settings that bite (defined in `Directory.Build.props` / `Directory.Packages.props`)
- **Central Package Management + Transitive Pinning** is enabled in `Directory.Packages.props` (`ManagePackageVersionsCentrally=true`, `CentralPackageTransitivePinningEnabled=true`, `CentralPackageVersionOverrideEnabled=false`). Manage all NuGet versions (and transitive pins) in `Directory.Packages.props`, omit `Version` on `<PackageReference>`, and regenerate locks with `dotnet restore --force-evaluate`.
- **`TreatWarningsAsErrors=true`** and **`EnforceCodeStyleInBuild=true`** for `src/` — analyzer warnings and `.editorconfig` style violations fail the build. (Relaxed for `*.Tests`/`*.Benchmarks` projects.)
- **`RestoreLockedMode=true`** with `packages.lock.json` in every project. If you add/upgrade a `PackageReference`, a normal `restore` fails; regenerate locks with `dotnet restore --force-evaluate`.
- **`Nullable`** and **`ImplicitUsings`** are enabled. Core library targets `netstandard2.0;netstandard2.1;$(SupportedTargetFrameworks)`; ASP.NET Core, tests, benchmarks, and examples target `$(SupportedTargetFrameworks)` from `Directory.Build.props`.
- **`.NET Standard 2.0/2.1` compatibility**: `src/HeroSdJwt/Internal/NetStandard20/` holds `#if NETSTANDARD` / `#if NETSTANDARD2_0`-guarded internal polyfills. `Constants.ReservedClaims` is unified as `IReadOnlyCollection<string>` across all 6 TFMs (with `Constants.IsReservedClaim(string)`). Keep new core library changes compiling cleanly for `netstandard2.0`/`netstandard2.1` as well as `net8.0–net11.0`.

## Architecture

The code is organized by the three-party SD-JWT roles. Data flows: **Issuance → Presentation → Verification**.

### Core pipeline (`src/HeroSdJwt`, root namespace `HeroSdJwt`)

- **`Issuance/`** — `SdJwtIssuer` (low-level `CreateSdJwt(...)`) composes `IDisclosureGenerator`, `IDigestCalculator`, `IDecoyDigestGenerator`, and `IJwtSigner`. `NestedClaimProcessor` handles `address.street` / `degrees[1]`-style selective-disclosure paths. `SdJwtIssuerBuilder` is the fluent front door (`.WithClaim().MakeSelective().SignWithHmac/Rsa/Ecdsa/Ed25519().Build()`). Note: an `exp` claim is auto-added (default +5 min) if absent.
- **`Presentation/`** — `SdJwtPresenter.CreatePresentation(...)` selects which disclosures to reveal; `DisclosureClaimPathMapper` / `DisclosureParser` map claim paths to disclosure blobs. The wire format is `JWT~disclosure1~...~disclosureN~[keyBinding]` (`SdJwtPresentation.ToCombinedFormat()`).
- **`Verification/`** — `SdJwtVerifier` is the heart (kept unsealed for subclasses; hot-path concrete peers are `sealed`). It implements **both** `ISdJwtVerifier` (sync) and `ISdJwtVerifierAsync` (`ValueTask<VerificationResult>`) on one instance, and orchestrates `ISignatureValidator`, `IDigestValidator`, `IKeyBindingValidator`, `IClaimValidator`. It offers `VerifyPresentation` (throws) and `TryVerifyPresentation` (returns `VerificationResult` with `.IsValid`/`.Errors`), including `ReadOnlySpan<char>` overloads guarded by zero-allocation `TryPreflightPresentationSpan`. `SdJwtVerifierBuilder` wires it up. Key rotation is handled via `KeyResolver` (`string`) or zero-alloc `VerificationKeyResolver` (`ReadOnlySpan<char>` `kid` → `SdJwtVerificationKey`).
  - **`Verification/ReplayProtection/`** — `JtiValidator` + `IJtiCache` (`InMemoryJtiCache` default). Optional; disabled when not injected.
  - **`Verification/Revocation/`** — `IRevocationStore` (`InMemoryRevocationStore` default). Optional.
- **`Cryptography/`** — `CryptoBackend` (delegates primitives to `HeroCrypt 1.6.0`), reusable zero-alloc `SdJwtSigningKey` / `SdJwtVerificationKey` handles, `JwtSigner` (sign for HS/RS/ES/EdDSA, plus MLDSA65/MLDSA87 on `.NET 10+`, optional JOSE `typ` parameter), `KeyGenerator` (`KeyGenerator.Instance`, RFC 8032 32-byte Ed25519 seed), `EcPublicKeyConverter`. ECDSA signatures use JOSE raw `R||S` form, not ASN.1 DER.
  - **`Cryptography/Jwks/`** — Zero-dependency RFC 7517 `JwksParser`, `JwksDocument` (`AlternateLookup<ReadOnlySpan<char>>` on `.NET 9+`), `JwkKeyEntry`, and `DerSpkiEncoder` across all 6 core TFMs.
- **`VerifiableCredentials/`** — Additive `draft-ietf-oauth-sd-jwt-vc`, `draft-ietf-oauth-status-list`, and JOSE `x5c` support: `SdJwtVcConstants`, `TokenStatus`, `StatusListReference`, `StatusListBitstring` (1/2/4/8-bit LSB-first, zip-bomb bounded RFC 1950 ZLib with Adler-32 trailer verification across all 6 TFMs), `StatusListToken`, `StatusListTokenParser`, `IStatusListProvider`, `SdJwtVcVerifier`, `X5cCertificateValidator`, `X5cValidationOptions`, `X5cValidationResult`, and zero-dep `X509DerHelper` (`ReadOnlySpan<byte>` ASN.1 DER SPKI/SAN parser).
- **`Serialization/`** — RFC 9901 §8 SD-JWT JSON Serialization (`SdJwtJsonSerializer`, `SdJwtJsonDocument`, `SdJwtJsonSignature`, `SdJwtJsonFormat`, `SdJwtJsonSerializationOptions`) supporting Flattened (§8.2) and General multi-signature (§8.1) serialize/parse/`CreateGeneral`/`AddSignature` and fail-closed verification.
- **`Diagnostics/`** — `SdJwtTelemetry` exposing zero-dependency inbox `Meter` and `ActivitySource` (`"HeroSdJwt"`) on `.NET 8+` with 6 instruments and no-op stubs on `netstandard2.0/2.1`.
- **`KeyBinding/`** — RFC 7800 proof-of-possession (`cnf`) generation/validation with temporal checks.
- **`Models/`** — `SdJwt`, `Disclosure`, `Digest`, `ClaimPath`, `VerificationResult` (carries disclosed claims + reconstruction helpers like `GetDisclosedObject` / `GetDisclosedArray`).
- **`Primitives/`** — enums and constants: `SignatureAlgorithm` (HS256/384/512, RS256, PS256, ES256/384/512, EdDSA, plus MLDSA65/MLDSA87 on `.NET 10+`), `HashAlgorithm` (SHA-256/384/512), `VerificationKeyType`, `ErrorCode`, `KeyResolver`.

Everything is built around **constructor-injected interfaces**. Built-in stateless cryptographic, claim, issuance and presentation components use singleton defaults. The default verifier and its async alias are scoped so customized validators, replay and revocation dependencies retain their request lifetime. Authentication derives a scheme-specific verifier through `ISdJwtVerifierFactory`; custom implementations and subclasses must preserve their behavior when applying the complete scheme policy. See `docs/users/authentication-policy.md`. When adding a component, follow the `IFoo` + `Foo` + DI-registration pattern and respect dependency lifetimes.

### ASP.NET Core layer (`src/HeroSdJwt.AspNetCore`)
- `AddSdJwtServices()` (in `SdJwtServiceCollectionExtensions`, deliberately under namespace `Microsoft.Extensions.DependencyInjection`) registers the whole pipeline. `AddSdJwtDistributedReplayProtection()` registers an enabled scoped replay validator and an adapter requiring `IAtomicDistributedCache`, or preserves an application-provided `IJtiCache`. Ordinary `IDistributedCache` cannot supply atomic replay admission. `AddSdJwtDistributedRevocation()` registers the separate revocation adapter. The auth handler prefers the async verification path when available.
- `Authentication/SdJwtAuthenticationHandler` plugs SD-JWT verification into ASP.NET Core's auth scheme model, with native `UseJwksKeyResolver`, `AsyncKeyResolver`, and `VerifiableCredential` (DI `IJwksKeyResolver`, `IStatusListProvider`, and `x5c`) integration on `SdJwtAuthenticationOptions`.
- `Verification/Jwks/` (`AddSdJwtJwksKeyResolver(...)`) provides auto-rotating RFC 7517 JWKS resolution with single-flight refresh, `Cache-Control: max-age` clamping, unknown-`kid` rate limiting, and `JwksUriGuard` SSRF/DNS-rebinding protection.
- `Verification/StatusList/` (`AddSdJwtHttpStatusListProvider(...)`) provides hardened HTTP Token Status List fetching reusing `JwksUriGuard`, bounded streaming reads, single-flight coalescing per URI, and `TimeProvider`-driven `Cache-Control` caching.

## Conventions

- **Minimal runtime dependencies** in the core library — use `HeroCrypt` for cryptographic primitives plus `System.Security.Cryptography`, `System.Text.Json`, `System.Buffers.Text`. Adding another package to `HeroSdJwt` is a deliberate architectural decision.
- **100% AOT/trim-safe**: internal JSON uses `Utf8JsonWriter` and `Utf8JsonReader` with zero `IL2026`/`IL3050` suppressions across both packages. Arbitrary caller POCOs/anonymous objects are rejected with `NotSupportedException`; use `SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>)`, `Dictionary<string, object>`, `JsonElement`, or `JsonNode`. Keep new code in this style.
- **Security-critical comparisons & zeroization**: comparisons use `CryptographicOperations.FixedTimeEquals`; salts/keys use `RandomNumberGenerator`; sensitive `ArrayPool<byte>.Shared` written slices are zeroed with `CryptographicOperations.ZeroMemory` before return; `KeyPair.ZeroPrivateKey()` and `SdJwtIssuerBuilder.ClearSigningKey()` provide explicit clearing. The `"none"` algorithm is rejected (upper and lower case). `ExpectedKeyType` defaults to `Asymmetric` (`Either` was removed in v3.0.0); `ExpectedKeyBindingAudience` is decoupled and required whenever key binding is enabled.
- **Public APIs require XML doc comments** (`GenerateDocumentationFile=true`); missing docs are build errors in `src/`.
- **Branch naming**: `feature/…`, `fix/…`, `docs/…`, `refactor/…`, `test/…`. Commits follow Conventional Commits (`feat(scope): …`, `fix(scope): …`).
- **TypeScript-only shell/CI scripts**: Write repository automation scripts and their tests exclusively in TypeScript (`.ts`) executed via pinned Node.js 24 native type stripping (`node script.ts`, `node --test`) with zero external npm dependencies. Do not keep or add `.py` or `.sh` files anywhere in the repository (and no `.ps1`/`.bat`/`.cmd` under `.github/scripts/`); this is enforced by `.github/scripts/tests/ci_pinning.test.ts`.

## Tests

- xUnit **v4.0.2** (`xunit.v3.mtp-off` package; package name retains `v3` but the resolved core framework is **4.0.2**) with the official VSTest adapter `xunit.runner.visualstudio` **4.0.1**. Keeping VSTest preserves existing `dotnet test --logger trx --collect` CI semantics across .NET 8/9/10/11; do not add a nonexistent `xunit.v4` package. Property-based tests use **CsCheck**, fake data uses **Bogus**, manual load tests use a **bounded BCL-only runner** (see `docs/development/manual-load-runner.md`).
- Two test projects: `tests/HeroSdJwt.Tests` (core) and `tests/HeroSdJwt.AspNetCore.Tests`. Internals are exposed via `InternalsVisibleTo("HeroSdJwt.Tests")`.
- Tests are organized **by folder/namespace**, not xUnit traits: `Unit/`, `Integration/`, `Contract/`, `Scenarios/`, `Security/`, `Fuzz/`, `Load/`, plus `Verification/ReplayProtection/`. Trait/category filters do not match any tests in this repo — filter by `FullyQualifiedName~<Namespace-or-ClassName>` instead.
- Test naming convention: `Should_ExpectedBehavior_When_Condition`.

## CI

`.github/workflows/ci.yml` runs build + test across the matrix of {ubuntu, windows, macOS} × {net8.0, net9.0, net10.0, net11.0}, plus a **Code Quality** job that builds with warnings-as-errors and runs `dotnet format --verify-no-changes`, plus a dependency-review job. Run `dotnet format` and a full `dotnet test` before pushing — formatting and analyzer drift are the most common CI failures. Other workflows: nightly integration (`run-integrations.yml`), security scanning (`scan-security.yml`), benchmarks (`perform-benchmarks.yml`), NuGet publish and release (`publish-nuget.yml`, `create-release.yml`).
