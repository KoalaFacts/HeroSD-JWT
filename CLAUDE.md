# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

HeroSD-JWT is a .NET library implementing **SD-JWT** (Selective Disclosure for JSON Web Tokens) per the IETF [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html) spec. It lets an issuer mint credentials whose individual claims can be selectively revealed by a holder and cryptographically verified by a verifier, without disclosing the rest.

Two shipped packages:
- **`HeroSdJwt`** (`src/HeroSdJwt`) — the core library. Multi-targets `netstandard2.0;netstandard2.1;net8.0;net9.0;net10.0;net11.0` (`.NET Standard 2.0/2.1` through `.NET 8–11`). Uses `HeroCrypt` (Apache-2.0) on all TFMs (`net9.0–net11.0` add no other dependencies; `net8.0` adds `Microsoft.Bcl.Memory`, and `netstandard2.0`/`netstandard2.1` add `Microsoft.Bcl.Memory`, `Microsoft.Bcl.TimeProvider`, `System.Formats.Asn1`, and `System.Text.Json`). AOT-compatible on `net8.0–net11.0`.
- **`HeroSdJwt.AspNetCore`** (`src/HeroSdJwt.AspNetCore`) — DI registration, an authentication handler, and distributed (`IDistributedCache`-backed) replay-protection / revocation adapters. Multi-targets `net8.0;net9.0;net10.0;net11.0`.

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
- **`.NET Standard 2.0/2.1` compatibility**: `src/HeroSdJwt/Internal/NetStandard20/` holds `#if NETSTANDARD` / `#if NETSTANDARD2_0`-guarded internal polyfills and a minimal DER ASN.1 SPKI codec for `ECDsa` (`EcPublicKeyConverter`/`SdJwtVerifier`). `Constants.ReservedClaims` uses `IReadOnlyCollection<string>` on `netstandard2.0`/`netstandard2.1` vs `IReadOnlySet<string>` on `net8.0+` (recorded in `src/HeroSdJwt/CompatibilitySuppressions.xml`). Keep new core library changes compiling cleanly for `netstandard2.0`/`netstandard2.1` as well as `net8.0–net11.0`.

## Architecture

The code is organized by the three-party SD-JWT roles. Data flows: **Issuance → Presentation → Verification**.

### Core pipeline (`src/HeroSdJwt`, root namespace `HeroSdJwt`)

- **`Issuance/`** — `SdJwtIssuer` (low-level `CreateSdJwt(...)`) composes `IDisclosureGenerator`, `IDigestCalculator`, `IDecoyDigestGenerator`, and `IJwtSigner`. `NestedClaimProcessor` handles `address.street` / `degrees[1]`-style selective-disclosure paths. `SdJwtIssuerBuilder` is the fluent front door (`.WithClaim().MakeSelective().SignWithHmac/Rsa/Ecdsa/Ed25519().Build()`). Note: an `exp` claim is auto-added (default +5 min) if absent.
- **`Presentation/`** — `SdJwtPresenter.CreatePresentation(...)` selects which disclosures to reveal; `DisclosureClaimPathMapper` / `DisclosureParser` map claim paths to disclosure blobs. The wire format is `JWT~disclosure1~...~disclosureN~[keyBinding]` (`SdJwtPresentation.ToCombinedFormat()`).
- **`Verification/`** — `SdJwtVerifier` is the heart. It implements **both** `ISdJwtVerifier` (sync) and `ISdJwtVerifierAsync` on one instance, and orchestrates `ISignatureValidator`, `IDigestValidator`, `IKeyBindingValidator`, `IClaimValidator`. It offers `VerifyPresentation` (throws) and `TryVerifyPresentation` (returns `VerificationResult` with `.IsValid`/`.Errors`). `SdJwtVerifierBuilder` wires it up. Key rotation is handled via a `KeyResolver` delegate (`kid` → key) with optional `fallbackKey`; `KeyIdGuard`/`KeyIdValidator` harden `kid` before resolution.
  - **`Verification/ReplayProtection/`** — `JtiValidator` + `IJtiCache` (`InMemoryJtiCache` default). Optional; disabled when not injected.
  - **`Verification/Revocation/`** — `IRevocationStore` (`InMemoryRevocationStore` default). Optional.
- **`Cryptography/`** — `CryptoBackend` (delegates primitives to `HeroCrypt`), `JwtSigner` (sign/verify for HS/RS/ES/EdDSA, plus MLDSA65/MLDSA87 on `.NET 10+`), `KeyGenerator` (`KeyGenerator.Instance`), `EcPublicKeyConverter`. ECDSA signatures use JOSE raw `R||S` form, not ASN.1 DER.
- **`KeyBinding/`** — RFC 7800 proof-of-possession (`cnf`) generation/validation with temporal checks.
- **`Models/`** — `SdJwt`, `Disclosure`, `Digest`, `ClaimPath`, `VerificationResult` (carries disclosed claims + reconstruction helpers like `GetDisclosedObject` / `GetDisclosedArray`).
- **`Primitives/`** — enums and constants: `SignatureAlgorithm` (HS256/384/512, RS256, PS256, ES256/384/512, EdDSA, plus MLDSA65/MLDSA87 on `.NET 10+`), `HashAlgorithm` (SHA-256/384/512), `VerificationKeyType`, `ErrorCode`, `KeyResolver`.

Everything is built around **constructor-injected interfaces**. Built-in stateless cryptographic, claim, issuance and presentation components use singleton defaults. The default verifier and its async alias are scoped so customized validators, replay and revocation dependencies retain their request lifetime. Authentication derives a scheme-specific verifier through `ISdJwtVerifierFactory`; custom implementations and subclasses must preserve their behavior when applying the complete scheme policy. See `docs/users/authentication-policy.md`. When adding a component, follow the `IFoo` + `Foo` + DI-registration pattern and respect dependency lifetimes.

### ASP.NET Core layer (`src/HeroSdJwt.AspNetCore`)
- `AddSdJwtServices()` (in `SdJwtServiceCollectionExtensions`, deliberately under namespace `Microsoft.Extensions.DependencyInjection`) registers the whole pipeline. `AddSdJwtDistributedReplayProtection()` registers an enabled scoped replay validator and an adapter requiring `IAtomicDistributedCache`, or preserves an application-provided `IJtiCache`. Ordinary `IDistributedCache` cannot supply atomic replay admission. `AddSdJwtDistributedRevocation()` registers the separate revocation adapter. The auth handler prefers the async verification path when available.
- `Authentication/SdJwtAuthenticationHandler` plugs SD-JWT verification into ASP.NET Core's auth scheme model.

## Conventions

- **Minimal runtime dependencies** in the core library — use `HeroCrypt` for cryptographic primitives plus `System.Security.Cryptography`, `System.Text.Json`, `System.Buffers.Text`. Adding another package to `HeroSdJwt` is a deliberate architectural decision.
- **AOT/trim-safe**: internal JSON uses `Utf8JsonWriter` and direct dictionary parsing, not reflection-based serialize/deserialize. All built-in issuance, array-element, and nested-claim paths avoid `JsonSerializer.SerializeToElement`; the sole remaining `IL2026`/`IL3050` suppression is the `default:` fallback in `JwtSigner.WriteValue` for arbitrary caller-supplied POCOs. Keep new code in this style.
- **Security-critical comparisons** use `CryptographicOperations.FixedTimeEquals`; salts/keys use `RandomNumberGenerator`. The `"none"` algorithm is rejected (upper and lower case). Verification defaults `ExpectedKeyType = Asymmetric` to prevent alg/key confusion.
- **Public APIs require XML doc comments** (`GenerateDocumentationFile=true`); missing docs are build errors in `src/`.
- **Branch naming**: `feature/…`, `fix/…`, `docs/…`, `refactor/…`, `test/…`. Commits follow Conventional Commits (`feat(scope): …`, `fix(scope): …`).

## Tests

- xUnit **v4.0.2** (`xunit.v3.mtp-off` package; package name retains `v3` but the resolved core framework is **4.0.2**) with the official VSTest adapter `xunit.runner.visualstudio` **4.0.1**. Keeping VSTest preserves existing `dotnet test --logger trx --collect` CI semantics across .NET 8/9/10/11; do not add a nonexistent `xunit.v4` package. Property-based tests use **CsCheck**, fake data uses **Bogus**, manual load tests use a **bounded BCL-only runner** (see `docs/development/manual-load-runner.md`).
- Two test projects: `tests/HeroSdJwt.Tests` (core) and `tests/HeroSdJwt.AspNetCore.Tests`. Internals are exposed via `InternalsVisibleTo("HeroSdJwt.Tests")`.
- Tests are organized **by folder/namespace**, not xUnit traits: `Unit/`, `Integration/`, `Contract/`, `Scenarios/`, `Security/`, `Fuzz/`, `Load/`, plus `Verification/ReplayProtection/`. Trait/category filters do not match any tests in this repo — filter by `FullyQualifiedName~<Namespace-or-ClassName>` instead.
- Test naming convention: `Should_ExpectedBehavior_When_Condition`.

## CI

`.github/workflows/ci.yml` runs build + test across the matrix of {ubuntu, windows, macOS} × {net8.0, net9.0, net10.0, net11.0}, plus a **Code Quality** job that builds with warnings-as-errors and runs `dotnet format --verify-no-changes`, plus a dependency-review job. Run `dotnet format` and a full `dotnet test` before pushing — formatting and analyzer drift are the most common CI failures. Other workflows: nightly integration (`run-integrations.yml`), security scanning (`scan-security.yml`), benchmarks (`perform-benchmarks.yml`), NuGet publish and release (`publish-nuget.yml`, `create-release.yml`).
