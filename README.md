# HeroSD-JWT

[![NuGet Version](https://img.shields.io/nuget/v/HeroSD-JWT.svg?style=flat-square&logo=nuget&label=NuGet)](https://www.nuget.org/packages/HeroSD-JWT/)
[![NuGet Downloads](https://img.shields.io/nuget/dt/HeroSD-JWT.svg?style=flat-square&logo=nuget&label=Downloads)](https://www.nuget.org/packages/HeroSD-JWT/)
[![Build Status](https://img.shields.io/github/actions/workflow/status/KoalaFacts/HeroSD-JWT/ci.yml?branch=main&style=flat-square&logo=github&label=Build)](https://github.com/KoalaFacts/HeroSD-JWT/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-Standard%202.0%2F2.1%20%7C%208.0%20%7C%209.0%20%7C%2010.0%20%7C%2011.0-512BD4?style=flat-square&logo=.net)](https://dotnet.microsoft.com/)
[![Native AOT 100% compatible](https://img.shields.io/badge/Native%20AOT-100%25%20compatible-brightgreen?style=flat-square)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)

A **100% Native AOT**, near-zero-allocation .NET implementation of **IETF [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html) (SD-JWT)**, **SD-JWT VC (`dc+sd-jwt`)**, **Token Status List (`statuslist+jwt`)**, **RFC 7517 JWKS**, **JOSE `x5c` chains**, and **RFC 9901 §8 JSON Serialization**.

Built with security-first defaults and powered by [HeroCrypt](https://www.nuget.org/packages/HeroCrypt/) (Apache-2.0) — **zero extra dependencies on `.NET 9–11`**.

```bash
dotnet add package HeroSD-JWT
dotnet add package HeroSD-JWT.AspNetCore   # optional ASP.NET Core auth, JWKS & Status List
```

## 30-Second Quick Start

Issue a credential, selectively disclose only `email`, and verify with a single line:

```csharp
using HeroSdJwt.Cryptography;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Verification;

// 1. Generate an ES256 key pair
var (privateKey, publicKey) = KeyGenerator.Instance.GenerateEcdsaKeyPair();

// 2. Issuer: mark "email" and "age" as selectively disclosable
var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("sub", "user-123")
    .WithClaim("email", "alice@example.com")
    .WithClaim("age", 30)
    .MakeSelective("email", "age")
    .SignWithEcdsa(privateKey)
    .Build();

// 3. Holder: reveal ONLY email (age stays hidden)
var presentation = sdJwt.ToPresentation("email");

// 4. Verifier: default policy is fail-closed Asymmetric (ES256/RS256/PS256/EdDSA/ML-DSA)
var verifier = SdJwtVerifierBuilder.Create().Build();
var result = verifier.VerifyPresentation(presentation, publicKey);

Console.WriteLine(result.DisclosedClaims["email"].GetString()); // alice@example.com
Console.WriteLine(result.DisclosedClaims.ContainsKey("age"));   // False
```

## Why HeroSD-JWT

| Area | What you get |
| --- | --- |
| **Standards** | IETF **RFC 9901** (SD-JWT & §8 Flattened/General JSON), **RFC 7800** Key Binding, **SD-JWT VC** (`dc+sd-jwt`, `vct`, `vct#integrity`), **Token Status List** (`statuslist+jwt`, 1/2/4/8-bit ZLib), **RFC 7517** JWKS, **RFC 7515** `kid` & `x5c` chains |
| **Algorithms** | `HS256/384/512` · `RS256/PS256` · `ES256/384/512` (JOSE raw `R\|\|S`) · `EdDSA` (Ed25519) · Post-quantum `MLDSA65/87` (`.NET 10+` when supported by OS) |
| **Performance & AOT** | `<IsAotCompatible>true</IsAotCompatible>` on both packages with **zero `IL2026`/`IL3050` suppressions**; lock-free ref-counted `SdJwtSigningKey`/`SdJwtVerificationKey` handles; zero-allocation `ReadOnlySpan<char>` preflight & `TryFormatPresentation`; `Utf8JsonReader`/`Utf8JsonWriter` end-to-end |
| **Security Defaults** | `ExpectedKeyType` defaults to `Asymmetric` (`Either` removed); rejects `alg: "none"`; `CryptographicOperations.FixedTimeEquals` digests & nonces; explicit `x5c` root pinning; SSRF/DNS-rebinding `JwksUriGuard`; pooled buffer zeroization; fail-closed status checks |
| **Observability** | Zero-dependency `System.Diagnostics.Metrics.Meter` & `ActivitySource` (`"HeroSdJwt"`) on `.NET 8+` (OpenTelemetry compatible; no-op on `.NET Standard 2.0/2.1`) |
| **Targets & Deps** | `HeroSD-JWT`: `netstandard2.0/2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0` (`HeroCrypt` only on `net9+`). `HeroSD-JWT.AspNetCore`: `net8.0–net11.0` (lockstep version) |

## Feature Highlights

### ASP.NET Core Authentication (JWKS + SD-JWT VC + Status List)

```csharp
using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.VerifiableCredentials;

builder.Services
    .AddSdJwtServices()
    .AddSdJwtJwksKeyResolver(opts =>
    {
        opts.JwksUri = new Uri("https://issuer.example.com/.well-known/jwks.json");
        opts.AllowedHosts = ["issuer.example.com"];
    })
    .AddSdJwtHttpStatusListProvider(opts =>
    {
        opts.AllowedHosts = ["status.example.com"];
    });

builder.Services
    .AddAuthentication(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME)
    .AddSdJwt(options =>
    {
        options.UseJwksKeyResolver = true;
        options.VerificationOptions.ExpectedIssuer = "https://issuer.example.com";
        options.VerifiableCredential = new SdJwtVcVerificationOptions
        {
            ExpectedVct = "https://credentials.example.com/identity",
            RequireStatusCheck = true
        };
    });
```

See the dedicated [HeroSD-JWT.AspNetCore README](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/src/HeroSdJwt.AspNetCore/README.md) for `AsyncKeyResolver`, `x5c`-only schemes, distributed atomic replay/revocation, and Native AOT `WebApplication.CreateSlimBuilder`.

### Nested Objects & Array Element Disclosure

```csharp
var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("sub", "user-456")
    .WithClaim("address", new Dictionary<string, object>
    {
        ["street"] = "123 Main Street",
        ["city"] = "Boston",
        ["geo"] = new Dictionary<string, object> { ["lat"] = 42.3601, ["lon"] = -71.0589 }
    })
    .WithClaim("degrees", new[] { "BS", "MS", "PhD" })
    .MakeSelective("address.street", "address.geo.lat", "degrees[2]")
    .SignWithEcdsa(privateKey)
    .Build();

var presentation = sdJwt.ToPresentation("address.street", "address.geo.lat", "degrees[2]");
var result = SdJwtVerifierBuilder.Create().Build().VerifyPresentation(presentation, publicKey);

var address = result.GetDisclosedObject("address"); // { "street": "123 Main Street", "geo": { "lat": 42.3601 } }
var degrees = result.GetDisclosedArray("degrees");  // [null, null, "PhD"]
```

### SD-JWT VC, Token Status List & JOSE `x5c`

```csharp
using HeroSdJwt.VerifiableCredentials;

var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("iss", "https://issuer.example.com")
    .WithClaim("sub", "holder-123")
    .WithVerifiableCredentialType("https://credentials.example.com/identity")
    .WithStatusListReference("https://status.example.com/lists/1", index: 0)
    .WithX509CertificateChain([leafCert, intermediateCert]) // leaf first
    .SignWith(issuerSigningKey)
    .Build();

var vcVerifier = new SdJwtVcVerifier(
    new SdJwtVcVerificationOptions
    {
        ExpectedVct = "https://credentials.example.com/identity",
        X5cValidation = new X5cValidationOptions { TrustedRootCertificates = [rootCert] },
        CoreOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedIssuer = "https://issuer.example.com"
        }
    });

var result = await vcVerifier.TryVerifyWithX5cAsync(presentation, cancellationToken: ct);
```

### RFC 9901 §8 JSON Serialization & Multi-Signature

```csharp
using HeroSdJwt.Serialization;

var flattenedJson = SdJwtJsonSerializer.SerializeFlattened(presentation);
var generalJson = SdJwtJsonSerializer.CreateGeneral(
    presentation,
    [secondSigningKey],
    additionalKeyIds: ["key-2"]);

var result = await SdJwtJsonSerializer.VerifyAsync(
    generalJson,
    verifier,
    [primaryVerificationKey, secondVerificationKey],
    cancellationToken: ct);
```

### Native AOT Typed Claims & OpenTelemetry

```csharp
using System.Text.Json.Serialization;
using HeroSdJwt.Diagnostics;

// AOT-safe source-generated claim serialization (no reflection fallback)
var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("sub", "user-123")
    .WithClaim("profile", new Profile("Alice", 30), AppJsonContext.Default.Profile)
    .MakeSelective("profile")
    .SignWith(signingKeyHandle) // reusable lock-free ref-counted SdJwtSigningKey
    .Build();

// Zero-dependency OpenTelemetry wiring (.NET 8+)
builder.Services.AddOpenTelemetry()
    .WithMetrics(m => m.AddMeter(SdJwtTelemetry.METER_NAME))
    .WithTracing(t => t.AddSource(SdJwtTelemetry.ACTIVITY_SOURCE_NAME));

internal sealed record Profile(string Name, int Age);

[JsonSerializable(typeof(Profile))]
internal sealed partial class AppJsonContext : JsonSerializerContext;
```

## Security & Performance Architecture

- **Fail-closed defaults**: `ExpectedKeyType` defaults to `Asymmetric` (pass `VerificationKeyType.Symmetric` explicitly for `HS*`); `"none"` is rejected regardless of casing; `exp` is added (+5 min) and required by default; key binding requires an explicit `ExpectedKeyBindingAudience` decoupled from issuer `aud`.
- **Constant-time & zeroized**: digests, `sd_hash`, `nonce`, `vct#integrity`, and terminal `x5c` roots use `CryptographicOperations.FixedTimeEquals`; pooled `ArrayPool<byte>.Shared` buffers are wiped with `CryptographicOperations.ZeroMemory` before return; `SdJwtSigningKey` / `SdJwtVerificationKey` use lock-free ref-counted disposal.
- **Hardened parsers & network boundaries**: recursive duplicate-key and unpaired-surrogate guards, zip-bomb bounded RFC 1950 ZLib decompression with explicit Adler-32 trailer checks, SSRF/private-IP/DNS-rebinding `JwksUriGuard` with redirects disabled, and strict `x5c` CA/KeyUsage/self-signed/SAN enforcement.
- **Near-zero-allocation hot paths**: zero-allocation `ReadOnlySpan<char>` preflight (`TryPreflightPresentationSpan`) on `SdJwtVerifier`, `SdJwtPresenter.TryFormatPresentation`, `Base64UrlEncoder.TryEncode`/`TryDecodeBytes`, Span-based `VerificationKeyResolver`, cached kid-less JWT headers, and `ValueTask<VerificationResult>` async APIs. Benchmark suites live in [benchmarks/HeroSdJwt.Benchmarks](https://github.com/KoalaFacts/HeroSD-JWT/tree/main/benchmarks/HeroSdJwt.Benchmarks).

## Requirements & Compatibility

- **`HeroSD-JWT` consumers**: `netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, and `net11.0`. On `net9.0–net11.0` the only dependency is `HeroCrypt` (Apache-2.0); `net8.0` adds `Microsoft.Bcl.Memory`; `netstandard2.0/2.1` add official Microsoft BCL polyfills (`Microsoft.Bcl.Memory`, `Microsoft.Bcl.TimeProvider`, `System.Formats.Asn1`, and `System.Text.Json`).
- **`HeroSD-JWT.AspNetCore` consumers**: `net8.0`, `net9.0`, `net10.0`, and `net11.0` (shipped in lockstep with `HeroSD-JWT`).
- **Source builds**: requires exact **.NET SDK 11.0.100** pinned in [global.json](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/global.json).
- **Upgrading**: coming from 2.x? See the [2.x → 3.0 Upgrade Guide](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/upgrading-to-3.0.md) (or [1.1.7 → 2.0](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/upgrading-to-2.0.md)). All 3.x minor releases (`3.1.0`, `3.2.0`) are strictly additive with zero breaking changes.

## Documentation

- **[Getting Started](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/getting-started.md)** — Installation and core workflows
- **[SD-JWT VC, Token Status List & JWKS](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/sd-jwt-vc-and-jwks.md)** — `dc+sd-jwt`, `statuslist+jwt`, and auto-rotating JWKS
- **[JSON Serialization, `x5c`, ASP.NET Core VC & Observability](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/json-serialization-x5c-observability.md)** — RFC 9901 §8 JSON, X.509 chains, VC auth, and OpenTelemetry metrics
- **[Authentication Policy & Custom Verifiers](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/authentication-policy.md)** — Scheme policy isolation and `ISdJwtVerifierFactory`
- **[Distributed Replay Protection & Revocation](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/distributed-replay-protection.md)** — `IAtomicDistributedCache` & `IAtomicRevocationCache` contracts
- **[Examples](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/examples.md)** · **[API Reference](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/api-reference.md)** · **[Security Guide](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/security.md)** · **[Security Policy](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/SECURITY.md)**
- **[Changelog](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/CHANGELOG.md)** · **[Roadmap](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/contributors/roadmap.md)** · **[Contributing](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/CONTRIBUTING.md)**

## License & References

MIT License — see [LICENSE](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/LICENSE).

- [IETF RFC 9901: Selective Disclosure for JWTs (SD-JWT)](https://www.rfc-editor.org/rfc/rfc9901.html)
- [RFC 7800: Proof-of-Possession Key Semantics for JWTs](https://www.rfc-editor.org/rfc/rfc7800.html)
- [Repository](https://github.com/KoalaFacts/HeroSD-JWT) · [Issues](https://github.com/KoalaFacts/HeroSD-JWT/issues) · [Discussions](https://github.com/KoalaFacts/HeroSD-JWT/discussions)
