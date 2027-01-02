# HeroSD-JWT.AspNetCore

[![NuGet Version](https://img.shields.io/nuget/v/HeroSD-JWT.AspNetCore.svg?style=flat-square&logo=nuget&label=NuGet)](https://www.nuget.org/packages/HeroSD-JWT.AspNetCore/)
[![NuGet Downloads](https://img.shields.io/nuget/dt/HeroSD-JWT.AspNetCore.svg?style=flat-square&logo=nuget&label=Downloads)](https://www.nuget.org/packages/HeroSD-JWT.AspNetCore/)
[![Build Status](https://img.shields.io/github/actions/workflow/status/KoalaFacts/HeroSD-JWT/ci.yml?branch=main&style=flat-square&logo=github&label=Build)](https://github.com/KoalaFacts/HeroSD-JWT/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0%20%7C%209.0%20%7C%2010.0%20%7C%2011.0-512BD4?style=flat-square&logo=.net)](https://dotnet.microsoft.com/)
[![Native AOT 100% compatible](https://img.shields.io/badge/Native%20AOT-100%25%20compatible-brightgreen?style=flat-square)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)

ASP.NET Core authentication middleware, dependency injection, auto-rotating SSRF-hardened JWKS, HTTP Token Status List verification, JOSE `x5c` chain auth, and atomic distributed replay/revocation adapters for [HeroSD-JWT](https://www.nuget.org/packages/HeroSD-JWT/) (**IETF RFC 9901 SD-JWT & SD-JWT VC**).

**100% Native AOT compatible** on `.NET 8.0–11.0` with zero `IL2026`/`IL3050` suppressions.

```bash
dotnet add package HeroSD-JWT.AspNetCore
```

## Quick Start (`Program.cs`)

```csharp
using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.VerifiableCredentials;

var builder = WebApplication.CreateSlimBuilder(args);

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

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/me", (HttpContext ctx) =>
    new { Sub = ctx.User.FindFirst("sub")?.Value, Email = ctx.User.FindFirst("email")?.Value })
    .RequireAuthorization();

app.Run();
```

## Common Configurations

### Custom `AsyncKeyResolver` or Static `FallbackKey`

```csharp
builder.Services
    .AddAuthentication(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME)
    .AddSdJwt(options =>
    {
        // Resolve algorithm-pinned SdJwtVerificationKey handles without blocking
        options.AsyncKeyResolver = (kid, ct) => myKeyStore.FindAsync(kid, ct);
        // Or provide a static key when tokens omit 'kid'
        options.FallbackKey = issuerPublicKeySpki;
        options.VerificationOptions.ExpectedIssuer = "https://issuer.example.com";
    });
```

### JOSE `x5c` Certificate Chain Authentication

```csharp
builder.Services
    .AddAuthentication(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME)
    .AddSdJwt(options =>
    {
        options.VerificationOptions.ExpectedIssuer = "https://issuer.example.com";
        options.VerifiableCredential = new SdJwtVcVerificationOptions
        {
            ExpectedVct = "https://credentials.example.com/identity",
            X5cValidation = new X5cValidationOptions
            {
                TrustedRootCertificates = [trustedRootCert]
            }
        };
    });
```

Configuring `VerifiableCredential.X5cValidation` satisfies the key-source requirement without needing `KeyResolver` or `FallbackKey`.

### Atomic Distributed Replay Protection & Revocation

```csharp
// ApplicationAtomicCache must implement IAtomicDistributedCache
// (and IAtomicRevocationCache for non-expiring/JTI revocation).
builder.Services.AddSingleton<IDistributedCache, ApplicationAtomicCache>();
builder.Services
    .AddSdJwtServices()
    .AddSdJwtDistributedReplayProtection()
    .AddSdJwtDistributedRevocation();
```

Ordinary `IDistributedCache` implementations are rejected for atomic replay admission (get-then-set cannot prevent concurrent replay). See [Distributed Replay & Revocation](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/distributed-replay-protection.md).

### OpenTelemetry Observability (`.NET 8+`)

```csharp
using HeroSdJwt.Diagnostics;

builder.Services.AddOpenTelemetry()
    .WithMetrics(m => m.AddMeter(SdJwtTelemetry.METER_NAME))
    .WithTracing(t => t.AddSource(SdJwtTelemetry.ACTIVITY_SOURCE_NAME));
```

Emits `herosdjwt.verification.total`, `herosdjwt.verification.duration`, `herosdjwt.jwks.cache`, `herosdjwt.statuslist.cache`, `herosdjwt.statuslist.checks`, and `herosdjwt.x5c.validations` using built-in BCL APIs with zero extra package dependencies.

## Security & Native AOT Highlights

- **SSRF & DNS-rebinding protection**: both `AddSdJwtJwksKeyResolver` and `AddSdJwtHttpStatusListProvider` enforce `JwksUriGuard` (HTTPS only, `AllowedHosts` allow-list, private/link-local/CGNAT/ULA/IPv4-mapped IP blocking, `AllowAutoRedirect = false`, bounded streaming reads, and single-flight coalescing).
- **Per-scheme policy isolation**: `AddSdJwt` applies each scheme's complete `VerificationOptions` through `ISdJwtVerifierFactory`, locks `VerifiableCredential.CoreOptions` to `VerificationOptions` in VC mode, and pre-validates `kid` before invoking resolvers.
- **Native AOT & lockstep releases**: declares `<IsAotCompatible>true</IsAotCompatible>` on `net8.0–net11.0`, verified in CI with `WebApplication.CreateSlimBuilder` and `PublishAot=true`, and ships in lockstep with `HeroSD-JWT`.

## Documentation

- **[HeroSD-JWT Core README](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/README.md)** — Full RFC 9901 library overview and quick start
- **[SD-JWT VC, Token Status List & JWKS](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/sd-jwt-vc-and-jwks.md)**
- **[JSON Serialization, `x5c`, ASP.NET Core VC & Observability](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/json-serialization-x5c-observability.md)**
- **[Authentication Policy & Custom Verifiers](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/authentication-policy.md)**
- **[Distributed Replay Protection & Revocation](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/docs/users/distributed-replay-protection.md)**
- **[Security Policy](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/SECURITY.md)** · **[Changelog](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/CHANGELOG.md)** · **[MIT License](https://github.com/KoalaFacts/HeroSD-JWT/blob/main/LICENSE)**
