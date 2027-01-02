# JSON Serialization, `x5c`, ASP.NET Core VC & Observability (v3.2.0+)

HeroSD-JWT v3.2.0 adds strictly additive, zero-new-dependency, 100% Native AOT compatible support for:

- **RFC 9901 §8 SD-JWT JSON Serialization**: Flattened (§8.2) and General multi-signature (§8.1) serialization, parsing, and fail-closed verification.
- **JOSE `x5c` X.509 Certificate Chains**: issuance via `WithX509CertificateChain` and explicit root-pinned chain validation with issuer SAN binding.
- **ASP.NET Core Native JWKS, `AsyncKeyResolver` & SD-JWT VC Authentication**: first-class integration on `SdJwtAuthenticationOptions` / `SdJwtAuthenticationHandler`.
- **Zero-Dependency BCL Observability**: OpenTelemetry-compatible `Meter` and `ActivitySource` via `HeroSdJwt.Diagnostics.SdJwtTelemetry` (no-op on `.NET Standard 2.0/2.1`).

All APIs below are opt-in and preserve full v3.0.0 / v3.1.0 compatibility.

## RFC 9901 §8 JSON Serialization (Flattened & General Multi-Signature)

```csharp
using HeroSdJwt.Cryptography;
using HeroSdJwt.Primitives;
using HeroSdJwt.Serialization;

// Convert a compact presentation to Flattened JSON (§8.2)
var flattenedJson = SdJwtJsonSerializer.SerializeFlattened(presentation);

// Create a General multi-signature JSON document (§8.1) over the same payload
var generalJson = SdJwtJsonSerializer.CreateGeneral(
    presentation,
    [secondSigningKey],
    additionalKeyIds: ["key-2"]);

// Append another signature to a parsed or constructed document
var doc = SdJwtJsonSerializer.Parse(generalJson);
var expandedDoc = SdJwtJsonSerializer.AddSignature(doc, thirdSigningKey, keyId: "key-3");
var expandedJson = SdJwtJsonSerializer.SerializeGeneral(expandedDoc);

// Verify single-signature documents (Flattened or 1-signature General)
var singleResult = await SdJwtJsonSerializer.VerifyAsync(
    flattenedJson,
    verifier,
    primaryVerificationKey,
    cancellationToken: ct);

// Verify multi-signature documents (every signature entry is verified fail-closed)
var multiResult = await SdJwtJsonSerializer.VerifyAsync(
    generalJson,
    verifier,
    [primaryVerificationKey, secondVerificationKey],
    cancellationToken: ct);

// Or resolve each signature's 'kid' via a zero-allocation VerificationKeyResolver
var resolvedResult = await SdJwtJsonSerializer.TryVerifyAsync(
    generalJson,
    verifier,
    keyId => keys.GetValueOrDefault(keyId.ToString()),
    cancellationToken: ct);
```

### Security Invariants

- Rejects mixed General (`signatures`) and Flattened (`protected`/`signature`/`header`) documents.
- Rejects misplaced top-level `disclosures` or `kb_jwt` members (must live inside unprotected `header`).
- Rejects recursive duplicate or invalid UTF-16 JSON member names and duplicate `header.disclosures` across signature entries.
- Fails closed on multi-signature General documents if the single-key overload is used or if any signature fails verification.

## JOSE `x5c` X.509 Certificate Chains

```csharp
using HeroSdJwt.Issuance;
using HeroSdJwt.VerifiableCredentials;

// Issue an SD-JWT VC with an ordered X.509 chain (leaf certificate first)
var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("iss", "https://issuer.example.com")
    .WithClaim("sub", "holder-123")
    .WithVerifiableCredentialType("https://credentials.example.com/identity")
    .WithX509CertificateChain([leafCert, intermediateCert])
    .SignWith(issuerSigningKey)
    .Build();

// Verify using explicit root pinning and issuer SAN binding
var vcVerifier = new SdJwtVcVerifier(
    new SdJwtVcVerificationOptions
    {
        ExpectedVct = "https://credentials.example.com/identity",
        X5cValidation = new X5cValidationOptions
        {
            TrustedRootCertificates = [rootCert]
        },
        CoreOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedIssuer = "https://issuer.example.com"
        }
    });

var result = await vcVerifier.TryVerifyWithX5cAsync(presentation, cancellationToken: ct);
```

`WithX509CertificateChain` also accepts raw DER `byte[]` arrays if you do not already hold `X509Certificate2` instances.

### Security Defaults

- **Explicit root trust**: `AllowSystemTrustStore` defaults to `false`; uses `X509ChainTrustMode.CustomRootTrust` on `.NET 8+` and `ExtraStore` + `CryptographicOperations.FixedTimeEquals` terminal root verification on `.NET Standard 2.0/2.1`.
- **Leaf restrictions**: rejects CA leaves (`BasicConstraints CA=true`), missing `DigitalSignature` KeyUsage, and self-signed leaves (`RejectSelfSignedLeaf = true`).
- **Issuer SAN binding**: `RequireIssuerSanMatch = true` matches the credential `iss` claim against leaf URI/DNS SAN entries with RFC 3986 `AbsoluteUri` trailing-slash normalization; single-label wildcard DNS SANs are rejected by default (`AllowWildcardDnsSan = false`).
- **Offline by default**: `RevocationMode` defaults to `X509RevocationMode.NoCheck` to avoid implicit network calls; opt into `Offline` or `Online` when required.
- **Bounds**: `MaxChainLength` defaults to `10` (1–10) and `MaxCertificateBytes` defaults to `16 KiB` (128–65,536 bytes).

## ASP.NET Core: JWKS, `AsyncKeyResolver` & SD-JWT VC Authentication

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

- **Custom async resolvers**: set `options.AsyncKeyResolver` (`Func<string, CancellationToken, ValueTask<SdJwtVerificationKey?>>`) to resolve algorithm-pinned handles without blocking request threads.
- **`x5c`-only schemes**: configuring `options.VerifiableCredential.X5cValidation` satisfies the authentication handler's key-source requirement without needing `FallbackKey` or `KeyResolver`.
- **Policy enforcement**: in VC mode, `SdJwtVcVerificationOptions.CoreOptions` is locked to the scheme's `VerificationOptions`, and `kid` values are pre-validated via `JoseHeaderReader` + `KeyIdGuard.EnsureValid` before invoking resolvers.

## Zero-Dependency BCL Observability (OpenTelemetry Compatible)

HeroSD-JWT uses the built-in `System.Diagnostics.Metrics.Meter` and `System.Diagnostics.ActivitySource` APIs on `.NET 8+` with zero added package dependencies (no-op stubs on `.NET Standard 2.0/2.1`). When no listeners are attached, timestamps and activities are skipped completely.

```csharp
using HeroSdJwt.Diagnostics;

builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics.AddMeter(SdJwtTelemetry.METER_NAME))
    .WithTracing(tracing => tracing.AddSource(SdJwtTelemetry.ACTIVITY_SOURCE_NAME));
```

| Instrument | Type | Unit | Key Tags |
| --- | --- | --- | --- |
| `herosdjwt.verification.total` | Counter | `{verifications}` | `kind`, `result` (`valid`/`invalid`), `error` (when invalid) |
| `herosdjwt.verification.duration` | Histogram | `ms` | `kind`, `result`, `error` (when invalid) |
| `herosdjwt.jwks.cache` | Counter | `{lookups}` | `outcome` |
| `herosdjwt.statuslist.cache` | Counter | `{lookups}` | `outcome` |
| `herosdjwt.statuslist.checks` | Counter | `{checks}` | `status` |
| `herosdjwt.x5c.validations` | Counter | `{validations}` | `result` (`valid`/`invalid`) |
