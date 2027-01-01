# SD-JWT VC, Token Status List & JWKS (v3.1.0+)

HeroSD-JWT v3.1.0 adds strictly additive, zero-new-dependency, 100% Native AOT compatible support for:

- **SD-JWT VC** (`draft-ietf-oauth-sd-jwt-vc`): `dc+sd-jwt` media type (with opt-in legacy `vc+sd-jwt`), non-selective `vct`, constant-time `vct#integrity` (SRI), and `status.status_list` references.
- **Token Status List** (`draft-ietf-oauth-status-list`): `statuslist+jwt` creation/verification and 1/2/4/8-bit LSB-first ZLib-compressed bitstrings with bounded decompression and explicit Adler-32 trailer checks across `.NET Standard 2.0/2.1` through `.NET 11`.
- **RFC 7517 JWKS**: zero-dependency `JwksParser` / `JwksDocument` and ASP.NET Core auto-rotating `JwksKeyResolver`.
- **Hardened HTTP Status List Provider**: ASP.NET Core `HttpStatusListProvider` reusing `JwksUriGuard` for SSRF, private-network, and DNS-rebinding protection.

All APIs below are opt-in and preserve full v3.0.0 compatibility.

## Issuing an SD-JWT VC and Status List Token

```csharp
using HeroSdJwt.Cryptography;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;

var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);

const string statusUri = "https://status.example.com/lists/1";

// Create a signed Token Status List JWT (typ: "statuslist+jwt")
var statusListJwt = StatusListToken.Create(
    statusUri,
    [TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended],
    bits: 2,
    issuerSign,
    issuer: "https://issuer.example.com",
    expiresAt: DateTimeOffset.UtcNow.AddHours(1),
    timeToLive: TimeSpan.FromMinutes(10));

// Issue an SD-JWT VC (typ: "dc+sd-jwt"; vct, vct#integrity, and status cannot be selective)
var sdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("iss", "https://issuer.example.com")
    .WithClaim("sub", "holder-123")
    .WithClaim("given_name", "Ada")
    .WithVerifiableCredentialType("https://credentials.example.com/identity")
    .WithStatusListReference(statusUri, index: 0)
    .MakeSelective("given_name")
    .SignWith(issuerSign)
    .Build();

var presenter = new SdJwtPresenter();
var presentation = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["given_name"]));
```

## Verifying an SD-JWT VC with Status Checks

```csharp
var verifier = new SdJwtVcVerifier(
    new SdJwtVcVerificationOptions
    {
        ExpectedVct = "https://credentials.example.com/identity",
        // AllowLegacyMediaType = true, // Opt-in for legacy "vc+sd-jwt"
        RequireStatusCheck = true,
        CoreOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedIssuer = "https://issuer.example.com"
        }
    },
    statusListProvider);

var result = await verifier.TryVerifyAsync(presentation, issuerVerify, cancellationToken: ct);
if (!result.IsValid)
{
    // result.TokenStatus distinguishes TokenStatus.Invalid (1) vs TokenStatus.Suspended (2)
    // when rejection comes from the status list.
}
```

### Security Defaults

- **Non-selective VC claims**: `SdJwtIssuerBuilder.Build()` and `SdJwtVcVerifier` reject selectively disclosed `vct`, `vct#integrity`, and `status`.
- **SRI integrity check**: when `ExpectedVctIntegrity` is configured, `vct#integrity` must match canonical `sha256-` / `sha384-` / `sha512-` Base64 and is verified with `CryptographicOperations.FixedTimeEquals`.
- **Status list binding**: `sub` must exactly match `status.status_list.uri`; `iss` must match the credential's `iss` by default (`RequireStatusListIssuerMatch = true`, overridable with `ExpectedStatusListIssuer`).
- **Fail-closed defaults**: `Invalid` (`1`), `Suspended` (`2`), unknown/application-specific values (`>= 3`), out-of-bounds indices, and provider outages (`StatusListFailureMode = RevocationFailureMode.FailClosed`) fail verification.
- **Zip-bomb protection**: `StatusListBitstring.Decode` defaults to `64 KiB` compressed and `1 MiB` decompressed limits and rejects malformed headers, `FDICT` preset dictionaries, and Adler-32 checksum mismatches.

## ASP.NET Core: Auto-Rotating JWKS & HTTP Status List Provider

```csharp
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
        opts.MaxResponseBytes = 131_072; // 128 KiB default
        opts.MaxCachedLists = 256;
    });
```

Both registrations configure hardened named `HttpClient` instances with:

- `AllowAutoRedirect = false` (3xx responses fail rather than silently redirecting).
- `JwksUriGuard` blocking non-HTTPS URIs (`RequireHttps = true`), userinfo credentials, hosts outside `AllowedHosts`, loopback/RFC 1918/link-local/CGNAT/ULA/IPv4-mapped addresses, and DNS rebinding (`SocketsHttpHandler.ConnectCallback`).
- Bounded streaming reads respecting `MaxResponseBytes` and `Cache-Control` caching (`no-store`/`no-cache` bypass caching in `HttpStatusListProvider`).

## Direct JWKS Parsing (Core Library)

```csharp
using HeroSdJwt.Cryptography.Jwks;

using var jwks = JwksParser.Parse(jwksJson);
if (jwks.TryGetVerificationKey("key-2027-01".AsSpan(), out var verificationKey) &&
    verificationKey is not null)
{
    // Pass reusable SdJwtVerificationKey directly to SdJwtVerifier / SdJwtVcVerifier.
}
```

`JwksParser` rejects private key parameters (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`), symmetric `oct` keys (by default), duplicate `kid` entries, duplicate or invalid UTF-16 JSON member names, curve/algorithm mismatches, weak RSA moduli, and off-curve EC points.
