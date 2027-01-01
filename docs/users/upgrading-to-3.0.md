# Upgrading from v2.x to v3.0.0

HeroSD-JWT **v3.0.0** is a Security-First, **100% Native AOT**, near-zero-allocation release. Both `HeroSD-JWT` and `HeroSD-JWT.AspNetCore` now ship together in lockstep from the same release pipeline.

## Summary of Breaking Changes

1. **`VerificationKeyType.Either` removed** — only `Symmetric` and `Asymmetric` are valid; `default(0)` fails closed.
2. **Strict RFC 7800 `cnf.jwk` JSON object only** — legacy Base64-encoded JWK strings are rejected.
3. **Decoupled `ExpectedKeyBindingAudience`** — required whenever key binding is enabled or validated; there is no fallback to issuer `ExpectedAudience` / `ExpectedAudiences`.
4. **Canonical unpadded Base64Url only** — padded/non-canonical Base64Url aliases are rejected in `Base64UrlEncoder`, `Digest`, and `DigestValidator`.
5. **RFC 8032 Ed25519 key generation** — `GenerateEd25519KeyPair()` now returns a 32-byte seed and 32-byte raw public key.
6. **100% Native AOT (reflection fallback removed)** — `JwtSigner.WriteValue` no longer falls back to reflection-based `JsonSerializer.SerializeToElement`. Use `SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>)`, primitives, `Dictionary<string, object>`, `IEnumerable`, `JsonElement`, or `JsonNode`.
7. **Unified `Constants.ReservedClaims` & sealed concrete types** — `Constants.ReservedClaims` is now `IReadOnlyCollection<string>` on all 6 TFMs (use `Constants.IsReservedClaim(string)`). Hot-path concrete classes are `sealed` (`SdJwtVerifier` remains unsealed for custom subclasses).
8. **`ValueTask<VerificationResult>` on async verification** — `ISdJwtVerifierAsync` and `SdJwtVerificationExtensions` async methods return `ValueTask<VerificationResult>` instead of `Task<VerificationResult>`.
9. **Fail-closed `SignatureValidator`, replay & revocation defaults** — `SignatureValidator.VerifyJwtSignature` defaults to `VerificationKeyType.Asymmetric` (pass `VerificationKeyType.Symmetric` explicitly for `HS*`); `ReplayProtectionOptions.Enabled` defaults to `true`; custom `IAtomicRevocationCache` implementations must implement `SetPermanentAsync`.
10. **Strict option & RFC 9901 §6.2 validation** — `ExpectedKeyBindingAudience` and `ExpectedNonce` are rejected when `RequireKeyBinding` is `false`; issuer/audience/nonce expectations reject empty/whitespace strings; `NestedClaimProcessor` keeps depth≥2 intermediate objects inline when not directly requested.

---

## Migration Examples

### 1. Update Package References

```bash
dotnet add package HeroSD-JWT --version 3.0.0
dotnet add package HeroSD-JWT.AspNetCore --version 3.0.0
```

### 2. Replace `VerificationKeyType.Either`

```csharp
// Before (v2.x)
var options = new SdJwtVerificationOptions
{
    ExpectedKeyType = VerificationKeyType.Either
};

// After (v3.0) — pick the exact key family
var options = new SdJwtVerificationOptions
{
    ExpectedKeyType = VerificationKeyType.Symmetric // or Asymmetric (default)
};
```

### 3. Configure `ExpectedKeyBindingAudience` Explicitly

```csharp
// Before (v2.x) — fell back to ExpectedAudience
var options = new SdJwtVerificationOptions
{
    RequireKeyBinding = true,
    ExpectedAudience = "https://api.example.com",
    ExpectedNonce = "nonce-123"
};

// After (v3.0) — decouple issuer aud and KB-JWT aud
var options = new SdJwtVerificationOptions
{
    RequireKeyBinding = true,
    ExpectedAudience = "https://api.example.com",           // optional issuer JWT aud
    ExpectedKeyBindingAudience = "https://rp.example.com",  // required KB-JWT aud
    ExpectedNonce = "nonce-123"
};
```

### 4. Replace Anonymous Objects with AOT-Safe Claim Values

```csharp
// Before (v2.x) — triggered reflection fallback
builder.WithClaim("profile", new { Name = "Alice", Tier = "gold" });

// After (v3.0) — use Dictionary<string, object>, JsonElement, JsonNode, or JsonTypeInfo<T>
builder.WithClaim("profile", new Profile("Alice", "gold"), AppJsonContext.Default.Profile);

[JsonSerializable(typeof(Profile))]
internal sealed partial class AppJsonContext : JsonSerializerContext;
internal sealed record Profile(string Name, string Tier);
```

### 5. Update `ISdJwtVerifierAsync` Callers and Mocks

```csharp
// Before (v2.x)
Task<VerificationResult> resultTask = verifier.TryVerifyPresentationAsync(presentation, key);

// After (v3.0)
VerificationResult result = await verifier.TryVerifyPresentationAsync(presentation, key);
// If you need a Task<VerificationResult> (e.g. Assert.ThrowsAsync):
Task<VerificationResult> asTask = verifier.TryVerifyPresentationAsync(presentation, key).AsTask();
```

---

## New v3.0.0 APIs (Recommended)

- **Reusable zero-alloc key handles** (powered by `HeroCrypt 1.6.0`):
  - `SdJwtSigningKey` (`FromHmac`, `FromRsa`, `FromEcdsa`, `FromEd25519`, `FromMlDsa` on `.NET 10+`)
  - `SdJwtVerificationKey` (`FromHmac`, `FromRsa`, `FromEcdsa`, `FromEd25519`, `FromMlDsa` on `.NET 10+`)
  - Wired into `JwtSigner`, `KeyBindingGenerator`, `SdJwtIssuerBuilder.SignWith(handle)`, `SignatureValidator`, `KeyBindingValidator`, and `SdJwtVerifier`.
- **Zero-alloc Span `kid` resolution**: `VerificationKeyResolver(ReadOnlySpan<char> keyId)`.
- **Public Span Base64Url helpers**: `Base64UrlEncoder.TryEncode`, `TryDecodeBytes`, `GetEncodedLength`, `GetMaxDecodedLength`.
- **Explicit key zeroization**: `KeyPair.ZeroPrivateKey()` and `SdJwtIssuerBuilder.ClearSigningKey()`.
- **Direct-caller & supply-chain hardening**: `JoseHeaderReader` recursively validates nested duplicate keys and unpaired UTF-16 surrogates; `KeyBindingValidator` rejects empty/whitespace `expectedAudience` and honors `SdJwtVerificationOptions.ClockSkew`; `DisclosureClaimPathMapper` and `SdJwtAuthenticationHandler` enforce structural claim-path provenance and reject root reserved claims; disposed handles fail fast with `ObjectDisposedException` (also propagated through `TryVerifyPresentation*`); `SdJwtVerifier` checks duplicate disclosures before invoking remote `keyResolver` and enforces `verificationKey.KeyType == ExpectedKeyType`. Build pipelines enforce `<NuGetAudit>` (`all`/`low`, `NU1901`–`NU1904` as errors), root `NuGet.Config` `<packageSourceMapping>`, least-privilege permissions, and `persist-credentials: false`.
