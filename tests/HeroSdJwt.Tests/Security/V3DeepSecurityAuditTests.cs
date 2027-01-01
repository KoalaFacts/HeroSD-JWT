using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Regression tests verifying fixes from the v3.0.0 deep red-team security audit.
/// </summary>
public class V3DeepSecurityAuditTests
{
    private static readonly byte[] _hmacKey = [.. Enumerable.Range(1, 32).Select(static i => (byte)i)];

    [Theory]
    [InlineData("sub")]
    [InlineData("jti")]
    [InlineData("iss")]
    [InlineData("aud")]
    [InlineData("exp")]
    [InlineData("nbf")]
    [InlineData("iat")]
    [InlineData("cnf")]
    public void Verifier_RejectsSelectivelyDisclosedReservedClaimAtRoot(string claimName)
    {
        var disclosure = Base64UrlEncoder.Encode($"[\"salt-value\",\"{claimName}\",\"injected\"]");
        var digest = new DigestCalculator().ComputeDigest(disclosure, HashAlgorithm.Sha256);
        var payload = $"{{\"exp\":4102444800,\"_sd\":[\"{digest}\"]}}";
        var presentation = BuildSignedHs256Presentation(payload, [disclosure]);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.MalformedDisclosure, result.Errors);
    }

    [Fact]
    public void Verifier_RejectsSdArrayInsideCnfClaim()
    {
        var disclosure = Base64UrlEncoder.Encode(/*lang=json,strict*/ """["salt-value","kid","evil-kid"]""");
        var digest = new DigestCalculator().ComputeDigest(disclosure, HashAlgorithm.Sha256);
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = holder.ExportParameters(false);
        var jwkX = Base64UrlEncoder.Encode(p.Q.X!);
        var jwkY = Base64UrlEncoder.Encode(p.Q.Y!);
        var payload = $"{{\"exp\":4102444800,\"cnf\":{{\"jwk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{jwkX}\",\"y\":\"{jwkY}\"}},\"_sd\":[\"{digest}\"]}}}}";
        var presentation = BuildSignedHs256Presentation(payload, [disclosure]);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.MalformedDisclosure, result.Errors);
    }

    [Fact]
    public void Verifier_RejectsEmptyStringRootKeyContainingSdControls()
    {
        var disclosure = Base64UrlEncoder.Encode(/*lang=json,strict*/ """["salt-value","role","admin"]""");
        var digest = new DigestCalculator().ComputeDigest(disclosure, HashAlgorithm.Sha256);
        var payload = $"{{\"exp\":4102444800,\"role\":\"user\",\"\":{{\"_sd\":[\"{digest}\"]}}}}";
        var presentation = BuildSignedHs256Presentation(payload, [disclosure]);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.MalformedDisclosure, result.Errors);
    }

    [Fact]
    public void SignatureValidator_DefaultsToAsymmetric_RejectingHmacConfusion()
    {
        var (rsaPrivate, rsaPublic) = KeyGenerator.Instance.GenerateRsaKeyPair();
        _ = rsaPrivate;
        // Sign an HS256 JWT using the public RSA SPKI bytes as the HMAC secret.
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""");
        var payload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"sub":"attacker"}""");
        var signingInput = $"{header}.{payload}";
        var forgedSig = Base64UrlEncoder.Encode(
            HMACSHA256.HashData(rsaPublic, System.Text.Encoding.UTF8.GetBytes(signingInput)));
        var forgedJwt = $"{signingInput}.{forgedSig}";

        var validator = new SignatureValidator();
        Assert.Throws<AlgorithmConfusionException>(() => validator.VerifyJwtSignature(forgedJwt, rsaPublic));
        Assert.True(validator.VerifyJwtSignature(forgedJwt, rsaPublic, VerificationKeyType.Symmetric));
    }

    [Fact]
    public void Verifier_DirectKeyBlocksAlgNoneBeforeCustomSignatureValidator()
    {
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"none","typ":"JWT"}""");
        var payload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"exp":4102444800,"sub":"attacker"}""");
        var presentation = $"{header}.{payload}.~";
        var customValidator = new AcceptingSignatureValidator();
        var verifier = new SdJwtVerifier(
            new SdJwtVerificationOptions { ExpectedKeyType = VerificationKeyType.Asymmetric },
            new EcPublicKeyConverter(),
            customValidator,
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator());

        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.AlgorithmConfusion, result.Errors);
        Assert.Equal(0, customValidator.CallCount);
    }

    [Fact]
    public void ClaimPath_RejectsExcessiveDottedDepth()
    {
        var deepPath = string.Join(".", Enumerable.Range(0, ClaimPath.MAX_PATH_DEPTH + 1).Select(static i => $"p{i}"));
        Assert.Throws<ArgumentException>(() => ClaimPath.Parse(deepPath));
    }

    [Fact]
    public void VerificationResult_OpaqueDottedAndBracketedClaimsDoNotInjectIntoReconstruction()
    {
        var presentation = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-1")
            .WithClaim("address.street", "Injected")
            .WithClaim("roles[0]", "admin")
            .MakeSelective("address.street", "roles[0]")
            .SignWithHmac(_hmacKey)
            .Build();

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var result = verifier.VerifyPresentation(presentation.ToPresentation("address.street", "roles[0]"), _hmacKey);
        Assert.True(result.IsValid);
        Assert.Null(result.GetDisclosedObject("address"));
        Assert.Null(result.GetDisclosedArray("roles"));
        Assert.Empty(result.GetReconstructibleClaims());
        Assert.Equal("Injected", result.DisclosedClaims["address.street"].GetString());
        Assert.Equal("admin", result.DisclosedClaims["roles[0]"].GetString());
    }

    [Fact]
    public void NestedClaimProcessor_Depth2PreservesNonSelectiveSiblingClaimsInPayload()
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "user-1",
            ["employment"] = new Dictionary<string, object>
            {
                ["verification"] = new Dictionary<string, object>
                {
                    ["status"] = "revoked",
                    ["salary"] = 100000
                }
            }
        };

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaims(claims)
            .MakeSelective("employment.verification.salary")
            .SignWithHmac(_hmacKey)
            .Build();

        using var payloadDoc = JsonDocument.Parse(Base64UrlEncoder.DecodeString(sdJwt.Jwt.Split('.')[1]));
        var verificationObj = payloadDoc.RootElement.GetProperty("employment").GetProperty("verification");
        Assert.Equal("revoked", verificationObj.GetProperty("status").GetString());
        Assert.True(verificationObj.TryGetProperty("_sd", out _));
        Assert.False(verificationObj.TryGetProperty("salary", out _));
    }

    [Fact]
    public void Verifier_RecursiveDisclosurePreservesPlaintextSiblingsAndStripsSdControls()
    {
        var innerDisclosure = Base64UrlEncoder.Encode(/*lang=json,strict*/ """["s1","street","123 Main"]""");
        var innerDigest = new DigestCalculator().ComputeDigest(innerDisclosure, HashAlgorithm.Sha256);
        var outerDisclosure = Base64UrlEncoder.Encode($"{{\"city\":\"Boston\",\"_sd\":[\"{innerDigest}\"]}}".Replace("{", "[\"s2\",\"address\",{").Replace("}", "}]"));
        var outerDigest = new DigestCalculator().ComputeDigest(outerDisclosure, HashAlgorithm.Sha256);
        var payload = $"{{\"exp\":4102444800,\"_sd\":[\"{outerDigest}\"]}}";
        var presentation = BuildSignedHs256Presentation(payload, [outerDisclosure, innerDisclosure]);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var result = verifier.VerifyPresentation(presentation, _hmacKey);
        Assert.True(result.IsValid);
        var address = result.GetDisclosedObject("address");
        Assert.NotNull(address);
        Assert.Equal("Boston", address.Value.GetProperty("city").GetString());
        Assert.Equal("123 Main", address.Value.GetProperty("street").GetString());
        Assert.False(address.Value.TryGetProperty("_sd", out _));
    }

    [Fact]
    public async Task InMemoryRevocationStore_NeverReturnsFalseForRevokedEntryDuringDispose()
    {
        var ct = TestContext.Current.CancellationToken;
        for (var iteration = 0; iteration < 50; iteration++)
        {
            var store = new InMemoryRevocationStore();
            await store.RevokeKeyAsync("compromised-kid", ct);

            var sawFalse = false;
            var reader = Task.Run(async () =>
            {
                while (true)
                {
                    try
                    {
                        var revoked = await store.IsKeyRevokedAsync("compromised-kid", ct);
                        if (!revoked)
                        {
                            sawFalse = true;
                            return;
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                        return;
                    }
                }
            }, ct);

            store.Dispose();
            await reader;
            Assert.False(sawFalse, "InMemoryRevocationStore must never return false for a revoked key during Dispose()");
        }
    }

    [Fact]
    public void Base64UrlEncoder_GetEncodedLengthRejectsOverflow()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Base64UrlEncoder.GetEncodedLength(1_610_612_736));
        Assert.Throws<ArgumentOutOfRangeException>(() => Base64UrlEncoder.GetEncodedLength(int.MaxValue));
    }

    [Fact]
    public void EcPublicKeyConverter_FromJwkDictionaryRejectsOversizedAndLoneSurrogateCoordinates()
    {
        var converter = new EcPublicKeyConverter();
        using var oversizedDoc = JsonDocument.Parse($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{new string('A', 600)}\",\"y\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}");
        var oversizedDict = new Dictionary<string, object>
        {
            ["kty"] = oversizedDoc.RootElement.GetProperty("kty"),
            ["crv"] = oversizedDoc.RootElement.GetProperty("crv"),
            ["x"] = oversizedDoc.RootElement.GetProperty("x"),
            ["y"] = oversizedDoc.RootElement.GetProperty("y")
        };
        Assert.Throws<ArgumentException>(() => converter.FromJwkObject(oversizedDict));

        using var surrogateDoc = JsonDocument.Parse(/*lang=json,strict*/ """{"kty":"\uD800","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""");
        var surrogateDict = new Dictionary<string, object>
        {
            ["kty"] = surrogateDoc.RootElement.GetProperty("kty"),
            ["crv"] = surrogateDoc.RootElement.GetProperty("crv"),
            ["x"] = surrogateDoc.RootElement.GetProperty("x"),
            ["y"] = surrogateDoc.RootElement.GetProperty("y")
        };
        Assert.Throws<ArgumentException>(() => converter.FromJwkObject(surrogateDict));
    }

    [Fact]
    public void VerificationOptions_RejectsWhitespaceAndUnrequiredKeyBindingPolicy()
    {
        Assert.Throws<ArgumentException>(() => new SdJwtVerificationOptions { ExpectedIssuer = "  " }.Validate());
        Assert.Throws<ArgumentException>(() => new SdJwtVerificationOptions { ExpectedAudience = "" }.Validate());
        Assert.Throws<ArgumentException>(() => new SdJwtVerificationOptions
        {
            RequireKeyBinding = false,
            ExpectedKeyBindingAudience = "https://rp.example",
            ExpectedNonce = "nonce-1"
        }.Validate());
    }

    [Fact]
    public void KeyBindingValidator_HonorsZeroClockSkew()
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderPriv = holder.ExportPkcs8PrivateKey();
        var holderPub = holder.ExportSubjectPublicKeyInfo();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var futureTime = new FixedTimeProvider(now.AddSeconds(10));
        var kbJwt = new KeyBindingGenerator(futureTime).CreateKeyBindingJwt(
            holderPriv, "sd-hash", "https://rp.example", "nonce-1");

        var validator = new KeyBindingValidator(new FixedTimeProvider(now));
        Assert.False(validator.ValidateKeyBinding(kbJwt, holderPub, "sd-hash", ["https://rp.example"], "nonce-1", TimeSpan.Zero));
        Assert.True(validator.ValidateKeyBinding(kbJwt, holderPub, "sd-hash", ["https://rp.example"], "nonce-1", TimeSpan.FromSeconds(15)));
    }

    [Fact]
    public void SdJwtIssuer_RejectsOutOfRangeExpAndUnsafeCnf()
    {
        var issuer = TestHelpers.CreateIssuer();
        var badExp = new Dictionary<string, object>
        {
            ["sub"] = "u1",
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()
        };
        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(badExp, [], _hmacKey, HashAlgorithm.Sha256));

        var cnfWithPrivateKey = new Dictionary<string, object>
        {
            ["sub"] = "u1",
            ["cnf"] = new Dictionary<string, object>
            {
                ["jwk"] = new Dictionary<string, object>
                {
                    ["kty"] = "EC",
                    ["crv"] = "P-256",
                    ["d"] = "secret"
                }
            }
        };
        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(cnfWithPrivateKey, [], _hmacKey, HashAlgorithm.Sha256));
    }

    [Fact]
    public async Task InMemoryJtiCache_RejectsOversizedIdentifiers()
    {
        using var cache = new InMemoryJtiCache(new ReplayProtectionOptions());
        var huge = new string('x', Constants.MAX_JWT_SIZE_BYTES + 1);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            cache.TryAddAsync(huge, "j1", TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            cache.TryAddAsync("iss", huge, TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken));
    }

#if NET10_0_OR_GREATER
    [Fact]
    public void MlDsa_RejectsRaw32ByteSeedAsPkcs8()
    {
        var rawSecret = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromMlDsa(rawSecret, SignatureAlgorithm.MLDSA65));
    }
#endif

    private static string BuildSignedHs256Presentation(string payloadJson, IReadOnlyList<string> disclosures)
    {
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""");
        var payload = Base64UrlEncoder.Encode(payloadJson);
        var signingInput = $"{header}.{payload}";
        var sig = Base64UrlEncoder.Encode(HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(signingInput)));
        return disclosures.Count == 0
            ? $"{signingInput}.{sig}~"
            : $"{signingInput}.{sig}~{string.Join("~", disclosures)}~";
    }

    private sealed class AcceptingSignatureValidator : ISignatureValidator
    {
        public int CallCount { get; private set; }
        public bool VerifyJwtSignature(string jwt, byte[] publicKey) { CallCount++; return true; }
        public bool VerifyJwtSignature(string jwt, KeyResolver? keyResolver, byte[]? fallbackKey = null) { CallCount++; return true; }
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
}
