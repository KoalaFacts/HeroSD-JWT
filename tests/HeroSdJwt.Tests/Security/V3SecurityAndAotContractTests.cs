using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

[JsonSerializable(typeof(V3SecurityAndAotContractTests.AotProfileClaim))]
internal sealed partial class V3ContractJsonContext : JsonSerializerContext;

/// <summary>
/// Contract tests pinning v3.0.0 Wave A security-first defaults and 100% Native AOT invariants.
/// </summary>
public sealed class V3SecurityAndAotContractTests
{
    [Fact]
    public void Should_RejectUndefinedVerificationKeyType_IncludingDefaultZero()
    {
        var options = new SdJwtVerificationOptions { ExpectedKeyType = default };
        Assert.Throws<ArgumentOutOfRangeException>(options.Validate);
    }

    [Fact]
    public void Should_RejectLegacyBase64StringCnfJwk_PerRfc7800()
    {
        var (ecPriv, ecPub) = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpkiB64 = Convert.ToBase64String(holder.ExportSubjectPublicKeyInfo());
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256"}""");
        var payload = Base64UrlEncoder.Encode($$$"""{"exp":4102444800,"cnf":{"jwk":"{{{holderSpkiB64}}}"}}""");
        var sig = Base64UrlEncoder.Encode(CryptoBackend.SignEcdsa(
            System.Text.Encoding.ASCII.GetBytes($"{header}.{payload}"),
            ecPriv,
            HashAlgorithmName.SHA256,
            CryptoBackend.P256_OID,
            "ES256",
            "P-256",
            nameof(ecPriv)));
        var kbHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""");
        var kbPayload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"aud":"https://rp.example","nonce":"n1","iat":4102444700,"sd_hash":"x"}""");
        var kbSig = Base64UrlEncoder.Encode(new byte[64]);
        var presentation = $"{header}.{payload}.{sig}~{kbHeader}.{kbPayload}.{kbSig}";

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            RequireKeyBinding = true,
            ExpectedKeyBindingAudience = "https://rp.example",
            ExpectedNonce = "n1"
        });

        var result = verifier.TryVerifyPresentation(presentation, ecPub);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, result.Errors);
    }

    [Fact]
    public void Should_FailClosedOnRuntimeKeyBinding_When_ExpectedKeyBindingAudienceMissing()
    {
        var (ecPriv, ecPub) = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var (holderPriv, holderPub) = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "holder-1")
            .WithClaim("aud", "https://api.example")
            .WithKeyBinding(holderPub)
            .SignWithEcdsa(ecPriv)
            .Build();
        var basePres = sdJwt.ToCombinedFormat();
        var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderPriv, sdHash, "https://api.example", "n1");

        // Even when issuer ExpectedAudience matches, omitting ExpectedKeyBindingAudience must fail closed.
        Assert.Throws<ArgumentException>(() => new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedAudience = "https://api.example",
            ExpectedNonce = "n1"
        }.Validate());

        Assert.Throws<ArgumentException>(() => new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            RequireKeyBinding = true,
            ExpectedAudience = "https://api.example",
            ExpectedNonce = "n1"
        }.Validate());
        _ = ecPub;
        _ = kbJwt;
    }

    [Fact]
    public void Should_RejectPaddedBase64UrlDigest_InDigestEqualityAndValidator()
    {
        var raw = RandomNumberGenerator.GetBytes(32);
        var canonical = new Digest(Base64UrlEncoder.Encode(raw), HashAlgorithm.Sha256);
        var padded = new Digest(Base64UrlEncoder.Encode(raw) + "=", HashAlgorithm.Sha256);

        Assert.False(canonical.Equals(padded));
        Assert.False(padded.Equals(canonical));
        Assert.True(padded.Equals(new Digest(padded.Value, HashAlgorithm.Sha256)));
    }

    [Fact]
    public void Should_GenerateRfc8032SeedEd25519KeyPair_AndRoundTripSignVerify()
    {
        var (seed, publicKey) = KeyGenerator.Instance.GenerateEd25519KeyPair();
        Assert.Equal(32, seed.Length);
        Assert.Equal(32, publicKey.Length);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "ed-user")
            .SignWithEd25519(seed)
            .Build();

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric
        });

        var result = verifier.VerifyPresentation(sdJwt.ToCombinedFormat(), publicKey);
        Assert.True(result.IsValid);
    }

    [Fact]
    public void Should_RejectArbitraryPocoWithoutJsonTypeInfo_AndAcceptSourceGeneratedTypeInfo()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey();
        var profile = new AotProfileClaim("Alice", "alice@example.test");

        Assert.Throws<NotSupportedException>(() =>
            SdJwtIssuerBuilder.Create()
                .WithClaim("sub", "aot-user")
                .WithClaim("profile", profile));

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "aot-user")
            .WithClaim("profile", profile, V3ContractJsonContext.Default.AotProfileClaim)
            .MakeSelective("profile.Email")
            .SignWithHmac(key)
            .Build();

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });

        var result = verifier.VerifyPresentation(sdJwt.ToPresentation("profile.Email"), key);
        Assert.True(result.IsValid);
        Assert.Equal("alice@example.test", result.DisclosedClaims["profile.Email"].GetString());
    }

    [Fact]
    public void Should_ExposeUnifiedReservedClaimsCollectionAndHelper()
    {
        IReadOnlyCollection<string> reserved = Constants.ReservedClaims;
        Assert.Contains("exp", reserved);
        Assert.Contains("cnf", reserved);
        Assert.True(Constants.IsReservedClaim("exp"));
        Assert.False(Constants.IsReservedClaim("EXP"));
        Assert.False(Constants.IsReservedClaim("email"));
    }

    internal sealed record AotProfileClaim(string Name, string Email);
}
