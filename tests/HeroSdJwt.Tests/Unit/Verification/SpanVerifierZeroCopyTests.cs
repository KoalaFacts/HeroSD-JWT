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
using HeroSdJwt.Verification.Revocation;
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Unit.Verification;

/// <summary>
/// Parity, security, resolver, and allocation-regression tests for the v3.3.0
/// end-to-end zero-string-copy <see cref="ReadOnlySpan{T}"/> verification core on <see cref="SdJwtVerifier"/>.
/// </summary>
public class SpanVerifierZeroCopyTests
{
    private const string ISSUER = "https://issuer.example.com";

    [Fact]
    public void Should_VerifyAllSpanOverloads_IncludingVerificationKeyResolverAndFallback()
    {
        var kp1 = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var kp2 = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign1 = SdJwtSigningKey.FromEcdsa(kp1.PrivateKey, SignatureAlgorithm.ES256);
        using var verify1 = SdJwtVerificationKey.FromEcdsa(kp1.PublicKey, SignatureAlgorithm.ES256);
        using var verify2 = SdJwtVerificationKey.FromEcdsa(kp2.PublicKey, SignatureAlgorithm.ES256);

        var sdJwtWithKid = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithClaim("sub", "span-user")
            .WithClaim("email", "span@example.com")
            .MakeSelective("email")
            .WithKeyId("k1")
            .SignWith(sign1)
            .Build();
        var presWithKid = sdJwtWithKid.ToPresentation("email");

        var sdJwtNoKid = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithClaim("sub", "span-nokid")
            .WithClaim("email", "nokid@example.com")
            .MakeSelective("email")
            .SignWith(sign1)
            .Build();
        var presNoKid = sdJwtNoKid.ToPresentation("email");

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .Build();

        // Direct handle & raw key overloads
        Assert.True(verifier.VerifyPresentation(presWithKid.AsSpan(), verify1).IsValid);
        Assert.True(verifier.TryVerifyPresentation(presWithKid.AsSpan(), verify1).IsValid);
        Assert.True(verifier.VerifyPresentation(presWithKid.AsSpan(), kp1.PublicKey).IsValid);
        Assert.True(verifier.TryVerifyPresentation(presWithKid.AsSpan(), kp1.PublicKey).IsValid);

        // VerificationKeyResolver span overloads
        SdJwtVerificationKey? Resolver(ReadOnlySpan<char> kid)
        {
            if (kid.SequenceEqual("k1".AsSpan()))
            {
                return verify1;
            }

            if (kid.SequenceEqual("k2".AsSpan()))
            {
                return verify2;
            }

            return null;
        }

        var resolved = verifier.VerifyPresentation(presWithKid.AsSpan(), Resolver);
        Assert.True(resolved.IsValid);
        Assert.Equal("span@example.com", resolved.DisclosedClaims["email"].GetString());

        var tryResolved = verifier.TryVerifyPresentation(presWithKid.AsSpan(), Resolver);
        Assert.True(tryResolved.IsValid);

        // Fallback key when kid is omitted
        var fallbackRes = verifier.VerifyPresentation(presNoKid.AsSpan(), Resolver, fallbackKey: verify1);
        Assert.True(fallbackRes.IsValid);
        Assert.Equal("nokid@example.com", fallbackRes.DisclosedClaims["email"].GetString());

        // Missing kid with no fallback fails with KeyResolverMissing
        var missingFallback = verifier.TryVerifyPresentation(presNoKid.AsSpan(), Resolver, fallbackKey: null);
        Assert.False(missingFallback.IsValid);
        Assert.Contains(ErrorCode.KeyResolverMissing, missingFallback.Errors);
    }

    [Fact]
    public void Should_HandleResolverErrorsAndDisposedHandles_FailClosed()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        var disposedKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);
        disposedKey.Dispose();

        var pres = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithKeyId("missing-kid")
            .SignWith(sign)
            .Build()
            .ToPresentation();

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .Build();

        // Unknown kid -> KeyIdNotFound
        SdJwtVerificationKey? NullResolver(ReadOnlySpan<char> kid)
        {
            return null;
        }

        var notFound = verifier.TryVerifyPresentation(pres.AsSpan(), NullResolver);
        Assert.False(notFound.IsValid);
        Assert.Contains(ErrorCode.KeyIdNotFound, notFound.Errors);

        // Throwing resolver must sanitize message -> KeyResolverFailed
        SdJwtVerificationKey? ThrowingResolver(ReadOnlySpan<char> kid)
        {
            throw new InvalidOperationException("SECRET_KMS_CREDENTIAL");
        }

        var resolverFail = verifier.TryVerifyPresentation(pres.AsSpan(), ThrowingResolver);
        Assert.False(resolverFail.IsValid);
        Assert.Contains(ErrorCode.KeyResolverFailed, resolverFail.Errors);
        Assert.DoesNotContain("SECRET_KMS_CREDENTIAL", resolverFail.ErrorDetails ?? string.Empty, StringComparison.Ordinal);

        // Disposed key handle propagates ObjectDisposedException from TryVerifyPresentation
        SdJwtVerificationKey? DisposedResolver(ReadOnlySpan<char> kid)
        {
            return disposedKey;
        }

        Assert.Throws<ObjectDisposedException>(() => verifier.TryVerifyPresentation(pres.AsSpan(), DisposedResolver));
        Assert.Throws<ObjectDisposedException>(() => verifier.TryVerifyPresentation(pres.AsSpan(), disposedKey));
    }

    [Fact]
    public async Task Should_MatchAsyncPipelineParity_For_MultiErrorTamperedAndMalformedDisclosures()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verify = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .WithClockSkew(TimeSpan.Zero)
            .Build();

        var ct = TestContext.Current.CancellationToken;
        var pastExp = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds();
        var realDisclosure = Base64UrlEncoder.Encode("[\"salt_1234567890\", \"email\", \"a@b.com\"]");
        var realDigest = new DigestCalculator().ComputeDigest(realDisclosure, HashAlgorithm.Sha256);

        var expiredJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER,
                ["exp"] = pastExp,
                ["_sd"] = new[] { realDigest }
            },
            sign);

        // 1. Multi-error accumulation: expired JWT + mismatched disclosure
        var badDisclosure = Base64UrlEncoder.Encode("[\"salt_1234567890\", \"email\", \"evil@b.com\"]");
        var multiErrPres = $"{expiredJwt}~{badDisclosure}~";
        var syncMulti = verifier.TryVerifyPresentation(multiErrPres.AsSpan(), verify);
        var asyncMulti = await verifier.TryVerifyPresentationAsync(multiErrPres, verify, cancellationToken: ct);
        Assert.False(syncMulti.IsValid);
        Assert.Equal(asyncMulti.Errors, syncMulti.Errors);
        Assert.Contains(ErrorCode.TokenExpired, syncMulti.Errors);
        Assert.Contains(ErrorCode.DigestMismatch, syncMulti.Errors);

        // 2. Tampered non-JSON disclosure reports DigestMismatch (not MalformedDisclosure)
        var validJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER,
                ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
                ["_sd"] = new[] { realDigest }
            },
            sign);
        var tamperedPres = $"{validJwt}~!!!not-base64!!!~";
        var syncTampered = verifier.TryVerifyPresentation(tamperedPres.AsSpan(), verify);
        var asyncTampered = await verifier.TryVerifyPresentationAsync(tamperedPres, verify, cancellationToken: ct);
        Assert.False(syncTampered.IsValid);
        Assert.Contains(ErrorCode.DigestMismatch, syncTampered.Errors);
        Assert.Equal(asyncTampered.Errors, syncTampered.Errors);

        // 3. Signed malformed disclosure (reserved claim name) reports MalformedDisclosure
        var malformedDisc = Base64UrlEncoder.Encode("[\"salt_1234567890\", \"_sd\", []]");
        var malformedDigest = new DigestCalculator().ComputeDigest(malformedDisc, HashAlgorithm.Sha256);
        var malformedJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER,
                ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
                ["_sd"] = new[] { malformedDigest }
            },
            sign);
        var malformedPres = $"{malformedJwt}~{malformedDisc}~";
        var syncMalformed = verifier.TryVerifyPresentation(malformedPres.AsSpan(), verify);
        var asyncMalformed = await verifier.TryVerifyPresentationAsync(malformedPres, verify, cancellationToken: ct);
        Assert.False(syncMalformed.IsValid);
        Assert.Contains(ErrorCode.MalformedDisclosure, syncMalformed.Errors);
        Assert.Equal(asyncMalformed.Errors, syncMalformed.Errors);
    }

    [Fact]
    public void Should_PreserveOpaqueDottedClaimProvenance_And_VerifyNestedAndArrayDisclosures()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verify = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithClaim("user.role", "admin")
            .WithClaim("address", new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["street"] = "42 Elm St",
                ["city"] = "Sydney"
            })
            .WithClaim("tags", new[] { "a", "b", "c" })
            .MakeSelective("user.role", "address.street", "tags[1]")
            .SignWith(sign)
            .Build();

        var pres = sdJwt.ToPresentation("user.role", "address.street", "tags[1]");
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .Build();

        var res = verifier.VerifyPresentation(pres.AsSpan(), verify);
        Assert.True(res.IsValid);
        Assert.Equal("admin", res.DisclosedClaims["user.role"].GetString());
        Assert.Null(res.GetDisclosedObject("user"));

        var address = res.GetDisclosedObject("address");
        Assert.NotNull(address);
        Assert.Equal("42 Elm St", address.Value.GetProperty("street").GetString());

        var tags = res.GetDisclosedArray("tags");
        Assert.NotNull(tags);
        Assert.Equal("b", tags.Value[1].GetString());
    }

    [Fact]
    public async Task Should_RejectDuplicateDisclosure_And_RespectRevocationStore()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verify = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var revocation = new InMemoryRevocationStore();
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .WithRevocation(revocation)
            .Build();

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithClaim("jti", "revoked-span-jti")
            .WithClaim("email", "x@y.com")
            .MakeSelective("email")
            .SignWith(sign)
            .Build();
        var pres = sdJwt.ToPresentation("email");

        // Duplicate disclosure rejected
        var d = sdJwt.Disclosures[0];
        var dupPres = $"{sdJwt.Jwt}~{d}~{d}~";
        Assert.False(verifier.TryVerifyPresentation(dupPres.AsSpan(), verify).IsValid);

        // Revoked jti rejected
        await revocation.RevokeJtiAsync("revoked-span-jti", DateTimeOffset.UtcNow.AddHours(1), TestContext.Current.CancellationToken);
        var revRes = verifier.TryVerifyPresentation(pres.AsSpan(), verify);
        Assert.False(revRes.IsValid);
        Assert.Contains(ErrorCode.TokenRevoked, revRes.Errors);
    }

    [Fact]
    public void Should_KeepSpanVerificationAllocationsTightlyBounded_When_NoDisclosuresOrInvalidInput()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var sign = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verify = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var pres = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER)
            .WithClaim("sub", "alloc-user")
            .SignWith(sign)
            .Build()
            .ToPresentation();

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER)
            .Build();

        // Warmup JIT & static caches
        for (var i = 0; i < 5; i++)
        {
            _ = verifier.TryVerifyPresentation(pres.AsSpan(), verify);
            _ = verifier.TryVerifyPresentation("invalid".AsSpan(), verify);
        }

        var beforeValid = GC.GetAllocatedBytesForCurrentThread();
        var res = verifier.TryVerifyPresentation(pres.AsSpan(), verify);
        var validAlloc = GC.GetAllocatedBytesForCurrentThread() - beforeValid;
        Assert.True(res.IsValid);
        // Zero-disclosure valid path should avoid presentation string, string[], error lists, and claim dictionaries.
        Assert.True(validAlloc < 8_192, $"Expected < 8 KiB allocated on zero-disclosure span verification, got {validAlloc} bytes.");

        var beforeInvalid = GC.GetAllocatedBytesForCurrentThread();
        var invalidRes = verifier.TryVerifyPresentation("not-a-presentation".AsSpan(), verify);
        var invalidAlloc = GC.GetAllocatedBytesForCurrentThread() - beforeInvalid;
        Assert.False(invalidRes.IsValid);
        Assert.True(invalidAlloc < 1_024, $"Expected < 1 KiB allocated on invalid framing rejection, got {invalidAlloc} bytes.");
    }
}
