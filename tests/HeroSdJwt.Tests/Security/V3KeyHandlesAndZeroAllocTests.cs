using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Wave B contract and allocation tests covering reusable <see cref="SdJwtSigningKey"/> /
/// <see cref="SdJwtVerificationKey"/> handles, zero-allocation span <c>kid</c> resolution,
/// zero-allocation <see cref="KeyBindingValidator"/> <c>Utf8JsonReader</c> payload parsing,
/// and <see cref="Base64UrlEncoder"/> span helpers.
/// </summary>
[Collection("AllocationAndPoolEvents")]
public sealed class V3KeyHandlesAndZeroAllocTests
{
    [Fact]
    public void Should_RoundTripReusableHandles_AcrossAllAlgorithms_AndEnforcePinningAndDisposal()
    {
        var keyGen = KeyGenerator.Instance;
        var claims = new Dictionary<string, object> { ["sub"] = "handle-user", ["email"] = "h@example.test" };
        var hmac256 = keyGen.GenerateHmacKey(256);
        var hmac384 = keyGen.GenerateHmacKey(384);
        var hmac512 = keyGen.GenerateHmacKey(512);
        var rsaKp = keyGen.GenerateRsaKeyPair(2048);
        var ec256Kp = keyGen.GenerateEcdsaKeyPair();
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var edKp = keyGen.GenerateEd25519KeyPair();

        var cases = new (SignatureAlgorithm Alg, SdJwtSigningKey Sign, SdJwtVerificationKey Verify, VerificationKeyType KeyType)[]
        {
            (SignatureAlgorithm.HS256, SdJwtSigningKey.FromHmac(hmac256, SignatureAlgorithm.HS256), SdJwtVerificationKey.FromHmac(hmac256, SignatureAlgorithm.HS256), VerificationKeyType.Symmetric),
            (SignatureAlgorithm.HS384, SdJwtSigningKey.FromHmac(hmac384, SignatureAlgorithm.HS384), SdJwtVerificationKey.FromHmac(hmac384, SignatureAlgorithm.HS384), VerificationKeyType.Symmetric),
            (SignatureAlgorithm.HS512, SdJwtSigningKey.FromHmac(hmac512, SignatureAlgorithm.HS512), SdJwtVerificationKey.FromHmac(hmac512, SignatureAlgorithm.HS512), VerificationKeyType.Symmetric),
            (SignatureAlgorithm.RS256, SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.RS256), SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.RS256), VerificationKeyType.Asymmetric),
            (SignatureAlgorithm.PS256, SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.PS256), SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.PS256), VerificationKeyType.Asymmetric),
            (SignatureAlgorithm.ES256, SdJwtSigningKey.FromEcdsa(ec256Kp.PrivateKey, SignatureAlgorithm.ES256), SdJwtVerificationKey.FromEcdsa(ec256Kp.PublicKey, SignatureAlgorithm.ES256), VerificationKeyType.Asymmetric),
            (SignatureAlgorithm.ES384, SdJwtSigningKey.FromEcdsa(p384.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES384), SdJwtVerificationKey.FromEcdsa(p384.ExportSubjectPublicKeyInfo(), SignatureAlgorithm.ES384), VerificationKeyType.Asymmetric),
            (SignatureAlgorithm.ES512, SdJwtSigningKey.FromEcdsa(p521.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES512), SdJwtVerificationKey.FromEcdsa(p521.ExportSubjectPublicKeyInfo(), SignatureAlgorithm.ES512), VerificationKeyType.Asymmetric),
            (SignatureAlgorithm.EdDSA, SdJwtSigningKey.FromEd25519(edKp.PrivateKey), SdJwtVerificationKey.FromEd25519(edKp.PublicKey), VerificationKeyType.Asymmetric),
        };

        try
        {
            var sigValidator = new SignatureValidator();
            foreach (var (alg, sign, verify, keyType) in cases)
            {
                var sdJwt = SdJwtIssuerBuilder.Create()
                    .WithClaims(claims)
                    .MakeSelective("email")
                    .SignWith(sign)
                    .Build();
                Assert.True(sigValidator.VerifyJwtSignature(sdJwt.Jwt.AsSpan(), verify), $"Direct handle failed for {alg}");

                var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions { ExpectedKeyType = keyType });
                var result = verifier.VerifyPresentation(sdJwt.ToCombinedFormat(), verify);
                Assert.True(result.IsValid, $"Verifier handle failed for {alg}");
            }

            // Algorithm pinning: HS256 token must fail against HS384 and ES256 verification handles.
            var hs256Jwt = new JwtSigner().CreateJwt(claims, cases[0].Sign);
            Assert.False(sigValidator.VerifyJwtSignature(hs256Jwt.AsSpan(), cases[1].Verify));
            Assert.False(sigValidator.VerifyJwtSignature(hs256Jwt.AsSpan(), cases[5].Verify));

#if NET10_0_OR_GREATER
            if (HeroCrypt.Operations.MLDsaOperations.IsSupported())
            {
                var kp65 = keyGen.GenerateMlDsa65KeyPair();
                using var mlSign65 = SdJwtSigningKey.FromMlDsa(kp65.PrivateKey, SignatureAlgorithm.MLDSA65);
                using var mlVerify65 = SdJwtVerificationKey.FromMlDsa(kp65.PublicKey, SignatureAlgorithm.MLDSA65);
                var mlJwt65 = new JwtSigner().CreateJwt(claims, mlSign65);
                Assert.True(sigValidator.VerifyJwtSignature(mlJwt65.AsSpan(), mlVerify65));
            }
#endif
        }
        finally
        {
            foreach (var (_, sign, verify, _) in cases)
            {
                sign.Dispose();
                verify.Dispose();
            }
        }

        // Disposed handles must throw ObjectDisposedException.
        var dummyJwt = new JwtSigner().CreateJwt(claims, hmac256, SignatureAlgorithm.HS256);
        Assert.Throws<ObjectDisposedException>(() => new SignatureValidator().VerifyJwtSignature(dummyJwt.AsSpan(), cases[0].Verify));
        Assert.Throws<ObjectDisposedException>(() => new JwtSigner().CreateJwt(claims, cases[0].Sign));
    }

    [Fact]
    public void Should_ValidateKeysOnFactoryImport()
    {
        using var weakRsa = RSA.Create(1024);
        Assert.Throws<ArgumentOutOfRangeException>(() => SdJwtSigningKey.FromRsa(weakRsa.ExportPkcs8PrivateKey()));
        Assert.Throws<ArgumentOutOfRangeException>(() => SdJwtVerificationKey.FromRsa(weakRsa.ExportSubjectPublicKeyInfo()));

        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromEcdsa(p384.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256));
        Assert.Throws<ArgumentException>(() => SdJwtVerificationKey.FromEcdsa(p384.ExportSubjectPublicKeyInfo(), SignatureAlgorithm.ES256));

        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromHmac(new byte[31], SignatureAlgorithm.HS256));
        Assert.Throws<ArgumentException>(() => SdJwtVerificationKey.FromHmac(new byte[31], SignatureAlgorithm.HS256));
    }

    [Fact]
    public void Should_VerifyHandlesAndSpanKidResolver_WithZeroOrNearZeroAllocation()
    {
        var keyGen = KeyGenerator.Instance;
        var claims = new Dictionary<string, object> { ["sub"] = "u1" };
        var hmacKey = keyGen.GenerateHmacKey(256);
        var rsaKp = keyGen.GenerateRsaKeyPair(2048);
        var ecKp = keyGen.GenerateEcdsaKeyPair();
        var edKp = keyGen.GenerateEd25519KeyPair();

        using var hmacSign = SdJwtSigningKey.FromHmac(hmacKey);
        using var hmacVerify = SdJwtVerificationKey.FromHmac(hmacKey);
        using var rsaSign = SdJwtSigningKey.FromRsa(rsaKp.PrivateKey);
        using var rsaVerify = SdJwtVerificationKey.FromRsa(rsaKp.PublicKey);
        using var ecSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey);
        using var ecVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey);
        using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
        using var edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);

        var signer = new JwtSigner();
        var validator = new SignatureValidator();

        var hmacJwt = signer.CreateJwt(claims, hmacSign, keyId: "k-hmac");
        var rsaJwt = signer.CreateJwt(claims, rsaSign, keyId: "k-rsa");
        var ecJwt = signer.CreateJwt(claims, ecSign);
        var edJwt = signer.CreateJwt(claims, edSign);

        SdJwtVerificationKey? SpanResolver(ReadOnlySpan<char> kid)
        {
            return kid.SequenceEqual("k-hmac".AsSpan()) ? hmacVerify :
                kid.SequenceEqual("k-rsa".AsSpan()) ? rsaVerify :
                null;
        }
        VerificationKeyResolver resolverDelegate = SpanResolver;

        var rsaBudget = OperatingSystem.IsMacOS() ? 64L : 0L;
        var ecBudget = OperatingSystem.IsWindows()
            ? (Environment.Version.Major >= 9 ? 256L : 512L)
            : 2048L;

        Assert.Equal(0, MeasurePerCall(() => validator.VerifyJwtSignature(hmacJwt.AsSpan(), hmacVerify)));
        var rsaAlloc = MeasurePerCall(() => validator.VerifyJwtSignature(rsaJwt.AsSpan(), rsaVerify));
        Assert.True(rsaAlloc <= rsaBudget, $"Expected RSA handle verify <= {rsaBudget} B/call, got {rsaAlloc} B/call");
        Assert.Equal(0, MeasurePerCall(() => validator.VerifyJwtSignature(edJwt.AsSpan(), edVerify)));
        Assert.Equal(0, MeasurePerCall(() => validator.VerifyJwtSignature(hmacJwt.AsSpan(), resolverDelegate)));
        var rsaResolverAlloc = MeasurePerCall(() => validator.VerifyJwtSignature(rsaJwt.AsSpan(), resolverDelegate));
        Assert.True(rsaResolverAlloc <= rsaBudget, $"Expected RSA Span kid resolver verify <= {rsaBudget} B/call, got {rsaResolverAlloc} B/call");

        var ecAlloc = MeasurePerCall(() => validator.VerifyJwtSignature(ecJwt.AsSpan(), ecVerify));
        Assert.True(ecAlloc <= ecBudget, $"Expected ECDSA handle verify <= {ecBudget} B/call, got {ecAlloc} B/call");

        // KeyBindingValidator with reusable ES256 handle + zero-alloc Utf8JsonReader payload parser.
        var kbGen = new KeyBindingGenerator();
        var kbValidator = new KeyBindingValidator();
        const string sdHash = "hash-value-1";
        const string aud = "https://rp.example";
        const string nonce = "nonce-value-1";
        var kbJwt = kbGen.CreateKeyBindingJwt(ecSign, sdHash, aud, nonce);

        var kbAlloc = MeasurePerCall(() => kbValidator.ValidateKeyBinding(kbJwt.AsSpan(), ecVerify, sdHash.AsSpan(), aud.AsSpan(), nonce.AsSpan()));
        Assert.True(kbAlloc <= ecBudget, $"Expected KB-JWT handle + Utf8JsonReader verify <= {ecBudget} B/call, got {kbAlloc} B/call");
    }

    [Fact]
    public void Should_EncodeAndDecodeBase64UrlViaPublicSpanApis_WithZeroAllocation()
    {
        var input = RandomNumberGenerator.GetBytes(48);
        var encodedLen = Base64UrlEncoder.GetEncodedLength(input.Length);
        Span<char> encoded = stackalloc char[encodedLen];
        Span<byte> decoded = stackalloc byte[Base64UrlEncoder.GetMaxDecodedLength(encodedLen)];

        Assert.True(Base64UrlEncoder.TryEncode(input, encoded, out var charsWritten));
        Assert.Equal(encodedLen, charsWritten);
        Assert.True(Base64UrlEncoder.TryDecodeBytes(encoded[..charsWritten], decoded, out var bytesWritten));
        Assert.Equal(input.Length, bytesWritten);
        Assert.True(input.AsSpan().SequenceEqual(decoded[..bytesWritten]));

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 64; i++)
        {
            _ = Base64UrlEncoder.TryEncode(input, encoded, out var cw);
            _ = Base64UrlEncoder.TryDecodeBytes(encoded[..cw], decoded, out _);
        }

        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    private static long MeasurePerCall(Func<bool> check)
    {
        for (var i = 0; i < 8; i++)
        {
            Assert.True(check());
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            Assert.True(check());
        }

        return (GC.GetAllocatedBytesForCurrentThread() - before) / 32;
    }
}
