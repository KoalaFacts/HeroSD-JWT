using CsCheck;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;
using SignatureAlgorithm = HeroSdJwt.Primitives.SignatureAlgorithm;

namespace HeroSdJwt.Tests.Fuzz;

/// <summary>
/// Chaos security simulation suite hammering HeroSD-JWT key import, JWK conversion,
/// wire-format parsing, hostile dependencies, replay races, revocation concurrency,
/// and handle disposal with adversarial inputs.
/// </summary>
public sealed class SdJwtChaosSecurityTests
{
    private const string SECRET_SENTINEL = "CHAOS_SECRET_BACKEND_991";
    private const string TEST_ISSUER = "https://chaos-issuer.example";
    private const string TEST_AUDIENCE = "https://chaos-audience.example";
    private const string TEST_KB_AUDIENCE = "https://chaos-kb-audience.example";

    private static readonly byte[] _hmac256Key = KeyGenerator.Instance.GenerateHmacKey(256);
    private static readonly byte[] _hmac384Key = KeyGenerator.Instance.GenerateHmacKey(384);
    private static readonly byte[] _hmac512Key = KeyGenerator.Instance.GenerateHmacKey(512);
    private static readonly KeyPair _rsaKeyPair = KeyGenerator.Instance.GenerateRsaKeyPair(2048);
    private static readonly KeyPair _ecP256KeyPair = KeyGenerator.Instance.GenerateEcdsaKeyPair();
    private static readonly KeyPair _ecP384KeyPair = CreateEcdsaKeyPair(ECCurve.NamedCurves.nistP384);
    private static readonly KeyPair _ecP521KeyPair = CreateEcdsaKeyPair(ECCurve.NamedCurves.nistP521);
    private static readonly KeyPair _edKeyPair = KeyGenerator.Instance.GenerateEd25519KeyPair();
    private static readonly KeyPair _holderKeyPair = KeyGenerator.Instance.GenerateEcdsaKeyPair();

#if NET10_0_OR_GREATER
    private static readonly KeyPair? _mlDsa65KeyPair = TryCreateMlDsaKeyPair(KeyGenerator.Instance.GenerateMlDsa65KeyPair);
    private static readonly KeyPair? _mlDsa87KeyPair = TryCreateMlDsaKeyPair(KeyGenerator.Instance.GenerateMlDsa87KeyPair);
#endif

    private static KeyPair CreateEcdsaKeyPair(ECCurve curve)
    {
        using var ecdsa = ECDsa.Create(curve);
        return new KeyPair(ecdsa.ExportPkcs8PrivateKey(), ecdsa.ExportSubjectPublicKeyInfo());
    }

#if NET10_0_OR_GREATER
    private static KeyPair? TryCreateMlDsaKeyPair(Func<KeyPair> factory)
    {
        try
        {
            return factory();
        }
        catch (PlatformNotSupportedException)
        {
            return null;
        }
    }
#endif

    private static byte[] MutateBytes(byte[] source, int mode, int offset, byte xorMask)
    {
        if (source.Length == 0)
        {
            return [];
        }

        var idx = Math.Abs(offset) % source.Length;
        switch (mode % 3)
        {
            case 0:
                return source[..idx];
            case 1:
                var copy = (byte[])source.Clone();
                copy[idx] ^= xorMask == 0 ? (byte)0xA5 : xorMask;
                return copy;
            default:
                var extended = new byte[source.Length + 1];
                source.CopyTo(extended, 0);
                extended[^1] = xorMask;
                return extended;
        }
    }

    private static SdJwtVerifier CreateAsymmetricVerifier(
        JtiValidator? jtiValidator = null,
        IRevocationStore? revocationStore = null,
        RevocationFailureMode revocationFailureMode = RevocationFailureMode.FailClosed,
        bool requireKeyBinding = false)
    {
        var options = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedIssuer = TEST_ISSUER,
            ExpectedAudience = TEST_AUDIENCE,
            ExpectedKeyBindingAudience = requireKeyBinding ? TEST_KB_AUDIENCE : null,
            ExpectedNonce = requireKeyBinding ? "chaos-nonce" : null,
            RequireExpiration = false,
            RequireKeyBinding = requireKeyBinding,
            Revocation = new RevocationOptions { FailureMode = revocationFailureMode }
        };

        return new SdJwtVerifier(
            options,
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator(),
            jtiValidator,
            revocationStore);
    }

    private static SdJwtVerificationKey CreateEcdsaVerificationHandle() =>
        SdJwtVerificationKey.FromEcdsa(_ecP256KeyPair.PublicKey, SignatureAlgorithm.ES256);

    private static string IssueValidEcdsaPresentation(string? keyId = null, string? jti = null, string? sub = null)
    {
        var builder = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", TEST_ISSUER)
            .WithClaim("aud", TEST_AUDIENCE)
            .WithClaim("name", "Chaos Alice")
            .WithClaim("role", "reader")
            .WithClaim("exp", DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds())
            .MakeSelective("role")
            .SignWithEcdsa(_ecP256KeyPair.PrivateKey);

        if (keyId is not null)
        {
            builder.WithKeyId(keyId);
        }

        if (jti is not null)
        {
            builder.WithClaim("jti", jti);
        }

        if (sub is not null)
        {
            builder.WithClaim("sub", sub);
        }

        return builder.Build().ToCombinedFormat();
    }

    private static void AssertKeyImportOnlyThrowsDocumented<T>(Func<T> factory) where T : IDisposable
    {
        try
        {
            using var handle = factory();
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            // ArgumentOutOfRangeException and ArgumentNullException derive from ArgumentException.
        }
    }

    private static byte[] ToDerOrRandom(byte[] valid, byte[] randomBytes, int mode, int offset, byte xorMask) =>
        (mode % 4 == 0) ? randomBytes : MutateBytes(valid, mode, offset, xorMask);

    [Fact]
    public void KeyHandles_ChaosMalformedBytes_OnlyThrowDocumentedExceptions()
    {
        var gen =
            from randomBytes in Gen.Byte.Array[0, 512]
            from mode in Gen.Int[0, 100]
            from offset in Gen.Int[0, 4096]
            from xorMask in Gen.Byte
            select (randomBytes, mode, offset, xorMask);

        gen.Sample(tuple =>
        {
            var (randomBytes, mode, offset, xorMask) = tuple;

            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromHmac(randomBytes, SignatureAlgorithm.HS256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromHmac(randomBytes, SignatureAlgorithm.HS256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromHmac(randomBytes, SignatureAlgorithm.HS384));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromHmac(randomBytes, SignatureAlgorithm.HS384));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromHmac(randomBytes, SignatureAlgorithm.HS512));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromHmac(randomBytes, SignatureAlgorithm.HS512));

            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromEcdsa(
                ToDerOrRandom(_ecP256KeyPair.PrivateKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromEcdsa(
                ToDerOrRandom(_ecP256KeyPair.PublicKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromEcdsa(
                ToDerOrRandom(_ecP384KeyPair.PrivateKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES384));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromEcdsa(
                ToDerOrRandom(_ecP384KeyPair.PublicKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES384));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromEcdsa(
                ToDerOrRandom(_ecP521KeyPair.PrivateKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES512));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromEcdsa(
                ToDerOrRandom(_ecP521KeyPair.PublicKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.ES512));

            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromEd25519(
                ToDerOrRandom(_edKeyPair.PrivateKey, randomBytes, mode, offset, xorMask)));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromEd25519(
                ToDerOrRandom(_edKeyPair.PublicKey, randomBytes, mode, offset, xorMask)));
        }, iter: 120);

        gen.Sample(tuple =>
        {
            var (randomBytes, mode, offset, xorMask) = tuple;

            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromRsa(
                ToDerOrRandom(_rsaKeyPair.PrivateKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.RS256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromRsa(
                ToDerOrRandom(_rsaKeyPair.PublicKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.RS256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromRsa(
                ToDerOrRandom(_rsaKeyPair.PrivateKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.PS256));
            AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromRsa(
                ToDerOrRandom(_rsaKeyPair.PublicKey, randomBytes, mode, offset, xorMask),
                SignatureAlgorithm.PS256));

#if NET10_0_OR_GREATER
            if (_mlDsa65KeyPair is { } mlDsa65)
            {
                AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromMlDsa(
                    ToDerOrRandom(mlDsa65.PrivateKey, randomBytes, mode, offset, xorMask),
                    SignatureAlgorithm.MLDSA65));
                AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromMlDsa(
                    ToDerOrRandom(mlDsa65.PublicKey, randomBytes, mode, offset, xorMask),
                    SignatureAlgorithm.MLDSA65));
            }

            if (_mlDsa87KeyPair is { } mlDsa87)
            {
                AssertKeyImportOnlyThrowsDocumented(() => SdJwtSigningKey.FromMlDsa(
                    ToDerOrRandom(mlDsa87.PrivateKey, randomBytes, mode, offset, xorMask),
                    SignatureAlgorithm.MLDSA87));
                AssertKeyImportOnlyThrowsDocumented(() => SdJwtVerificationKey.FromMlDsa(
                    ToDerOrRandom(mlDsa87.PublicKey, randomBytes, mode, offset, xorMask),
                    SignatureAlgorithm.MLDSA87));
            }
#endif
        }, iter: 50);

        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromHmac(_hmac256Key[..31], SignatureAlgorithm.HS256));
        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromHmac(_hmac384Key[..47], SignatureAlgorithm.HS384));
        Assert.Throws<ArgumentException>(() => SdJwtSigningKey.FromHmac(_hmac512Key[..63], SignatureAlgorithm.HS512));
    }

    [Theory]
    [InlineData(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"A\uD800B","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""")]
    [InlineData(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"A\u0000B","y":"C\uD800D"}""")]
    public void EcPublicKeyConverter_FromJwk_RejectsLoneSurrogateCoordinateWithArgumentException(string json)
    {
        var converter = new EcPublicKeyConverter();
        using var doc = JsonDocument.Parse(json);
        Assert.Throws<ArgumentException>(() => converter.FromJwk(doc.RootElement));
    }

    [Fact]
    public void EcPublicKeyConverter_ChaosMalformedJwkAndSpki_OnlyThrowDocumentedExceptions()
    {
        var converter = new EcPublicKeyConverter();
        var oversizedCoord = new string('A', 200_000);

        var jwkJsonGen = Gen.OneOf(
            Gen.Const("{}"),
            Gen.Const("[]"),
            Gen.Const("null"),
            Gen.Const("\"string\""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AA","x":"BB","y":"AA"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-384","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","k":"AAAA"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","alg":"HS256"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","use":"enc"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key_ops":["sign"]}"""),
            Gen.Const($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{oversizedCoord}\",\"y\":\"AA\"}}"),
            Gen.Const($"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"{oversizedCoord}\"}}"),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"A\u0000B","y":"C\uD800D"}"""),
            Gen.Const(/*lang=json,strict*/ """{"kty":"EC","crv":"P-256","x":"AA","y":"AA","ext":{"a":1,"a":2}}"""),
            Gen.String[0, 128].Select(s => $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":{JsonSerializer.Serialize(s)},\"y\":{JsonSerializer.Serialize(s)}}}"),
            Gen.Byte.Array[0, 256].Select(bytes => $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{Base64UrlEncoder.Encode(bytes)}\",\"y\":\"{Base64UrlEncoder.Encode(bytes)}\"}}"));

        var spkiGen =
            from randomBytes in Gen.Byte.Array[0, 256]
            from mode in Gen.Int[0, 100]
            from offset in Gen.Int[0, 512]
            from xorMask in Gen.Byte
            select ToDerOrRandom(_ecP256KeyPair.PublicKey, randomBytes, mode, offset, xorMask);

        jwkJsonGen.Sample(json =>
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            try
            {
                var spki = converter.FromJwk(root);
                Assert.NotEmpty(spki);
            }
            catch (ArgumentException)
            {
                // Documented rejection.
            }

            try
            {
                var spki = converter.FromJwkObject(root);
                Assert.NotEmpty(spki);
            }
            catch (ArgumentException)
            {
                // Documented rejection.
            }
        }, iter: 150);

        spkiGen.Sample(bytes =>
        {
            try
            {
                var jwk = converter.ToJwk(bytes);
                Assert.Equal("EC", jwk["kty"]);
                Assert.Equal("P-256", jwk["crv"]);
            }
            catch (ArgumentException)
            {
                // Documented rejection.
            }
        }, iter: 120);
    }

    [Fact]
    public async Task SdJwtVerifier_ChaosWireFormat_FailsClosedAcrossAllEntrypoints()
    {
        var ct = TestContext.Current.CancellationToken;
        var verifier = CreateAsymmetricVerifier();
        var signatureValidator = new SignatureValidator();
        var keyBindingValidator = new KeyBindingValidator();
        var pathMapper = new DisclosureClaimPathMapper();
        using var verificationHandle = CreateEcdsaVerificationHandle();

        var validPresentation = IssueValidEcdsaPresentation(keyId: "k1", jti: "jti-1", sub: "sub-1");
        var validJwt = validPresentation.Split('~')[0];
        var validParts = validJwt.Split('.');

        var kbJwtHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""");
        var algNoneHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"none","typ":"JWT"}""");
        var algNoNeHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"NoNe","typ":"JWT"}""");
        var algHs256Header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""");
        var hugeSegment = new string('A', Constants.MAX_JWT_SIZE_BYTES + 128);

        var chaosGen = Gen.OneOf(
            Gen.Const(""),
            Gen.Const("~"),
            Gen.Const("..."),
            Gen.Const("a.b.c~"),
            Gen.Const(new string('~', 150)),
            Gen.Const($"{validJwt}{new string('~', 120)}"),
            Gen.Const(new string('.', 150)),
            Gen.Const($"{validJwt}.extra~"),
            Gen.Const($"{validJwt}~\0~"),
            Gen.Const($"{validJwt}~ \r\n\t ~"),
            Gen.Const($"{validJwt}~\uD800~"),
            Gen.Const($"{validJwt}~中文~"),
            Gen.Const($"{validJwt}==~"),
            Gen.Const($"{hugeSegment}~"),
            Gen.Const($"{validJwt}~{hugeSegment}~"),
            Gen.Const($"{kbJwtHeader}.{validParts[1]}.{validParts[2]}~"),
            Gen.Const($"{algNoneHeader}.{validParts[1]}.~"),
            Gen.Const($"{algNoNeHeader}.{validParts[1]}.~"),
            Gen.Const($"{algHs256Header}.{validParts[1]}.{validParts[2]}~"),
            Gen.Const($"{validParts[0]}.{validParts[1]}.{validParts[2]}==~"),
            Gen.Const($"{validPresentation}~~"),
            Gen.Const($"{validPresentation}{validParts[0]}.{validParts[1]}.{validParts[2]}"),
            Gen.Int[0, validPresentation.Length - 1].Select(i =>
            {
                var chars = validPresentation.ToCharArray();
                chars[i] = chars[i] == 'A' ? 'B' : 'A';
                return new string(chars);
            }),
            Gen.String[0, 180]);

        var samples = new List<string>(150);
        chaosGen.Sample(samples.Add, iter: 150);

        foreach (var input in samples)
        {
            var byteResult = verifier.TryVerifyPresentation(input, _ecP256KeyPair.PublicKey);
            Assert.False(byteResult.IsValid, $"Unexpected acceptance (byte[]) for chaos input length={input.Length}");

            var handleResult = verifier.TryVerifyPresentation(input, verificationHandle);
            Assert.False(handleResult.IsValid, $"Unexpected acceptance (handle) for chaos input length={input.Length}");

            var asyncHandleResult = await verifier.TryVerifyPresentationAsync(input, verificationHandle, cancellationToken: ct);
            Assert.False(asyncHandleResult.IsValid, $"Unexpected acceptance (async handle) for chaos input length={input.Length}");

            try
            {
                _ = verifier.VerifyPresentation(input, verificationHandle);
                Assert.Fail($"VerifyPresentation unexpectedly accepted chaos input length={input.Length}");
            }
            catch (Exception ex) when (ex is SdJwtException or ArgumentException)
            {
                // Expected fail-closed contract.
            }

            var jwtCandidate = input.Contains('~') ? input[..input.IndexOf('~')] : input;
            if (!string.Equals(jwtCandidate, validJwt, StringComparison.Ordinal))
            {
                AssertSignatureValidatorFailsClosed(() => signatureValidator.VerifyJwtSignature(jwtCandidate, _ecP256KeyPair.PublicKey));
                AssertSignatureValidatorFailsClosed(() => signatureValidator.VerifyJwtSignature(jwtCandidate.AsSpan(), verificationHandle));
                AssertSignatureValidatorFailsClosed(() => signatureValidator.VerifyJwtSignature(
                    jwtCandidate.AsSpan(),
                    _ => verificationHandle,
                    fallbackKey: verificationHandle));
            }

            var kbValid = keyBindingValidator.ValidateKeyBinding(
                jwtCandidate,
                _holderKeyPair.PublicKey,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                [TEST_KB_AUDIENCE]);
            Assert.False(kbValid);

            var tildeParts = input.Split('~');
            if (tildeParts.Length >= 2 && tildeParts.Length <= Constants.MAX_DISCLOSURES + 2)
            {
                try
                {
                    List<string> disclosures = tildeParts.Length > 2
                        ? [.. tildeParts[1..^1].Where(p => p.Length > 0)]
                        : [];
                    var sdJwt = new SdJwt(tildeParts[0], disclosures, HashAlgorithm.Sha256);
                    _ = pathMapper.BuildClaimPathMapping(sdJwt);
                }
                catch (Exception ex) when (ex is SdJwtException or ArgumentException or JsonException or FormatException)
                {
                    // Expected rejection.
                }
            }
        }
    }

    private static void AssertSignatureValidatorFailsClosed(Func<bool> check)
    {
        try
        {
            Assert.False(check());
        }
        catch (Exception ex) when (ex is SdJwtException or ArgumentException)
        {
            // Expected documented rejection (AlgorithmConfusionException & AlgorithmNotSupportedException derive from SdJwtException).
        }
    }

    [Fact]
    public async Task SdJwtVerifier_HostileResolversAndStores_FailClosedAndRedactSecrets()
    {
        var ct = TestContext.Current.CancellationToken;
        var presentationWithKid = IssueValidEcdsaPresentation(keyId: "chaos-kid", jti: "jti-hostile", sub: "user-hostile");
        var validJwt = presentationWithKid.Split('~')[0];
        var sigValidator = new SignatureValidator();

        static Exception CreateFault(int kind)
        {
            return kind switch
            {
                0 => new IOException(SECRET_SENTINEL, new IOException($"inner-{SECRET_SENTINEL}")),
                1 => new TimeoutException(SECRET_SENTINEL, new TimeoutException($"inner-{SECRET_SENTINEL}")),
                2 => new InvalidOperationException(SECRET_SENTINEL, new InvalidOperationException($"inner-{SECRET_SENTINEL}")),
                3 => new UnauthorizedAccessException(SECRET_SENTINEL, new InvalidOperationException($"inner-{SECRET_SENTINEL}")),
                _ => new OperationCanceledException(SECRET_SENTINEL, new IOException($"inner-{SECRET_SENTINEL}"))
            };
        }

        var faultKinds = new List<int>();
        Gen.Int[0, 4].Sample(faultKinds.Add, iter: 25);

        using var disposedHandle = CreateEcdsaVerificationHandle();
        disposedHandle.Dispose();

        foreach (var kind in faultKinds)
        {
            var verifier = CreateAsymmetricVerifier();
            byte[]? ThrowingResolver(string _)
            {
                throw CreateFault(kind);
            }
            var tryResolverResult = await verifier.TryVerifyPresentationAsync(presentationWithKid, ThrowingResolver, cancellationToken: ct);
            Assert.False(tryResolverResult.IsValid);
            AssertSecretRedacted(tryResolverResult.ErrorDetails);

            try
            {
                _ = await verifier.VerifyPresentationAsync(presentationWithKid, ThrowingResolver, cancellationToken: ct);
                Assert.Fail("Throwing KeyResolver must not succeed.");
            }
            catch (SdJwtException ex)
            {
                AssertSecretRedacted(ex.Message);
            }
            catch (OperationCanceledException) when (kind == 4)
            {
                // Documented cancellation propagation contract for throwing APIs.
            }

            var nullKeyResult = await verifier.TryVerifyPresentationAsync(presentationWithKid, _ => null, cancellationToken: ct);
            Assert.False(nullKeyResult.IsValid);
            AssertSecretRedacted(nullKeyResult.ErrorDetails);

            var shortKeyResult = await verifier.TryVerifyPresentationAsync(presentationWithKid, _ => new byte[3], cancellationToken: ct);
            Assert.False(shortKeyResult.IsValid);
            AssertSecretRedacted(shortKeyResult.ErrorDetails);

            try
            {
                _ = sigValidator.VerifyJwtSignature(validJwt.AsSpan(), _ => throw CreateFault(kind));
                Assert.Fail("Throwing VerificationKeyResolver must not succeed.");
            }
            catch (SdJwtException ex)
            {
                AssertSecretRedacted(ex.Message);
            }
            catch (OperationCanceledException) when (kind == 4)
            {
                // Documented cancellation propagation contract on ISignatureValidator.
            }

            Assert.Throws<ObjectDisposedException>(() =>
                sigValidator.VerifyJwtSignature(validJwt.AsSpan(), _ => disposedHandle));

            foreach (var mode in new[] { CacheFailureMode.FailClosed, CacheFailureMode.FailOpen })
            {
                var jtiValidator = new JtiValidator(
                    new FaultyJtiCache(() => CreateFault(kind)),
                    new ReplayProtectionOptions { Enabled = true, FailureMode = mode });
                var replayVerifier = CreateAsymmetricVerifier(jtiValidator: jtiValidator);

                var replayResult = await replayVerifier.TryVerifyPresentationAsync(presentationWithKid, _ecP256KeyPair.PublicKey, cancellationToken: ct);
                var expectFailOpenSuccess = mode == CacheFailureMode.FailOpen && kind is 0 or 1;
                if (expectFailOpenSuccess)
                {
                    Assert.True(replayResult.IsValid);
                }
                else
                {
                    Assert.False(replayResult.IsValid);
                    AssertSecretRedacted(replayResult.ErrorDetails);
                }
            }

            foreach (var mode in new[] { RevocationFailureMode.FailClosed, RevocationFailureMode.FailOpen })
            {
                var revVerifier = CreateAsymmetricVerifier(
                    revocationStore: new FaultyRevocationStore(() => CreateFault(kind)),
                    revocationFailureMode: mode);

                var revResult = await revVerifier.TryVerifyPresentationAsync(presentationWithKid, _ecP256KeyPair.PublicKey, cancellationToken: ct);
                var expectFailOpenSuccess = mode == RevocationFailureMode.FailOpen && kind is 0 or 1;
                if (expectFailOpenSuccess)
                {
                    Assert.True(revResult.IsValid);
                }
                else
                {
                    Assert.False(revResult.IsValid);
                    AssertSecretRedacted(revResult.ErrorDetails);
                }
            }
        }

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelVerifier = CreateAsymmetricVerifier();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await cancelVerifier.TryVerifyPresentationAsync(
                presentationWithKid,
                _ => _ecP256KeyPair.PublicKey,
                cancellationToken: cts.Token));
    }

    private static void AssertSecretRedacted(string? message)
    {
        if (message is not null)
        {
            Assert.DoesNotContain(SECRET_SENTINEL, message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task KeyHandles_ConcurrentUseAndDisposal_NeverCrashesOrFalselyAccepts()
    {
        var ct = TestContext.Current.CancellationToken;
        var algorithms = new (string Name, Func<(SdJwtSigningKey Sign, SdJwtVerificationKey Verify)> Factory)[]
        {
            ("HMAC", () => (
                SdJwtSigningKey.FromHmac(_hmac256Key, SignatureAlgorithm.HS256),
                SdJwtVerificationKey.FromHmac(_hmac256Key, SignatureAlgorithm.HS256))),
            ("ECDSA", () => (
                SdJwtSigningKey.FromEcdsa(_ecP256KeyPair.PrivateKey, SignatureAlgorithm.ES256),
                SdJwtVerificationKey.FromEcdsa(_ecP256KeyPair.PublicKey, SignatureAlgorithm.ES256))),
            ("RSA", () => (
                SdJwtSigningKey.FromRsa(_rsaKeyPair.PrivateKey, SignatureAlgorithm.RS256),
                SdJwtVerificationKey.FromRsa(_rsaKeyPair.PublicKey, SignatureAlgorithm.RS256))),
            ("Ed25519", () => (
                SdJwtSigningKey.FromEd25519(_edKeyPair.PrivateKey),
                SdJwtVerificationKey.FromEd25519(_edKeyPair.PublicKey)))
        };

        var payloadBytes = System.Text.Encoding.UTF8.GetBytes("chaos.payload.concurrent");
        var tamperedBytes = System.Text.Encoding.UTF8.GetBytes("chaos.payload.tampered!!");

        foreach (var (name, factory) in algorithms)
        {
            for (var round = 0; round < 5; round++)
            {
                var (signKey, verifyKey) = factory();
                var initialSignature = new byte[signKey.MaxSignatureSizeInBytes];
                Assert.True(signKey.TrySign(payloadBytes, initialSignature, out var initialLen));
                var validSig = initialSignature[..initialLen];

                using var startGate = new ManualResetEventSlim(false);
                var errors = new System.Collections.Concurrent.ConcurrentQueue<Exception>();

                var workers = new Task[8];
                for (var i = 0; i < workers.Length; i++)
                {
                    var workerId = i;
                    workers[i] = Task.Run(() =>
                    {
                        startGate.Wait(ct);
                        var localSig = new byte[signKey.MaxSignatureSizeInBytes];
                        for (var iter = 0; iter < 40; iter++)
                        {
                            try
                            {
                                if (workerId % 2 == 0)
                                {
                                    _ = signKey.TrySign(payloadBytes, localSig, out _);
                                }
                                else
                                {
                                    _ = verifyKey.Verify(payloadBytes, validSig);

                                    if (verifyKey.Verify(tamperedBytes, validSig))
                                    {
                                        errors.Enqueue(new InvalidOperationException($"{name}: tampered payload accepted!"));
                                    }
                                }
                            }
                            catch (ObjectDisposedException)
                            {
                                // Expected after Dispose() starts; ref-counted gate prevents mid-syscall teardown.
                            }
                            catch (Exception ex)
                            {
                                errors.Enqueue(ex);
                            }
                        }
                    }, ct);
                }

                var disposer = Task.Run(async () =>
                {
                    startGate.Wait(ct);
                    await Task.Delay(round % 3, ct);
                    signKey.Dispose();
                    verifyKey.Dispose();
                }, ct);

                startGate.Set();
                await Task.WhenAll([.. workers, disposer]);

                Assert.Empty(errors);
                Assert.Throws<ObjectDisposedException>(() => signKey.TrySign(payloadBytes, initialSignature, out _));
                Assert.Throws<ObjectDisposedException>(() => verifyKey.Verify(payloadBytes, validSig));
            }
        }
    }

    [Fact]
    public async Task InMemoryJtiCache_ConcurrentReplayStorm_AdmitsStrictlyOne()
    {
        var ct = TestContext.Current.CancellationToken;
        for (var round = 0; round < 20; round++)
        {
            using var cache = new InMemoryJtiCache(new ReplayProtectionOptions { Enabled = true });
            var jtiValidator = new JtiValidator(cache, new ReplayProtectionOptions { Enabled = true });
            var verifier = CreateAsymmetricVerifier(jtiValidator: jtiValidator);
            var presentation = IssueValidEcdsaPresentation(jti: $"storm-{round}");

            using var startGate = new ManualResetEventSlim(false);
            var tasks = new Task<VerificationResult>[16];
            for (var i = 0; i < tasks.Length; i++)
            {
                tasks[i] = Task.Run(async () =>
                {
                    startGate.Wait(ct);
                    return await verifier.TryVerifyPresentationAsync(presentation, _ecP256KeyPair.PublicKey, cancellationToken: ct);
                }, ct);
            }

            startGate.Set();
            var results = await Task.WhenAll(tasks);

            Assert.Equal(1, results.Count(r => r.IsValid));
            Assert.Equal(15, results.Count(r => !r.IsValid && r.Errors.Contains(ErrorCode.ReplayAttack)));
        }
    }

    [Fact]
    public async Task InMemoryRevocationStore_ConcurrentRevokeCleanupAndDispose_PreservesMonotonicRevocation()
    {
        var ct = TestContext.Current.CancellationToken;
        using var store = new InMemoryRevocationStore(maxEntries: 1000);
        const string targetJti = "monotonic-target-jti";
        var longExpiry = DateTimeOffset.UtcNow.AddHours(2);
        var shortExpiry = DateTimeOffset.UtcNow.AddSeconds(1);

        await store.RevokeJtiAsync(targetJti, longExpiry, ct);

        using var startGate = new ManualResetEventSlim(false);
        var workers = new Task[12];
        for (var i = 0; i < workers.Length; i++)
        {
            var id = i;
            workers[i] = Task.Run(async () =>
            {
                startGate.Wait(ct);
                for (var iter = 0; iter < 50; iter++)
                {
                    switch (id % 3)
                    {
                        case 0:
                            await store.RevokeJtiAsync(targetJti, shortExpiry, ct);
                            break;
                        case 1:
                            await store.CleanupExpiredEntriesAsync(ct);
                            break;
                        default:
                            Assert.True(await store.IsJtiRevokedAsync(targetJti, ct));
                            break;
                    }
                }
            }, ct);
        }

        startGate.Set();
        await Task.WhenAll(workers);

        Assert.True(await store.IsJtiRevokedAsync(targetJti, ct));

        var postDisposeErrors = new System.Collections.Concurrent.ConcurrentQueue<Exception>();
        var disposeRacers = new Task[6];
        using var disposeGate = new ManualResetEventSlim(false);
        for (var i = 0; i < disposeRacers.Length; i++)
        {
            disposeRacers[i] = Task.Run(async () =>
            {
                disposeGate.Wait(ct);
                for (var iter = 0; iter < 20; iter++)
                {
                    try
                    {
                        _ = await store.IsJtiRevokedAsync(targetJti, ct);
                    }
                    catch (ObjectDisposedException)
                    {
                        // Expected after disposal.
                    }
                    catch (Exception ex)
                    {
                        postDisposeErrors.Enqueue(ex);
                    }
                }
            }, ct);
        }

        var disposeTask = Task.Run(() =>
        {
            disposeGate.Wait(ct);
            store.Dispose();
        }, ct);

        disposeGate.Set();
        await Task.WhenAll([.. disposeRacers, disposeTask]);

        Assert.Empty(postDisposeErrors);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => store.IsJtiRevokedAsync(targetJti, ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => store.RevokeJtiAsync(targetJti, longExpiry, ct));
    }

    private sealed class FaultyJtiCache(Func<Exception> faultFactory) : IJtiCache
    {
        public Task<bool> TryAddAsync(string issuer, string jti, TimeSpan ttl, CancellationToken cancellationToken = default) =>
            Task.FromException<bool>(faultFactory());

        public Task<bool> ExistsAsync(string issuer, string jti, CancellationToken cancellationToken = default) =>
            Task.FromException<bool>(faultFactory());

        public Task RemoveAsync(string issuer, string jti, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());
    }

    private sealed class FaultyRevocationStore(Func<Exception> faultFactory) : IRevocationStore
    {
        public Task RevokeJtiAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());

        public Task<bool> IsJtiRevokedAsync(string jti, CancellationToken cancellationToken = default) =>
            Task.FromException<bool>(faultFactory());

        public Task RevokeKeyAsync(string keyId, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());

        public Task<bool> IsKeyRevokedAsync(string keyId, CancellationToken cancellationToken = default) =>
            Task.FromException<bool>(faultFactory());

        public Task UnrevokeKeyAsync(string keyId, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());

        public Task RevokeUserAsync(string userId, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());

        public Task<bool> IsUserRevokedAsync(string userId, CancellationToken cancellationToken = default) =>
            Task.FromException<bool>(faultFactory());

        public Task UnrevokeUserAsync(string userId, CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());

        public Task CleanupExpiredEntriesAsync(CancellationToken cancellationToken = default) =>
            Task.FromException(faultFactory());
    }
}
