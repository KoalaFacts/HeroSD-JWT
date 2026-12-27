using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

public class RsiCycle1SecurityHardeningTests
{
    private static readonly byte[] _hmacKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    // Pre-encoded explicit-parameter P-256 SPKI DER fixture for cross-platform testing
    // (macOS Apple Crypto does not support ExportExplicitParameters).
    private static readonly byte[] _explicitParameterP256Spki = Convert.FromBase64String(
        "MIIBMzCB7AYHKoZIzj0CATCB4AIBATAsBgcqhkjOPQEBAiEA/////wAAAAEAAAAAAAAAAAAAAAD///////////////8wRAQg/////wAAAAEAAAAAAAAAAAAAAAD///////////////wEIFrGNdiqOpPns+u9VXaYhrxlHQawzFOw9jvOPD4n0mBLBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABKTTCtChP2x9u8WbesZLTmwLYxwzSWNCsE5ZDJKS7rTksWTYENON55sXNind58PyI+8zpQhjz2JXBBsr5SB7f8c=");

    private enum ControlKey
    {
        _sd
    }

    [Fact]
    public void Should_RejectNonStringKeyedDictionary_When_IssuingClaimsWithNestedSdControl()
    {
        var issuer = new SdJwtIssuer(
            new DisclosureGenerator(),
            new DigestCalculator(),
            new EcPublicKeyConverter(),
            new JwtSigner());
        var forgedDigest = new DigestCalculator().ComputeDigest("forged", HashAlgorithm.Sha256);

        var intKeyClaims = new Dictionary<string, object>
        {
            ["sub"] = "user-1",
            ["items"] = new Dictionary<int, object>
            {
                [1] = new Dictionary<string, object>
                {
                    ["_sd"] = new[] { forgedDigest }
                }
            }
        };

        _ = Assert.Throws<ArgumentException>(() =>
            issuer.CreateSdJwt(intKeyClaims, ["items"], _hmacKey, HashAlgorithm.Sha256));

        var enumKeyClaims = new Dictionary<string, object>
        {
            ["sub"] = "user-1",
            ["items"] = new Dictionary<ControlKey, object>
            {
                [ControlKey._sd] = new[] { forgedDigest }
            }
        };

        _ = Assert.Throws<ArgumentException>(() =>
            issuer.CreateSdJwt(enumKeyClaims, ["items"], _hmacKey, HashAlgorithm.Sha256));
    }

    [Fact]
    public void Should_ReturnFalseAndNotThrowNullReference_When_CheckingExplicitParameter256BitEcKey()
    {
        byte[] explicitSpki;
        if (!OperatingSystem.IsMacOS())
        {
            using var namedP256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var explicitParams = namedP256.ExportExplicitParameters(true);
            using var explicitKey = ECDsa.Create(explicitParams);
            explicitSpki = explicitKey.ExportSubjectPublicKeyInfo();

            Assert.False(EcCurveGuard.IsP256(explicitKey));
        }
        else
        {
            // Apple Crypto rejects ExportExplicitParameters; verify product guards with the DER fixture.
            explicitSpki = _explicitParameterP256Spki;
        }

        var converter = new EcPublicKeyConverter();
        _ = Assert.Throws<ArgumentException>(() => converter.ToJwk(explicitSpki));

        var keyBindingValidator = new KeyBindingValidator();
        var isValid = keyBindingValidator.ValidateKeyBinding(
            "a.b.c",
            explicitSpki,
            "jwt~",
            "https://verifier.example",
            "nonce-1");
        Assert.False(isValid);

        var (ecPriv, ecPub) = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var sdJwt = CreateSignedJwt(
            /*lang=json,strict*/ """{"alg":"ES256"}""",
            $"{{\"exp\":4102444800,\"cnf\":{{\"jwk\":\"{Base64UrlEncoder.Encode(explicitSpki)}\"}}}}",
            ecPriv);
        var kbHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""");
        var kbPayload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"aud":"https://verifier.example","nonce":"nonce-1","iat":4102444700,"sd_hash":"x"}""");
        var kbSig = Base64UrlEncoder.Encode(new byte[64]);
        var presentation = $"{sdJwt}~{kbHeader}.{kbPayload}.{kbSig}";

        var verifier = CreateVerifier(VerificationKeyType.Asymmetric);
        var result = verifier.TryVerifyPresentation(presentation, ecPub);
        Assert.False(result.IsValid);
    }

    [Theory]
    [InlineData(/*lang=json,strict*/ "{\"exp\":4102444800,\"_sd\":[\"\\uD800\"]}")]
    [InlineData(/*lang=json,strict*/ "{\"exp\":4102444800,\"arr\":[{\"...\":\"\\uD800\"}]}")]
    public void Should_FailClosedWithInvalidInput_When_SdOrArrayPlaceholderContainsLoneSurrogate(string payloadJson)
    {
        var presentation = $"{CreateHmacJwt(/*lang=json,strict*/ "{\"alg\":\"HS256\"}", payloadJson)}~";
        var verifier = CreateVerifier(VerificationKeyType.Symmetric);

        var tryResult = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(tryResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, tryResult.Errors);

        var thrown = Assert.Throws<SdJwtException>(() => verifier.VerifyPresentation(presentation, _hmacKey));
        Assert.Equal(ErrorCode.InvalidInput, thrown.ErrorCode);

        var extResult = verifier.TryVerify(presentation, _hmacKey);
        Assert.False(extResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, extResult.Errors);
    }

    [Fact]
    public void Should_RejectExcessiveChainedDisclosureDepth_When_MappingOrVerifyingChainedDisclosures()
    {
        var calculator = new DigestCalculator();
        var disclosures = new List<string>();
        string? childDigest = null;

        // Build 66 chained object disclosures: payload -> d65 -> d64 -> ... -> d0.
        for (var i = 0; i < 66; i++)
        {
            var valueJson = childDigest is null
                ? "\"leaf\""
                : $"{{\"_sd\":[\"{childDigest}\"]}}";
            var disclosure = Base64UrlEncoder.Encode($"[\"salt-{i}\",\"level{i}\",{valueJson}]");
            disclosures.Add(disclosure);
            childDigest = calculator.ComputeDigest(disclosure, HashAlgorithm.Sha256);
        }

        var jwt = CreateHmacJwt(/*lang=json,strict*/ "{\"alg\":\"HS256\"}", $"{{\"exp\":4102444800,\"_sd\":[\"{childDigest}\"]}}");
        var imported = new SdJwt(jwt, disclosures, HashAlgorithm.Sha256);

        _ = Assert.Throws<MalformedDisclosureException>(() =>
            new DisclosureClaimPathMapper().BuildClaimPathMapping(imported));

        var presentation = $"{jwt}~{string.Join('~', disclosures)}~";
        var verifier = CreateVerifier(VerificationKeyType.Symmetric);
        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.MalformedDisclosure, result.Errors);
    }

    [Fact]
    public void Should_RejectNonCanonicalBase64Url_When_ParsingDisclosureOrMappingPayload()
    {
        // Canonical encoding of ["salt","k","v"] (16 bytes) ends in 'Q' (0b010000).
        // Changing trailing char to 'R' (0b010001) sets an unused padding bit.
        const string canonicalDisclosure = "WyJzYWx0IiwiayIsInYiXQ";
        const string nonCanonicalDisclosure = "WyJzYWx0IiwiayIsInYiXR";
        Assert.Equal("[\"salt\",\"k\",\"v\"]", Base64UrlEncoder.DecodeString(canonicalDisclosure));

        _ = Assert.Throws<MalformedDisclosureException>(() =>
            new DisclosureParser().Parse(nonCanonicalDisclosure));

        // Non-canonical JWT payload rejected before mapping.
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256"}""");
        var canonicalPayload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"exp":4102444800}""");
        var lastChar = canonicalPayload[^1];
        var nonCanonicalPayload = canonicalPayload.Length % 4 == 2
            ? canonicalPayload[..^1] + (lastChar == 'A' ? 'B' : (char)(lastChar + 1))
            : Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"exp":4102444800,"x":"1"}""");
        if (SignatureValidator.HasCanonicalBase64UrlEncoding(nonCanonicalPayload))
        {
            // Force a 16-byte payload so len % 4 == 2 and the last sextet has 4 unused bits.
            var p16 = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"exp":12345678}""");
            nonCanonicalPayload = p16[..^1] + (p16[^1] switch { 'Q' => 'R', 'A' => 'B', 'g' => 'h', 'w' => 'x', _ => 'B' });
        }

        Assert.False(SignatureValidator.HasCanonicalBase64UrlEncoding(nonCanonicalPayload));
        var badJwt = $"{header}.{nonCanonicalPayload}.{Base64UrlEncoder.Encode(new byte[32])}";
        var importedBadPayload = new SdJwt(badJwt, [], HashAlgorithm.Sha256);
        _ = Assert.Throws<ArgumentException>(() =>
            new DisclosureClaimPathMapper().BuildClaimPathMapping(importedBadPayload));

        // Malformed / empty digest in _sd throws MalformedDisclosureException.
        var badDigestJwt = CreateHmacJwt(/*lang=json,strict*/ "{\"alg\":\"HS256\"}", /*lang=json,strict*/ """{"exp":4102444800,"_sd":["not-a-valid-digest"]}""");
        _ = Assert.Throws<MalformedDisclosureException>(() =>
            new DisclosureClaimPathMapper().BuildClaimPathMapping(new SdJwt(badDigestJwt, [], HashAlgorithm.Sha256)));

        var emptyDigestJwt = CreateHmacJwt(/*lang=json,strict*/ "{\"alg\":\"HS256\"}", /*lang=json,strict*/ """{"exp":4102444800,"_sd":[""]}""");
        _ = Assert.Throws<MalformedDisclosureException>(() =>
            new DisclosureClaimPathMapper().BuildClaimPathMapping(new SdJwt(emptyDigestJwt, [], HashAlgorithm.Sha256)));
    }

    [Theory]
    [InlineData("kb+jwt")]
    [InlineData("KB+JWT")]
    [InlineData("application/kb+jwt")]
    public void Should_RejectKeyBindingJwtTyp_When_PresentedAsIssuerSignedSdJwt(string typ)
    {
        var jwt = CreateHmacJwt(
            $"{{\"alg\":\"HS256\",\"kid\":\"holder-1\",\"typ\":\"{typ}\"}}",
            /*lang=json,strict*/ """{"exp":4102444800,"sub":"holder"}""");
        var presentation = $"{jwt}~";
        var verifier = CreateVerifier(VerificationKeyType.Symmetric);

        var directResult = verifier.TryVerifyPresentation(presentation, _hmacKey);
        Assert.False(directResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, directResult.Errors);

        var resolverCalled = false;
        var resolverResult = verifier.TryVerifyPresentation(
            presentation,
            _ =>
            {
                resolverCalled = true;
                return _hmacKey;
            });
        Assert.False(resolverResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, resolverResult.Errors);
        Assert.False(resolverCalled);
    }

    [Fact]
    public void Should_ReturnInvalidInput_When_DirectKeyVerificationReceivesNonCanonicalPayload()
    {
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256"}""");
        // 16-byte JSON payload -> len % 4 == 2; flipping lowest bit makes encoding non-canonical.
        var canonicalPayload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"exp":12345678}""");
        var nonCanonicalPayload = canonicalPayload[..^1] + (canonicalPayload[^1] == 'Q' ? 'R' : 'B');
        Assert.False(SignatureValidator.HasCanonicalBase64UrlEncoding(nonCanonicalPayload));

        var signingInput = $"{header}.{nonCanonicalPayload}";
        var sig = HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(signingInput));
        var presentation = $"{signingInput}.{Base64UrlEncoder.Encode(sig)}~";

        var verifier = CreateVerifier(VerificationKeyType.Symmetric);
        var result = verifier.TryVerifyPresentation(presentation, _hmacKey);

        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, result.Errors);
        Assert.DoesNotContain(ErrorCode.InvalidSignature, result.Errors);
    }

    [Fact]
    public void Should_ValidateLargeDecoyPresentationAccurately_When_UsingArrayAndObjectDisclosures()
    {
        var calculator = new DigestCalculator();
        var objectDisclosure = Base64UrlEncoder.Encode("""["obj-salt","email","alice@example.test"]""");
        var arrayDisclosure = Base64UrlEncoder.Encode("""["arr-salt","PhD"]""");
        var objDigest = calculator.ComputeDigest(objectDisclosure, HashAlgorithm.Sha256);
        var arrDigest = calculator.ComputeDigest(arrayDisclosure, HashAlgorithm.Sha256);

        var objDecoys = Enumerable.Range(0, 80)
            .Select(i => $"\"{calculator.ComputeDigest($"obj-decoy-{i}", HashAlgorithm.Sha256)}\"");
        var arrDecoys = Enumerable.Range(0, 80)
            .Select(i => $"{{\"...\":\"{calculator.ComputeDigest($"arr-decoy-{i}", HashAlgorithm.Sha256)}\"}}");

        var sdArray = string.Join(',', objDecoys.Append($"\"{objDigest}\""));
        var degreesArray = string.Join(',', arrDecoys.Append($"{{\"...\":\"{arrDigest}\"}}"));
        var payloadJson = $"{{\"exp\":4102444800,\"_sd\":[{sdArray}],\"degrees\":[{degreesArray}]}}";
        var jwt = CreateHmacJwt(/*lang=json,strict*/ "{\"alg\":\"HS256\"}", payloadJson);

        var verifier = CreateVerifier(VerificationKeyType.Symmetric);

        var validResult = verifier.TryVerifyPresentation($"{jwt}~{objectDisclosure}~{arrayDisclosure}~", _hmacKey);
        Assert.True(validResult.IsValid);
        Assert.Equal("alice@example.test", validResult.DisclosedClaims["email"].GetString());

        // Swapped 2-element disclosure under an object digest or 3-element disclosure under an array digest must fail.
        var badObjDisclosure = Base64UrlEncoder.Encode(/*lang=json,strict*/ """["bad-arr-salt","wrong"]""");
        var badObjDigest = calculator.ComputeDigest(badObjDisclosure, HashAlgorithm.Sha256);
        var badJwt = CreateHmacJwt(
            /*lang=json,strict*/ "{\"alg\":\"HS256\"}",
            $"{{\"exp\":4102444800,\"_sd\":[{string.Join(',', objDecoys.Take(12).Append($"\"{badObjDigest}\""))}]}}");
        var badResult = verifier.TryVerifyPresentation($"{badJwt}~{badObjDisclosure}~", _hmacKey);
        Assert.False(badResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, badResult.Errors);
    }

    private static SdJwtVerifier CreateVerifier(VerificationKeyType keyType) =>
        new(
            new SdJwtVerificationOptions { ExpectedKeyType = keyType },
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator());

    private static string CreateHmacJwt(string headerJson, string payloadJson)
    {
        var header = Base64UrlEncoder.Encode(headerJson);
        var payload = Base64UrlEncoder.Encode(payloadJson);
        var signingInput = $"{header}.{payload}";
        var sig = HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(signingInput));
        return $"{signingInput}.{Base64UrlEncoder.Encode(sig)}";
    }

    private static string CreateSignedJwt(string headerJson, string payloadJson, byte[] ecPrivateKey)
    {
        var header = Base64UrlEncoder.Encode(headerJson);
        var payload = Base64UrlEncoder.Encode(payloadJson);
        var signingInput = $"{header}.{payload}";
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(ecPrivateKey, out _);
        var sig = ecdsa.SignData(
            System.Text.Encoding.UTF8.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{signingInput}.{Base64UrlEncoder.Encode(sig)}";
    }
}
