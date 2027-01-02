using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Serialization;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Contract;

/// <summary>
/// Authoritative conformance and cross-ecosystem interoperability tests for IETF RFC 9901 (SD-JWT):
/// §4.2.1 object disclosures, §4.2.2 array disclosures, §4.2.3/§6 recursive nesting &amp; decoys,
/// §4.3 key binding <c>sd_hash</c>, §7 normative rejections, and §8 JSON serialization interop.
/// </summary>
public class Rfc9901ConformanceVectorTests
{
    private const string ISSUER_URI = "https://issuer.example.com";

    // RFC 9901 §4.2.1 object disclosure: ["_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius"]
    private const string OBJECT_DISCLOSURE_SPACED =
        "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0";
    private const string OBJECT_DIGEST_SPACED =
        "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0";

    private const string OBJECT_DISCLOSURE_COMPACT =
        "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd";
    private const string OBJECT_DIGEST_COMPACT =
        "TZjouOTrBKEwUNjNDs9yeMzBoQn8FFLPaJjRRmAtwrM";

    private const string OBJECT_DISCLOSURE_ESCAPED =
        "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNXHUwMGY2Yml1cyJd";
    private const string OBJECT_DIGEST_ESCAPED =
        "BwU3T4PB1Wk6TbA1HUOm9XenJYLZfYtJGn8hMl77zwg";

    // RFC 9901 §4.2.2 array element disclosure: ["lKlPUl5IGlKLDu1v7WgWxIUUMpnJT3QeTOXOv7DVjFw", "US"]
    private const string ARRAY_DISCLOSURE_US =
        "WyJsS2xQVWw1SUdsS0xEdTF2N1dnV3hJVVVNcG5KVDNRZVRPWE92N0RWakZ3IiwgIlVTIl0";
    private const string ARRAY_DIGEST_US =
        "sQYKKJz00cBInQEzOYxYfk742RNS7WhX51Z9r2X1xPc";

    [Theory]
    [InlineData(OBJECT_DISCLOSURE_SPACED, OBJECT_DIGEST_SPACED)]
    [InlineData(OBJECT_DISCLOSURE_COMPACT, OBJECT_DIGEST_COMPACT)]
    [InlineData(OBJECT_DISCLOSURE_ESCAPED, OBJECT_DIGEST_ESCAPED)]
    public void Should_HashObjectDisclosureVerbatimAndVerifyEndToEnd_When_WhitespaceOrEscapingDiffers(
        string wireDisclosure,
        string expectedDigest)
    {
        var digest = new DigestCalculator().ComputeDigest(wireDisclosure, HashAlgorithm.Sha256);
        Assert.Equal(expectedDigest, digest);

        var parsed = new DisclosureParser().Parse(wireDisclosure);
        Assert.Equal("_26bc4LT-ac6q2KI6cBW5es", parsed.Salt);
        Assert.Equal("family_name", parsed.ClaimName);
        Assert.Equal("Möbius", parsed.ClaimValue.GetString());
        Assert.False(parsed.IsArrayElement);

        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var jwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["sub"] = "user-rfc9901",
                ["exp"] = now + 300,
                ["_sd_alg"] = "sha-256",
                ["_sd"] = new[] { expectedDigest }
            },
            signKey);

        var presentation = $"{jwt}~{wireDisclosure}~";
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .Build();

        var result = verifier.VerifyPresentation(presentation, verifyKey);
        Assert.True(result.IsValid);
        Assert.Equal("Möbius", result.DisclosedClaims["family_name"].GetString());
    }

    [Fact]
    public void Should_DecodeAndReconstructArrayElementDisclosure_When_UsingRfc9901Section422Format()
    {
        var digest = new DigestCalculator().ComputeDigest(ARRAY_DISCLOSURE_US, HashAlgorithm.Sha256);
        Assert.Equal(ARRAY_DIGEST_US, digest);

        var parsed = new DisclosureParser().Parse(ARRAY_DISCLOSURE_US);
        Assert.True(parsed.IsArrayElement);
        Assert.Equal("lKlPUl5IGlKLDu1v7WgWxIUUMpnJT3QeTOXOv7DVjFw", parsed.Salt);
        Assert.Equal("US", parsed.ClaimValue.GetString());

        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var jwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["sub"] = "user-array",
                ["exp"] = now + 300,
                ["_sd_alg"] = "sha-256",
                ["nationalities"] = new object[]
                {
                    new Dictionary<string, object>(StringComparer.Ordinal) { ["..."] = ARRAY_DIGEST_US },
                    "DE"
                }
            },
            signKey);

        var presentation = $"{jwt}~{ARRAY_DISCLOSURE_US}~";
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .Build();

        var result = verifier.VerifyPresentation(presentation, verifyKey);
        Assert.True(result.IsValid);

        var nationalities = result.GetDisclosedArray("nationalities");
        Assert.NotNull(nationalities);
        Assert.Equal("US", nationalities.Value[0].GetString());
    }

    [Fact]
    public void Should_VerifyRecursiveNestedSdAndHideDecoys_When_UsingStructuredDisclosure()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "user-nested")
            .WithClaim("address", new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["street"] = "123 Main St",
                ["locality"] = "Berlin",
                ["postal_code"] = "10115"
            })
            .MakeSelective("address.street", "address.locality", "address.postal_code")
            .WithDecoys(3)
            .SignWith(signKey)
            .Build();

        var presenter = new SdJwtPresenter();
        var presentation = presenter.FormatPresentation(
            presenter.CreatePresentation(sdJwt, ["address.street"]));

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .Build();

        var result = verifier.VerifyPresentation(presentation, verifyKey);
        Assert.True(result.IsValid);

        var address = result.GetDisclosedObject("address");
        Assert.NotNull(address);
        Assert.Equal("123 Main St", address.Value.GetProperty("street").GetString());
        Assert.False(address.Value.TryGetProperty("locality", out _));
        Assert.False(address.Value.TryGetProperty("postal_code", out _));
        Assert.False(result.DisclosedClaims.ContainsKey("_sd"));
    }

    [Theory]
    [InlineData(HashAlgorithm.Sha256)]
    [InlineData(HashAlgorithm.Sha384)]
    [InlineData(HashAlgorithm.Sha512)]
    public void Should_RoundTripSdAlg_When_UsingSha256Sha384OrSha512(HashAlgorithm hashAlg)
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "user-alg")
            .WithClaim("email", "alice@example.com")
            .MakeSelective("email")
            .WithHashAlgorithm(hashAlg)
            .SignWith(signKey)
            .Build();

        var presenter = new SdJwtPresenter();
        var presentation = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["email"]));
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .WithExpectedHashAlgorithm(hashAlg)
            .Build();

        var result = verifier.VerifyPresentation(presentation, verifyKey, hashAlg);
        Assert.True(result.IsValid);
        Assert.Equal("alice@example.com", result.DisclosedClaims["email"].GetString());
    }

    [Fact]
    public void Should_ValidateExactSdHashWireBinding_And_RejectMissingTrailingTildeOrPermutation()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var holderKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);
        using var holderSign = SdJwtSigningKey.FromEcdsa(holderKp.PrivateKey, SignatureAlgorithm.ES256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "holder-kb")
            .WithClaim("given_name", "Ada")
            .WithClaim("family_name", "Lovelace")
            .MakeSelective("given_name", "family_name")
            .WithKeyBinding(holderKp.PublicKey)
            .SignWith(issuerSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var presObj = presenter.CreatePresentation(sdJwt, ["given_name", "family_name"]);
        var basePres = presenter.FormatPresentation(presObj);
        Assert.EndsWith("~", basePres, StringComparison.Ordinal);

        // RFC 9901 §4.3.1: sd_hash = Base64url(Hash(ASCII("<jwt>~<d1>~<d2>~")))
        var expectedSdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(basePres)));
        var kbValid = CreateManualKbJwt(holderSign, expectedSdHash, "https://rp.example.com", "nonce-rfc9901");

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .RequireKeyBinding()
            .WithExpectedKeyBindingAudience("https://rp.example.com")
            .WithExpectedNonce("nonce-rfc9901")
            .Build();

        Assert.True(verifier.TryVerifyPresentation(basePres + kbValid, issuerVerify).IsValid);

        // Missing trailing '~' produces a different sd_hash and must fail closed.
        var noTildeHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(basePres.TrimEnd('~'))));
        var kbNoTilde = CreateManualKbJwt(holderSign, noTildeHash, "https://rp.example.com", "nonce-rfc9901");
        Assert.False(verifier.TryVerifyPresentation(basePres + kbNoTilde, issuerVerify).IsValid);

        // Permuting disclosure order invalidates the bound sd_hash.
        var d = presObj.SelectedDisclosures;
        var permuted = $"{presObj.Jwt}~{d[1]}~{d[0]}~{kbValid}";
        Assert.False(verifier.TryVerifyPresentation(permuted, issuerVerify).IsValid);
    }

    [Fact]
    public void Should_RejectNormativeRfc9901Violations_When_PayloadOrPresentationIsMalformed()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .Build();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        // 1. Duplicate digest in _sd
        var dupDigestJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["exp"] = now + 300,
                ["_sd"] = new[] { OBJECT_DIGEST_SPACED, OBJECT_DIGEST_SPACED }
            },
            signKey);
        Assert.False(verifier.TryVerifyPresentation($"{dupDigestJwt}~{OBJECT_DISCLOSURE_SPACED}~", verifyKey).IsValid);

        // 2. Duplicate disclosure in presentation
        var singleJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["exp"] = now + 300,
                ["_sd"] = new[] { OBJECT_DIGEST_SPACED }
            },
            signKey);
        Assert.False(verifier.TryVerifyPresentation(
            $"{singleJwt}~{OBJECT_DISCLOSURE_SPACED}~{OBJECT_DISCLOSURE_SPACED}~", verifyKey).IsValid);

        // 3. Unreferenced extra disclosure
        Assert.False(verifier.TryVerifyPresentation(
            $"{singleJwt}~{OBJECT_DISCLOSURE_SPACED}~{ARRAY_DISCLOSURE_US}~", verifyKey).IsValid);

        // 4. Reserved claim names ("_sd" and "...") rejected by DisclosureParser
        var reservedSd = Base64UrlEncoder.Encode("[\"salt_1234567890\", \"_sd\", []]");
        var reservedEllipsis = Base64UrlEncoder.Encode("[\"salt_1234567890\", \"...\", \"bad\"]");
        Assert.Throws<MalformedDisclosureException>(() => new DisclosureParser().Parse(reservedSd));
        Assert.Throws<MalformedDisclosureException>(() => new DisclosureParser().Parse(reservedEllipsis));

        // 5. alg: "none" rejected
        var noneHeader = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { alg = "none", typ = "JWT" }));
        var nonePayload = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { iss = ISSUER_URI, exp = now + 300 }));
        Assert.False(verifier.TryVerifyPresentation($"{noneHeader}.{nonePayload}.~", verifyKey).IsValid);

        // 6. Mismatched _sd_alg (claims sha-384, verified with sha-256 digest)
        var mismatchJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["exp"] = now + 300,
                ["_sd_alg"] = "sha-384",
                ["_sd"] = new[] { OBJECT_DIGEST_SPACED }
            },
            signKey);
        Assert.False(verifier.TryVerifyPresentation($"{mismatchJwt}~{OBJECT_DISCLOSURE_SPACED}~", verifyKey).IsValid);
    }

    [Fact]
    public async Task Should_VerifyExternalFlattenedAndMixedAlgGeneralJson_When_UsingRfc9901Section8()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var edKp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        using var ecSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);
        using var ecVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);
        using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
        using var edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "json-interop")
            .WithClaim("email", "interop@example.com")
            .MakeSelective("email")
            .WithKeyId("ec-key")
            .SignWith(ecSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var presObj = presenter.CreatePresentation(sdJwt, ["email"]);
        var parts = presObj.Jwt.Split('.');

        // Externally assembled Flattened JSON with extra benign header metadata
        var flattened = JsonSerializer.Serialize(new
        {
            @protected = parts[0],
            payload = parts[1],
            signature = parts[2],
            header = new
            {
                disclosures = presObj.SelectedDisclosures,
                custom_meta = "external-issuer-v1"
            }
        });

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer(ISSUER_URI)
            .Build();

        var ct = TestContext.Current.CancellationToken;
        var flatResult = await SdJwtJsonSerializer.VerifyAsync(flattened, verifier, ecVerify, cancellationToken: ct);
        Assert.True(flatResult.IsValid);
        Assert.Equal("interop@example.com", flatResult.DisclosedClaims["email"].GetString());

        // General multi-signature combining ES256 and EdDSA over identical payload
        var generalJson = SdJwtJsonSerializer.CreateGeneral(
            presObj,
            [edSign],
            additionalKeyIds: ["ed-key"]);

        var keys = new Dictionary<string, SdJwtVerificationKey>(StringComparer.Ordinal)
        {
            ["ec-key"] = ecVerify,
            ["ed-key"] = edVerify
        };
        SdJwtVerificationKey? Resolver(ReadOnlySpan<char> kid)
        {
            return keys.GetValueOrDefault(kid.ToString());
        }

        var genResult = await SdJwtJsonSerializer.VerifyAsync(generalJson, verifier, Resolver, cancellationToken: ct);
        Assert.True(genResult.IsValid);
        Assert.Equal("interop@example.com", genResult.DisclosedClaims["email"].GetString());

        // Wrong second signature key fails closed
        Assert.False((await SdJwtJsonSerializer.TryVerifyAsync(generalJson, verifier, [ecVerify, ecVerify], cancellationToken: ct)).IsValid);
    }

    private static string CreateManualKbJwt(SdJwtSigningKey holderKey, string sdHash, string aud, string nonce)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iat"] = now,
                ["aud"] = aud,
                ["nonce"] = nonce,
                ["sd_hash"] = sdHash
            },
            holderKey,
            keyId: null,
            mediaType: "kb+jwt");
    }
}
