using HeroSdJwt.Cryptography;
using HeroSdJwt.Cryptography.Jwks;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Text.Json;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Unit and security regression tests for <see cref="JwksParser"/> and <see cref="JwksDocument"/>.
/// </summary>
public class JwksParserTests
{
    [Fact]
    public void Parse_ValidEcRsaOkpKeys_VerifySignedPresentationsEndToEnd()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        using var rsa = RSA.Create(2048);
        var edKp = KeyGenerator.Instance.GenerateEd25519KeyPair();

        var p256Pub = p256.ExportParameters(false);
        var p384Pub = p384.ExportParameters(false);
        var p521Pub = p521.ExportParameters(false);
        var rsaPub = rsa.ExportParameters(false);

        var jwksJson = JsonSerializer.Serialize(new
        {
            keys = new object[]
            {
                new
                {
                    kty = "EC",
                    kid = "ec-256",
                    use = "sig",
                    alg = "ES256",
                    crv = "P-256",
                    x = Base64UrlEncoder.Encode(p256Pub.Q.X!),
                    y = Base64UrlEncoder.Encode(p256Pub.Q.Y!)
                },
                new
                {
                    kty = "EC",
                    kid = "ec-384",
                    use = "sig",
                    alg = "ES384",
                    crv = "P-384",
                    x = Base64UrlEncoder.Encode(p384Pub.Q.X!),
                    y = Base64UrlEncoder.Encode(p384Pub.Q.Y!)
                },
                new
                {
                    kty = "EC",
                    kid = "ec-521",
                    use = "sig",
                    alg = "ES512",
                    crv = "P-521",
                    x = Base64UrlEncoder.Encode(p521Pub.Q.X!),
                    y = Base64UrlEncoder.Encode(p521Pub.Q.Y!)
                },
                new
                {
                    kty = "RSA",
                    kid = "rsa-256",
                    use = "sig",
                    alg = "RS256",
                    n = Base64UrlEncoder.Encode(rsaPub.Modulus!),
                    e = Base64UrlEncoder.Encode(rsaPub.Exponent!)
                },
                new
                {
                    kty = "OKP",
                    kid = "ed-1",
                    use = "sig",
                    alg = "EdDSA",
                    crv = "Ed25519",
                    x = Base64UrlEncoder.Encode(edKp.PublicKey)
                },
                // Non-signature encryption key should be skipped cleanly by default.
                new
                {
                    kty = "EC",
                    kid = "enc-skip",
                    use = "enc",
                    crv = "P-256",
                    x = Base64UrlEncoder.Encode(p256Pub.Q.X!),
                    y = Base64UrlEncoder.Encode(p256Pub.Q.Y!)
                },
                // key_ops without "verify" should be skipped cleanly by default.
                new
                {
                    kty = "EC",
                    kid = "ops-skip",
                    key_ops = new[] { "encrypt" },
                    crv = "P-256",
                    x = Base64UrlEncoder.Encode(p256Pub.Q.X!),
                    y = Base64UrlEncoder.Encode(p256Pub.Q.Y!)
                }
            }
        });

        using var doc = JwksParser.Parse(jwksJson);
        Assert.Equal(5, doc.Keys.Count);
        Assert.False(doc.TryGetKey("enc-skip", out _));
        Assert.False(doc.TryGetKey("ops-skip", out _));

        var presenter = new SdJwtPresenter();
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .Build();

        var signingCases = new (string Kid, byte[] Priv, SignatureAlgorithm Alg)[]
        {
            ("ec-256", p256.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256),
            ("ec-384", p384.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES384),
            ("ec-521", p521.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES512),
            ("rsa-256", rsa.ExportPkcs8PrivateKey(), SignatureAlgorithm.RS256),
            ("ed-1", edKp.PrivateKey, SignatureAlgorithm.EdDSA)
        };

        foreach (var (kid, priv, alg) in signingCases)
        {
            Assert.True(doc.TryGetVerificationKey(kid.AsSpan(), out var verifyHandle));
            Assert.NotNull(verifyHandle);

            var issued = SdJwtIssuerBuilder.Create()
                .WithClaim("sub", "jwks-user")
                .WithClaim("email", $"{kid}@example.test")
                .WithClaim("exp", DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds())
                .WithKeyId(kid)
                .MakeSelective("email")
                .SignWith(priv, alg)
                .Build();

            var encoded = presenter.FormatPresentation(presenter.CreatePresentation(issued, ["email"]));
            var handleResult = verifier.TryVerifyPresentation(encoded.AsSpan(), verifyHandle!);
            Assert.True(handleResult.IsValid, $"Failed handle verify for {kid}");
            Assert.Equal($"{kid}@example.test", handleResult.DisclosedClaims["email"].GetString());

            var resolverResult = verifier.TryVerifyPresentation(encoded, kidArg => doc.ResolvePublicKeyBytes(kidArg));
            Assert.True(resolverResult.IsValid, $"Failed byte-resolver verify for {kid}");
        }
    }

    [Theory]
    [InlineData("d")]
    [InlineData("p")]
    [InlineData("q")]
    [InlineData("dp")]
    [InlineData("dq")]
    [InlineData("qi")]
    [InlineData("oth")]
    public void Parse_RejectsPrivateKeyMembers(string privateMember)
    {
        var jwks = $$"""{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","{{privateMember}}":"AQAB"}]}""";
        var ex = Assert.Throws<ArgumentException>(() => JwksParser.Parse(jwks));
        Assert.Contains("private key", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_RejectsSymmetricOctByDefault_AcceptsWhenOptedInWithExplicitAlg()
    {
        var secret = KeyGenerator.Instance.GenerateHmacKey(256);
        var jwks = $$"""{"keys":[{"kty":"oct","kid":"sym-1","alg":"HS256","k":"{{Base64UrlEncoder.Encode(secret)}}"}]}""";

        Assert.Throws<ArgumentException>(() => JwksParser.Parse(jwks));

        using var doc = JwksParser.Parse(jwks, new JwksParserOptions { AllowSymmetricKeys = true });
        Assert.True(doc.TryGetVerificationKey("sym-1".AsSpan(), out var key));
        Assert.Equal(VerificationKeyType.Symmetric, key!.KeyType);
        Assert.Equal(SignatureAlgorithm.HS256, key.Algorithm);

        // Missing alg on oct must still fail closed.
        var noAlgJwks = $$"""{"keys":[{"kty":"oct","kid":"sym-2","k":"{{Base64UrlEncoder.Encode(secret)}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(noAlgJwks, new JwksParserOptions { AllowSymmetricKeys = true }));
    }

    [Fact]
    public void Parse_SecurityBoundaries_DuplicateKid_DuplicateJson_Oversized_MaxKeys_WeakRsa_CurveMismatch_InvalidUnicode()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = p256.ExportParameters(false);
        var x = Base64UrlEncoder.Encode(pub.Q.X!);
        var y = Base64UrlEncoder.Encode(pub.Q.Y!);

        // Duplicate kid rejected.
        var dupKid = $$"""{"keys":[{"kty":"EC","kid":"same","crv":"P-256","x":"{{x}}","y":"{{y}}"},{"kty":"EC","kid":"same","crv":"P-256","x":"{{x}}","y":"{{y}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(dupKid));

        // Duplicate JSON member rejected.
        var dupJson = $$"""{"keys":[{"kty":"EC","kid":"k1","kid":"k2","crv":"P-256","x":"{{x}}","y":"{{y}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(dupJson));

        // Curve / alg mismatch rejected.
        var mismatch = $$"""{"keys":[{"kty":"EC","kid":"k1","alg":"ES384","crv":"P-256","x":"{{x}}","y":"{{y}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(mismatch));

        // Oversized payload rejected.
        var oversized = new string(' ', 2048);
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(oversized, new JwksParserOptions { MaxPayloadBytes = 1024 }));

        // MaxKeys limit enforced.
        var twoKeys = $$"""{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"{{x}}","y":"{{y}}"},{"kty":"EC","kid":"k2","crv":"P-256","x":"{{x}}","y":"{{y}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(twoKeys, new JwksParserOptions { MaxKeys = 1 }));

        // Invalid UTF-16 unpaired surrogate rejected.
        var invalidSurrogateJwks = string.Concat("{", "\"keys\":[\"", '\uD800', "\"]}");
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(invalidSurrogateJwks));

        // Weak RSA (1024-bit) rejected.
        using var weakRsa = RSA.Create(1024);
        var weakPub = weakRsa.ExportParameters(false);
        var weakJwks = $$"""{"keys":[{"kty":"RSA","kid":"weak","alg":"RS256","n":"{{Base64UrlEncoder.Encode(weakPub.Modulus!)}}","e":"{{Base64UrlEncoder.Encode(weakPub.Exponent!)}}"}]}""";
        Assert.Throws<ArgumentOutOfRangeException>(() => JwksParser.Parse(weakJwks));

        // Disallowed non-printable kid rejected.
        var badKid = $$"""{"keys":[{"kty":"EC","kid":"bad\nkid","crv":"P-256","x":"{{x}}","y":"{{y}}"}]}""";
        Assert.ThrowsAny<Exception>(() => JwksParser.Parse(badKid));

        // Invalid off-curve P-256 point rejected.
        var zeroCoord = Base64UrlEncoder.Encode(new byte[32]);
        var offCurve = $$"""{"keys":[{"kty":"EC","kid":"bad-pt","crv":"P-256","x":"{{zeroCoord}}","y":"{{zeroCoord}}"}]}""";
        Assert.Throws<ArgumentException>(() => JwksParser.Parse(offCurve));
    }

    [Fact]
    public void JwksDocument_Dispose_ReleasesHandlesAndThrowsOnSubsequentLookup()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = p256.ExportParameters(false);
        var jwks = $$"""{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"{{Base64UrlEncoder.Encode(pub.Q.X!)}}","y":"{{Base64UrlEncoder.Encode(pub.Q.Y!)}}"}]}""";

        var doc = JwksParser.Parse(jwks);
        Assert.True(doc.TryGetKey("k1", out var entry));
        var copy1 = entry!.GetPublicKeyBytes();
        var copy2 = doc.ResolvePublicKeyBytes("k1")!;
        copy1[0] ^= 0xFF;
        Assert.NotEqual(copy1[0], copy2[0]); // Defensive copy

        doc.Dispose();
        doc.Dispose(); // Idempotent

        Assert.Throws<ObjectDisposedException>(() => doc.TryGetKey("k1", out _));
        Assert.Throws<ObjectDisposedException>(() => doc.TryGetVerificationKey("k1".AsSpan(), out _));
        Assert.Throws<ObjectDisposedException>(() => doc.ResolvePublicKeyBytes("k1"));
        Assert.Throws<ObjectDisposedException>(entry.GetPublicKeyBytes);
    }
}
