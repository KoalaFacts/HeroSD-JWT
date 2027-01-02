using HeroSdJwt.Cryptography;
using HeroSdJwt.Cryptography.Jwks;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Contract;

/// <summary>
/// Authoritative conformance and cross-ecosystem interoperability tests for
/// IETF Token Status List (<c>draft-ietf-oauth-status-list</c> / RFC 10100)
/// and SD-JWT VC (<c>draft-ietf-oauth-sd-jwt-vc</c>) + RFC 7517 JWKS.
/// </summary>
public class TokenStatusListAndVcConformanceTests
{
    private const string STATUS_URI = "https://status.example.com/statuslists/1";
    private const string ISSUER_URI = "https://issuer.example.com";
    private const string VCT_URI = "https://credentials.example.com/identity";

    // IETF Token Status List §4.1 normative test vectors
    private const string RFC_STATUS_LIST_1BIT = "eNrbuRgAAhcBXQ";
    private const string RFC_STATUS_LIST_2BIT = "eNo76fITAAPfAgc";

    [Fact]
    public void Should_DecodeExactNormative1BitVector_When_UsingStatusListSpecExample()
    {
        // Spec §4.1: bits=1, lst="eNrbuRgAAhcBXQ" -> bytes [0xB9, 0xA3] (LSB-first)
        var bitstring = StatusListBitstring.Decode(RFC_STATUS_LIST_1BIT, bits: 1);

        Assert.Equal(1, bitstring.Bits);
        Assert.Equal(2, bitstring.ByteLength);
        Assert.Equal(16, bitstring.Capacity);

        byte[] expected = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
        for (var i = 0; i < expected.Length; i++)
        {
            Assert.True(bitstring.TryGetStatus(i, out var status));
            Assert.Equal(expected[i], status.RawValue);
        }

        Assert.False(bitstring.TryGetStatus(16, out _));
    }

    [Fact]
    public void Should_DecodeExactNormative2BitVector_When_UsingStatusListSpecExample()
    {
        // Spec §4.1: bits=2, lst="eNo76fITAAPfAgc" -> bytes [0xC9, 0x44, 0xF9] (LSB-first)
        var bitstring = StatusListBitstring.Decode(RFC_STATUS_LIST_2BIT, bits: 2);

        Assert.Equal(2, bitstring.Bits);
        Assert.Equal(3, bitstring.ByteLength);
        Assert.Equal(12, bitstring.Capacity);

        byte[] expected = [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3];
        for (var i = 0; i < expected.Length; i++)
        {
            Assert.True(bitstring.TryGetStatus(i, out var status));
            Assert.Equal(expected[i], status.RawValue);
        }

        Assert.Equal(TokenStatusKind.Invalid, bitstring.GetStatus(0).Kind);
        Assert.Equal(TokenStatusKind.Suspended, bitstring.GetStatus(1).Kind);
        Assert.Equal(TokenStatusKind.Valid, bitstring.GetStatus(2).Kind);
        Assert.Equal(TokenStatusKind.ApplicationSpecific, bitstring.GetStatus(3).Kind);
        Assert.False(bitstring.TryGetStatus(12, out _));
    }

    [Fact]
    public void Should_DecodeLsbFirstNibbleAndByteOrdering_When_BitsAre4Or8()
    {
        var values4 = new[] { new TokenStatus(0), new TokenStatus(1), new TokenStatus(2), new TokenStatus(15) };
        var encoded4 = StatusListBitstring.Encode(values4, bits: 4);
        var decoded4 = StatusListBitstring.Decode(encoded4, bits: 4);
        for (var i = 0; i < values4.Length; i++)
        {
            Assert.Equal(values4[i].RawValue, decoded4.GetStatus(i).RawValue);
        }

        var values8 = new[] { new TokenStatus(0), new TokenStatus(1), new TokenStatus(2), new TokenStatus(0x80), new TokenStatus(0xFE) };
        var encoded8 = StatusListBitstring.Encode(values8, bits: 8);
        var decoded8 = StatusListBitstring.Decode(encoded8, bits: 8);
        for (var i = 0; i < values8.Length; i++)
        {
            Assert.Equal(values8[i].RawValue, decoded8.GetStatus(i).RawValue);
        }
    }

    [Fact]
    public async Task Should_EnforceAllStatusesFailClosed_When_VerifyingExternalStatusListJwtWithNormative2BitVector()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var statusListJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["iss"] = ISSUER_URI,
                ["sub"] = STATUS_URI,
                ["iat"] = now,
                ["exp"] = now + 3600,
                ["status_list"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["bits"] = 2,
                    ["lst"] = RFC_STATUS_LIST_2BIT
                }
            },
            signKey,
            keyId: null,
            mediaType: SdJwtVcConstants.STATUS_LIST_MEDIA_TYPE);

        var parsedList = StatusListTokenParser.ParseAndVerify(
            statusListJwt,
            verifyKey,
            new StatusListValidationOptions { ExpectedSubjectUri = new Uri(STATUS_URI), ExpectedIssuer = ISSUER_URI });
        Assert.Equal(2, parsedList.Bitstring.Bits);

        var verifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions
            {
                ExpectedVct = VCT_URI,
                RequireStatusCheck = true,
                CoreOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = ISSUER_URI
                }
            },
            new StaticStatusListProvider(statusListJwt));

        var ct = TestContext.Current.CancellationToken;
        // Index 2 -> Valid (0)
        var validRes = await verifier.TryVerifyAsync(IssueVcWithStatusIndex(signKey, 2), verifyKey, cancellationToken: ct);
        Assert.True(validRes.IsValid);
        Assert.Equal(TokenStatus.Valid, validRes.TokenStatus);

        // Index 0 -> Invalid (1)
        var invalidRes = await verifier.TryVerifyAsync(IssueVcWithStatusIndex(signKey, 0), verifyKey, cancellationToken: ct);
        Assert.False(invalidRes.IsValid);
        Assert.Equal(TokenStatus.Invalid, invalidRes.TokenStatus);
        Assert.Contains(ErrorCode.TokenRevoked, invalidRes.Errors);

        // Index 1 -> Suspended (2)
        var suspendedRes = await verifier.TryVerifyAsync(IssueVcWithStatusIndex(signKey, 1), verifyKey, cancellationToken: ct);
        Assert.False(suspendedRes.IsValid);
        Assert.Equal(TokenStatus.Suspended, suspendedRes.TokenStatus);
        Assert.Contains(ErrorCode.TokenRevoked, suspendedRes.Errors);

        // Index 3 -> ApplicationSpecific (3)
        var appSpecRes = await verifier.TryVerifyAsync(IssueVcWithStatusIndex(signKey, 3), verifyKey, cancellationToken: ct);
        Assert.False(appSpecRes.IsValid);
        Assert.Equal(TokenStatusKind.ApplicationSpecific, appSpecRes.TokenStatus?.Kind);
        Assert.Contains(ErrorCode.TokenRevoked, appSpecRes.Errors);
    }

    [Fact]
    public async Task Should_AcceptDcSdJwtAndGateLegacyVcSdJwt_When_VerifyingMediaTypes()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var modernPres = IssueVcWithMediaType(signKey, SdJwtVcConstants.DEFAULT_MEDIA_TYPE);
        var legacyPres = IssueVcWithMediaType(signKey, SdJwtVcConstants.LEGACY_MEDIA_TYPE);

        var strictVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = VCT_URI,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = ISSUER_URI
            }
        });

        var ct = TestContext.Current.CancellationToken;
        Assert.True((await strictVerifier.TryVerifyAsync(modernPres, verifyKey, cancellationToken: ct)).IsValid);
        Assert.False((await strictVerifier.TryVerifyAsync(legacyPres, verifyKey, cancellationToken: ct)).IsValid);

        var compatVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = VCT_URI,
            AllowLegacyMediaType = true,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = ISSUER_URI
            }
        });

        Assert.True((await compatVerifier.TryVerifyAsync(modernPres, verifyKey, cancellationToken: ct)).IsValid);
        Assert.True((await compatVerifier.TryVerifyAsync(legacyPres, verifyKey, cancellationToken: ct)).IsValid);
    }

    [Theory]
    [InlineData("sha256")]
    [InlineData("sha384")]
    [InlineData("sha512")]
    public async Task Should_VerifyVctIntegrityAndRejectSingleBitTamper_When_UsingSriAlgorithms(string alg)
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);

        var payloadBytes = System.Text.Encoding.UTF8.GetBytes("{\"vct\":\"" + VCT_URI + "\",\"name\":\"Identity\"}");
        var hash = alg switch
        {
            "sha256" => SHA256.HashData(payloadBytes),
            "sha384" => SHA384.HashData(payloadBytes),
            "sha512" => SHA512.HashData(payloadBytes),
            _ => throw new InvalidOperationException()
        };
        var sri = $"{alg}-{Convert.ToBase64String(hash)}";

        var tamperedHash = (byte[])hash.Clone();
        tamperedHash[0] ^= 0x01;
        var tamperedSri = $"{alg}-{Convert.ToBase64String(tamperedHash)}";

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "holder-sri")
            .WithVerifiableCredentialType(VCT_URI, integrity: sri)
            .SignWith(signKey)
            .Build();
        var presenter = new SdJwtPresenter();
        var pres = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, []));

        var okVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = VCT_URI,
            ExpectedVctIntegrity = sri,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = ISSUER_URI
            }
        });
        var ct = TestContext.Current.CancellationToken;
        Assert.True((await okVerifier.TryVerifyAsync(pres, verifyKey, cancellationToken: ct)).IsValid);

        var badVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = VCT_URI,
            ExpectedVctIntegrity = tamperedSri,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = ISSUER_URI
            }
        });
        Assert.False((await badVerifier.TryVerifyAsync(pres, verifyKey, cancellationToken: ct)).IsValid);
    }

    [Fact]
    public async Task Should_VerifyExternalDcSdJwtUsingRfc7517Jwks_For_EcP256AndEd25519()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecParams = ec.ExportParameters(includePrivateParameters: false);
        using var ecSign = SdJwtSigningKey.FromEcdsa(ec.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);

        var edKp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);

        var jwksJson = JsonSerializer.Serialize(new
        {
            keys = new object[]
            {
                new
                {
                    kty = "EC",
                    kid = "ec-2027-01",
                    use = "sig",
                    alg = "ES256",
                    crv = "P-256",
                    x = Base64UrlEncoder.Encode(ecParams.Q.X!),
                    y = Base64UrlEncoder.Encode(ecParams.Q.Y!)
                },
                new
                {
                    kty = "OKP",
                    kid = "ed-2027-01",
                    use = "sig",
                    alg = "EdDSA",
                    crv = "Ed25519",
                    x = Base64UrlEncoder.Encode(edKp.PublicKey)
                }
            }
        });

        using var jwks = JwksParser.Parse(jwksJson);
        Assert.True(jwks.TryGetVerificationKey("ec-2027-01".AsSpan(), out var ecVerify) && ecVerify is not null);
        Assert.True(jwks.TryGetVerificationKey("ed-2027-01".AsSpan(), out var edVerify) && edVerify is not null);

        var vcVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = VCT_URI,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = ISSUER_URI
            }
        });

        var ct = TestContext.Current.CancellationToken;
        SdJwtVerificationKey? Resolver(ReadOnlySpan<char> kid)
        {
            return jwks.TryGetVerificationKey(kid, out var k) ? k : null;
        }

        var ecPres = IssueVcWithKeyId(ecSign, "ec-2027-01");
        var edPres = IssueVcWithKeyId(edSign, "ed-2027-01");

        Assert.True((await vcVerifier.TryVerifyAsync(ecPres, Resolver, cancellationToken: ct)).IsValid);
        Assert.True((await vcVerifier.TryVerifyAsync(edPres, Resolver, cancellationToken: ct)).IsValid);
        Assert.False((await vcVerifier.TryVerifyAsync(ecPres, edVerify!, cancellationToken: ct)).IsValid);
    }

    private static string IssueVcWithStatusIndex(SdJwtSigningKey signKey, int statusIndex)
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", $"holder-{statusIndex}")
            .WithClaim("given_name", "Ada")
            .WithVerifiableCredentialType(VCT_URI)
            .WithStatusListReference(STATUS_URI, statusIndex)
            .MakeSelective("given_name")
            .SignWith(signKey)
            .Build();
        var presenter = new SdJwtPresenter();
        return presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["given_name"]));
    }

    private static string IssueVcWithMediaType(SdJwtSigningKey signKey, string mediaType)
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "holder-typ")
            .WithMediaType(mediaType)
            .WithVerifiableCredentialType(VCT_URI)
            .SignWith(signKey)
            .Build();
        var presenter = new SdJwtPresenter();
        return presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, []));
    }

    private static string IssueVcWithKeyId(SdJwtSigningKey signKey, string keyId)
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", ISSUER_URI)
            .WithClaim("sub", "holder-jwks")
            .WithKeyId(keyId)
            .WithVerifiableCredentialType(VCT_URI)
            .SignWith(signKey)
            .Build();
        var presenter = new SdJwtPresenter();
        return presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, []));
    }

    private sealed class StaticStatusListProvider(string token) : IStatusListProvider
    {
        public ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(token);
    }
}
