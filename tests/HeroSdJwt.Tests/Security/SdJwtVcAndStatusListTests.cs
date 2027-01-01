using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;
using System.IO.Compression;
using System.Security.Cryptography;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Security and specification compliance tests for SD-JWT VC (<c>draft-ietf-oauth-sd-jwt-vc</c>)
/// and Token Status List (<c>draft-ietf-oauth-status-list</c>).
/// </summary>
public class SdJwtVcAndStatusListTests
{
    [Fact]
    public void StatusListBitstring_RoundTrips_AllSupportedBitWidths()
    {
        // draft-ietf-oauth-status-list §4.2 1-bit example: index 0=1, 1=0, 2=0, 3=1, 4=1, 5=1, 6=0, 7=1 -> 0b10111001 = 0xB9.
        byte[] oneBitValues = [1, 0, 0, 1, 1, 1, 0, 1];
        var encoded1 = StatusListBitstring.Encode(oneBitValues.AsSpan(), bits: 1);
        var decoded1 = StatusListBitstring.Decode(encoded1, bits: 1);
        Assert.Equal(8, decoded1.Capacity);
        for (var i = 0; i < oneBitValues.Length; i++)
        {
            Assert.Equal(oneBitValues[i], decoded1.GetStatus(i).RawValue);
        }

        // Verify raw byte layout matches 0xB9 by decompressing the RFC 1950 frame directly.
        var compressed1 = Base64UrlEncoder.DecodeBytes(encoded1);
        var raw1 = StatusListBitstring.DecompressRfc1950NetStandard(compressed1, 1024);
        Assert.Equal([0xB9], raw1);

        // 2-bit values (0..3)
        byte[] twoBitValues = [0, 1, 2, 3, 2, 1, 0, 3];
        var decoded2 = StatusListBitstring.Decode(StatusListBitstring.Encode(twoBitValues.AsSpan(), bits: 2), bits: 2);
        Assert.Equal(8, decoded2.Capacity);
        for (var i = 0; i < twoBitValues.Length; i++)
        {
            Assert.Equal(twoBitValues[i], decoded2.GetStatus(i).RawValue);
        }

        // 4-bit values (0..15)
        byte[] fourBitValues = [0, 1, 2, 15, 7, 8, 3, 12];
        var decoded4 = StatusListBitstring.Decode(StatusListBitstring.Encode(fourBitValues.AsSpan(), bits: 4), bits: 4);
        Assert.Equal(8, decoded4.Capacity);
        for (var i = 0; i < fourBitValues.Length; i++)
        {
            Assert.Equal(fourBitValues[i], decoded4.GetStatus(i).RawValue);
        }

        // 8-bit values (0..255)
        byte[] eightBitValues = [0, 1, 2, 3, 127, 255];
        var decoded8 = StatusListBitstring.Decode(StatusListBitstring.Encode(eightBitValues.AsSpan(), bits: 8), bits: 8);
        Assert.Equal(6, decoded8.Capacity);
        for (var i = 0; i < eightBitValues.Length; i++)
        {
            Assert.Equal(eightBitValues[i], decoded8.GetStatus(i).RawValue);
        }
    }

    [Fact]
    public void StatusListBitstring_EnforcesBounds_AndRejectsInvalidBitWidth()
    {
        var bitstring = StatusListBitstring.Decode(StatusListBitstring.Encode([TokenStatus.Valid, TokenStatus.Invalid], bits: 2), bits: 2);
        Assert.Equal(4, bitstring.Capacity); // 1 byte * (8 / 2)
        Assert.True(bitstring.TryGetStatus(0, out var first));
        Assert.Equal(TokenStatus.Valid, first);
        Assert.True(bitstring.TryGetStatus(3, out var last));
        Assert.Equal(TokenStatus.Valid, last);

        Assert.False(bitstring.TryGetStatus(-1, out _));
        Assert.False(bitstring.TryGetStatus(4, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => bitstring.GetStatus(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => bitstring.GetStatus(4));

        Assert.Throws<SdJwtException>(() => StatusListBitstring.Encode([TokenStatus.Valid], bits: 3));
        Assert.Throws<SdJwtException>(() => StatusListBitstring.Decode("eJwAAA", bits: 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => StatusListBitstring.Encode([new TokenStatus(4)], bits: 2));
    }

    [Fact]
    public void StatusListBitstring_RejectsZipBomb_OversizedCompressed_BadHeader_AndAdlerMismatch()
    {
        // Highly compressible 2 MiB zeros compresses to ~2 KiB -> zip-bomb defense must reject at 64 KiB cap.
        var bombRaw = new byte[2 * 1024 * 1024];
        var bombEncoded = StatusListBitstring.Encode(bombRaw.AsSpan(), bits: 8);
        var bombEx = Assert.Throws<SdJwtException>(() =>
            StatusListBitstring.Decode(bombEncoded, bits: 8, maxCompressedBytes: 65_536, maxDecompressedBytes: 65_536));
        Assert.Equal(ErrorCode.InvalidInput, bombEx.ErrorCode);

        // Compressed cap check before decompression.
        Assert.Throws<SdJwtException>(() =>
            StatusListBitstring.Decode(bombEncoded, bits: 8, maxCompressedBytes: 64, maxDecompressedBytes: 4_000_000));

        // Corrupt Adler-32 checksum (flip last byte) -> rejected by netstandard Adler-32 verifier.
        var validEncoded = StatusListBitstring.Encode([TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended], bits: 2);
        var tampered = Base64UrlEncoder.DecodeBytes(validEncoded);
        tampered[^1] ^= 0xFF;
        Assert.Throws<SdJwtException>(() => StatusListBitstring.DecompressRfc1950NetStandard(tampered, 1024));
        Assert.Throws<SdJwtException>(() => StatusListBitstring.Decode(Base64UrlEncoder.Encode(tampered), bits: 2));

        // Invalid ZLib header (bad FCHECK / wrong CM).
        byte[] badHeader = [0x78, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        Assert.Throws<SdJwtException>(() => StatusListBitstring.Decode(Base64UrlEncoder.Encode(badHeader), bits: 1));

        // FDICT preset dictionary flag (0x20) rejected (CMF=0x78, FLG=0xBB -> (0x78BB % 31 == 0) and FDICT set).
        byte[] fdictHeader = [0x78, 0xBB, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        Assert.Throws<SdJwtException>(() => StatusListBitstring.Decode(Base64UrlEncoder.Encode(fdictHeader), bits: 1));

        // Truncated deflate stream rejected.
        using var deflated = new MemoryStream();
        deflated.WriteByte(0x78);
        deflated.WriteByte(0x9C);
        using (var d = new DeflateStream(deflated, CompressionLevel.Fastest, leaveOpen: true))
        {
            d.Write([1, 2, 3]);
        }

        deflated.Write([0, 0]); // Only 2 trailer bytes instead of 4.
        Assert.Throws<SdJwtException>(() => StatusListBitstring.Decode(Base64UrlEncoder.Encode(deflated.ToArray()), bits: 8));
    }

    [Fact]
    public void StatusListTokenParser_ValidatesMediaType_Signature_Subject_Issuer_Expiration_AndKeyResolver()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var ecSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);
        using var ecVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);

        var edKp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
        using var edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);

        var rsaKp = KeyGenerator.Instance.GenerateRsaKeyPair(2048);
        using var rsaSign = SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.RS256);
        using var rsaVerify = SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.RS256);

        const string uri = "https://status.example.com/lists/1";
        var now = DateTimeOffset.Parse("2027-01-02T12:00:00Z");

        foreach (var (sign, verify, kid) in new (SdJwtSigningKey, SdJwtVerificationKey, string)[]
        {
            (ecSign, ecVerify, "k-ec"),
            (edSign, edVerify, "k-ed"),
            (rsaSign, rsaVerify, "k-rsa")
        })
        {
            var tokenJwt = StatusListToken.Create(
                uri,
                [TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended],
                bits: 2,
                sign,
                issuer: "https://issuer.example.com",
                issuedAt: now,
                expiresAt: now.AddHours(1),
                timeToLive: TimeSpan.FromMinutes(10),
                keyId: kid);

            var parsed = StatusListTokenParser.ParseAndVerify(
                tokenJwt,
                k => k.SequenceEqual(kid.AsSpan()) ? verify : null,
                new StatusListValidationOptions
                {
                    ExpectedSubjectUri = new Uri(uri),
                    ExpectedIssuer = "https://issuer.example.com",
                    RequireExpiration = true,
                    ReferenceTimeUtc = now
                });

            Assert.Equal(uri, parsed.Subject);
            Assert.Equal("https://issuer.example.com", parsed.Issuer);
            Assert.Equal(TimeSpan.FromMinutes(10), parsed.TimeToLive);
            Assert.Equal(TokenStatus.Valid, parsed.Bitstring.GetStatus(0));
            Assert.Equal(TokenStatus.Invalid, parsed.Bitstring.GetStatus(1));
            Assert.Equal(TokenStatus.Suspended, parsed.Bitstring.GetStatus(2));
        }

        // application/statuslist+jwt accepted.
        var appTypJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>
            {
                ["sub"] = uri,
                ["iss"] = "https://issuer.example.com",
                ["iat"] = now.ToUnixTimeSeconds(),
                ["status_list"] = new Dictionary<string, object>
                {
                    ["bits"] = 1,
                    ["lst"] = StatusListBitstring.Encode([TokenStatus.Valid], bits: 1)
                }
            },
            ecSign,
            keyId: null,
            mediaType: SdJwtVcConstants.APPLICATION_STATUS_LIST_MEDIA_TYPE);
        var parsedApp = StatusListTokenParser.ParseAndVerify(appTypJwt, ecVerify, new StatusListValidationOptions
        {
            ExpectedSubjectUri = new Uri(uri),
            ReferenceTimeUtc = now
        });
        Assert.Equal(TokenStatus.Valid, parsedApp.Bitstring.GetStatus(0));

        // Wrong typ rejected.
        var wrongTypJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>
            {
                ["sub"] = uri,
                ["iat"] = now.ToUnixTimeSeconds(),
                ["status_list"] = new Dictionary<string, object>
                {
                    ["bits"] = 1,
                    ["lst"] = StatusListBitstring.Encode([TokenStatus.Valid], bits: 1)
                }
            },
            ecSign,
            keyId: null,
            mediaType: "JWT");
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(wrongTypJwt, ecVerify));

        // Subject mismatch, issuer mismatch, expiration, missing exp, wrong key rejected.
        var validJwt = StatusListToken.Create(
            uri,
            [TokenStatus.Valid],
            bits: 1,
            ecSign,
            issuer: "https://issuer.example.com",
            issuedAt: now,
            expiresAt: now.AddMinutes(10));

        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(validJwt, ecVerify, new StatusListValidationOptions
        {
            ExpectedSubjectUri = new Uri("https://status.example.com/lists/other"),
            ReferenceTimeUtc = now
        }));
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(validJwt, ecVerify, new StatusListValidationOptions
        {
            ExpectedIssuer = "https://evil.example.com",
            ReferenceTimeUtc = now
        }));
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(validJwt, ecVerify, new StatusListValidationOptions
        {
            ReferenceTimeUtc = now.AddMinutes(20)
        }));
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(validJwt, edVerify, new StatusListValidationOptions
        {
            ReferenceTimeUtc = now
        }));
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(appTypJwt, ecVerify, new StatusListValidationOptions
        {
            RequireExpiration = true,
            ReferenceTimeUtc = now
        }));

        // Duplicate JSON property name rejected.
        var dupHeaderJson = /*lang=json*/ """{"alg":"ES256","typ":"statuslist+jwt"}""";
        var dupHeader = Base64UrlEncoder.Encode(System.Text.Encoding.UTF8.GetBytes(dupHeaderJson));
        var validList = StatusListBitstring.Encode([TokenStatus.Valid], 1);
        var dupPayloadJson = "{\"sub\":\"" + uri + "\",\"sub\":\"" + uri + "\",\"iat\":" + now.ToUnixTimeSeconds() + ",\"status_list\":{\"bits\":1,\"lst\":\"" + validList + "\"}}";
        var dupPayload = Base64UrlEncoder.Encode(System.Text.Encoding.UTF8.GetBytes(dupPayloadJson));
        var signingInput = System.Text.Encoding.ASCII.GetBytes($"{dupHeader}.{dupPayload}");
        Span<byte> sigBuf = stackalloc byte[64];
        Assert.True(ecSign.TrySign(signingInput, sigBuf, out var sigLen));
        var dupJwt = $"{dupHeader}.{dupPayload}.{Base64UrlEncoder.Encode(sigBuf[..sigLen])}";
        Assert.Throws<SdJwtException>(() => StatusListTokenParser.ParseAndVerify(dupJwt, ecVerify, new StatusListValidationOptions
        {
            ReferenceTimeUtc = now
        }));
    }

    [Fact]
    public async Task SdJwtVcVerifier_FullRoundTrip_WithKeyBinding_Integrity_AndStatusList()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var holderKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);
        using var holderSign = SdJwtSigningKey.FromEcdsa(holderKp.PrivateKey, SignatureAlgorithm.ES256);

        const string vct = "https://credentials.example.com/identity";
        const string statusUri = "https://status.example.com/lists/vc";
        var integrity = "sha256-" + Convert.ToBase64String(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("{}")));

        var statusJwt = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended, new TokenStatus(3)],
            bits: 2,
            issuerSign,
            issuer: "https://issuer.example.com",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("sub", "holder-1")
            .WithClaim("given_name", "Ada")
            .WithClaim("family_name", "Lovelace")
            .WithVerifiableCredentialType(vct, integrity)
            .WithStatusListReference(statusUri, index: 0)
            .MakeSelective("given_name", "family_name")
            .WithKeyBinding(holderKp.PublicKey)
            .SignWith(issuerSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var basePres = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["given_name"]));
        var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderSign, sdHash, "https://verifier.example.com", "nonce-1");
        var presentation = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["given_name"], kbJwt));

        var verifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions
            {
                ExpectedVct = vct,
                AllowedVcts = [vct, "https://credentials.example.com/other"],
                ExpectedVctIntegrity = integrity,
                RequireStatusCheck = true,
                CoreOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.example.com",
                    RequireKeyBinding = true,
                    ExpectedKeyBindingAudience = "https://verifier.example.com",
                    ExpectedNonce = "nonce-1"
                }
            },
            new StaticProvider(statusJwt));

        var result = await verifier.VerifyAsync(presentation, issuerVerify, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(result.IsValid);
        Assert.Equal("dc+sd-jwt", result.MediaType);
        Assert.Equal(vct, result.VerifiableCredentialType);
        Assert.Equal(integrity, result.VctIntegrity);
        Assert.Equal(TokenStatus.Valid, result.TokenStatus);
        Assert.Equal("Ada", result.DisclosedClaims["given_name"].GetString());
        Assert.False(result.DisclosedClaims.ContainsKey("family_name"));

        // Tampered ExpectedVctIntegrity fails with DigestMismatch.
        var tamperedIntegrity = "sha256-" + Convert.ToBase64String(new byte[32]);
        var integrityVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = vct,
            ExpectedVctIntegrity = tamperedIntegrity,
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                RequireKeyBinding = true,
                ExpectedKeyBindingAudience = "https://verifier.example.com",
                ExpectedNonce = "nonce-1"
            }
        });
        var mismatchResult = await integrityVerifier.TryVerifyAsync(presentation, issuerVerify, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(mismatchResult.IsValid);
        Assert.Contains(ErrorCode.DigestMismatch, mismatchResult.Errors);
    }

    [Fact]
    public async Task SdJwtVcVerifier_RejectsWrongTyp_LegacyOptIn_AndSelectiveVctOrStatus()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        // Builder refuses to make vct / vct#integrity / status selectively disclosable.
        Assert.Throws<InvalidOperationException>(() =>
            SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.example.com")
                .WithVerifiableCredentialType("https://credentials.example.com/id")
                .MakeSelective("vct")
                .SignWith(issuerSign)
                .Build());
        Assert.Throws<InvalidOperationException>(() =>
            SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.example.com")
                .WithVerifiableCredentialType("https://credentials.example.com/id")
                .WithStatusListReference("https://status.example.com/list", 0)
                .MakeSelective("status.status_list.idx")
                .SignWith(issuerSign)
                .Build());

        // Plain JWT typ rejected.
        var plainJwtSd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("vct", "https://credentials.example.com/id")
            .SignWith(issuerSign)
            .Build();
        var plainPres = presenter.FormatPresentation(presenter.CreatePresentation(plainJwtSd, []));
        var strictVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions());
        Assert.False((await strictVerifier.TryVerifyAsync(plainPres, issuerVerify, cancellationToken: ct)).IsValid);

        // Legacy vc+sd-jwt rejected by default, accepted when AllowLegacyMediaType = true.
        var legacySd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("vct", "https://credentials.example.com/id")
            .WithMediaType(SdJwtVcConstants.LEGACY_MEDIA_TYPE)
            .SignWith(issuerSign)
            .Build();
        var legacyPres = presenter.FormatPresentation(presenter.CreatePresentation(legacySd, []));
        Assert.False((await strictVerifier.TryVerifyAsync(legacyPres, issuerVerify, cancellationToken: ct)).IsValid);

        var legacyVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions { AllowLegacyMediaType = true });
        var legacyResult = await legacyVerifier.VerifyAsync(legacyPres, issuerVerify, cancellationToken: ct);
        Assert.True(legacyResult.IsValid);
        Assert.Equal("vc+sd-jwt", legacyResult.MediaType);

        // Craft raw SD-JWT with selectively disclosed vct directly via SdJwtIssuer -> verifier MUST reject.
        var issuer = new SdJwtIssuer(new DisclosureGenerator(), new DigestCalculator(), new EcPublicKeyConverter(), new JwtSigner());
        var craftedVct = issuer.CreateSdJwt(
            new Dictionary<string, object>
            {
                ["iss"] = "https://issuer.example.com",
                ["vct"] = "https://credentials.example.com/id"
            },
            ["vct"],
            issuerSign,
            HashAlgorithm.Sha256,
            holderPublicKey: null,
            decoyDigestCount: 0,
            keyId: null,
            addDefaultExpiration: true,
            mediaType: SdJwtVcConstants.DEFAULT_MEDIA_TYPE);
        var craftedVctPres = presenter.FormatPresentation(presenter.CreatePresentation(craftedVct, ["vct"]));
        var craftedVctResult = await strictVerifier.TryVerifyAsync(craftedVctPres, issuerVerify, cancellationToken: ct);
        Assert.False(craftedVctResult.IsValid);
        Assert.Contains(ErrorCode.MissingRequiredClaim, craftedVctResult.Errors);

        // Craft raw SD-JWT with selectively disclosed status -> verifier MUST reject.
        var craftedStatus = issuer.CreateSdJwt(
            new Dictionary<string, object>
            {
                ["iss"] = "https://issuer.example.com",
                ["vct"] = "https://credentials.example.com/id",
                ["status"] = new Dictionary<string, object>
                {
                    ["status_list"] = new Dictionary<string, object>
                    {
                        ["uri"] = "https://status.example.com/list",
                        ["idx"] = 0
                    }
                }
            },
            ["status"],
            issuerSign,
            HashAlgorithm.Sha256,
            holderPublicKey: null,
            decoyDigestCount: 0,
            keyId: null,
            addDefaultExpiration: true,
            mediaType: SdJwtVcConstants.DEFAULT_MEDIA_TYPE);
        var craftedStatusPres = presenter.FormatPresentation(presenter.CreatePresentation(craftedStatus, ["status"]));
        var craftedStatusResult = await strictVerifier.TryVerifyAsync(craftedStatusPres, issuerVerify, cancellationToken: ct);
        Assert.False(craftedStatusResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, craftedStatusResult.Errors);
    }

    [Fact]
    public async Task SdJwtVcVerifier_HandlesInvalid_Suspended_Unknown_OutOfBounds_IssuerMismatch_AndFailureModes()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        const string statusUri = "https://status.example.com/lists/states";
        var statusJwt = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended, new TokenStatus(3)],
            bits: 2,
            issuerSign,
            issuer: "https://issuer.example.com",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));

        string MakeVcPresentation(int idx)
        {
            var sdJwt = SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.example.com")
                .WithVerifiableCredentialType("https://credentials.example.com/id")
                .WithStatusListReference(statusUri, idx)
                .SignWith(issuerSign)
                .Build();
            return presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, []));
        }

        var verifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions { RequireStatusCheck = true },
            new StaticProvider(statusJwt));

        // Invalid (1)
        var inv = await verifier.TryVerifyAsync(MakeVcPresentation(1), issuerVerify, cancellationToken: ct);
        Assert.False(inv.IsValid);
        Assert.Contains(ErrorCode.TokenRevoked, inv.Errors);
        Assert.Equal(TokenStatus.Invalid, inv.TokenStatus);

        // Suspended (2)
        var sus = await verifier.TryVerifyAsync(MakeVcPresentation(2), issuerVerify, cancellationToken: ct);
        Assert.False(sus.IsValid);
        Assert.Contains(ErrorCode.TokenRevoked, sus.Errors);
        Assert.Equal(TokenStatus.Suspended, sus.TokenStatus);

        // Application-specific / unknown (3) fails closed
        var unk = await verifier.TryVerifyAsync(MakeVcPresentation(3), issuerVerify, cancellationToken: ct);
        Assert.False(unk.IsValid);
        Assert.Contains(ErrorCode.TokenRevoked, unk.Errors);
        Assert.Equal(new TokenStatus(3), unk.TokenStatus);

        // Out-of-bounds index (4 >= capacity 4)
        var oob = await verifier.TryVerifyAsync(MakeVcPresentation(4), issuerVerify, cancellationToken: ct);
        Assert.False(oob.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, oob.Errors);

        // Status list issuer mismatch fails closed
        var wrongIssuerStatus = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid],
            bits: 1,
            issuerSign,
            issuer: "https://other-issuer.example.com",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));
        var issuerMismatchVerifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions { RequireStatusCheck = true, RequireStatusListIssuerMatch = true },
            new StaticProvider(wrongIssuerStatus));
        var mismatchRes = await issuerMismatchVerifier.TryVerifyAsync(MakeVcPresentation(0), issuerVerify, cancellationToken: ct);
        Assert.False(mismatchRes.IsValid);

        // Provider outage: FailClosed vs FailOpen
        var failClosedVerifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions { RequireStatusCheck = true, StatusListFailureMode = RevocationFailureMode.FailClosed },
            new ThrowingProvider());
        Assert.False((await failClosedVerifier.TryVerifyAsync(MakeVcPresentation(0), issuerVerify, cancellationToken: ct)).IsValid);

        var failOpenVerifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions { RequireStatusCheck = true, StatusListFailureMode = RevocationFailureMode.FailOpen },
            new ThrowingProvider());
        var openRes = await failOpenVerifier.VerifyAsync(MakeVcPresentation(0), issuerVerify, cancellationToken: ct);
        Assert.True(openRes.IsValid);
        Assert.Null(openRes.TokenStatus);
    }

    private sealed class StaticProvider(string token) : IStatusListProvider
    {
        public ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(token);
    }

    private sealed class ThrowingProvider : IStatusListProvider
    {
        public ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default) =>
            throw new HttpRequestException("Upstream status list unavailable.");
    }
}
