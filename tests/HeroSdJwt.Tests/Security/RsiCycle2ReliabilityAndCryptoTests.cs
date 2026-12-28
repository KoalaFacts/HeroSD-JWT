using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

public class RsiCycle2ReliabilityAndCryptoTests
{
    private static readonly byte[] _hmacKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    [Fact]
    public async Task Should_FailClosedAtCapacityAndAllowInsertAfterEarliestExpiry_When_UsingInMemoryJtiCache()
    {
        var clock = new TestTimeProvider(DateTimeOffset.UtcNow);
        using var cache = new InMemoryJtiCache(new ReplayProtectionOptions { Enabled = true, MaxCacheEntries = 2 }, clock);

        var ct = TestContext.Current.CancellationToken;
        Assert.True(await cache.TryAddAsync("iss", "jti-1", TimeSpan.FromSeconds(10), ct));
        Assert.True(await cache.TryAddAsync("iss", "jti-2", TimeSpan.FromSeconds(60), ct));

        // Still before earliest expiration: fails closed without scanning/evicting live entries.
        _ = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            cache.TryAddAsync("iss", "jti-3", TimeSpan.FromSeconds(30), ct));
        Assert.True(await cache.ExistsAsync("iss", "jti-1", ct));

        // Advance past jti-1 only: slot is reclaimed cleanly and jti-2 remains live.
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.True(await cache.TryAddAsync("iss", "jti-3", TimeSpan.FromSeconds(30), ct));
        Assert.False(await cache.ExistsAsync("iss", "jti-1", ct));
        Assert.True(await cache.ExistsAsync("iss", "jti-2", ct));
    }

    [Fact]
    public void Should_ClassifyFileLoadAndDriveNotFoundAsNonTransient_When_UsingStorageFailureClassifier()
    {
        Assert.False(StorageFailureClassifier.IsTransient(new FileLoadException("corrupt assembly")));
        Assert.False(StorageFailureClassifier.IsTransient(new DriveNotFoundException("missing drive")));
    }

    [Fact]
    public void Should_SerializeJsonObjectAndBuiltInTypesWithoutCorruption_When_IssuingSdJwt()
    {
        var guid = Guid.NewGuid();
        var dto = new DateTimeOffset(2026, 12, 26, 1, 2, 3, TimeSpan.Zero);
        var dt = new DateTime(2026, 12, 26, 1, 2, 3, DateTimeKind.Utc);
        var uri = new Uri("https://example.test/profile");
        var address = new JsonObject { ["city"] = "Sydney", ["zip"] = "2000" };
        IReadOnlyDictionary<string, object> readOnlyMeta = new System.Collections.ObjectModel.ReadOnlyDictionary<string, object>(
            new Dictionary<string, object> { ["tier"] = "gold" });

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-1")
            .WithClaim("address", address)
            .WithClaim("u32", (uint)42)
            .WithClaim("u64", (ulong)99)
            .WithClaim("i16", (short)-7)
            .WithClaim("u16", (ushort)7)
            .WithClaim("b", (byte)5)
            .WithClaim("sb", (sbyte)-5)
            .WithClaim("id", guid)
            .WithClaim("dt", dt)
            .WithClaim("dto", dto)
            .WithClaim("uri", uri)
            .WithClaim("meta", readOnlyMeta)
            .MakeSelective("address.city")
            .SignWithHmac(_hmacKey)
            .Build();

        var presentation = sdJwt.ToPresentation("address.city");
        var verifier = CreateVerifier(VerificationKeyType.Symmetric);
        var result = verifier.VerifyPresentation(presentation, _hmacKey);

        Assert.True(result.IsValid);
        Assert.Equal("Sydney", result.DisclosedClaims["address.city"].GetString());

        using var payloadDoc = JsonDocument.Parse(Base64UrlEncoder.DecodeString(sdJwt.Jwt.Split('.')[1]));
        var root = payloadDoc.RootElement;
        Assert.Equal(JsonValueKind.Object, root.GetProperty("address").ValueKind);
        Assert.Equal("2000", root.GetProperty("address").GetProperty("zip").GetString());
        Assert.Equal(42u, root.GetProperty("u32").GetUInt32());
        Assert.Equal(99UL, root.GetProperty("u64").GetUInt64());
        Assert.Equal((short)-7, root.GetProperty("i16").GetInt16());
        Assert.Equal((ushort)7, root.GetProperty("u16").GetUInt16());
        Assert.Equal((byte)5, root.GetProperty("b").GetByte());
        Assert.Equal((sbyte)-5, root.GetProperty("sb").GetSByte());
        Assert.Equal(guid, root.GetProperty("id").GetGuid());
        Assert.Equal(uri.OriginalString, root.GetProperty("uri").GetString());
        Assert.Equal(JsonValueKind.Object, root.GetProperty("meta").ValueKind);
        Assert.Equal("gold", root.GetProperty("meta").GetProperty("tier").GetString());
    }

    [Fact]
    public void Should_ThrowArgumentException_When_ClaimIsUndefinedJsonElementOrInvalidExp()
    {
        _ = Assert.Throws<ArgumentException>(() =>
            SdJwtIssuerBuilder.Create().WithClaim("bad", default(JsonElement)));

        var issuer = new SdJwtIssuer(
            new DisclosureGenerator(),
            new DigestCalculator(),
            new EcPublicKeyConverter(),
            new JwtSigner());

        var matrixExp = new Dictionary<string, object> { ["sub"] = "u", ["exp"] = new int[1, 1] };
        _ = Assert.Throws<ArgumentException>(() =>
            issuer.CreateSdJwt(matrixExp, [], _hmacKey, HashAlgorithm.Sha256));

        var undefinedExp = new Dictionary<string, object> { ["sub"] = "u", ["exp"] = default(JsonElement) };
        _ = Assert.Throws<ArgumentException>(() =>
            issuer.CreateSdJwt(undefinedExp, [], _hmacKey, HashAlgorithm.Sha256));
    }

    [Fact]
    public void Should_ThrowArgumentException_When_JwkContainsEscapedLoneSurrogate()
    {
        using var doc = JsonDocument.Parse(/*lang=json,strict*/ """{"kty":"\uD800","crv":"P-256","x":"AA","y":"AA"}""");
        var converter = new EcPublicKeyConverter();

        _ = Assert.Throws<ArgumentException>(() => converter.FromJwk(doc.RootElement));
    }

    [Fact]
    public void Should_ThrowInvalidInputSdJwtException_When_SignatureValidatorReceivesNonJsonHeader()
    {
        var nonJsonHeader = Base64UrlEncoder.Encode("not-json");
        var payload = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"sub":"u"}""");
        var sig = Base64UrlEncoder.Encode(new byte[32]);
        var validator = new SignatureValidator();

        var ex = Assert.Throws<SdJwtException>(() =>
            validator.VerifyJwtSignature($"{nonJsonHeader}.{payload}.{sig}", _hmacKey));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
    }

    [Fact]
    public void Should_ThrowArgumentNullException_When_VerifierEcPublicKeyConverterIsNull()
    {
        _ = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtVerifier(
                new SdJwtVerificationOptions(),
                null!,
                new SignatureValidator(),
                new DigestValidator(),
                new KeyBindingValidator(),
                new ClaimValidator()));
    }

    [Fact]
    public void Should_TreatWhitespaceNormalizedObjectDisclosuresAsEqual()
    {
        using var compact = JsonDocument.Parse(/*lang=json,strict*/ """{"a":1,"b":[2,3]}""");
        using var spaced = JsonDocument.Parse(/*lang=json,strict*/ """{ "a" : 1, "b" : [ 2 , 3 ] }""");

        var d1 = new Disclosure("salt-1", "claim", compact.RootElement);
        var d2 = new Disclosure("salt-1", "claim", spaced.RootElement);

        Assert.Equal(d1, d2);
        Assert.Equal(d1.GetHashCode(), d2.GetHashCode());
        Assert.Equal(d1.ToBase64Url(), d2.ToBase64Url());
    }

    [Fact]
    public void Should_RejectWhitespaceArrayBaseNameAndEmptyKeyBindingJwt()
    {
        _ = Assert.Throws<ArgumentException>(() => ClaimPath.Parse("   [0]"));

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-1")
            .WithClaim("email", "a@example.test")
            .MakeSelective("email")
            .SignWithHmac(_hmacKey)
            .Build();

        _ = Assert.Throws<ArgumentException>(() => sdJwt.ToPresentationWithKeyBinding("", "email"));
        _ = Assert.Throws<ArgumentException>(() => sdJwt.ToPresentationWithKeyBinding("   ", "email"));
    }

    [Fact]
    public void Should_ReconstructSparseArrayAndNestedObject_When_UsingDirectUtf8Writer()
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-1")
            .WithClaim("degrees", new[] { "BS", "MS", "PhD" })
            .WithClaim("address", new Dictionary<string, object> { ["street"] = "1 Main", ["geo"] = new Dictionary<string, object> { ["lat"] = 1.5, ["lon"] = 2.5 } })
            .MakeSelective("degrees[0]", "degrees[2]", "address.street", "address.geo.lat")
            .SignWithHmac(_hmacKey)
            .Build();

        var presentation = sdJwt.ToPresentation("degrees[2]", "address.street", "address.geo.lat");
        var result = CreateVerifier(VerificationKeyType.Symmetric).VerifyPresentation(presentation, _hmacKey);

        var degrees = result.GetDisclosedArray("degrees");
        Assert.NotNull(degrees);
        Assert.Equal(3, degrees.Value.GetArrayLength());
        Assert.Equal(JsonValueKind.Null, degrees.Value[0].ValueKind);
        Assert.Equal(JsonValueKind.Null, degrees.Value[1].ValueKind);
        Assert.Equal("PhD", degrees.Value[2].GetString());

        var address = result.GetDisclosedObject("address");
        Assert.NotNull(address);
        Assert.Equal("1 Main", address.Value.GetProperty("street").GetString());
        Assert.Equal(1.5, address.Value.GetProperty("geo").GetProperty("lat").GetDouble());
    }

    [Fact]
    public void Should_SignAndVerifyEd25519Deterministically_WithRawAndPkcs8Keys()
    {
        var keyPair = KeyGenerator.Instance.GenerateEd25519KeyPair();
        var seed = keyPair.PrivateKey[..32];

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.3.101.112");
            }

            var seedWriter = new AsnWriter(AsnEncodingRules.DER);
            seedWriter.WriteOctetString(seed);
            writer.WriteOctetString(seedWriter.Encode());
        }

        var pkcs8 = writer.Encode();
        var payload = new Dictionary<string, object> { ["sub"] = "ed-user", ["exp"] = 4102444800L };
        var signer = new JwtSigner();

        var rawJwt = signer.CreateJwt(payload, keyPair.PrivateKey, SignatureAlgorithm.EdDSA);
        var pkcs8Jwt = signer.CreateJwt(payload, pkcs8, SignatureAlgorithm.EdDSA);
        Assert.Equal(rawJwt, pkcs8Jwt);

        var validator = new SignatureValidator();
        Assert.True(validator.VerifyJwtSignature(rawJwt, keyPair.PublicKey));
        Assert.True(validator.VerifyJwtSignature(pkcs8Jwt, keyPair.PublicKey));
    }

    private static SdJwtVerifier CreateVerifier(VerificationKeyType keyType) =>
        new(
            new SdJwtVerificationOptions { ExpectedKeyType = keyType },
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator());

    private sealed class TestTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
