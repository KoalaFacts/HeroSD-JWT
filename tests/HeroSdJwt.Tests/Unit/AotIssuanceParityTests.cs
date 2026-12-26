using HeroSdJwt.Cryptography;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Collections.ObjectModel;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace HeroSdJwt.Tests.Unit;

/// <summary>
/// Verifies that built-in claim shapes issue, present, and verify via the
/// AOT-safe <see cref="Utf8JsonWriter"/> path without internal
/// <c>JsonSerializer.SerializeToElement</c> reflection calls.
/// </summary>
public class AotIssuanceParityTests
{
    [Fact]
    public void Should_IssuePresentAndVerify_AllBuiltInAotSafeClaimShapes()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var id = Guid.Parse("12345678-1234-5678-1234-567812345678");
        var timestamp = new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        var dateTime = new DateTime(2026, 12, 26, 12, 0, 0, DateTimeKind.Utc);
        var uri = new Uri("https://example.test/profile");

        using var jsonDoc = JsonDocument.Parse(/*lang=json,strict*/ """{"tier":"gold","score":42}""");
        var jsonNode = new JsonObject { ["region"] = "ap-southeast-2", ["active"] = true };
        IReadOnlyDictionary<string, object> readOnlyObj = new ReadOnlyDictionary<string, object>(
            new Dictionary<string, object>
            {
                ["city"] = "Sydney",
                ["geo"] = new Dictionary<string, object>
                {
                    ["lat"] = -33.8688,
                    ["lng"] = 151.2093
                }
            });
        IReadOnlyDictionary<string, string> readOnlyStr = new ReadOnlyDictionary<string, string>(
            new Dictionary<string, string> { ["role"] = "admin", ["dept"] = "eng" });
        var tags = new HashSet<string> { "alpha", "beta", "gamma" };

        var claims = new Dictionary<string, object>
        {
            ["sub"] = "aot-user",
            ["name"] = "Alice",
            ["age"] = 30,
            ["verified"] = true,
            ["balance"] = 123.45m,
            ["id"] = id,
            ["ts"] = timestamp,
            ["dt"] = dateTime,
            ["profile_url"] = uri,
            ["meta"] = jsonDoc.RootElement.Clone(),
            ["node"] = jsonNode,
            ["address"] = readOnlyObj,
            ["labels"] = readOnlyStr,
            ["tags"] = tags,
            ["degrees"] = new[] { "BS", "MS", "PhD" }
        };

        var issuer = new SdJwtIssuer(
            new DisclosureGenerator(),
            new DigestCalculator(),
            new EcPublicKeyConverter(),
            new JwtSigner());

        var sdJwt = issuer.CreateSdJwt(
            claims,
            [
                "name",
                "age",
                "verified",
                "balance",
                "id",
                "ts",
                "dt",
                "profile_url",
                "meta",
                "node",
                "labels",
                "tags",
                "degrees[2]",
                "address.city",
                "address.geo.lat"
            ],
            key,
            HashAlgorithm.Sha256,
            SignatureAlgorithm.HS256);

        var presenter = new SdJwtPresenter();
        var presentation = presenter.FormatPresentation(
            presenter.CreatePresentation(
                sdJwt,
                ["name", "id", "ts", "profile_url", "meta", "node", "labels", "tags", "degrees[2]", "address.city", "address.geo.lat"]));

        var verifier = new SdJwtVerifier(
            new SdJwtVerificationOptions { ExpectedKeyType = VerificationKeyType.Symmetric },
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new HeroSdJwt.KeyBinding.KeyBindingValidator(),
            new ClaimValidator());

        var result = verifier.TryVerifyPresentation(presentation, key);
        Assert.True(result.IsValid);
        Assert.Equal("Alice", result.DisclosedClaims["name"].GetString());
        Assert.Equal(id, result.DisclosedClaims["id"].GetGuid());
        Assert.Equal(timestamp, result.DisclosedClaims["ts"].GetDateTimeOffset());
        Assert.Equal(uri.OriginalString, result.DisclosedClaims["profile_url"].GetString());
        Assert.Equal("gold", result.DisclosedClaims["meta"].GetProperty("tier").GetString());
        Assert.Equal("ap-southeast-2", result.DisclosedClaims["node"].GetProperty("region").GetString());
        Assert.Equal("admin", result.DisclosedClaims["labels"].GetProperty("role").GetString());
        Assert.Equal(3, result.DisclosedClaims["tags"].GetArrayLength());

        var degrees = result.GetDisclosedArray("degrees");
        Assert.Equal(3, degrees?.GetArrayLength());
        Assert.Equal("PhD", degrees!.Value[2].GetString());

        var address = result.GetDisclosedObject("address");
        Assert.Equal("Sydney", address?.GetProperty("city").GetString());
        Assert.Equal(-33.8688, address?.GetProperty("geo").GetProperty("lat").GetDouble());
    }

    [Theory]
    [InlineData("_sd")]
    [InlineData("...")]
    [InlineData("_sd_alg")]
    public void Should_RejectReservedSdControlMembers_InReadOnlyDictionariesJsonNodesAndHashSets(string controlKey)
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var issuer = new SdJwtIssuer(
            new DisclosureGenerator(),
            new DigestCalculator(),
            new EcPublicKeyConverter(),
            new JwtSigner());

        IReadOnlyDictionary<string, object> badReadOnlyObj = new ReadOnlyDictionary<string, object>(
            new Dictionary<string, object> { [controlKey] = "injected" });
        IReadOnlyDictionary<string, string> badReadOnlyStr = new ReadOnlyDictionary<string, string>(
            new Dictionary<string, string> { [controlKey] = "injected" });
        var badJsonNode = new JsonObject { [controlKey] = "injected" };
        var badSet = new HashSet<Dictionary<string, object>> { new() { [controlKey] = "injected" } };

        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(
            new Dictionary<string, object> { ["sub"] = "u", ["x"] = badReadOnlyObj }, [], key, HashAlgorithm.Sha256));
        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(
            new Dictionary<string, object> { ["sub"] = "u", ["x"] = badReadOnlyStr }, [], key, HashAlgorithm.Sha256));
        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(
            new Dictionary<string, object> { ["sub"] = "u", ["x"] = badJsonNode }, [], key, HashAlgorithm.Sha256));
        Assert.Throws<ArgumentException>(() => issuer.CreateSdJwt(
            new Dictionary<string, object> { ["sub"] = "u", ["x"] = badSet }, [], key, HashAlgorithm.Sha256));
    }
}
