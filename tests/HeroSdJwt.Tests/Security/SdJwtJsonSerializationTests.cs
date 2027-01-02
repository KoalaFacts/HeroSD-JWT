using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Serialization;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// RFC 9901 §8 Flattened and General JSON Serialization round-trip and security tests.
/// </summary>
public class SdJwtJsonSerializationTests
{
    [Fact]
    public async Task Flattened_RoundTrips_WithDisclosures_WithoutDisclosures_AndWithKeyBinding()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var holderKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);
        using var holderSign = SdJwtSigningKey.FromEcdsa(holderKp.PrivateKey, SignatureAlgorithm.ES256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("sub", "user-1")
            .WithClaim("email", "ada@example.com")
            .WithClaim("role", "admin")
            .MakeSelective("email", "role")
            .WithKeyBinding(holderKp.PublicKey)
            .SignWith(issuerSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        // 1. With selective disclosure + KB-JWT
        var basePresObj = presenter.CreatePresentation(sdJwt, ["email"]);
        var baseCompact = presenter.FormatPresentation(basePresObj);
        var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(baseCompact)));
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderSign, sdHash, "https://rp.example.com", "nonce-json-1");
        var fullPresObj = presenter.CreatePresentation(sdJwt, ["email"], kbJwt);

        var flattenedJson = SdJwtJsonSerializer.SerializeFlattened(fullPresObj);
        var parsed = SdJwtJsonSerializer.Parse(flattenedJson);
        Assert.Equal(SdJwtJsonFormat.Flattened, parsed.Format);
        Assert.Single(parsed.Signatures);
        Assert.Single(parsed.Disclosures);
        Assert.Equal(kbJwt, parsed.KeyBindingJwt);

        var kbVerifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer("https://issuer.example.com")
            .RequireKeyBinding()
            .WithExpectedKeyBindingAudience("https://rp.example.com")
            .WithExpectedNonce("nonce-json-1")
            .Build();

        var kbResult = await SdJwtJsonSerializer.VerifyAsync(flattenedJson, kbVerifier, issuerVerify, cancellationToken: ct);
        Assert.True(kbResult.IsValid);
        Assert.Equal("ada@example.com", kbResult.DisclosedClaims["email"].GetString());
        Assert.False(kbResult.DisclosedClaims.ContainsKey("role"));

        // Compact round-trip matches identically
        var compactRoundTrip = parsed.ToCompactPresentation();
        Assert.Equal(presenter.FormatPresentation(fullPresObj), compactRoundTrip);

        // 2. Without disclosures and without KB-JWT
        var emptyPres = presenter.CreatePresentation(sdJwt, []);
        var emptyJson = SdJwtJsonSerializer.SerializeFlattened(emptyPres);
        var emptyParsed = SdJwtJsonSerializer.Parse(emptyJson);
        Assert.Empty(emptyParsed.Disclosures);
        Assert.Null(emptyParsed.KeyBindingJwt);
        Assert.EndsWith("~", emptyParsed.ToCompactPresentation(), StringComparison.Ordinal);

        var basicVerifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer("https://issuer.example.com")
            .Build();
        var emptyRes = await SdJwtJsonSerializer.VerifyAsync(emptyJson, basicVerifier, issuerVerify, cancellationToken: ct);
        Assert.True(emptyRes.IsValid);
        Assert.False(emptyRes.DisclosedClaims.ContainsKey("email"));
    }

    [Fact]
    public async Task General_MultiSignature_RoundTrips_AndFailsClosedOnAnyTamperedSignature()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var edKp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        var rsaKp = KeyGenerator.Instance.GenerateRsaKeyPair(2048);

        using var ecSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);
        using var ecVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);
        using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
        using var edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);
        using var rsaSign = SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.RS256);
        using var rsaVerify = SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.RS256);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("sub", "multi-sig-user")
            .WithClaim("email", "multi@example.com")
            .MakeSelective("email")
            .WithKeyId("kid-ec")
            .SignWith(ecSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var pres = presenter.CreatePresentation(sdJwt, ["email"]);

        var generalJson = SdJwtJsonSerializer.CreateGeneral(
            pres,
            [edSign, rsaSign],
            additionalKeyIds: ["kid-ed", "kid-rsa"]);

        var doc = SdJwtJsonSerializer.Parse(generalJson);
        Assert.Equal(SdJwtJsonFormat.General, doc.Format);
        Assert.Equal(3, doc.Signatures.Count);
        Assert.Single(doc.Disclosures);

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer("https://issuer.example.com")
            .Build();
        var ct = TestContext.Current.CancellationToken;

        // Multi-key verification succeeds
        var multiRes = await SdJwtJsonSerializer.VerifyAsync(
            generalJson,
            verifier,
            [ecVerify, edVerify, rsaVerify],
            cancellationToken: ct);
        Assert.True(multiRes.IsValid);
        Assert.Equal("multi@example.com", multiRes.DisclosedClaims["email"].GetString());

        // KeyResolver verification succeeds
        SdJwtVerificationKey? Resolve(ReadOnlySpan<char> kid)
        {
            if (kid.SequenceEqual("kid-ec".AsSpan()))
            {
                return ecVerify;
            }

            if (kid.SequenceEqual("kid-ed".AsSpan()))
            {
                return edVerify;
            }

            return kid.SequenceEqual("kid-rsa".AsSpan()) ? rsaVerify : null;
        }

        var resolverRes = await SdJwtJsonSerializer.VerifyAsync(generalJson, verifier, Resolve, cancellationToken: ct);
        Assert.True(resolverRes.IsValid);

        // Single-key overload rejects multi-signature General documents
        var singleKeyAttempt = await SdJwtJsonSerializer.TryVerifyAsync(generalJson, verifier, ecVerify, cancellationToken: ct);
        Assert.False(singleKeyAttempt.IsValid);

        // Wrong key count fails closed
        var wrongCountAttempt = await SdJwtJsonSerializer.TryVerifyAsync(generalJson, verifier, [ecVerify, edVerify], cancellationToken: ct);
        Assert.False(wrongCountAttempt.IsValid);

        // Tampering secondary signature (index 2) fails closed
        var tamperedSig = FlipFirstChar(doc.Signatures[2].Signature);
        var tamperedDoc = new SdJwtJsonDocument(
            SdJwtJsonFormat.General,
            doc.Payload,
            [doc.Signatures[0], doc.Signatures[1], new SdJwtJsonSignature(doc.Signatures[2].Protected, tamperedSig)],
            doc.Disclosures,
            doc.KeyBindingJwt);
        var tamperedJson = SdJwtJsonSerializer.SerializeGeneral(tamperedDoc);
        var tamperedRes = await SdJwtJsonSerializer.TryVerifyAsync(
            tamperedJson,
            verifier,
            [ecVerify, edVerify, rsaVerify],
            cancellationToken: ct);
        Assert.False(tamperedRes.IsValid);
        Assert.Contains(ErrorCode.InvalidSignature, tamperedRes.Errors);

        // AddSignature builds on an existing document
        var singleDoc = SdJwtJsonSerializer.Parse(SdJwtJsonSerializer.SerializeFlattened(pres));
        var extendedDoc = SdJwtJsonSerializer.AddSignature(singleDoc, edSign, "kid-ed");
        Assert.Equal(SdJwtJsonFormat.General, extendedDoc.Format);
        Assert.Equal(2, extendedDoc.Signatures.Count);
        var extendedJson = SdJwtJsonSerializer.SerializeGeneral(extendedDoc);
        var extRes = await SdJwtJsonSerializer.VerifyAsync(extendedJson, verifier, [ecVerify, edVerify], cancellationToken: ct);
        Assert.True(extRes.IsValid);
    }

    [Fact]
    public void Parse_RejectsMalformedAndHostileJsonInputs()
    {
        var validPayload = Base64UrlEncoder.Encode([1, 2, 3]);
        var validProt = Base64UrlEncoder.Encode(System.Text.Encoding.UTF8.GetBytes(/*lang=json*/ """{"alg":"ES256"}"""));
        var validSig = Base64UrlEncoder.Encode([4, 5, 6, 7]);
        var validDisc = Base64UrlEncoder.Encode([8, 9, 10]);

        // Oversized JSON rejected
        var oversized = new string(' ', 2048);
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(oversized, new SdJwtJsonSerializationOptions { MaxJsonBytes = 1024 }));

        // Duplicate JSON keys rejected
        var dupJson = "{\"payload\":\"" + validPayload + "\",\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\"}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(dupJson));

        // Mixing Flattened and General rejected
        var mixedJson = "{\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\",\"signatures\":[{\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\"}]}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(mixedJson));

        // Misplaced top-level disclosures / kb_jwt rejected
        var topLevelDisc = "{\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\",\"disclosures\":[\"" + validDisc + "\"]}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(topLevelDisc));

        var topLevelKb = "{\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\",\"kb_jwt\":\"a.b.c\"}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(topLevelKb));

        // Multiple signatures[] entries declaring header.disclosures rejected
        var dupDiscJson = "{\"payload\":\"" + validPayload + "\",\"signatures\":[{\"protected\":\"" + validProt + "\",\"header\":{\"disclosures\":[\"" + validDisc + "\"]},\"signature\":\"" + validSig + "\"},{\"protected\":\"" + validProt + "\",\"header\":{\"disclosures\":[\"" + validDisc + "\"]},\"signature\":\"" + validSig + "\"}]}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(dupDiscJson));

        // Empty signatures array rejected
        var emptySigsJson = "{\"payload\":\"" + validPayload + "\",\"signatures\":[]}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(emptySigsJson));

        // Exceeding MaxSignatures rejected
        var twoSigsJson = "{\"payload\":\"" + validPayload + "\",\"signatures\":[{\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\"},{\"protected\":\"" + validProt + "\",\"signature\":\"" + validSig + "\"}]}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(twoSigsJson, new SdJwtJsonSerializationOptions { MaxSignatures = 1 }));

        // Exceeding MaxDisclosures rejected
        var twoDiscJson = "{\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"header\":{\"disclosures\":[\"" + validDisc + "\",\"" + validDisc + "\"]},\"signature\":\"" + validSig + "\"}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(twoDiscJson, new SdJwtJsonSerializationOptions { MaxDisclosures = 1 }));

        // Non-canonical padded base64url rejected
        var paddedSigJson = "{\"payload\":\"" + validPayload + "\",\"protected\":\"" + validProt + "\",\"signature\":\"AQ==\"}";
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse(paddedSigJson));

        // Non-object root rejected
        Assert.Throws<SdJwtException>(() => SdJwtJsonSerializer.Parse("[]"));
    }

    private static string FlipFirstChar(string base64Url)
    {
        var first = base64Url[0];
        var replacement = first == 'A' ? 'B' : 'A';
        return replacement + base64Url[1..];
    }
}
