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
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Direct-caller security boundary hardening, key handle disposal &amp; key-type enforcement,
/// private key zeroization, and duplicate disclosure rejection tests for v3.0.0 consolidation.
/// </summary>
public class V3SecurityHardeningAndZeroizationTests
{
    private static readonly byte[] _hmacKey = KeyGenerator.Instance.GenerateHmacKey(256);

    [Theory]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","jwk":{"kty":"EC","kty":"OKP"}}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","ext":{"a":1,"\u0061":2}}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","ext":[{"k":1,"k":2}]}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","unknown":"\uD800"}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","ext":{"bad":"\uDC00"}}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT","ext":["ok","\uD800"]}""")]
    public void Should_RejectNestedDuplicateOrMalformedUnicodeInIssuerJoseHeader(string headerJson)
    {
        var jwt = SignHmacJwt(headerJson, _hmacKey);
        using var verifyHandle = SdJwtVerificationKey.FromHmac(_hmacKey);

        var validator = new SignatureValidator();
        var resolverCalls = 0;

        Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() =>
            validator.VerifyJwtSignature(jwt, _hmacKey)).ErrorCode);
        Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() =>
            validator.VerifyJwtSignature(jwt.AsSpan(), verifyHandle)).ErrorCode);
        Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() =>
            validator.VerifyJwtSignature(jwt, _ =>
            {
                resolverCalls++;
                return _hmacKey;
            })).ErrorCode);
        Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() =>
            validator.VerifyJwtSignature(jwt.AsSpan(), _ =>
            {
                resolverCalls++;
                return verifyHandle;
            })).ErrorCode);

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });
        var result = verifier.TryVerifyPresentation(jwt + "~", _ =>
        {
            resolverCalls++;
            return _hmacKey;
        });

        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, result.Errors);
        Assert.Equal(0, resolverCalls);
    }

    [Theory]
    [InlineData(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt","ext":{"a":1,"\u0061":2}}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt","unknown":"\uD800"}""")]
    [InlineData(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt","ext":["\uDC00"]}""")]
    public void Should_RejectNestedDuplicateOrMalformedUnicodeInKeyBindingJoseHeader(string headerJson)
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpki = holder.ExportSubjectPublicKeyInfo();
        using var holderHandle = SdJwtVerificationKey.FromEcdsa(holderSpki, SignatureAlgorithm.ES256);
        var proof = SignKeyBindingJwt(holder, headerJson);

        var validator = new KeyBindingValidator();
        Assert.False(validator.ValidateKeyBinding(proof, holderSpki, "signed-hash", "https://rp.example", "nonce-1"));
        Assert.False(validator.ValidateKeyBinding(proof.AsSpan(), holderHandle, "signed-hash".AsSpan(), "https://rp.example".AsSpan(), "nonce-1".AsSpan()));
    }

    [Fact]
    public void Should_ReportKeyIdInvalidCharacters_ForMultiByteUtf8KidUnder256Chars()
    {
        // 200 two-byte UTF-8 characters => 400 UTF-8 bytes, but <= 256 UTF-16 chars.
        var nonAsciiKid = new string('é', 200);
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "HS256",
            typ = "JWT",
            kid = nonAsciiKid
        });
        var jwt = SignHmacJwt(headerJson, _hmacKey);
        using var verifyHandle = SdJwtVerificationKey.FromHmac(_hmacKey);

        var resolverCalls = 0;
        var ex = Assert.Throws<SdJwtException>(() =>
            new SignatureValidator().VerifyJwtSignature(jwt.AsSpan(), _ =>
            {
                resolverCalls++;
                return verifyHandle;
            }));

        Assert.Equal(ErrorCode.KeyIdInvalidCharacters, ex.ErrorCode);
        Assert.Equal(0, resolverCalls);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Should_RejectEmptyOrWhitespaceExpectedAudience_OnDirectKeyBindingValidator(string audience)
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpki = holder.ExportSubjectPublicKeyInfo();
        var payload = new
        {
            sd_hash = "signed-hash",
            aud = audience,
            nonce = "nonce-1",
            iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
        var proof = SignKeyBindingJwt(holder, /*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""", payload);

        Assert.False(new KeyBindingValidator().ValidateKeyBinding(proof, holderSpki, "signed-hash", audience, "nonce-1"));
    }

    [Fact]
    public async Task Should_ThrowObjectDisposedException_AcrossAllDisposedHandleEntryPoints()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        var hsVerify = SdJwtVerificationKey.FromHmac(_hmacKey, SignatureAlgorithm.HS256);
        var hsSign = SdJwtSigningKey.FromHmac(_hmacKey, SignatureAlgorithm.HS256);
        var esVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);
        var esSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);

        var claims = new Dictionary<string, object> { ["sub"] = "u1" };
        var jwt = new JwtSigner().CreateJwt(claims, hsSign, keyId: "k1");
        var jwtNoKid = new JwtSigner().CreateJwt(claims, hsSign);
        var presentation = jwt + "~";
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(esSign, "signed-hash", "https://rp.example", "nonce-1");

        // Double dispose must be safe and idempotent.
        hsVerify.Dispose();
        hsVerify.Dispose();
        hsSign.Dispose();
        hsSign.Dispose();
        esVerify.Dispose();
        esSign.Dispose();

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });
        var sigValidator = new SignatureValidator();
        var kbValidator = new KeyBindingValidator();

        Assert.Throws<ObjectDisposedException>(() => verifier.VerifyPresentation(presentation, hsVerify));
        Assert.Throws<ObjectDisposedException>(() => verifier.TryVerifyPresentation(presentation, hsVerify));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => verifier.VerifyPresentationAsync(presentation, hsVerify, cancellationToken: TestContext.Current.CancellationToken).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => verifier.TryVerifyPresentationAsync(presentation, hsVerify, cancellationToken: TestContext.Current.CancellationToken).AsTask());

        Assert.Throws<ObjectDisposedException>(() => sigValidator.VerifyJwtSignature(jwt.AsSpan(), hsVerify));
        Assert.Throws<ObjectDisposedException>(() => sigValidator.VerifyJwtSignature(jwt.AsSpan(), _ => hsVerify));
        Assert.Throws<ObjectDisposedException>(() => sigValidator.VerifyJwtSignature(jwtNoKid.AsSpan(), null, hsVerify));

        Assert.Throws<ObjectDisposedException>(() => kbValidator.ValidateKeyBinding(kbJwt.AsSpan(), esVerify, "signed-hash".AsSpan(), "https://rp.example".AsSpan(), "nonce-1".AsSpan()));
        Assert.Throws<ObjectDisposedException>(() => new JwtSigner().CreateJwt(claims, hsSign));
        Assert.Throws<ObjectDisposedException>(() => new KeyBindingGenerator().CreateKeyBindingJwt(esSign, "signed-hash", "https://rp.example", "nonce-1"));
        Assert.Throws<ObjectDisposedException>(() => SdJwtIssuerBuilder.Create().SignWith(hsSign));
    }

    [Fact]
    public void Should_RejectMismatchedHandleKeyType_WithAlgorithmConfusion()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var hsVerify = SdJwtVerificationKey.FromHmac(_hmacKey, SignatureAlgorithm.HS256);
        using var esVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);

        var claims = new Dictionary<string, object> { ["sub"] = "u1" };
        var hsJwt = new JwtSigner().CreateJwt(claims, _hmacKey, SignatureAlgorithm.HS256);
        var esJwt = new JwtSigner().CreateJwt(claims, ecKp.PrivateKey, SignatureAlgorithm.ES256);

        var asymVerifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric
        });
        var symVerifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });

        var hsOnAsym = asymVerifier.TryVerifyPresentation(hsJwt + "~", hsVerify);
        Assert.False(hsOnAsym.IsValid);
        Assert.Contains(ErrorCode.AlgorithmConfusion, hsOnAsym.Errors);

        var esOnSym = symVerifier.TryVerifyPresentation(esJwt + "~", esVerify);
        Assert.False(esOnSym.IsValid);
        Assert.Contains(ErrorCode.AlgorithmConfusion, esOnSym.Errors);
    }

    [Fact]
    public void Should_ClearHandleWhenOverriddenWithRawKey_AndClearSigningKey()
    {
        var ecKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var ecHandle = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);
        var rawHmacKey = KeyGenerator.Instance.GenerateHmacKey(256);

        var builder = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-override")
            .SignWith(ecHandle)
            .SignWithHmac(rawHmacKey);

        var sdJwt = builder.Build();
        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });
        Assert.True(verifier.TryVerifyPresentation(sdJwt.ToCombinedFormat(), rawHmacKey).IsValid);

        builder.ClearSigningKey();
        Assert.Throws<InvalidOperationException>(builder.Build);
    }

    [Fact]
    public void Should_ZeroKeyPairPrivateKey_WithoutModifyingPublicKey()
    {
        var kp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        var pubCopy = (byte[])kp.PublicKey.Clone();
        Assert.Contains(kp.PrivateKey, b => b != 0);

        kp.ZeroPrivateKey();

        Assert.All(kp.PrivateKey, b => Assert.Equal(0, b));
        Assert.Equal(pubCopy, kp.PublicKey);
    }

    [Fact]
    public void Should_RejectDuplicateDisclosures_InDirectDisclosureClaimPathMapper()
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "u1")
            .WithClaim("email", "dup@example.test")
            .MakeSelective("email")
            .SignWithHmac(_hmacKey)
            .Build();

        var duplicated = new SdJwt(sdJwt.Jwt, [sdJwt.Disclosures[0], sdJwt.Disclosures[0]], sdJwt.HashAlgorithm);
        var mapper = new DisclosureClaimPathMapper();

        Assert.Throws<MalformedDisclosureException>(() => mapper.BuildClaimPathMapping(duplicated));
    }

    private static string SignHmacJwt(string headerJson, byte[] key)
    {
        var payloadJson = JsonSerializer.Serialize(new
        {
            iss = "https://issuer.example.test",
            sub = "user-123",
            exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
            _sd_alg = "sha-256",
            _sd = Array.Empty<string>()
        });
        var input = Base64UrlEncoder.Encode(headerJson) + "." + Base64UrlEncoder.Encode(payloadJson);
        var signature = HMACSHA256.HashData(key, System.Text.Encoding.UTF8.GetBytes(input));
        return input + "." + Base64UrlEncoder.Encode(signature);
    }

    private static string SignKeyBindingJwt(ECDsa holder, string headerJson, object? payload = null)
    {
        payload ??= new
        {
            sd_hash = "signed-hash",
            aud = "https://rp.example",
            nonce = "nonce-1",
            iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
        var input = Base64UrlEncoder.Encode(headerJson) + "." + Base64UrlEncoder.Encode(JsonSerializer.Serialize(payload));
        var signature = holder.SignData(System.Text.Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256);
        return input + "." + Base64UrlEncoder.Encode(signature);
    }
}
