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
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Fuzz;

/// <summary>
/// Deepened property-based and adversarial fuzz tests using CsCheck covering
/// digest equivalence, canonical base64url invariants, disclosure parsing,
/// selective-disclosure round-trips, and presentation tampering.
/// </summary>
public class SdJwtPropertyFuzzTests
{
    private static readonly byte[] _hmacKey = KeyGenerator.Instance.GenerateHmacKey(256);
    private static readonly KeyPair _ecKeyPair = KeyGenerator.Instance.GenerateEcdsaKeyPair();
    private static readonly KeyPair _edKeyPair = KeyGenerator.Instance.GenerateEd25519KeyPair();
    private static readonly KeyPair _holderKeyPair = KeyGenerator.Instance.GenerateEcdsaKeyPair();

    [Fact]
    public void Digest_RejectsPaddedAliases_AndPreservesSingleBitAvalanche()
    {
        var gen = Gen.Byte.Array[1, 128].SelectMany(
            bytes => Gen.Int[0, (bytes.Length * 8) - 1].Select(bit => (bytes, bit)));

        gen.Sample(tuple =>
        {
            var (bytes, bitIndex) = tuple;
            var unpadded = Base64UrlEncoder.Encode(bytes);
            var padded = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');

            var d1 = new Digest(unpadded, HashAlgorithm.Sha256);
            var dCopy = new Digest(unpadded, HashAlgorithm.Sha256);
            Assert.True(d1.Equals(dCopy));
            Assert.Equal(d1.GetHashCode(), dCopy.GetHashCode());

            if (padded != unpadded)
            {
                var dPadded = new Digest(padded, HashAlgorithm.Sha256);
                Assert.False(d1.Equals(dPadded));
                Assert.False(dPadded.Equals(d1));
            }

            var flipped = (byte[])bytes.Clone();
            flipped[bitIndex / 8] ^= (byte)(1 << (bitIndex % 8));
            var dFlipped = new Digest(Base64UrlEncoder.Encode(flipped), HashAlgorithm.Sha256);
            Assert.False(d1.Equals(dFlipped));
        }, iter: 500);
    }

    [Fact]
    public void Base64Url_CanonicalVsNonCanonical_InvariantsHold()
    {
        Gen.Byte.Array[1, 256].Sample(bytes =>
        {
            var canonical = Base64UrlEncoder.Encode(bytes);
            Assert.True(SignatureValidator.HasCanonicalBase64UrlEncoding(canonical));
            Assert.Equal(bytes, Base64UrlEncoder.DecodeBytes(canonical));

            // Injecting whitespace must fail DecodeBytes.
            Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeBytes($"{canonical} "));

            // Padding must fail DecodeBytes when input length % 3 != 0.
            var padded = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
            if (padded.Contains('='))
            {
                Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeBytes(padded));
            }

            // Flipping unused trailing bits must fail HasCanonicalBase64UrlEncoding.
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            if (canonical.Length % 4 is 2 or 3)
            {
                var idx = alphabet.IndexOf(canonical[^1]);
                var nonCanonical = string.Concat(canonical.AsSpan(0, canonical.Length - 1), alphabet[idx ^ 1].ToString());
                Assert.False(SignatureValidator.HasCanonicalBase64UrlEncoding(nonCanonical));
            }
        }, iter: 500);
    }

    [Fact]
    public void DisclosureParser_AdversarialInputs_OnlyThrowMalformedDisclosureException()
    {
        var parser = new DisclosureParser();

        var structuredBadJson = Gen.OneOf(
            Gen.Const("{}"),
            Gen.Const("[]"),
            Gen.Const("[\"salt\"]"),
            Gen.Const("[\"salt\",\"name\",\"value\",\"extra\"]"),
            Gen.Const("[null,\"name\",\"value\"]"),
            Gen.Const("[123,\"name\",\"value\"]"),
            Gen.Const("[\"   \",\"name\",\"value\"]"),
            Gen.Const("[\"salt\",\"_sd\",\"value\"]"),
            Gen.Const("[\"salt\",\"...\",\"value\"]"),
            Gen.Const("[\"salt\",\"_sd_alg\",\"value\"]"),
            Gen.Const(/*lang=json,strict*/ "[\"salt\",\"name\",{\"a\":1,\"a\":2}]"),
            Gen.Const("[\"salt\",\" \",\"value\"]"),
            Gen.Const("not-json"));

        var inputGen = Gen.OneOf(
            Gen.String[0, 128],
            Gen.Byte.Array[0, 96].Select(Base64UrlEncoder.Encode),
            structuredBadJson.Select(Base64UrlEncoder.Encode));

        inputGen.Sample(input =>
        {
            try
            {
                var disclosure = parser.Parse(input);
                Assert.False(string.IsNullOrWhiteSpace(disclosure.Salt));
                if (disclosure.ClaimName is not null)
                {
                    Assert.False(disclosure.ClaimName is "_sd" or "..." or "_sd_alg");
                }
            }
            catch (MalformedDisclosureException)
            {
                // Expected domain exception for all invalid disclosures.
            }
        }, iter: 1000);
    }

    [Fact]
    public void SelectiveDisclosure_RandomSubsetRoundTrip_RevealsExactSubsetOnly()
    {
        var safeAlpha = Gen.Char['a', 'z'].Array[3, 12].Select(chars => new string(chars));
        var scenarioGen = Gen.Select(
            safeAlpha,
            safeAlpha,
            safeAlpha,
            Gen.Int[0, 4],
            Gen.Int[0, 15], // 4-bit reveal mask over 4 selective claims
            Gen.OneOfConst(HashAlgorithm.Sha256, HashAlgorithm.Sha384, HashAlgorithm.Sha512),
            Gen.OneOfConst(SignatureAlgorithm.HS256, SignatureAlgorithm.ES256, SignatureAlgorithm.EdDSA));

        scenarioGen.Sample(tuple =>
        {
            var (emailLocal, city, degree, decoys, mask, hashAlg, sigAlg) = tuple;
            var (signKey, verifyKey, keyType) = sigAlg switch
            {
                SignatureAlgorithm.HS256 => (_hmacKey, _hmacKey, VerificationKeyType.Symmetric),
                SignatureAlgorithm.ES256 => (_ecKeyPair.PrivateKey, _ecKeyPair.PublicKey, VerificationKeyType.Asymmetric),
                _ => (_edKeyPair.PrivateKey, _edKeyPair.PublicKey, VerificationKeyType.Asymmetric)
            };

            var claims = new Dictionary<string, object>
            {
                ["sub"] = "prop-user",
                ["email"] = $"{emailLocal}@example.test",
                ["note"] = $"note-{emailLocal}",
                ["address"] = new Dictionary<string, object>
                {
                    ["street"] = "1 Main",
                    ["city"] = city
                },
                ["degrees"] = new[] { "BS", degree }
            };

            var allSelective = new[] { "email", "note", "address.city", "degrees[1]" };
            var revealed = new List<string>();
            for (var i = 0; i < allSelective.Length; i++)
            {
                if ((mask & (1 << i)) != 0)
                {
                    revealed.Add(allSelective[i]);
                }
            }

            var issuer = TestHelpers.CreateIssuer();
            var sdJwt = issuer.CreateSdJwt(claims, allSelective, signKey, hashAlg, sigAlg, decoyDigestCount: decoys);

            var presenter = new SdJwtPresenter();
            var encoded = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, revealed));

            var verifier = new SdJwtVerifier(
                new SdJwtVerificationOptions { ExpectedKeyType = keyType },
                new EcPublicKeyConverter(),
                new SignatureValidator(),
                new DigestValidator(),
                new KeyBindingValidator(),
                new ClaimValidator());

            var result = verifier.TryVerifyPresentation(encoded, verifyKey, hashAlg);
            Assert.True(result.IsValid);

            Assert.Equal(revealed.Contains("email"), result.DisclosedClaims.ContainsKey("email"));
            Assert.Equal(revealed.Contains("note"), result.DisclosedClaims.ContainsKey("note"));
            Assert.Equal(revealed.Contains("address.city"), result.DisclosedClaims.ContainsKey("address.city"));
            if (revealed.Contains("email"))
            {
                Assert.Equal($"{emailLocal}@example.test", result.DisclosedClaims["email"].GetString());
            }

            if (revealed.Contains("address.city"))
            {
                Assert.Equal(city, result.DisclosedClaims["address.city"].GetString());
            }

            if (revealed.Contains("degrees[1]"))
            {
                Assert.Equal(degree, result.DisclosedClaims["degrees[1]"].GetString());
            }
        }, iter: 150);
    }

    [Fact]
    public void SignedPresentation_SingleCharacterMutation_AlwaysRejectedWithoutThrowing()
    {
        var issuer = TestHelpers.CreateIssuer();
        var sdJwt = issuer.CreateSdJwt(
            new Dictionary<string, object> { ["sub"] = "u", ["email"] = "fuzz@example.test" },
            ["email"],
            _ecKeyPair.PrivateKey,
            HashAlgorithm.Sha256,
            SignatureAlgorithm.ES256,
            _holderKeyPair.PublicKey);

        var presenter = new SdJwtPresenter();
        var basePres = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["email"]));
        var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(
            _holderKeyPair.PrivateKey, sdHash, "https://rp.example", "nonce-fuzz");
        var valid = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["email"], kbJwt));

        var verifier = new SdJwtVerifier(
            new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                RequireKeyBinding = true,
                ExpectedKeyBindingAudience = "https://rp.example",
                ExpectedNonce = "nonce-fuzz"
            },
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator());

        Assert.True(verifier.TryVerifyPresentation(valid, _ecKeyPair.PublicKey).IsValid);

        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_~.";
        Gen.Select(Gen.Int[0, valid.Length - 1], Gen.Int[0, alphabet.Length - 1])
            .Sample(tuple =>
            {
                var (pos, charIdx) = tuple;
                var replacement = alphabet[charIdx];
                if (replacement == valid[pos])
                {
                    replacement = alphabet[(charIdx + 1) % alphabet.Length];
                }

                var chars = valid.ToCharArray();
                chars[pos] = replacement;
                var mutated = new string(chars);

                var res = verifier.TryVerifyPresentation(mutated, _ecKeyPair.PublicKey);
                Assert.False(res.IsValid);
            }, iter: 300);
    }

    [Fact]
    public void JoseHeader_EscapedAndNestedDuplicateOrMalformedUnicode_AlwaysRejected()
    {
        var sigValidator = new SignatureValidator();
        var kbValidator = new KeyBindingValidator();
        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });

        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpki = holder.ExportSubjectPublicKeyInfo();
        using var hmacHandle = SdJwtVerificationKey.FromHmac(_hmacKey, SignatureAlgorithm.HS256);
        using var holderHandle = SdJwtVerificationKey.FromEcdsa(holderSpki, SignatureAlgorithm.ES256);

        var surrogateGen = Gen.OneOfConst("\\uD800", "\\uDBFF", "\\uDC00", "\\uDFFF");
        var escapedKeyGen = Gen.OneOfConst("\\u0061lg", "\\u006bid", "\\u0074yp", "\\u0065xt");
        var mutationKindGen = Gen.Int[0, 5];

        Gen.Select(mutationKindGen, surrogateGen, escapedKeyGen, Gen.Int[0, 999])
            .Sample(tuple =>
            {
                var (kind, surrogate, escapedKey, nonceNum) = tuple;
                var issuerHeader = kind switch
                {
                    0 => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"k1\",\"ext\":\"v\",\"{escapedKey}\":\"HS256\",\"n\":{nonceNum}}}",
                    1 => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"ext\":{{\"a\":{nonceNum},\"\\u0061\":1}}}}",
                    2 => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"jwk\":{{\"kty\":\"EC\",\"kty\":\"OKP\",\"n\":{nonceNum}}}}}",
                    3 => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"u\":\"{surrogate}\",\"n\":{nonceNum}}}",
                    4 => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"ext\":{{\"nested\":[\"{surrogate}\",{nonceNum}]}}}}",
                    _ => $"{{\"alg\":\"HS256\",\"typ\":\"JWT\",\"{surrogate}\":{nonceNum}}}"
                };
                var kbHeader = kind switch
                {
                    0 => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"kid\":\"k1\",\"ext\":\"v\",\"{escapedKey}\":\"ES256\",\"n\":{nonceNum}}}",
                    1 => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"ext\":{{\"a\":{nonceNum},\"\\u0061\":1}}}}",
                    2 => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"jwk\":{{\"kty\":\"EC\",\"kty\":\"OKP\",\"n\":{nonceNum}}}}}",
                    3 => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"u\":\"{surrogate}\",\"n\":{nonceNum}}}",
                    4 => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"ext\":{{\"nested\":[\"{surrogate}\",{nonceNum}]}}}}",
                    _ => $"{{\"alg\":\"ES256\",\"typ\":\"kb+jwt\",\"{surrogate}\":{nonceNum}}}"
                };

                var payload = JsonSerializer.Serialize(new
                {
                    iss = "https://issuer.example.test",
                    sub = "u-fuzz",
                    exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
                    _sd_alg = "sha-256",
                    _sd = Array.Empty<string>()
                });
                var jwtInput = Base64UrlEncoder.Encode(issuerHeader) + "." + Base64UrlEncoder.Encode(payload);
                var jwt = jwtInput + "." + Base64UrlEncoder.Encode(HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(jwtInput)));

                var resolverCalls = 0;
                Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() => sigValidator.VerifyJwtSignature(jwt, _hmacKey, VerificationKeyType.Symmetric)).ErrorCode);
                Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() => sigValidator.VerifyJwtSignature(jwt.AsSpan(), hmacHandle)).ErrorCode);
                Assert.Equal(ErrorCode.InvalidInput, Assert.Throws<SdJwtException>(() => sigValidator.VerifyJwtSignature(jwt.AsSpan(), _ =>
                {
                    resolverCalls++;
                    return hmacHandle;
                })).ErrorCode);

                var verified = verifier.TryVerifyPresentation(jwt + "~", _ =>
                {
                    resolverCalls++;
                    return _hmacKey;
                });
                Assert.False(verified.IsValid);
                Assert.Contains(ErrorCode.InvalidInput, verified.Errors);
                Assert.Equal(0, resolverCalls);

                var kbPayload = JsonSerializer.Serialize(new
                {
                    sd_hash = "hash-fuzz",
                    aud = "https://rp.example",
                    nonce = "nonce-fuzz",
                    iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                });
                var kbInput = Base64UrlEncoder.Encode(kbHeader) + "." + Base64UrlEncoder.Encode(kbPayload);
                var kbSig = holder.SignData(System.Text.Encoding.UTF8.GetBytes(kbInput), HashAlgorithmName.SHA256);
                var kbJwt = kbInput + "." + Base64UrlEncoder.Encode(kbSig);

                Assert.False(kbValidator.ValidateKeyBinding(kbJwt, holderSpki, "hash-fuzz", "https://rp.example", "nonce-fuzz"));
                Assert.False(kbValidator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, "hash-fuzz".AsSpan(), "https://rp.example".AsSpan(), "nonce-fuzz".AsSpan()));
            }, iter: 200);
    }

    [Fact]
    public void KeyBindingJwt_MaliciousPayloads_AlwaysRejectedWithoutThrowing()
    {
        var kbValidator = new KeyBindingValidator();
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpki = holder.ExportSubjectPublicKeyInfo();
        using var holderHandle = SdJwtVerificationKey.FromEcdsa(holderSpki, SignatureAlgorithm.ES256);
        var headerB64 = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""");

        var surrogateGen = Gen.OneOfConst("\\uD800", "\\uDC00", "\\uDFFF");
        var timeOffsetGen = Gen.OneOf(Gen.Int[-10000, -600], Gen.Int[120, 10000]);

        Gen.Select(Gen.Int[0, 9], surrogateGen, timeOffsetGen, Gen.Int[65, 72])
            .Sample(tuple =>
            {
                var (kind, surrogate, offset, depth) = tuple;
                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var payloadJson = kind switch
                {
                    0 => $"{{\"sd_hash\":\"hash-fuzz\",\"\\u0073d_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now}}}",
                    1 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now}}}",
                    2 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now},\"ext\":{{\"a\":1,\"a\":2}}}}",
                    3 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now},\"bad\":\"{surrogate}\"}}",
                    4 => $"{{\"sd_hash\":123,\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now}}}",
                    5 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":[\"https://rp.example\"],\"nonce\":\"nonce-fuzz\",\"iat\":{now}}}",
                    6 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":true,\"iat\":{now}}}",
                    7 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":\"{now}\"}}",
                    8 => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now + offset}}}",
                    _ => $"{{\"sd_hash\":\"hash-fuzz\",\"aud\":\"https://rp.example\",\"nonce\":\"nonce-fuzz\",\"iat\":{now},\"nest\":{new string('[', depth)}1{new string(']', depth)}}}"
                };

                var input = headerB64 + "." + Base64UrlEncoder.Encode(payloadJson);
                var sig = holder.SignData(System.Text.Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256);
                var kbJwt = input + "." + Base64UrlEncoder.Encode(sig);

                Assert.False(kbValidator.ValidateKeyBinding(kbJwt, holderSpki, "hash-fuzz", "https://rp.example", "nonce-fuzz"));
                Assert.False(kbValidator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, "hash-fuzz".AsSpan(), "https://rp.example".AsSpan(), "nonce-fuzz".AsSpan()));
            }, iter: 200);
    }

    [Fact]
    public void NestedSdDisclosureChains_ValidDepthAcceptedAndExcessiveDepthRejectedCleanly()
    {
        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });

        static string BuildChainedPresentation(int depth, out string leafValue)
        {
            leafValue = $"leaf-{depth}";
            var digestCalc = new DigestCalculator();
            var disclosures = new List<string>(depth);
            var currentValueJson = JsonSerializer.Serialize(leafValue);
            var currentName = "leaf";

            for (var i = depth; i >= 1; i--)
            {
                var salt = $"salt-{i:D3}-abcdefghijklmnop";
                var disclosureJson = $"[\"{salt}\",\"{currentName}\",{currentValueJson}]";
                var disclosure = Base64UrlEncoder.Encode(disclosureJson);
                disclosures.Add(disclosure);
                var digest = digestCalc.ComputeDigest(disclosure, HashAlgorithm.Sha256);
                currentName = $"n{i - 1}";
                currentValueJson = $"{{\"_sd\":[\"{digest}\"]}}";
            }

            disclosures.Reverse();
            var rootPayload = $"{{\"iss\":\"https://issuer.example.test\",\"sub\":\"chain-user\",\"exp\":{DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()},\"_sd_alg\":\"sha-256\",\"_sd\":{currentValueJson[(currentValueJson.IndexOf('[', StringComparison.Ordinal))..^1]}}}";
            var headerB64 = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""");
            var input = headerB64 + "." + Base64UrlEncoder.Encode(rootPayload);
            var sig = Base64UrlEncoder.Encode(HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(input)));
            return input + "." + sig + "~" + string.Join("~", disclosures) + "~";
        }

        Gen.Int[1, 12].Sample(depth =>
        {
            var presentation = BuildChainedPresentation(depth, out var expectedLeaf);
            var result = verifier.VerifyPresentation(presentation, _hmacKey);
            Assert.True(result.IsValid);
            var expectedPath = string.Join(".", Enumerable.Range(1, depth - 1).Select(i => $"n{i}")) + (depth > 1 ? ".leaf" : "leaf");
            Assert.Equal(expectedLeaf, result.DisclosedClaims[expectedPath].GetString());
        }, iter: 40);

        Gen.Int[65, 75].Sample(depth =>
        {
            var presentation = BuildChainedPresentation(depth, out _);
            var tryResult = verifier.TryVerifyPresentation(presentation, _hmacKey);
            Assert.False(tryResult.IsValid);
            Assert.Contains(ErrorCode.MalformedDisclosure, tryResult.Errors);

            var thrown = Assert.Throws<SdJwtException>(() => verifier.VerifyPresentation(presentation, _hmacKey));
            Assert.Equal(ErrorCode.MalformedDisclosure, thrown.ErrorCode);

            var asyncResult = verifier.TryVerifyPresentationAsync(presentation, _hmacKey, cancellationToken: TestContext.Current.CancellationToken).AsTask().GetAwaiter().GetResult();
            Assert.False(asyncResult.IsValid);
            Assert.Contains(ErrorCode.MalformedDisclosure, asyncResult.Errors);
        }, iter: 20);
    }
}
