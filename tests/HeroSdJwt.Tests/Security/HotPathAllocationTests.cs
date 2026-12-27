using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Regression tests verifying zero heap allocations on standard digest
/// equality/hashing hot paths, canonical span decoding in
/// <see cref="Base64UrlEncoder"/>, and single-pass JWT verification paths.
/// </summary>
public class HotPathAllocationTests
{
    [Theory]
    [InlineData(HashAlgorithm.Sha256, 32)]
    [InlineData(HashAlgorithm.Sha384, 48)]
    [InlineData(HashAlgorithm.Sha512, 64)]
    public void Should_AllocateZeroBytes_When_ComparingOrHashingStandardDigests(
        HashAlgorithm algorithm,
        int digestByteLength)
    {
        var raw = RandomNumberGenerator.GetBytes(digestByteLength);
        var unpadded = Base64UrlEncoder.Encode(raw);
        var padded = ToPaddedBase64Url(raw);

        var digestA = new Digest(unpadded, algorithm);
        var digestB = new Digest(padded, algorithm);

        // Warm up JIT and static initialization.
        Assert.True(digestA.Equals(digestB));
        Assert.Equal(digestA.GetHashCode(), digestB.GetHashCode());

        var eqBefore = GC.GetAllocatedBytesForCurrentThread();
        var equal = false;
        for (var i = 0; i < 64; i++)
        {
            equal = digestA.Equals(digestB);
        }
        var eqAllocated = GC.GetAllocatedBytesForCurrentThread() - eqBefore;

        var hashBefore = GC.GetAllocatedBytesForCurrentThread();
        var hash = 0;
        for (var i = 0; i < 64; i++)
        {
            hash ^= digestA.GetHashCode() ^ digestB.GetHashCode();
        }
        var hashAllocated = GC.GetAllocatedBytesForCurrentThread() - hashBefore;

        GC.KeepAlive(hash);
        Assert.True(equal);
        Assert.Equal(0, eqAllocated);
        Assert.Equal(0, hashAllocated);
    }

    [Fact]
    public void Should_PreserveStrictUtf8Contract_When_DecodingUtf8Bytes()
    {
        var validText = /*lang=json,strict*/ """{"greeting":"こんにちは 🌍","ok":true}""";
        var validEncoded = Base64UrlEncoder.Encode(validText);

        var utf8Bytes = Base64UrlEncoder.DecodeUtf8Bytes(validEncoded);
        Assert.Equal(validText, System.Text.Encoding.UTF8.GetString(utf8Bytes));

        var spanBytes = Base64UrlEncoder.DecodeUtf8Bytes(validEncoded.AsSpan());
        Assert.Equal(utf8Bytes, spanBytes);

        // Invalid UTF-8 byte sequence (lone continuation + truncated multibyte).
        var invalidUtf8Encoded = Base64UrlEncoder.Encode([0xFF, 0xFE, 0xC3, 0x28]);
        var ex = Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Bytes(invalidUtf8Encoded));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
    }

    [Fact]
    public void Should_DecodeCanonicallyIntoSpan_And_RejectInvalidOrOversizedInput()
    {
        var raw = RandomNumberGenerator.GetBytes(64);
        var encoded = Base64UrlEncoder.Encode(raw);
        Span<byte> dest = stackalloc byte[64];

        Assert.True(Base64UrlEncoder.TryDecodeBytes(encoded.AsSpan(), dest, out var written));
        Assert.Equal(64, written);
        Assert.True(raw.AsSpan().SequenceEqual(dest));

        // 65 unpadded bytes into 64-byte destination must return false (not throw).
        var oversize = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(65));
        Assert.False(Base64UrlEncoder.TryDecodeBytes(oversize.AsSpan(), dest, out var oversizeWritten));
        Assert.Equal(0, oversizeWritten);

        // Padding, whitespace, invalid chars, and length % 4 == 1 must throw SdJwtException.
        string[] invalidInputs =
        [
            ToPaddedBase64Url(RandomNumberGenerator.GetBytes(31)), // contains '='
            "abc def",
            "abc$def",
            "abcde"
        ];
        foreach (var invalid in invalidInputs)
        {
            var ex = Assert.Throws<SdJwtException>(() =>
            {
                Span<byte> buf = stackalloc byte[64];
                _ = Base64UrlEncoder.TryDecodeBytes(invalid.AsSpan(), buf, out _);
            });
            Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
        }
    }

    [Fact]
    public void Should_VerifyHmacJwtWithKeyResolver_InSingleHeaderParsePass()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var wrongKey = KeyGenerator.Instance.GenerateHmacKey(256);
        var jwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object> { ["sub"] = "user-123" },
            key,
            SignatureAlgorithm.HS256,
            keyId: "k1");

        var validator = new SignatureValidator();
        byte[]? Resolver(string kid)
        {
            return kid == "k1" ? key : null;
        }

        byte[]? WrongResolver(string kid)
        {
            return kid == "k1" ? wrongKey : null;
        }

        Assert.True(validator.VerifyJwtSignature(jwt, Resolver));
        Assert.False(validator.VerifyJwtSignature(jwt, WrongResolver));
        var missingEx = Assert.Throws<SdJwtException>(() => validator.VerifyJwtSignature(jwt, _ => null));
        Assert.Equal(ErrorCode.KeyIdNotFound, missingEx.ErrorCode);

        // Single-pass resolver path must stay tightly bounded (no JWT Split array or duplicate header parse).
        for (var i = 0; i < 8; i++)
        {
            _ = validator.VerifyJwtSignature(jwt, Resolver);
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            Assert.True(validator.VerifyJwtSignature(jwt, Resolver));
        }

        var perCallBytes = (GC.GetAllocatedBytesForCurrentThread() - before) / 32;
        Assert.True(perCallBytes < 1536, $"Expected single-pass HMAC resolver verify < 1536 B/call, got {perCallBytes} B/call.");
    }

    [Fact]
    public void Should_ValidateKeyBindingWithSpanSignatureDecode_And_RejectBadSignatures()
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var priv = holder.ExportECPrivateKey();
        var pub = holder.ExportSubjectPublicKeyInfo();

        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(priv, "hash-1", "https://rp.example", "nonce-1");
        var validator = new KeyBindingValidator();

        Assert.True(validator.ValidateKeyBinding(kbJwt, pub, "hash-1", "https://rp.example", "nonce-1"));

        var parts = kbJwt.Split('.');
        var sig = Base64UrlEncoder.DecodeBytes(parts[2]);
        sig[^1] ^= 1;
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(sig)}", pub, "hash-1", "https://rp.example", "nonce-1"));
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(sig[..63])}", pub, "hash-1", "https://rp.example", "nonce-1"));
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode([.. sig, 0x00])}", pub, "hash-1", "https://rp.example", "nonce-1"));
    }

    private static string ToPaddedBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
}
