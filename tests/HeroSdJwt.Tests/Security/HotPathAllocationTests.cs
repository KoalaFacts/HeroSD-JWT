using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Regression tests verifying zero heap allocations on standard digest
/// equality/hashing hot paths and strict UTF-8 parity for <see cref="Base64UrlEncoder.DecodeUtf8Bytes"/>.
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

        // Invalid UTF-8 byte sequence (lone continuation + truncated multibyte).
        var invalidUtf8Encoded = Base64UrlEncoder.Encode([0xFF, 0xFE, 0xC3, 0x28]);
        var ex = Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Bytes(invalidUtf8Encoded));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
    }

    private static string ToPaddedBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
}
