using HeroSdJwt.Cryptography;
using HeroSdJwt.Exceptions;

namespace HeroSdJwt.Tests.Unit.Cryptography;

/// <summary>
/// Negative, argument-validation, and edge-case tests for Ed25519 via <see cref="CryptoBackend"/> (HeroCrypt).
/// The RFC 8032 known-answer vectors (see <see cref="Ed25519Rfc8032Tests"/>) prove the happy path;
/// these tests exercise the rejection paths that matter for a signature primitive.
/// </summary>
public class Ed25519NegativeTests
{
    private static readonly byte[] _seed =
        Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private static readonly byte[] _publicKey =
        Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static readonly byte[] _expandedPrivateKey = [.. _seed, .. _publicKey];

    [Theory]
    [InlineData(0)]
    [InlineData(63)]
    [InlineData(65)]
    [InlineData(128)]
    public void Verify_WithWrongSignatureLength_ReturnsFalse(int length)
    {
        Assert.False(CryptoBackend.VerifyEd25519([1, 2, 3], new byte[length], _publicKey));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Verify_WithWrongPublicKeyLength_ThrowsSdJwtException(int length)
    {
        Assert.Throws<SdJwtException>(() =>
            CryptoBackend.VerifyEd25519([1, 2, 3], new byte[64], new byte[length]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(63)]
    [InlineData(65)]
    public void Sign_WithWrongPrivateKeyLength_ThrowsArgumentException(int length)
    {
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignEd25519([1, 2, 3], new byte[length], "privateKey"));
    }

    [Fact]
    public void Verify_WhenMessageTampered_ReturnsFalse()
    {
        var message = new byte[] { 1, 2, 3, 4, 5 };
        var signature = CryptoBackend.SignEd25519(message, _expandedPrivateKey, "privateKey");

        message[2] ^= 0xFF;

        Assert.False(CryptoBackend.VerifyEd25519(message, signature, _publicKey));
    }

    [Fact]
    public void Verify_WhenEveryByteOfSignatureFlipped_AllFail()
    {
        var message = new byte[] { 10, 20, 30 };
        var signature = CryptoBackend.SignEd25519(message, _expandedPrivateKey, "privateKey");

        for (int i = 0; i < signature.Length; i++)
        {
            var tampered = (byte[])signature.Clone();
            tampered[i] ^= 0x01;
            Assert.False(CryptoBackend.VerifyEd25519(message, tampered, _publicKey),
                $"Signature with byte {i} flipped must fail verification");
        }
    }

    [Fact]
    public void Verify_WithAllZeroSignature_ReturnsFalse()
    {
        Assert.False(CryptoBackend.VerifyEd25519([1, 2, 3], new byte[64], _publicKey));
    }

    [Fact]
    public void Verify_WithAllZeroPublicKey_ReturnsFalse()
    {
        var message = new byte[] { 1, 2, 3 };
        var signature = CryptoBackend.SignEd25519(message, _expandedPrivateKey, "privateKey");

        Assert.False(CryptoBackend.VerifyEd25519(message, signature, new byte[32]));
    }

    [Fact]
    public void Sign_IsDeterministic_ForSameKeyAndMessage()
    {
        var message = new byte[] { 9, 8, 7, 6 };

        var s1 = CryptoBackend.SignEd25519(message, _expandedPrivateKey, "privateKey");
        var s2 = CryptoBackend.SignEd25519(message, _seed, "privateKey");

        Assert.Equal(s1, s2);
    }

    [Fact]
    public void Verify_AcceptsEmptyMessage()
    {
        var signature = CryptoBackend.SignEd25519([], _expandedPrivateKey, "privateKey");

        Assert.True(CryptoBackend.VerifyEd25519([], signature, _publicKey));
    }
}
