using HeroSdJwt.Cryptography;

namespace HeroSdJwt.Tests.Security;

public class Ed25519CanonicalPointDecodingTests
{
    private static readonly byte[] _message = System.Text.Encoding.UTF8.GetBytes("canonical-point-check");

    [Theory]
    [InlineData(0xED, 0x7F)]
    [InlineData(0xEE, 0x7F)]
    [InlineData(0xED, 0xFF)]
    public void Should_RejectOutOfRangeY_When_DecodingCompressedPoint(int firstByte, int lastByte)
    {
        // RFC 8032 §5.1.3 rejects y >= p (2^255 - 19), irrespective
        // of the sign bit. Reduction modulo p must not admit aliases.
        var encoded = new byte[32];
        Array.Fill(encoded, (byte)0xFF);
        encoded[0] = (byte)firstByte;
        encoded[31] = (byte)lastByte;

        Assert.False(CryptoBackend.VerifyEd25519(_message, new byte[64], encoded));
    }

    [Fact]
    public void Should_RejectNegativeZero_When_DecodingCompressedPoint()
    {
        // y=1 has x=0, for which the sign bit must be zero.
        var encoded = new byte[32];
        encoded[0] = 1;
        encoded[31] = 0x80;

        Assert.False(CryptoBackend.VerifyEd25519(_message, new byte[64], encoded));
    }

    [Fact]
    public void Should_KeepAcceptingCanonicalBasePoint()
    {
        // Canonical generated Ed25519 key pair must continue to verify valid signatures.
        var kp = CryptoBackend.GenerateEd25519KeyPair();
        var signature = CryptoBackend.SignEd25519(_message, kp.PrivateKey, "key");

        Assert.True(CryptoBackend.VerifyEd25519(_message, signature, kp.PublicKey));
    }
}
