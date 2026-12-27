using HeroSdJwt.Cryptography;

namespace HeroSdJwt.Tests.Unit.Cryptography;

/// <summary>
/// Tests for the guard clauses and the post-quantum paths of
/// <see cref="KeyGenerator"/> powered by HeroCrypt.
/// </summary>
public class KeyGeneratorPqcTests
{
    private readonly KeyGenerator _sut = new();

    [Theory]
    [InlineData(0)]
    [InlineData(-8)]
    [InlineData(100)] // not a multiple of 8
    public void GenerateHmacKey_WithInvalidBits_Throws(int bits)
    {
        Assert.Throws<ArgumentException>(() => _sut.GenerateHmacKey(bits));
    }

    [Fact]
    public void GenerateRsaKeyPair_BelowMinimumSize_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() => _sut.GenerateRsaKeyPair(1024));
        Assert.Equal("keySizeBits", ex.ParamName);
    }

    [Fact]
    public void GenerateMlDsa65KeyPair_GeneratesValidKeyPairOrThrowsWhenUnsupported()
    {
#if NET10_0_OR_GREATER
        if (!HeroCrypt.Operations.MLDsaOperations.IsSupported())
        {
            Assert.Throws<PlatformNotSupportedException>(() => _sut.GenerateMlDsa65KeyPair());
            return;
        }

        var kp = _sut.GenerateMlDsa65KeyPair();
        Assert.NotEmpty(kp.PrivateKey);
        Assert.NotEmpty(kp.PublicKey);
        Assert.Contains(kp.PrivateKey, b => b != 0);

        byte[] data = [1, 2, 3];
        var sig = CryptoBackend.SignMlDsa65(data, kp.PrivateKey, "key");
        Assert.True(CryptoBackend.VerifyMlDsa65(data, sig, kp.PublicKey));
#else
        Assert.Throws<NotSupportedException>(() => _sut.GenerateMlDsa65KeyPair());
#endif
    }

    [Fact]
    public void GenerateMlDsa87KeyPair_GeneratesValidKeyPairOrThrowsWhenUnsupported()
    {
#if NET10_0_OR_GREATER
        if (!HeroCrypt.Operations.MLDsaOperations.IsSupported())
        {
            Assert.Throws<PlatformNotSupportedException>(() => _sut.GenerateMlDsa87KeyPair());
            return;
        }

        var kp = _sut.GenerateMlDsa87KeyPair();
        Assert.NotEmpty(kp.PrivateKey);
        Assert.NotEmpty(kp.PublicKey);
        Assert.Contains(kp.PrivateKey, b => b != 0);

        byte[] data = [1, 2, 3];
        var sig = CryptoBackend.SignMlDsa87(data, kp.PrivateKey, "key");
        Assert.True(CryptoBackend.VerifyMlDsa87(data, sig, kp.PublicKey));
#else
        Assert.Throws<NotSupportedException>(() => _sut.GenerateMlDsa87KeyPair());
#endif
    }

    [Fact]
    public void Instance_IsUsable()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        Assert.Equal(32, key.Length);
    }
}
