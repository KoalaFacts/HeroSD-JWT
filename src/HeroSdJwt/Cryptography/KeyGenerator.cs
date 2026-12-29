using HeroSdJwt.Primitives;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Default implementation of IKeyGenerator delegating to <see cref="CryptoBackend"/>.
/// This class is thread-safe and can be used as a singleton.
/// </summary>
public sealed class KeyGenerator : IKeyGenerator
{
    /// <summary>
    /// Singleton instance for convenience.
    /// </summary>
    public static readonly KeyGenerator Instance = new();

    /// <inheritdoc/>
    public byte[] GenerateHmacKey(int bits = 256) =>
        CryptoBackend.GenerateHmacKey(bits);

    /// <inheritdoc/>
    public KeyPair GenerateRsaKeyPair(int keySizeBits = 2048) =>
        CryptoBackend.GenerateRsaKeyPair(keySizeBits);

    /// <inheritdoc/>
    public KeyPair GenerateEcdsaKeyPair() =>
        CryptoBackend.GenerateEcdsaP256KeyPair();

    /// <inheritdoc/>
    public KeyPair GenerateEd25519KeyPair() =>
        CryptoBackend.GenerateEd25519KeyPair();

    /// <inheritdoc/>
    public KeyPair GenerateMlDsa65KeyPair() =>
        CryptoBackend.GenerateMlDsa65KeyPair();

    /// <inheritdoc/>
    public KeyPair GenerateMlDsa87KeyPair() =>
        CryptoBackend.GenerateMlDsa87KeyPair();
}
