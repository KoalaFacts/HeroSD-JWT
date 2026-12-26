using HeroSdJwt.Internal.Ed25519;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Default implementation of IKeyGenerator using .NET BCL cryptographic primitives.
/// This class is thread-safe and can be used as a singleton.
/// </summary>
public class KeyGenerator : IKeyGenerator
{
    /// <summary>
    /// Singleton instance for convenience.
    /// </summary>
    public static readonly KeyGenerator Instance = new();

    /// <inheritdoc/>
    public byte[] GenerateHmacKey(int bits = 256)
    {
        if (bits < 256 || bits % 8 != 0)
        {
            throw new ArgumentException("HMAC key size must be at least 256 bits and a multiple of 8", nameof(bits));
        }

        byte[] key = new byte[bits / 8];
        RandomNumberGenerator.Fill(key);
        return key;
    }

    /// <inheritdoc/>
    public KeyPair GenerateRsaKeyPair(int keySizeBits = 2048)
    {
        if (keySizeBits < 2048)
        {
            throw new ArgumentException("RSA key size must be at least 2048 bits for security", nameof(keySizeBits));
        }

#if NETSTANDARD2_0
        using RSA rsa = RSA.Create();
        rsa.KeySize = keySizeBits;
#else
        using RSA rsa = RSA.Create(keySizeBits);
#endif
        byte[] privateKey = rsa.ExportPkcs8PrivateKey();
        byte[] publicKey = rsa.ExportSubjectPublicKeyInfo();
        return new KeyPair(privateKey, publicKey);
    }

    /// <inheritdoc/>
    public KeyPair GenerateEcdsaKeyPair()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] privateKey = ecdsa.ExportPkcs8PrivateKey();
        byte[] publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        return new KeyPair(privateKey, publicKey);
    }

    /// <inheritdoc/>
    public KeyPair GenerateEd25519KeyPair()
    {
        // Generate a random 32-byte seed
        byte[] seed = new byte[32];
        byte[] publicKey = new byte[32];
        byte[] expandedPrivateKey = new byte[64];

        try
        {
            RandomNumberGenerator.Fill(seed);

            // Generate Ed25519 key pair from seed
            Ed25519Operations.CryptoSignKeypair(publicKey, 0, expandedPrivateKey, 0, seed, 0);

            return new KeyPair(expandedPrivateKey, publicKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <inheritdoc/>
    public KeyPair GenerateMlDsa65KeyPair()
    {
#if NET10_0_OR_GREATER
        // Note: This is a placeholder for the actual .NET 10 API
        // The actual implementation will use System.Security.Cryptography.MLDsa65 or similar
        // when .NET 10 is released with PQC support
        throw new NotImplementedException(
            "ML-DSA-65 key generation requires .NET 10 with PQC support. " +
            "This is a preview implementation pending .NET 10 GA release.");
#else
        throw new NotSupportedException(
            "ML-DSA-65 key generation requires .NET 10 or later.");
#endif

        // Expected implementation (when .NET 10 PQC APIs are available):
        // using var mlDsa = MLDsa65.Create();
        // var privateKey = mlDsa.ExportPrivateKey();
        // var publicKey = mlDsa.ExportPublicKey();
        // return new KeyPair(privateKey, publicKey);
    }

    /// <inheritdoc/>
    public KeyPair GenerateMlDsa87KeyPair()
    {
#if NET10_0_OR_GREATER
        // Note: This is a placeholder for the actual .NET 10 API
        // The actual implementation will use System.Security.Cryptography.MLDsa87 or similar
        // when .NET 10 is released with PQC support

        throw new NotImplementedException(
            "ML-DSA-87 key generation requires .NET 10 with PQC support. " +
            "This is a preview implementation pending .NET 10 GA release.");
#else
        throw new NotSupportedException(
            "ML-DSA-87 key generation requires .NET 10 or later.");
#endif

        // Expected implementation (when .NET 10 PQC APIs are available):
        // using var mlDsa = MLDsa87.Create();
        // var privateKey = mlDsa.ExportPrivateKey();
        // var publicKey = mlDsa.ExportPublicKey();
        // return new KeyPair(privateKey, publicKey);
    }
}
