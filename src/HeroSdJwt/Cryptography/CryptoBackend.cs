using HeroCrypt;
using HeroCrypt.Operations;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Central internal cryptographic backend seam used by issuance, presentation,
/// verification, and key-binding components. Delegates primitive operations to
/// the HeroCrypt NuGet package while preserving HeroSD-JWT's exception, curve,
/// DER container, and key-format contracts across all target frameworks.
/// </summary>
internal static class CryptoBackend
{
    internal const string P256_OID = "1.2.840.10045.3.1.7";
    internal const string P384_OID = "1.3.132.0.34";
    internal const string P521_OID = "1.3.132.0.35";
    internal const string ED25519_OID = "1.3.101.112";
    internal const int MINIMUM_RSA_KEY_SIZE_BITS = 2048;

    private const int ED25519_SEED_SIZE_IN_BYTES = 32;
    private const int ED25519_PUBLIC_KEY_SIZE_IN_BYTES = 32;
    private const int ED25519_EXPANDED_PRIVATE_KEY_SIZE_IN_BYTES = 64;

    #region Key Generation

    internal static byte[] GenerateHmacKey(int bits)
    {
        if (bits < 256 || bits % 8 != 0)
        {
            throw new ArgumentException("HMAC key size must be at least 256 bits and a multiple of 8", nameof(bits));
        }

        return CryptoKeyGenerator.GenerateHmacKey(bits);
    }

    internal static KeyPair GenerateRsaKeyPair(int keySizeBits)
    {
        if (keySizeBits < MINIMUM_RSA_KEY_SIZE_BITS)
        {
            throw new ArgumentException("RSA key size must be at least 2048 bits for security", nameof(keySizeBits));
        }

        var (privateKey, publicKey) = CryptoKeyGenerator.GenerateRsaKeyPair(keySizeBits);
        return new KeyPair(privateKey, publicKey);
    }

    internal static KeyPair GenerateEcdsaP256KeyPair()
    {
        var (privateKey, publicKey) = CryptoKeyGenerator.GenerateEcdsaKeyPair(256);
        return new KeyPair(privateKey, publicKey);
    }

    internal static KeyPair GenerateEd25519KeyPair()
    {
        var (seed, publicKey) = CryptoKeyGenerator.GenerateEd25519KeyPair();
        byte[] expandedPrivateKey = new byte[ED25519_EXPANDED_PRIVATE_KEY_SIZE_IN_BYTES];

        try
        {
            // Preserve HeroSD-JWT's backwards-compatible 64-byte expanded key layout (seed || publicKey).
            Buffer.BlockCopy(seed, 0, expandedPrivateKey, 0, ED25519_SEED_SIZE_IN_BYTES);
            Buffer.BlockCopy(publicKey, 0, expandedPrivateKey, ED25519_SEED_SIZE_IN_BYTES, ED25519_PUBLIC_KEY_SIZE_IN_BYTES);
            return new KeyPair(expandedPrivateKey, publicKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    internal static KeyPair GenerateMlDsa65KeyPair()
    {
#if NET10_0_OR_GREATER
        using var keyPair = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65);
        return new KeyPair(
            (byte[])keyPair.Pkcs8PrivateKey.Clone(),
            (byte[])keyPair.SubjectPublicKeyInfo.Clone());
#else
        throw new NotSupportedException(
            "ML-DSA-65 key generation requires .NET 10 or later.");
#endif
    }

    internal static KeyPair GenerateMlDsa87KeyPair()
    {
#if NET10_0_OR_GREATER
        using var keyPair = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa87);
        return new KeyPair(
            (byte[])keyPair.Pkcs8PrivateKey.Clone(),
            (byte[])keyPair.SubjectPublicKeyInfo.Clone());
#else
        throw new NotSupportedException(
            "ML-DSA-87 key generation requires .NET 10 or later.");
#endif
    }

    #endregion

    #region Signing

    internal static byte[] SignHmacSha256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        CryptoSignatures.ComputeHmacSha256(key, data);

    internal static byte[] SignHmacSha384(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        CryptoSignatures.ComputeHmacSha384(key, data);

    internal static byte[] SignHmacSha512(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        CryptoSignatures.ComputeHmacSha512(key, data);

    internal static bool TrySignHmacSha256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, Span<byte> destination, out int bytesWritten) =>
        CryptoSignatures.TryComputeHmacSha256(key, data, destination, out bytesWritten);

    internal static bool TrySignHmacSha384(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, Span<byte> destination, out int bytesWritten) =>
        CryptoSignatures.TryComputeHmacSha384(key, data, destination, out bytesWritten);

    internal static bool TrySignHmacSha512(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, Span<byte> destination, out int bytesWritten) =>
        CryptoSignatures.TryComputeHmacSha512(key, data, destination, out bytesWritten);

    internal static bool TrySignRsa256(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        RSASignaturePadding padding,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            return CryptoSignatures.TrySignRsa(privateKeyBytes, data, HashAlgorithmName.SHA256, padding, destination, out bytesWritten);
        }
        catch (CryptographicException ex) when (IsRsaKeyTooSmall(ex))
        {
            throw new ArgumentOutOfRangeException(paramName, ex.Message);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                paramName,
                ex);
        }
    }

    internal static bool TrySignEcdsa(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        HashAlgorithmName hashAlgorithm,
        string expectedCurveOid,
        string algorithmName,
        string curveDisplayName,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            var curveSizeBits = GetCurveSizeBits(expectedCurveOid, paramName);
            return CryptoSignatures.TrySignEcdsa(privateKeyBytes, data, curveSizeBits, hashAlgorithm, destination, out bytesWritten);
        }
        catch (CryptographicException ex) when (IsCurveMismatch(ex))
        {
            throw new ArgumentException(
                $"{algorithmName} requires {curveDisplayName} curve. Provided key uses a different curve.",
                paramName,
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException(
                $"Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with {curveDisplayName.Split(' ')[0]} curve.",
                paramName,
                ex);
        }
    }

    internal static bool TrySignEcdsaP256Holder(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> holderPrivateKey,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            return CryptoSignatures.TrySignEcdsa(holderPrivateKey, data, 256, HashAlgorithmName.SHA256, destination, out bytesWritten);
        }
        catch (CryptographicException ex) when (IsCurveMismatch(ex))
        {
            throw new ArgumentException(
                "Only the named NIST P-256 elliptic curve is supported for ES256.",
                paramName,
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException("Invalid ECDSA private key format", paramName, ex);
        }
    }

    internal static bool TrySignEd25519(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            return CryptoSignatures.TrySignEd25519(privateKeyBytes, data, destination, out bytesWritten);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid Ed25519 private key format.", paramName, ex);
        }
    }

#if NET10_0_OR_GREATER
    internal static bool TrySignMlDsa65(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            return MLDsaOperations.TrySign(privateKeyBytes, data, destination, out bytesWritten, expectedLevel: MLDsaSecurityLevel.MLDsa65);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid ML-DSA-65 private key format.", paramName, ex);
        }
    }

    internal static bool TrySignMlDsa87(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        string paramName,
        Span<byte> destination,
        out int bytesWritten)
    {
        try
        {
            return MLDsaOperations.TrySign(privateKeyBytes, data, destination, out bytesWritten, expectedLevel: MLDsaSecurityLevel.MLDsa87);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid ML-DSA-87 private key format.", paramName, ex);
        }
    }
#endif

    internal static (byte[] X, byte[] Y) ExtractEcdsaP256Coordinates(ReadOnlySpan<byte> publicKeySpki)
    {
        var (x, y) = Crypto.ExtractEcdsaPublicKeyCoordinates(publicKeySpki, 256);

        // Confirm the extracted coordinates lie on the named NIST P-256 curve.
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ecdsa.ImportParameters(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = x, Y = y }
        });

        return (x, y);
    }

    internal static byte[] EncodeEcdsaP256Spki(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y) =>
        Crypto.EncodeEcdsaSubjectPublicKeyInfo(x, y, 256);

    internal static int? TryDetectEcKeySizeBits(ReadOnlySpan<byte> publicKeySpki)
    {
        foreach (var size in (ReadOnlySpan<int>)[384, 521])
        {
            try
            {
                _ = Crypto.ExtractEcdsaPublicKeyCoordinates(publicKeySpki, size);
                return size;
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
            }
        }

        return null;
    }

    internal static bool IsEcCurveMismatch(Exception ex) =>
        ex is CryptographicException cryptoEx && IsCurveMismatch(cryptoEx);

    internal static byte[] SignRsa256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> privateKeyBytes, RSASignaturePadding padding, string paramName)
    {
        try
        {
            return CryptoSignatures.SignRsa(privateKeyBytes, data, HashAlgorithmName.SHA256, padding);
        }
        catch (CryptographicException ex) when (IsRsaKeyTooSmall(ex))
        {
            throw new ArgumentOutOfRangeException(paramName, ex.Message);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                paramName,
                ex);
        }
    }

    internal static byte[] SignEcdsa(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyBytes,
        HashAlgorithmName hashAlgorithm,
        string expectedCurveOid,
        string algorithmName,
        string curveDisplayName,
        string paramName)
    {
        try
        {
            var curveSizeBits = GetCurveSizeBits(expectedCurveOid, paramName);
            return CryptoSignatures.SignEcdsa(privateKeyBytes, data, curveSizeBits, hashAlgorithm);
        }
        catch (CryptographicException ex) when (IsCurveMismatch(ex))
        {
            throw new ArgumentException(
                $"{algorithmName} requires {curveDisplayName} curve. Provided key uses a different curve.",
                paramName,
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException(
                $"Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with {curveDisplayName.Split(' ')[0]} curve.",
                paramName,
                ex);
        }
    }

    internal static byte[] SignEcdsaP256Holder(ReadOnlySpan<byte> data, byte[] holderPrivateKey, string paramName)
    {
        try
        {
            return CryptoSignatures.SignEcdsa(holderPrivateKey, data, 256);
        }
        catch (CryptographicException ex) when (IsCurveMismatch(ex))
        {
            throw new ArgumentException(
                "Only the named NIST P-256 elliptic curve is supported for ES256.",
                paramName,
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException("Invalid ECDSA private key format", paramName, ex);
        }
    }

    /// <summary>
    /// Signs with a 32-byte raw seed, a 64-byte seed-prefixed Ed25519 secret key,
    /// or an RFC 8410 PKCS#8 PrivateKeyInfo (version 0) containing a 32-byte seed.
    /// HeroCrypt always derives the nonce prefix exclusively from the seed.
    /// </summary>
    internal static byte[] SignEd25519(ReadOnlySpan<byte> data, ReadOnlySpan<byte> privateKeyBytes, string paramName)
    {
        try
        {
            return CryptoSignatures.SignEd25519(privateKeyBytes, data);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid Ed25519 private key format.", paramName, ex);
        }
    }

#if NET10_0_OR_GREATER
    internal static byte[] SignMlDsa65(ReadOnlySpan<byte> data, ReadOnlySpan<byte> privateKeyBytes, string paramName)
    {
        try
        {
            return MLDsaOperations.Sign(privateKeyBytes, data, expectedLevel: MLDsaSecurityLevel.MLDsa65);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid ML-DSA-65 private key format.", paramName, ex);
        }
    }

    internal static byte[] SignMlDsa87(ReadOnlySpan<byte> data, ReadOnlySpan<byte> privateKeyBytes, string paramName)
    {
        try
        {
            return MLDsaOperations.Sign(privateKeyBytes, data, expectedLevel: MLDsaSecurityLevel.MLDsa87);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid ML-DSA-87 private key format.", paramName, ex);
        }
    }
#endif

    #endregion

    #region Verification

    internal static bool VerifyHmacSha256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        // RFC 7518 Section 3.2 forbids authenticating HMAC JWTs with
        // keys shorter than the algorithm's digest, even when the MAC matches.
        if (key.Length < 32 || signature.Length != 32)
        {
            return false;
        }

        return CryptoSignatures.VerifyHmacSha256(key, data, signature);
    }

    internal static bool VerifyHmacSha384(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        if (key.Length < 48 || signature.Length != 48)
        {
            return false;
        }

        return CryptoSignatures.VerifyHmacSha384(key, data, signature);
    }

    internal static bool VerifyHmacSha512(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        if (key.Length < 64 || signature.Length != 64)
        {
            return false;
        }

        return CryptoSignatures.VerifyHmacSha512(key, data, signature);
    }

    internal static bool VerifyRsa256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKeyBytes, RSASignaturePadding padding)
    {
        try
        {
            return CryptoSignatures.VerifyRsa(publicKeyBytes, data, signature, HashAlgorithmName.SHA256, padding);
        }
        catch (CryptographicException ex) when (IsRsaKeyTooSmall(ex))
        {
            throw new SdJwtException(ex.Message, ErrorCode.InvalidInput, ex);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    internal static bool VerifyEcdsa(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKeyBytes,
        HashAlgorithmName hashAlgorithm,
        string expectedCurveOid,
        int expectedSignatureLength,
        string algorithmName,
        string curveDisplayName)
    {
        _ = expectedSignatureLength;
        try
        {
            var curveSizeBits = GetCurveSizeBits(expectedCurveOid, nameof(expectedCurveOid));
            return CryptoSignatures.VerifyEcdsa(publicKeyBytes, data, signature, curveSizeBits, hashAlgorithm);
        }
        catch (CryptographicException ex) when (IsCurveMismatch(ex))
        {
            throw new SdJwtException(
                $"{algorithmName} requires {curveDisplayName} curve",
                ErrorCode.InvalidInput,
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    internal static bool VerifyEcdsaP256Holder(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, byte[] holderPublicKey)
    {
        if (signature.Length != 64)
        {
            return false;
        }

        try
        {
            return CryptoSignatures.VerifyEcdsa(holderPublicKey, data, signature, 256);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    internal static bool VerifyEd25519(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKeyBytes)
    {
        try
        {
            return CryptoSignatures.VerifyEd25519(publicKeyBytes, data, signature);
        }
        catch (CryptographicException ex) when (ex.Message.IndexOf("not a canonical point encoding", StringComparison.Ordinal) >= 0)
        {
            return false;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new SdJwtException(
                $"Ed25519 public key must be 32 raw bytes or a 44-byte RFC 8410 SPKI. {ex.Message}",
                ErrorCode.InvalidInput,
                ex);
        }
    }

#if NET10_0_OR_GREATER
    internal static bool VerifyMlDsa65(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKeyBytes)
    {
        try
        {
            return MLDsaOperations.Verify(publicKeyBytes, data, signature, expectedLevel: MLDsaSecurityLevel.MLDsa65);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    internal static bool VerifyMlDsa87(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKeyBytes)
    {
        try
        {
            return MLDsaOperations.Verify(publicKeyBytes, data, signature, expectedLevel: MLDsaSecurityLevel.MLDsa87);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }
#endif

    #endregion

    private static int GetCurveSizeBits(string curveOid, string paramName) => curveOid switch
    {
        P256_OID => 256,
        P384_OID => 384,
        P521_OID => 521,
        _ => throw new ArgumentException($"Unsupported EC curve OID '{curveOid}'.", paramName)
    };

    private static bool IsRsaKeyTooSmall(CryptographicException ex) =>
        ex.Message.IndexOf("below the minimum required", StringComparison.Ordinal) >= 0;

    private static bool IsCurveMismatch(CryptographicException ex) =>
        ex.Message.IndexOf("curve OID mismatch", StringComparison.Ordinal) >= 0 ||
        ex.Message.IndexOf("curve size mismatch", StringComparison.Ordinal) >= 0 ||
        ex.Message.IndexOf("Unsupported EC curve", StringComparison.Ordinal) >= 0 ||
        ex.Message.IndexOf("explicit curve", StringComparison.Ordinal) >= 0;
}
