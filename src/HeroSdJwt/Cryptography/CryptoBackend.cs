using HeroSdJwt.Exceptions;
using HeroSdJwt.Internal.Ed25519;
using HeroSdJwt.Primitives;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Central internal cryptographic backend seam used by issuance, presentation,
/// verification, and key-binding components. Consolidating primitive calls here
/// keeps algorithm, curve, and DER container invariants in one place and allows
/// a single-file swap when migrating to the HeroCrypt NuGet package.
/// </summary>
internal static class CryptoBackend
{
    internal const string P256_OID = "1.2.840.10045.3.1.7";
    internal const string P384_OID = "1.3.132.0.34";
    internal const string P521_OID = "1.3.132.0.35";
    internal const string ED25519_OID = "1.3.101.112";
    internal const int MINIMUM_RSA_KEY_SIZE_BITS = 2048;

    // RFC 8410 Ed25519 SPKI DER prefix (the 32-byte raw public key follows).
    private static readonly byte[] _ed25519SpkiPrefix =
        [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];

    #region Key Generation

    internal static byte[] GenerateHmacKey(int bits)
    {
        if (bits < 256 || bits % 8 != 0)
        {
            throw new ArgumentException("HMAC key size must be at least 256 bits and a multiple of 8", nameof(bits));
        }

        byte[] key = new byte[bits / 8];
        RandomNumberGenerator.Fill(key);
        return key;
    }

    internal static KeyPair GenerateRsaKeyPair(int keySizeBits)
    {
        if (keySizeBits < MINIMUM_RSA_KEY_SIZE_BITS)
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

    internal static KeyPair GenerateEcdsaP256KeyPair()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] privateKey = ecdsa.ExportPkcs8PrivateKey();
        byte[] publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        return new KeyPair(privateKey, publicKey);
    }

    internal static KeyPair GenerateEd25519KeyPair()
    {
        byte[] seed = new byte[Ed25519.PRIVATE_KEY_SEED_SIZE_IN_BYTES];
        byte[] publicKey = new byte[Ed25519.PUBLIC_KEY_SIZE_IN_BYTES];
        byte[] expandedPrivateKey = new byte[Ed25519.EXPANDED_PRIVATE_KEY_SIZE_IN_BYTES];

        try
        {
            RandomNumberGenerator.Fill(seed);
            Ed25519Operations.CryptoSignKeypair(publicKey, 0, expandedPrivateKey, 0, seed, 0);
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
        throw new NotImplementedException(
            "ML-DSA-65 key generation requires .NET 10 with PQC support. " +
            "This is a preview implementation pending .NET 10 GA release.");
#else
        throw new NotSupportedException(
            "ML-DSA-65 key generation requires .NET 10 or later.");
#endif
    }

    internal static KeyPair GenerateMlDsa87KeyPair()
    {
#if NET10_0_OR_GREATER
        throw new NotImplementedException(
            "ML-DSA-87 key generation requires .NET 10 with PQC support. " +
            "This is a preview implementation pending .NET 10 GA release.");
#else
        throw new NotSupportedException(
            "ML-DSA-87 key generation requires .NET 10 or later.");
#endif
    }

    #endregion

    #region Signing

    internal static byte[] SignHmacSha256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        HMACSHA256.HashData(key, data);

    internal static byte[] SignHmacSha384(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        HMACSHA384.HashData(key, data);

    internal static byte[] SignHmacSha512(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key) =>
        HMACSHA512.HashData(key, data);

    internal static byte[] SignRsa256(byte[] data, byte[] privateKeyBytes, RSASignaturePadding padding, string paramName)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(privateKeyBytes, out var bytesRead);
            // PKCS#8 imports accept a valid ASN.1 prefix. Never sign with a
            // key blob containing unparsed trailing data.
            if (bytesRead != privateKeyBytes.Length)
            {
                throw new ArgumentException(
                    "RSA private key must contain exactly one PKCS#8 object without trailing data.",
                    paramName);
            }

            // Validate minimum key size (2048 bits per NIST recommendations)
            ArgumentOutOfRangeException.ThrowIfLessThan(rsa.KeySize, MINIMUM_RSA_KEY_SIZE_BITS, paramName);

            return rsa.SignData(data, HashAlgorithmName.SHA256, padding);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                paramName,
                ex);
        }
    }

    internal static byte[] SignEcdsa(
        byte[] data,
        byte[] privateKeyBytes,
        HashAlgorithmName hashAlgorithm,
        string expectedCurveOid,
        string algorithmName,
        string curveDisplayName,
        string paramName)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(privateKeyBytes, out var bytesRead);
            // PKCS#8 imports accept a valid ASN.1 prefix. Never sign with a
            // key blob containing unparsed trailing data.
            if (bytesRead != privateKeyBytes.Length)
            {
                throw new ArgumentException(
                    "ECDSA private key must contain exactly one PKCS#8 object without trailing data.",
                    paramName);
            }

            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != expectedCurveOid)
            {
                throw new ArgumentException(
                    $"{algorithmName} requires {curveDisplayName} curve. Provided key uses a different curve.",
                    paramName);
            }

            // .NET emits the JOSE-required IEEE P1363 signature directly.
            // Do not copy or DER-convert the signing result.
            return ecdsa.SignData(data, hashAlgorithm);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            throw new ArgumentException(
                $"Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with {curveDisplayName.Split(' ')[0]} curve.",
                paramName,
                ex);
        }
    }

    internal static byte[] SignEcdsaP256Holder(ReadOnlySpan<byte> data, byte[] holderPrivateKey, string paramName)
    {
        using var ecdsa = ECDsa.Create();
        try
        {
            int bytesRead;
            try
            {
                // Existing callers provide SEC1 ECPrivateKey data.
                ecdsa.ImportECPrivateKey(holderPrivateKey, out bytesRead);
            }
            catch (CryptographicException)
            {
                // KeyGenerator.GenerateEcdsaKeyPair exports PKCS#8, not SEC1.
                // Both are standard private-key containers for P-256.
                ecdsa.ImportPkcs8PrivateKey(holderPrivateKey, out bytesRead);
            }

            // Import methods accept a valid ASN.1 prefix. Do not sign using
            // a private key with unconsumed attacker-controlled suffix bytes.
            if (bytesRead != holderPrivateKey.Length)
            {
                throw new ArgumentException(
                    "ECDSA private key must contain exactly one ASN.1 key.",
                    paramName);
            }
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("Invalid ECDSA private key format", paramName, ex);
        }
        catch (PlatformNotSupportedException ex)
        {
            // The platform may refuse secp256k1 before the named-curve guard runs.
            throw new ArgumentException("Unsupported ECDSA private key curve", paramName, ex);
        }

        if (!EcCurveGuard.IsP256(ecdsa))
        {
            throw new ArgumentException(
                "Only the named NIST P-256 elliptic curve is supported for ES256.",
                paramName);
        }

        return ecdsa.SignData(data, HashAlgorithmName.SHA256);
    }

    /// <summary>
    /// Signs with a 64-byte seed-prefixed Ed25519 secret key or an
    /// RFC 8410 PKCS#8 PrivateKeyInfo (version 0) containing a 32-byte seed.
    /// The nonce prefix is always derived from the seed: a 64-byte key's
    /// trailing bytes are not trusted because some formats store a public key there.
    /// </summary>
    internal static byte[] SignEd25519(byte[] data, byte[] privateKeyBytes, string paramName)
    {
        if (privateKeyBytes.Length == Ed25519.EXPANDED_PRIVATE_KEY_SIZE_IN_BYTES)
        {
            return Ed25519.Sign(data, privateKeyBytes);
        }

        // RFC 8410 wraps a CurvePrivateKey OCTET STRING inside the PKCS#8
        // privateKey OCTET STRING. AlgorithmIdentifier parameters are forbidden.
        byte[]? wrappedSeed = null;
        byte[]? seed = null;
        byte[]? expandedPrivateKey = null;
        try
        {
            var reader = new AsnReader(privateKeyBytes, AsnEncodingRules.DER);
            var privateKeyInfo = reader.ReadSequence();
            if (privateKeyInfo.ReadInteger() != 0)
            {
                throw new ArgumentException(
                    "Only RFC 8410 PKCS#8 Ed25519 PrivateKeyInfo version 0 is supported.",
                    paramName);
            }

            var algorithm = privateKeyInfo.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != ED25519_OID || algorithm.HasData)
            {
                throw new ArgumentException(
                    "Private key must use Ed25519 OID without parameters.",
                    paramName);
            }

            wrappedSeed = privateKeyInfo.ReadOctetString();
            privateKeyInfo.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();

            var seedReader = new AsnReader(wrappedSeed, AsnEncodingRules.DER);
            seed = seedReader.ReadOctetString();
            seedReader.ThrowIfNotEmpty();
            if (seed.Length != Ed25519.PRIVATE_KEY_SEED_SIZE_IN_BYTES)
            {
                throw new ArgumentException(
                    "RFC 8410 Ed25519 private key seed must be 32 bytes.",
                    paramName);
            }

            // CryptoSign re-derives both the scalar and nonce prefix from seed
            // (ignoring trailing bytes), so avoid a redundant CryptoSignKeypair.
            expandedPrivateKey = new byte[Ed25519.EXPANDED_PRIVATE_KEY_SIZE_IN_BYTES];
            Buffer.BlockCopy(seed, 0, expandedPrivateKey, 0, seed.Length);
            return Ed25519.Sign(data, expandedPrivateKey);
        }
        catch (AsnContentException ex)
        {
            throw new ArgumentException(
                "Invalid RFC 8410 Ed25519 PKCS#8 private key encoding.",
                paramName,
                ex);
        }
        finally
        {
            if (seed is not null)
            {
                CryptographicOperations.ZeroMemory(seed);
            }

            if (wrappedSeed is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedSeed);
            }

            if (expandedPrivateKey is not null)
            {
                CryptographicOperations.ZeroMemory(expandedPrivateKey);
            }
        }
    }

#if NET10_0_OR_GREATER
    internal static byte[] SignMlDsa65(byte[] data, byte[] privateKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        _ = data;
        _ = privateKeyBytes;
        throw new NotSupportedException(
            "ML-DSA-65 signing requires the HeroCrypt PQC package (pending release).");
    }

    internal static byte[] SignMlDsa87(byte[] data, byte[] privateKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        _ = data;
        _ = privateKeyBytes;
        throw new NotSupportedException(
            "ML-DSA-87 signing requires the HeroCrypt PQC package (pending release).");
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

        Span<byte> computedSignature = stackalloc byte[32];
        _ = HMACSHA256.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }

    internal static bool VerifyHmacSha384(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        if (key.Length < 48 || signature.Length != 48)
        {
            return false;
        }

        Span<byte> computedSignature = stackalloc byte[48];
        _ = HMACSHA384.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }

    internal static bool VerifyHmacSha512(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        if (key.Length < 64 || signature.Length != 64)
        {
            return false;
        }

        Span<byte> computedSignature = stackalloc byte[64];
        _ = HMACSHA512.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }

    internal static bool VerifyRsa256(byte[] data, byte[] signature, byte[] publicKeyBytes, RSASignaturePadding padding)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKeyBytes, out var bytesRead);
            // ImportSubjectPublicKeyInfo accepts an ASN.1 prefix. The trusted
            // verification key must be exactly one SPKI object, no suffix.
            if (bytesRead != publicKeyBytes.Length)
            {
                return false;
            }

            return rsa.KeySize >= MINIMUM_RSA_KEY_SIZE_BITS
                ? rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, padding)
                : throw new SdJwtException(
                    $"RSA key size {rsa.KeySize} is below minimum required size of {MINIMUM_RSA_KEY_SIZE_BITS} bits",
                    ErrorCode.InvalidInput);
        }
        catch (SdJwtException)
        {
            throw;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    internal static bool VerifyEcdsa(
        byte[] data,
        byte[] signature,
        byte[] publicKeyBytes,
        HashAlgorithmName hashAlgorithm,
        string expectedCurveOid,
        int expectedSignatureLength,
        string algorithmName,
        string curveDisplayName)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKeyBytes, out var bytesRead);
            // ImportSubjectPublicKeyInfo accepts an ASN.1 prefix. The trusted
            // verification key must be exactly one SPKI object, no suffix.
            if (bytesRead != publicKeyBytes.Length)
            {
                return false;
            }

            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != expectedCurveOid)
            {
                throw new SdJwtException(
                    $"{algorithmName} requires {curveDisplayName} curve",
                    ErrorCode.InvalidInput);
            }

            // JOSE ECDSA signatures use fixed-width R||S (IEEE P1363), not DER.
            return signature.Length == expectedSignatureLength &&
                ecdsa.VerifyData(data, signature, hashAlgorithm,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (SdJwtException)
        {
            throw;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    internal static bool VerifyEcdsaP256Holder(ReadOnlySpan<byte> data, byte[] signature, byte[] holderPublicKey)
    {
        if (signature.Length != 64)
        {
            return false;
        }

        using var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(holderPublicKey, out var bytesRead);
            // The holder key must be exactly one SPKI object. Ignore no
            // trailing data, even when the SPKI prefix is otherwise valid.
            if (bytesRead != holderPublicKey.Length)
            {
                return false;
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        if (!EcCurveGuard.IsP256(ecdsa))
        {
            return false;
        }

        return ecdsa.VerifyData(
            data,
            signature,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    internal static bool VerifyEd25519(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        try
        {
            // An RFC 8410 Ed25519 SubjectPublicKeyInfo is exactly 44 bytes
            // of DER: SEQUENCE, Ed25519 OID with absent parameters, then a
            // BIT STRING with zero unused bits and the raw 32-byte key.
            if (publicKeyBytes.Length == 44 &&
                publicKeyBytes.AsSpan(0, _ed25519SpkiPrefix.Length).SequenceEqual(_ed25519SpkiPrefix))
            {
                publicKeyBytes = publicKeyBytes.AsSpan(_ed25519SpkiPrefix.Length).ToArray();
            }
            else if (publicKeyBytes.Length != Ed25519.PUBLIC_KEY_SIZE_IN_BYTES)
            {
                throw new SdJwtException(
                    $"Ed25519 public key must be 32 raw bytes or a 44-byte RFC 8410 SPKI. Provided key is {publicKeyBytes.Length} bytes.",
                    ErrorCode.InvalidInput);
            }

            if (signature.Length != Ed25519.SIGNATURE_SIZE_IN_BYTES)
            {
                return false;
            }

            return Ed25519Operations.CryptoSignVerify(signature, 0, data, 0, data.Length, publicKeyBytes, 0);
        }
        catch (SdJwtException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

#if NET10_0_OR_GREATER
    internal static bool VerifyMlDsa65(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        _ = data;
        _ = signature;
        _ = publicKeyBytes;
        throw new NotSupportedException(
            "ML-DSA-65 verification requires the HeroCrypt PQC package (pending release).");
    }

    internal static bool VerifyMlDsa87(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        _ = data;
        _ = signature;
        _ = publicKeyBytes;
        throw new NotSupportedException(
            "ML-DSA-87 verification requires the HeroCrypt PQC package (pending release).");
    }
#endif

    #endregion
}
