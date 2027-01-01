using HeroCrypt.Operations;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;
using SignatureAlgorithm = HeroSdJwt.Primitives.SignatureAlgorithm;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Reusable, validated cryptographic signing key handle that amortizes key parsing
/// and OS key import across repeated JWT and key-binding signing operations.
/// Powered by <c>HeroCrypt 1.5.1</c> handles for zero-allocation RSA and ML-DSA
/// signing and near-zero-allocation ECDSA signing.
/// </summary>
public sealed class SdJwtSigningKey : IDisposable
{
    private readonly RsaKeyHandle? _rsaHandle;
    private readonly EcdsaKeyHandle? _ecdsaHandle;
#if NET10_0_OR_GREATER
    private readonly MLDsaKeyHandle? _mldsaHandle;
#endif
    private const int DISPOSED_FLAG = int.MinValue;
    private byte[]? _rawKey;
    private int _state;

    private SdJwtSigningKey(
        SignatureAlgorithm algorithm,
        int maxSignatureSizeInBytes,
        RsaKeyHandle? rsaHandle = null,
        EcdsaKeyHandle? ecdsaHandle = null,
#if NET10_0_OR_GREATER
        MLDsaKeyHandle? mldsaHandle = null,
#endif
        byte[]? rawKey = null)
    {
        Algorithm = algorithm;
        MaxSignatureSizeInBytes = maxSignatureSizeInBytes;
        _rsaHandle = rsaHandle;
        _ecdsaHandle = ecdsaHandle;
#if NET10_0_OR_GREATER
        _mldsaHandle = mldsaHandle;
#endif
        _rawKey = rawKey;
    }

    /// <summary>
    /// Gets the signature algorithm pinned to this signing key.
    /// </summary>
    public SignatureAlgorithm Algorithm { get; }

    /// <summary>
    /// Gets the maximum output signature size in bytes for this key.
    /// </summary>
    public int MaxSignatureSizeInBytes { get; }

    /// <summary>
    /// Creates a reusable HMAC signing key handle (HS256, HS384, or HS512).
    /// Enforces RFC 7518 Section 3.2 minimum key lengths (32, 48, or 64 bytes).
    /// </summary>
    public static SdJwtSigningKey FromHmac(
        ReadOnlySpan<byte> key,
        SignatureAlgorithm algorithm = SignatureAlgorithm.HS256)
    {
        var (minLength, sigLength) = algorithm switch
        {
            SignatureAlgorithm.HS256 => (32, 32),
            SignatureAlgorithm.HS384 => (48, 48),
            SignatureAlgorithm.HS512 => (64, 64),
            _ => throw new ArgumentException($"Algorithm '{algorithm}' is not an HMAC algorithm.", nameof(algorithm))
        };

        if (key.Length < minLength)
        {
            throw new ArgumentException(
                $"{algorithm} requires an HMAC key of at least {minLength} bytes (RFC 7518 Section 3.2).",
                nameof(key));
        }

        return new SdJwtSigningKey(algorithm, sigLength, rawKey: key.ToArray());
    }

    /// <summary>
    /// Creates a reusable RSA signing key handle (RS256 or PS256) from a PKCS#8 PrivateKeyInfo DER buffer.
    /// </summary>
    public static SdJwtSigningKey FromRsa(
        ReadOnlySpan<byte> pkcs8PrivateKey,
        SignatureAlgorithm algorithm = SignatureAlgorithm.RS256)
    {
        if (algorithm is not (SignatureAlgorithm.RS256 or SignatureAlgorithm.PS256))
        {
            throw new ArgumentException($"Algorithm '{algorithm}' is not an RSA algorithm.", nameof(algorithm));
        }

        try
        {
            var handle = RsaKeyHandle.ImportPrivateKey(pkcs8PrivateKey);
            return new SdJwtSigningKey(algorithm, handle.SignatureSizeInBytes, rsaHandle: handle);
        }
        catch (KeyFormatException ex) when (ex.FailureReason == KeyValidationFailureReason.WeakKeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(pkcs8PrivateKey), ex.Message);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                nameof(pkcs8PrivateKey),
                ex);
        }
    }

    /// <summary>
    /// Creates a reusable ECDSA signing key handle (ES256, ES384, or ES512) from a PKCS#8 or SEC 1 DER buffer.
    /// </summary>
    public static SdJwtSigningKey FromEcdsa(
        ReadOnlySpan<byte> privateKey,
        SignatureAlgorithm algorithm = SignatureAlgorithm.ES256)
    {
        var (curveBits, curveDisplayName) = algorithm switch
        {
            SignatureAlgorithm.ES256 => (256, "P-256 (secp256r1)"),
            SignatureAlgorithm.ES384 => (384, "P-384 (secp384r1)"),
            SignatureAlgorithm.ES512 => (521, "P-521 (secp521r1)"),
            _ => throw new ArgumentException($"Algorithm '{algorithm}' is not an ECDSA algorithm.", nameof(algorithm))
        };

        try
        {
            var handle = EcdsaKeyHandle.ImportPrivateKey(privateKey, curveBits);
            return new SdJwtSigningKey(algorithm, handle.SignatureSizeInBytes, ecdsaHandle: handle);
        }
        catch (KeyFormatException ex) when (ex.FailureReason == KeyValidationFailureReason.CurveMismatch)
        {
            throw new ArgumentException(
                $"{algorithm} requires {curveDisplayName} curve. Provided key uses a different curve.",
                nameof(privateKey),
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException(
                $"Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with {curveDisplayName} curve.",
                nameof(privateKey),
                ex);
        }
    }

    /// <summary>
    /// Creates a reusable Ed25519 (EdDSA) signing key handle from a 32-byte RFC 8032 seed,
    /// a 64-byte seed-prefixed key, or an RFC 8410 PKCS#8 PrivateKeyInfo DER buffer.
    /// </summary>
    public static SdJwtSigningKey FromEd25519(ReadOnlySpan<byte> privateKey)
    {
        try
        {
            // Validate key encoding once up front via HeroCrypt and store an owned copy.
            _ = CryptoKeyConverter.DeriveEd25519PublicKey(privateKey);
            return new SdJwtSigningKey(SignatureAlgorithm.EdDSA, 64, rawKey: privateKey.ToArray());
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid Ed25519 private key format.", nameof(privateKey), ex);
        }
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// Creates a reusable ML-DSA signing key handle (MLDSA65 or MLDSA87) from a PKCS#8 DER buffer.
    /// </summary>
    public static SdJwtSigningKey FromMlDsa(
        ReadOnlySpan<byte> pkcs8PrivateKey,
        SignatureAlgorithm algorithm)
    {
        var level = algorithm switch
        {
            SignatureAlgorithm.MLDSA65 => MLDsaSecurityLevel.MLDsa65,
            SignatureAlgorithm.MLDSA87 => MLDsaSecurityLevel.MLDsa87,
            _ => throw new ArgumentException($"Algorithm '{algorithm}' is not an ML-DSA algorithm.", nameof(algorithm))
        };

        // Require ASN.1 DER SEQUENCE framing so raw 32-byte secrets (e.g. HMAC/Ed25519 keys)
        // cannot be silently accepted as FIPS 204 seeds.
        if (pkcs8PrivateKey.IsEmpty || pkcs8PrivateKey[0] != 0x30)
        {
            throw new ArgumentException($"Invalid {algorithm} private key format: expected PKCS#8 DER SEQUENCE.", nameof(pkcs8PrivateKey));
        }

        try
        {
            var handle = MLDsaKeyHandle.ImportPrivateKey(pkcs8PrivateKey, level);
            return new SdJwtSigningKey(algorithm, handle.SignatureSizeInBytes, mldsaHandle: handle);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException($"Invalid {algorithm} private key format.", nameof(pkcs8PrivateKey), ex);
        }
    }
#endif

#if NETSTANDARD
    private readonly object _cryptoSync = new();
#endif

    internal bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        EnterUse();
        try
        {
#if NETSTANDARD
            if (Algorithm is SignatureAlgorithm.RS256 or SignatureAlgorithm.PS256 or SignatureAlgorithm.ES256 or SignatureAlgorithm.ES384 or SignatureAlgorithm.ES512)
            {
                lock (_cryptoSync)
                {
                    return Algorithm switch
                    {
                        SignatureAlgorithm.RS256 => _rsaHandle!.TrySign(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, destination, out bytesWritten),
                        SignatureAlgorithm.PS256 => _rsaHandle!.TrySign(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, destination, out bytesWritten),
                        SignatureAlgorithm.ES256 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA256, destination, out bytesWritten),
                        SignatureAlgorithm.ES384 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA384, destination, out bytesWritten),
                        SignatureAlgorithm.ES512 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA512, destination, out bytesWritten),
                        _ => throw new NotSupportedException($"Algorithm '{Algorithm}' is not supported.")
                    };
                }
            }
#endif
            return Algorithm switch
            {
                SignatureAlgorithm.HS256 => CryptoSignatures.TryComputeHmacSha256(GetRawKeyOrThrow(), data, destination, out bytesWritten),
                SignatureAlgorithm.HS384 => CryptoSignatures.TryComputeHmacSha384(GetRawKeyOrThrow(), data, destination, out bytesWritten),
                SignatureAlgorithm.HS512 => CryptoSignatures.TryComputeHmacSha512(GetRawKeyOrThrow(), data, destination, out bytesWritten),
                SignatureAlgorithm.RS256 => _rsaHandle!.TrySign(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, destination, out bytesWritten),
                SignatureAlgorithm.PS256 => _rsaHandle!.TrySign(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss, destination, out bytesWritten),
                SignatureAlgorithm.ES256 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA256, destination, out bytesWritten),
                SignatureAlgorithm.ES384 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA384, destination, out bytesWritten),
                SignatureAlgorithm.ES512 => _ecdsaHandle!.TrySign(data, HashAlgorithmName.SHA512, destination, out bytesWritten),
                SignatureAlgorithm.EdDSA => CryptoSignatures.TrySignEd25519(GetRawKeyOrThrow(), data, destination, out bytesWritten),
#if NET10_0_OR_GREATER
                SignatureAlgorithm.MLDSA65 or SignatureAlgorithm.MLDSA87 => _mldsaHandle!.TrySign(data, destination, out bytesWritten),
#endif
                _ => throw new NotSupportedException($"Algorithm '{Algorithm}' is not supported.")
            };
        }
        finally
        {
            ExitUse();
        }
    }

    private byte[] GetRawKeyOrThrow()
    {
        var rawKey = Volatile.Read(ref _rawKey);
        return rawKey ?? throw new ObjectDisposedException(nameof(SdJwtSigningKey));
    }

    private void EnterUse()
    {
        while (true)
        {
            var current = Volatile.Read(ref _state);
            if ((current & DISPOSED_FLAG) != 0)
            {
                throw new ObjectDisposedException(nameof(SdJwtSigningKey));
            }

            if (current == int.MaxValue)
            {
                throw new InvalidOperationException("Key handle reference count overflow.");
            }

            if (Interlocked.CompareExchange(ref _state, current + 1, current) == current)
            {
                return;
            }
        }
    }

    private void ExitUse()
    {
        if (Interlocked.Decrement(ref _state) == DISPOSED_FLAG)
        {
            ReleaseResources();
        }
    }

    /// <summary>
    /// Releases native key handles and zeroes any owned symmetric or seed key material.
    /// Defers tearing down the underlying native handle until any in-flight signing operation
    /// on another thread releases its reference.
    /// </summary>
    public void Dispose()
    {
        while (true)
        {
            var current = Volatile.Read(ref _state);
            if ((current & DISPOSED_FLAG) != 0)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _state, current | DISPOSED_FLAG, current) == current)
            {
                if (current == 0)
                {
                    ReleaseResources();
                }

                return;
            }
        }
    }

    private void ReleaseResources()
    {
        _rsaHandle?.Dispose();
        _ecdsaHandle?.Dispose();
#if NET10_0_OR_GREATER
        _mldsaHandle?.Dispose();
#endif
        var rawKey = Interlocked.Exchange(ref _rawKey, null);
        if (rawKey is not null)
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    internal void ThrowIfDisposed()
    {
        if ((Volatile.Read(ref _state) & DISPOSED_FLAG) != 0)
        {
            throw new ObjectDisposedException(nameof(SdJwtSigningKey));
        }
    }
}
