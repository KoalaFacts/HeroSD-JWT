using HeroCrypt.Operations;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;
using SignatureAlgorithm = HeroSdJwt.Primitives.SignatureAlgorithm;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Reusable, validated cryptographic verification key handle that amortizes key parsing
/// and OS key import across repeated JWT and key-binding verifications.
/// Powered by <c>HeroCrypt 1.6.0</c> handles for zero-allocation RSA/HMAC/Ed25519/ML-DSA
/// verification and near-zero-allocation ECDSA verification.
/// </summary>
public sealed class SdJwtVerificationKey : IDisposable
{
    private readonly RsaKeyHandle? _rsaHandle;
    private readonly EcdsaKeyHandle? _ecdsaHandle;
#if NET10_0_OR_GREATER
    private readonly MLDsaKeyHandle? _mldsaHandle;
#endif
    private const int DISPOSED_FLAG = int.MinValue;
    private byte[]? _rawKey;
    private int _state;

    private SdJwtVerificationKey(
        SignatureAlgorithm algorithm,
        VerificationKeyType keyType,
        RsaKeyHandle? rsaHandle = null,
        EcdsaKeyHandle? ecdsaHandle = null,
#if NET10_0_OR_GREATER
        MLDsaKeyHandle? mldsaHandle = null,
#endif
        byte[]? rawKey = null)
    {
        Algorithm = algorithm;
        KeyType = keyType;
        _rsaHandle = rsaHandle;
        _ecdsaHandle = ecdsaHandle;
#if NET10_0_OR_GREATER
        _mldsaHandle = mldsaHandle;
#endif
        _rawKey = rawKey;
    }

    /// <summary>
    /// Gets the signature algorithm pinned to this verification key.
    /// </summary>
    public SignatureAlgorithm Algorithm { get; }

    /// <summary>
    /// Gets the key type (<see cref="VerificationKeyType.Symmetric"/> or <see cref="VerificationKeyType.Asymmetric"/>).
    /// </summary>
    public VerificationKeyType KeyType { get; }

    /// <summary>
    /// Creates a reusable HMAC verification key handle (HS256, HS384, or HS512).
    /// Enforces RFC 7518 Section 3.2 minimum key lengths (32, 48, or 64 bytes).
    /// </summary>
    public static SdJwtVerificationKey FromHmac(
        ReadOnlySpan<byte> key,
        SignatureAlgorithm algorithm = SignatureAlgorithm.HS256)
    {
        var minLength = algorithm switch
        {
            SignatureAlgorithm.HS256 => 32,
            SignatureAlgorithm.HS384 => 48,
            SignatureAlgorithm.HS512 => 64,
            _ => throw new ArgumentException($"Algorithm '{algorithm}' is not an HMAC algorithm.", nameof(algorithm))
        };

        if (key.Length < minLength)
        {
            throw new ArgumentException(
                $"{algorithm} requires an HMAC key of at least {minLength} bytes (RFC 7518 Section 3.2).",
                nameof(key));
        }

        return new SdJwtVerificationKey(algorithm, VerificationKeyType.Symmetric, rawKey: key.ToArray());
    }

    /// <summary>
    /// Creates a reusable RSA verification key handle (RS256 or PS256) from a SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static SdJwtVerificationKey FromRsa(
        ReadOnlySpan<byte> spkiPublicKey,
        SignatureAlgorithm algorithm = SignatureAlgorithm.RS256)
    {
        if (algorithm is not (SignatureAlgorithm.RS256 or SignatureAlgorithm.PS256))
        {
            throw new ArgumentException($"Algorithm '{algorithm}' is not an RSA algorithm.", nameof(algorithm));
        }

        try
        {
            var handle = RsaKeyHandle.ImportPublicKey(spkiPublicKey);
            return new SdJwtVerificationKey(algorithm, VerificationKeyType.Asymmetric, rsaHandle: handle);
        }
        catch (KeyFormatException ex) when (ex.FailureReason == KeyValidationFailureReason.WeakKeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(spkiPublicKey), ex.Message);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException("Invalid RSA public key format. Expected SubjectPublicKeyInfo DER.", nameof(spkiPublicKey), ex);
        }
    }

    /// <summary>
    /// Creates a reusable ECDSA verification key handle (ES256, ES384, or ES512) from a SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static SdJwtVerificationKey FromEcdsa(
        ReadOnlySpan<byte> spkiPublicKey,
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
            var handle = EcdsaKeyHandle.ImportPublicKey(spkiPublicKey, curveBits);
            return new SdJwtVerificationKey(algorithm, VerificationKeyType.Asymmetric, ecdsaHandle: handle);
        }
        catch (KeyFormatException ex) when (ex.FailureReason == KeyValidationFailureReason.CurveMismatch)
        {
            throw new ArgumentException(
                $"{algorithm} requires {curveDisplayName} curve. Provided key uses a different curve.",
                nameof(spkiPublicKey),
                ex);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new ArgumentException(
                $"Invalid ECDSA public key format. Expected SubjectPublicKeyInfo DER with {curveDisplayName} curve.",
                nameof(spkiPublicKey),
                ex);
        }
    }

    /// <summary>
    /// Creates a reusable Ed25519 (EdDSA) verification key handle from 32 raw bytes or a 44-byte RFC 8410 SPKI DER buffer.
    /// </summary>
    public static SdJwtVerificationKey FromEd25519(ReadOnlySpan<byte> publicKey)
    {
        try
        {
            // Validate length, SPKI DER framing, OID, and canonical point encoding once up front.
            Span<byte> emptyData = [];
            Span<byte> dummySig = stackalloc byte[64];
            _ = CryptoSignatures.VerifyEd25519(publicKey, emptyData, dummySig);
            return new SdJwtVerificationKey(SignatureAlgorithm.EdDSA, VerificationKeyType.Asymmetric, rawKey: publicKey.ToArray());
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException(
                $"Ed25519 public key must be 32 raw bytes or a 44-byte RFC 8410 SPKI. {ex.Message}",
                nameof(publicKey),
                ex);
        }
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// Creates a reusable ML-DSA verification key handle (MLDSA65 or MLDSA87) from a SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static SdJwtVerificationKey FromMlDsa(
        ReadOnlySpan<byte> spkiPublicKey,
        SignatureAlgorithm algorithm)
    {
        var level = algorithm switch
        {
            SignatureAlgorithm.MLDSA65 => MLDsaSecurityLevel.MLDsa65,
            SignatureAlgorithm.MLDSA87 => MLDsaSecurityLevel.MLDsa87,
            _ => throw new ArgumentException($"Algorithm '{algorithm}' is not an ML-DSA algorithm.", nameof(algorithm))
        };

        // Require ASN.1 DER SEQUENCE framing so raw public key buffers cannot bypass SPKI validation.
        if (spkiPublicKey.IsEmpty || spkiPublicKey[0] != 0x30)
        {
            throw new ArgumentException($"Invalid {algorithm} public key format: expected SubjectPublicKeyInfo DER SEQUENCE.", nameof(spkiPublicKey));
        }

        try
        {
            var handle = MLDsaKeyHandle.ImportPublicKey(spkiPublicKey, level);
            return new SdJwtVerificationKey(algorithm, VerificationKeyType.Asymmetric, mldsaHandle: handle);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new ArgumentException($"Invalid {algorithm} public key format.", nameof(spkiPublicKey), ex);
        }
    }
#endif

#if NETSTANDARD
    private readonly object _cryptoSync = new();
#endif

    internal bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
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
                        SignatureAlgorithm.RS256 => _rsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                        SignatureAlgorithm.PS256 => _rsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                        SignatureAlgorithm.ES256 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256),
                        SignatureAlgorithm.ES384 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA384),
                        SignatureAlgorithm.ES512 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA512),
                        _ => throw new NotSupportedException($"Algorithm '{Algorithm}' is not supported.")
                    };
                }
            }
#endif
            return Algorithm switch
            {
                SignatureAlgorithm.HS256 => signature.Length == 32 && CryptoSignatures.VerifyHmacSha256(GetRawKeyOrThrow(), data, signature),
                SignatureAlgorithm.HS384 => signature.Length == 48 && CryptoSignatures.VerifyHmacSha384(GetRawKeyOrThrow(), data, signature),
                SignatureAlgorithm.HS512 => signature.Length == 64 && CryptoSignatures.VerifyHmacSha512(GetRawKeyOrThrow(), data, signature),
                SignatureAlgorithm.RS256 => _rsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                SignatureAlgorithm.PS256 => _rsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                SignatureAlgorithm.ES256 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA256),
                SignatureAlgorithm.ES384 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA384),
                SignatureAlgorithm.ES512 => _ecdsaHandle!.Verify(data, signature, HashAlgorithmName.SHA512),
                SignatureAlgorithm.EdDSA => VerifyEd25519Core(data, signature),
#if NET10_0_OR_GREATER
                SignatureAlgorithm.MLDSA65 or SignatureAlgorithm.MLDSA87 => _mldsaHandle!.Verify(data, signature),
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
        return rawKey ?? throw new ObjectDisposedException(nameof(SdJwtVerificationKey));
    }

    private void EnterUse()
    {
        while (true)
        {
            var current = Volatile.Read(ref _state);
            if ((current & DISPOSED_FLAG) != 0)
            {
                throw new ObjectDisposedException(nameof(SdJwtVerificationKey));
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

    private bool VerifyEd25519Core(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 64)
        {
            return false;
        }

        try
        {
            return CryptoSignatures.VerifyEd25519(GetRawKeyOrThrow(), data, signature);
        }
        catch (KeyFormatException ex) when (ex.FailureReason == KeyValidationFailureReason.NonCanonicalPoint)
        {
            return false;
        }
    }

    /// <summary>
    /// Releases native key handles and zeroes any owned symmetric key material.
    /// Defers tearing down the underlying native handle until any in-flight verification operation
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
        if (rawKey is not null && KeyType == VerificationKeyType.Symmetric)
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    internal void ThrowIfDisposed()
    {
        if ((Volatile.Read(ref _state) & DISPOSED_FLAG) != 0)
        {
            throw new ObjectDisposedException(nameof(SdJwtVerificationKey));
        }
    }
}
