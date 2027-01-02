using HeroSdJwt.Encoding;
using HeroSdJwt.Internal;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Creates and signs JWTs using various signature algorithms.
/// Supports HS256, HS384, HS512, RS256, PS256, ES256, ES384, ES512, and EdDSA per RFC 7518.
/// For ECDSA (ES256/ES384/ES512) the signature is emitted in JOSE raw R||S format per JWS specification
/// (not ASN.1 DER).
/// </summary>
public sealed class JwtSigner : IJwtSigner
{
    // JsonDocument.Parse in SdJwtVerifier accepts at most 64 nested JSON levels.
    private const int MAX_VERIFIER_JSON_DEPTH = 64;

    private static readonly string _hs256Header = SerializeHeaderBase64Url("HS256", keyId: null);
    private static readonly string _hs384Header = SerializeHeaderBase64Url("HS384", keyId: null);
    private static readonly string _hs512Header = SerializeHeaderBase64Url("HS512", keyId: null);
    private static readonly string _rs256Header = SerializeHeaderBase64Url("RS256", keyId: null);
    private static readonly string _ps256Header = SerializeHeaderBase64Url("PS256", keyId: null);
    private static readonly string _es256Header = SerializeHeaderBase64Url("ES256", keyId: null);
    private static readonly string _es384Header = SerializeHeaderBase64Url("ES384", keyId: null);
    private static readonly string _es512Header = SerializeHeaderBase64Url("ES512", keyId: null);
    private static readonly string _edDsaHeader = SerializeHeaderBase64Url("EdDSA", keyId: null);
#if NET10_0_OR_GREATER
    private static readonly string _mldsa65Header = SerializeHeaderBase64Url("MLDSA65", keyId: null);
    private static readonly string _mldsa87Header = SerializeHeaderBase64Url("MLDSA87", keyId: null);
#endif

    /// <summary>
    /// Creates a signed JWT with the specified payload and algorithm.
    /// </summary>
    /// <param name="payload">JWT payload claims.</param>
    /// <param name="signingKey">Signing key (format depends on algorithm).</param>
    /// <param name="algorithm">Signature algorithm to use.</param>
    /// <param name="keyId">Optional key identifier to include in JWT header (RFC 7515 'kid' parameter).</param>
    /// <returns>Signed JWT in format: header.payload.signature</returns>
    public string CreateJwt(
        Dictionary<string, object> payload,
        byte[] signingKey,
        SignatureAlgorithm algorithm,
        string? keyId = null) =>
        CreateJwt(payload, signingKey, algorithm, keyId, mediaType: null);

    /// <summary>
    /// Creates a signed JWT with the specified payload, algorithm, optional key identifier, and optional JOSE <c>typ</c> header parameter.
    /// </summary>
    /// <param name="payload">JWT payload claims.</param>
    /// <param name="signingKey">Signing key (format depends on algorithm).</param>
    /// <param name="algorithm">Signature algorithm to use.</param>
    /// <param name="keyId">Optional key identifier to include in JWT header (RFC 7515 'kid' parameter).</param>
    /// <param name="mediaType">Optional JOSE media type (<c>typ</c> header parameter). Defaults to <c>"JWT"</c> when <see langword="null"/>.</param>
    /// <returns>Signed JWT in format: header.payload.signature</returns>
    public string CreateJwt(
        Dictionary<string, object> payload,
        byte[] signingKey,
        SignatureAlgorithm algorithm,
        string? keyId,
        string? mediaType) =>
        CreateJwt(payload, signingKey, algorithm, keyId, mediaType, x5cChain: null);

    internal string CreateJwt(
        Dictionary<string, object> payload,
        byte[] signingKey,
        SignatureAlgorithm algorithm,
        string? keyId,
        string? mediaType,
        IReadOnlyList<string>? x5cChain)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(signingKey);

        // Reject empty keys for security
        if (signingKey.Length == 0)
        {
            throw new ArgumentException("Signing key cannot be empty", nameof(signingKey));
        }

        if (mediaType is not null)
        {
            ValidateMediaType(mediaType);
        }

        // Create header with algorithm
        var algName = algorithm switch
        {
            SignatureAlgorithm.HS256 => "HS256",
            SignatureAlgorithm.RS256 => "RS256",
            SignatureAlgorithm.ES256 => "ES256",
            SignatureAlgorithm.EdDSA => "EdDSA",
            SignatureAlgorithm.HS384 => "HS384",
            SignatureAlgorithm.HS512 => "HS512",
            SignatureAlgorithm.PS256 => "PS256",
            SignatureAlgorithm.ES384 => "ES384",
            SignatureAlgorithm.ES512 => "ES512",
#if NET10_0_OR_GREATER
            SignatureAlgorithm.MLDSA65 => "MLDSA65",
            SignatureAlgorithm.MLDSA87 => "MLDSA87",
#endif
            _ => throw new ArgumentException($"Unsupported algorithm: {algorithm}", nameof(algorithm))
        };

        // RFC 7518 Section 3.2: HMAC keys must be at least as long as
        // their SHA-2 output. Reject weak secrets before creating a signed JWT.
        var minimumHmacKeyLength = algorithm switch
        {
            SignatureAlgorithm.HS256 => 32,
            SignatureAlgorithm.HS384 => 48,
            SignatureAlgorithm.HS512 => 64,
            _ => 0
        };
        if (signingKey.Length < minimumHmacKeyLength)
        {
            throw new ArgumentException(
                $"{algName} requires an HMAC key of at least {minimumHmacKeyLength} bytes (RFC 7518 Section 3.2).",
                nameof(signingKey));
        }

        // Encode header and payload using AOT-compatible serialization.
        // Cache standard kid-less JWT headers once; serialize kid-bearing, custom-typ,
        // or x5c-bearing headers directly into a pooled buffer with no intermediate Dictionary.
        var headerBase64 = ResolveHeaderBase64Url(algorithm, algName, keyId, mediaType, x5cChain);

        // Utf8JsonWriter already produces the exact UTF-8 JSON bytes. Encode
        // those bytes directly, avoiding a temporary UTF-16 JSON string and
        // a second UTF-8 byte[] for each signed header and payload.
        var payloadBase64 = SerializeDictionaryBase64Url(payload);

        // The standalone verifier accepts compact JWTs up to 64 KiB. Every
        // supported signature is at least 32 bytes (43 base64url characters);
        // reject an impossible-to-verify token before allocating the signing
        // input or performing cryptographic operations.
        var encodedWireLengthWithoutSignature = (long)headerBase64.Length + payloadBase64.Length + 2;
        const int MinimumSignatureBase64UrlLength = 43;
        if (encodedWireLengthWithoutSignature + MinimumSignatureBase64UrlLength > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException(
                $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                nameof(payload));
        }

        // Both encoded segments contain only ASCII base64url characters.
        // Write them into a stack or pooled signing buffer directly instead of
        // allocating an intermediate string or byte[].
        var signingInputLength = headerBase64.Length + 1 + payloadBase64.Length;
        const int StackSigningInputLimit = 1024;
        byte[]? rentedSigningInput = null;
        try
        {
            Span<byte> signingInputBytes = signingInputLength <= StackSigningInputLimit
                ? stackalloc byte[signingInputLength]
                : (rentedSigningInput = ArrayPool<byte>.Shared.Rent(signingInputLength)).AsSpan(0, signingInputLength);
            var headerBytesWritten = System.Text.Encoding.ASCII.GetBytes(
                headerBase64.AsSpan(), signingInputBytes);
            signingInputBytes[headerBytesWritten] = (byte)'.';
            _ = System.Text.Encoding.ASCII.GetBytes(
                payloadBase64.AsSpan(), signingInputBytes[(headerBytesWritten + 1)..]);

            // Sign into stack or pooled storage using HeroCrypt 1.3.0 zero-allocation TrySign* APIs.
            var signatureBase64 = SignAndEncodeBase64Url(algorithm, signingInputBytes, signingKey);

            // RSA key sizes and algorithm-specific signature lengths vary. Apply
            // the exact final wire limit as well, without weakening the verifier
            // to accommodate a token which cannot be consumed.
            if (encodedWireLengthWithoutSignature + signatureBase64.Length > Constants.MAX_JWT_SIZE_BYTES)
            {
                throw new ArgumentException(
                    $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                    nameof(payload));
            }

            return $"{headerBase64}.{payloadBase64}.{signatureBase64}";
        }
        finally
        {
            if (rentedSigningInput is not null)
            {
                CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, signingInputLength));
                ArrayPool<byte>.Shared.Return(rentedSigningInput);
            }
        }
    }

    /// <summary>
    /// Creates a signed JWT using a reusable, pre-validated <see cref="SdJwtSigningKey"/> handle,
    /// eliminating repeated key parsing and OS key import overhead.
    /// </summary>
    /// <param name="payload">JWT payload claims.</param>
    /// <param name="signingKey">Reusable signing key handle.</param>
    /// <param name="keyId">Optional key identifier to include in JWT header (RFC 7515 'kid' parameter).</param>
    /// <returns>Signed JWT in format: header.payload.signature</returns>
    public string CreateJwt(
        Dictionary<string, object> payload,
        SdJwtSigningKey signingKey,
        string? keyId = null) =>
        CreateJwt(payload, signingKey, keyId, mediaType: null);

    /// <summary>
    /// Creates a signed JWT using a reusable, pre-validated <see cref="SdJwtSigningKey"/> handle
    /// and an optional JOSE <c>typ</c> header parameter.
    /// </summary>
    /// <param name="payload">JWT payload claims.</param>
    /// <param name="signingKey">Reusable signing key handle.</param>
    /// <param name="keyId">Optional key identifier to include in JWT header (RFC 7515 'kid' parameter).</param>
    /// <param name="mediaType">Optional JOSE media type (<c>typ</c> header parameter). Defaults to <c>"JWT"</c> when <see langword="null"/>.</param>
    /// <returns>Signed JWT in format: header.payload.signature</returns>
    public string CreateJwt(
        Dictionary<string, object> payload,
        SdJwtSigningKey signingKey,
        string? keyId,
        string? mediaType) =>
        CreateJwt(payload, signingKey, keyId, mediaType, x5cChain: null);

    internal string CreateJwt(
        Dictionary<string, object> payload,
        SdJwtSigningKey signingKey,
        string? keyId,
        string? mediaType,
        IReadOnlyList<string>? x5cChain)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(signingKey);
        signingKey.ThrowIfDisposed();

        if (mediaType is not null)
        {
            ValidateMediaType(mediaType);
        }

        var algorithm = signingKey.Algorithm;
        var algName = algorithm switch
        {
            SignatureAlgorithm.HS256 => "HS256",
            SignatureAlgorithm.RS256 => "RS256",
            SignatureAlgorithm.ES256 => "ES256",
            SignatureAlgorithm.EdDSA => "EdDSA",
            SignatureAlgorithm.HS384 => "HS384",
            SignatureAlgorithm.HS512 => "HS512",
            SignatureAlgorithm.PS256 => "PS256",
            SignatureAlgorithm.ES384 => "ES384",
            SignatureAlgorithm.ES512 => "ES512",
#if NET10_0_OR_GREATER
            SignatureAlgorithm.MLDSA65 => "MLDSA65",
            SignatureAlgorithm.MLDSA87 => "MLDSA87",
#endif
            _ => throw new ArgumentException($"Unsupported algorithm: {algorithm}", nameof(signingKey))
        };

        var headerBase64 = ResolveHeaderBase64Url(algorithm, algName, keyId, mediaType, x5cChain);

        var payloadBase64 = SerializeDictionaryBase64Url(payload);
        var encodedWireLengthWithoutSignature = (long)headerBase64.Length + payloadBase64.Length + 2;
        const int MinimumSignatureBase64UrlLength = 43;
        if (encodedWireLengthWithoutSignature + MinimumSignatureBase64UrlLength > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException(
                $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                nameof(payload));
        }

        var signingInputLength = headerBase64.Length + 1 + payloadBase64.Length;
        const int StackSigningInputLimit = 1024;
        const int StackSignatureLimit = 512;
        var maxSigLen = signingKey.MaxSignatureSizeInBytes;
        byte[]? rentedSigningInput = null;
        byte[]? rentedSignature = null;
        try
        {
            Span<byte> signingInputBytes = signingInputLength <= StackSigningInputLimit
                ? stackalloc byte[signingInputLength]
                : (rentedSigningInput = ArrayPool<byte>.Shared.Rent(signingInputLength)).AsSpan(0, signingInputLength);
            var headerBytesWritten = System.Text.Encoding.ASCII.GetBytes(
                headerBase64.AsSpan(), signingInputBytes);
            signingInputBytes[headerBytesWritten] = (byte)'.';
            _ = System.Text.Encoding.ASCII.GetBytes(
                payloadBase64.AsSpan(), signingInputBytes[(headerBytesWritten + 1)..]);

            Span<byte> signatureBuffer = maxSigLen <= StackSignatureLimit
                ? stackalloc byte[maxSigLen]
                : (rentedSignature = ArrayPool<byte>.Shared.Rent(maxSigLen)).AsSpan(0, maxSigLen);
            if (!signingKey.TrySign(signingInputBytes, signatureBuffer, out var sigLen))
            {
                throw new InvalidOperationException($"Buffer too small for {algorithm} signature.");
            }

            var signatureBase64 = Base64UrlEncoder.Encode(signatureBuffer[..sigLen]);
            if (encodedWireLengthWithoutSignature + signatureBase64.Length > Constants.MAX_JWT_SIZE_BYTES)
            {
                throw new ArgumentException(
                    $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                    nameof(payload));
            }

            return $"{headerBase64}.{payloadBase64}.{signatureBase64}";
        }
        finally
        {
            if (rentedSigningInput is not null)
            {
                CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, signingInputLength));
                ArrayPool<byte>.Shared.Return(rentedSigningInput);
            }

            if (rentedSignature is not null)
            {
                CryptographicOperations.ZeroMemory(rentedSignature.AsSpan(0, maxSigLen));
                ArrayPool<byte>.Shared.Return(rentedSignature);
            }
        }
    }

    /// <summary>
    /// Signs an existing canonical Base64url-encoded JWT payload using a reusable
    /// <see cref="SdJwtSigningKey"/> handle, returning the new protected header and signature segments.
    /// Used by RFC 9901 §8.1 General JSON serialization for multi-signature credentials.
    /// </summary>
    internal static (string ProtectedHeader, string Signature) SignExistingPayload(
        string payloadBase64,
        SdJwtSigningKey signingKey,
        string? keyId = null,
        string? mediaType = null)
    {
        ArgumentNullException.ThrowIfNull(payloadBase64);
        ArgumentNullException.ThrowIfNull(signingKey);
        signingKey.ThrowIfDisposed();

        if (payloadBase64.Length == 0 ||
            payloadBase64.Contains('.') ||
            payloadBase64.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
            !SignatureValidator.HasCanonicalBase64UrlEncoding(payloadBase64.AsSpan()))
        {
            throw new ArgumentException("Payload must be a non-empty canonical base64url segment.", nameof(payloadBase64));
        }

        if (mediaType is not null)
        {
            ValidateMediaType(mediaType);
        }

        var algorithm = signingKey.Algorithm;
        var algName = GetAlgorithmName(algorithm, nameof(signingKey));
        var headerBase64 = ResolveHeaderBase64Url(algorithm, algName, keyId, mediaType);

        var encodedWireLengthWithoutSignature = (long)headerBase64.Length + payloadBase64.Length + 2;
        const int MINIMUM_SIGNATURE_BASE64URL_LENGTH = 43;
        if (encodedWireLengthWithoutSignature + MINIMUM_SIGNATURE_BASE64URL_LENGTH > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException(
                $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                nameof(payloadBase64));
        }

        var signingInputLength = headerBase64.Length + 1 + payloadBase64.Length;
        const int STACK_SIGNING_INPUT_LIMIT = 1024;
        const int STACK_SIGNATURE_LIMIT = 512;
        var maxSigLen = signingKey.MaxSignatureSizeInBytes;
        byte[]? rentedSigningInput = null;
        byte[]? rentedSignature = null;
        try
        {
            Span<byte> signingInputBytes = signingInputLength <= STACK_SIGNING_INPUT_LIMIT
                ? stackalloc byte[signingInputLength]
                : (rentedSigningInput = ArrayPool<byte>.Shared.Rent(signingInputLength)).AsSpan(0, signingInputLength);
            var headerBytesWritten = System.Text.Encoding.ASCII.GetBytes(
                headerBase64.AsSpan(), signingInputBytes);
            signingInputBytes[headerBytesWritten] = (byte)'.';
            _ = System.Text.Encoding.ASCII.GetBytes(
                payloadBase64.AsSpan(), signingInputBytes[(headerBytesWritten + 1)..]);

            Span<byte> signatureBuffer = maxSigLen <= STACK_SIGNATURE_LIMIT
                ? stackalloc byte[maxSigLen]
                : (rentedSignature = ArrayPool<byte>.Shared.Rent(maxSigLen)).AsSpan(0, maxSigLen);
            if (!signingKey.TrySign(signingInputBytes, signatureBuffer, out var sigLen))
            {
                throw new InvalidOperationException($"Buffer too small for {algorithm} signature.");
            }

            var signatureBase64 = Base64UrlEncoder.Encode(signatureBuffer[..sigLen]);
            if (encodedWireLengthWithoutSignature + signatureBase64.Length > Constants.MAX_JWT_SIZE_BYTES)
            {
                throw new ArgumentException(
                    $"JWT exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                    nameof(payloadBase64));
            }

            return (headerBase64, signatureBase64);
        }
        finally
        {
            if (rentedSigningInput is not null)
            {
                CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, signingInputLength));
                ArrayPool<byte>.Shared.Return(rentedSigningInput);
            }

            if (rentedSignature is not null)
            {
                CryptographicOperations.ZeroMemory(rentedSignature.AsSpan(0, maxSigLen));
                ArrayPool<byte>.Shared.Return(rentedSignature);
            }
        }
    }

    private static string GetAlgorithmName(SignatureAlgorithm algorithm, string paramName) => algorithm switch
    {
        SignatureAlgorithm.HS256 => "HS256",
        SignatureAlgorithm.RS256 => "RS256",
        SignatureAlgorithm.ES256 => "ES256",
        SignatureAlgorithm.EdDSA => "EdDSA",
        SignatureAlgorithm.HS384 => "HS384",
        SignatureAlgorithm.HS512 => "HS512",
        SignatureAlgorithm.PS256 => "PS256",
        SignatureAlgorithm.ES384 => "ES384",
        SignatureAlgorithm.ES512 => "ES512",
#if NET10_0_OR_GREATER
        SignatureAlgorithm.MLDSA65 => "MLDSA65",
        SignatureAlgorithm.MLDSA87 => "MLDSA87",
#endif
        _ => throw new ArgumentException($"Unsupported algorithm: {algorithm}", paramName)
    };

    private static string SignAndEncodeBase64Url(
        SignatureAlgorithm algorithm,
        ReadOnlySpan<byte> signingInputBytes,
        ReadOnlySpan<byte> signingKey)
    {
        if (algorithm is SignatureAlgorithm.RS256 or SignatureAlgorithm.PS256)
        {
            var padding = algorithm == SignatureAlgorithm.RS256
                ? RSASignaturePadding.Pkcs1
                : RSASignaturePadding.Pss;
            Span<byte> rsaScratch = stackalloc byte[512]; // Covers 2048–4096-bit RSA keys.
            if (CryptoBackend.TrySignRsa256(signingInputBytes, signingKey, padding, nameof(signingKey), rsaScratch, out var rsaLen))
            {
                return Base64UrlEncoder.Encode(rsaScratch[..rsaLen]);
            }

            var rsaFallback = CryptoBackend.SignRsa256(signingInputBytes, signingKey, padding, nameof(signingKey));
            try
            {
                return Base64UrlEncoder.Encode(rsaFallback);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rsaFallback);
            }
        }

#if NET10_0_OR_GREATER
        if (algorithm is SignatureAlgorithm.MLDSA65 or SignatureAlgorithm.MLDSA87)
        {
            const int MaxMlDsaSignatureBytes = 4627;
            var rentedSig = ArrayPool<byte>.Shared.Rent(MaxMlDsaSignatureBytes);
            try
            {
                var ok = TrySignMlDsa(algorithm, signingInputBytes, signingKey, nameof(signingKey), rentedSig, out var sigLen);
                if (!ok)
                {
                    throw new InvalidOperationException($"Buffer too small for {algorithm} signature.");
                }

                return Base64UrlEncoder.Encode(rentedSig.AsSpan(0, sigLen));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rentedSig.AsSpan(0, MaxMlDsaSignatureBytes));
                ArrayPool<byte>.Shared.Return(rentedSig);
            }
        }
#endif

        Span<byte> sigScratch = stackalloc byte[132];
        int bytesWritten;
        var success = algorithm switch
        {
            SignatureAlgorithm.HS256 => CryptoBackend.TrySignHmacSha256(signingInputBytes, signingKey, sigScratch, out bytesWritten),
            SignatureAlgorithm.HS384 => CryptoBackend.TrySignHmacSha384(signingInputBytes, signingKey, sigScratch, out bytesWritten),
            SignatureAlgorithm.HS512 => CryptoBackend.TrySignHmacSha512(signingInputBytes, signingKey, sigScratch, out bytesWritten),
            SignatureAlgorithm.ES256 => CryptoBackend.TrySignEcdsa(signingInputBytes, signingKey, HashAlgorithmName.SHA256, CryptoBackend.P256_OID, "ES256", "P-256 (secp256r1)", nameof(signingKey), sigScratch, out bytesWritten),
            SignatureAlgorithm.ES384 => CryptoBackend.TrySignEcdsa(signingInputBytes, signingKey, HashAlgorithmName.SHA384, CryptoBackend.P384_OID, "ES384", "P-384 (secp384r1)", nameof(signingKey), sigScratch, out bytesWritten),
            SignatureAlgorithm.ES512 => CryptoBackend.TrySignEcdsa(signingInputBytes, signingKey, HashAlgorithmName.SHA512, CryptoBackend.P521_OID, "ES512", "P-521 (secp521r1)", nameof(signingKey), sigScratch, out bytesWritten),
            SignatureAlgorithm.EdDSA => CryptoBackend.TrySignEd25519(signingInputBytes, signingKey, nameof(signingKey), sigScratch, out bytesWritten),
            _ => throw new ArgumentException($"Algorithm {algorithm} not implemented", nameof(algorithm))
        };

        if (!success)
        {
            throw new InvalidOperationException($"Buffer too small for {algorithm} signature.");
        }

        return Base64UrlEncoder.Encode(sigScratch[..bytesWritten]);
    }

#if NET10_0_OR_GREATER
    private static bool TrySignMlDsa(
        SignatureAlgorithm algorithm,
        ReadOnlySpan<byte> signingInputBytes,
        ReadOnlySpan<byte> signingKey,
        string paramName,
        Span<byte> destination,
        out int bytesWritten) =>
        algorithm == SignatureAlgorithm.MLDSA65
            ? CryptoBackend.TrySignMlDsa65(signingInputBytes, signingKey, paramName, destination, out bytesWritten)
            : CryptoBackend.TrySignMlDsa87(signingInputBytes, signingKey, paramName, destination, out bytesWritten);
#endif

    private static string GetCachedHeaderBase64Url(SignatureAlgorithm algorithm) => algorithm switch
    {
        SignatureAlgorithm.HS256 => _hs256Header,
        SignatureAlgorithm.HS384 => _hs384Header,
        SignatureAlgorithm.HS512 => _hs512Header,
        SignatureAlgorithm.RS256 => _rs256Header,
        SignatureAlgorithm.PS256 => _ps256Header,
        SignatureAlgorithm.ES256 => _es256Header,
        SignatureAlgorithm.ES384 => _es384Header,
        SignatureAlgorithm.ES512 => _es512Header,
        SignatureAlgorithm.EdDSA => _edDsaHeader,
#if NET10_0_OR_GREATER
        SignatureAlgorithm.MLDSA65 => _mldsa65Header,
        SignatureAlgorithm.MLDSA87 => _mldsa87Header,
#endif
        _ => throw new ArgumentException($"Unsupported algorithm: {algorithm}", nameof(algorithm))
    };

    internal static void ValidateMediaType(string mediaType)
    {
        if (string.IsNullOrEmpty(mediaType))
        {
            throw new ArgumentException("Media type ('typ') cannot be null or empty.", nameof(mediaType));
        }

        if (mediaType.Length > 128)
        {
            throw new ArgumentException("Media type ('typ') cannot exceed 128 characters.", nameof(mediaType));
        }

        foreach (var ch in mediaType)
        {
            if (ch is < (char)0x21 or > (char)0x7E)
            {
                throw new ArgumentException(
                    "Media type ('typ') must contain only printable non-whitespace ASCII characters.",
                    nameof(mediaType));
            }
        }
    }

    private static string ResolveHeaderBase64Url(
        SignatureAlgorithm algorithm,
        string algName,
        string? keyId,
        string? mediaType,
        IReadOnlyList<string>? x5cChain = null)
    {
        var hasKeyId = keyId is not null && !string.IsNullOrWhiteSpace(keyId);
        if (hasKeyId)
        {
            // Only emit key IDs that the verifier and revocation stores accept.
            KeyIdValidator.Validate(keyId!);
        }

        var hasX5c = x5cChain is { Count: > 0 };
        var effectiveMediaType = mediaType ?? "JWT";
        if (!hasKeyId && !hasX5c && string.Equals(effectiveMediaType, "JWT", StringComparison.Ordinal))
        {
            return GetCachedHeaderBase64Url(algorithm);
        }

        return SerializeHeaderBase64Url(algName, hasKeyId ? keyId : null, effectiveMediaType, hasX5c ? x5cChain : null);
    }

    private static string SerializeHeaderBase64Url(
        string algName,
        string? keyId,
        string mediaType = "JWT",
        IReadOnlyList<string>? x5cChain = null)
    {
        using var buffer = PooledByteBufferWriter.Rent(x5cChain is { Count: > 0 } ? 2048 : 128);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { MaxDepth = MAX_VERIFIER_JSON_DEPTH }))
        {
            writer.WriteStartObject();
            writer.WriteString("alg", algName);
            writer.WriteString("typ", mediaType);
            if (keyId is not null)
            {
                writer.WriteString("kid", keyId);
            }

            if (x5cChain is { Count: > 0 })
            {
                writer.WritePropertyName("x5c");
                writer.WriteStartArray();
                foreach (var certBase64 in x5cChain)
                {
                    writer.WriteStringValue(certBase64);
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
            writer.Flush();
        }

        return Base64UrlEncoder.Encode(buffer.WrittenSpan);
    }

    /// <summary>
    /// Serializes a dictionary to JSON using Utf8JsonWriter for AOT compatibility.
    /// Handles string, number, boolean, and JsonElement values.
    /// </summary>
    private static string SerializeDictionaryBase64Url(Dictionary<string, object> dict)
    {
        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { MaxDepth = MAX_VERIFIER_JSON_DEPTH }))
        {
            writer.WriteStartObject();

            foreach (var kvp in dict)
            {
                EnsureClaimStringFits(kvp.Key);
                writer.WritePropertyName(kvp.Key);
                WriteValue(writer, kvp.Value);
            }

            writer.WriteEndObject();
            writer.Flush();
        }

        return Base64UrlEncoder.Encode(buffer.WrittenSpan);
    }

    /// <summary>
    /// Serializes one claim using precisely the same representation that
    /// CreateJwt signs, including collections supported by WriteValue but
    /// not by JsonSerializer (such as multidimensional arrays).
    /// Caller owns the returned document.
    /// </summary>
    internal static JsonDocument SerializeClaimValueDocument(object? value)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { MaxDepth = MAX_VERIFIER_JSON_DEPTH }))
        {
            WriteValue(writer, value!);
            writer.Flush();
        }

        return JsonDocument.Parse(buffer.WrittenMemory);
    }

    /// <summary>
    /// Returns a <see cref="JsonElement"/> representation of <paramref name="value"/>
    /// normalized through the signer's AOT-safe <see cref="Utf8JsonWriter"/> path.
    /// Callers must dispose <paramref name="ownedDocument"/> when non-null.
    /// </summary>
    internal static JsonElement ToJsonElement(object? value, out JsonDocument? ownedDocument)
    {
        ownedDocument = SerializeClaimValueDocument(value);
        return ownedDocument.RootElement;
    }

    // A UTF-8 JSON string cannot use fewer bytes than its UTF-16 code units.
    // Escaping can only increase its size. Reject an impossible individual
    // property name or value before Utf8JsonWriter grows its backing buffer;
    // retain the existing actual writer-byte and compact-wire limits for all
    // other inputs.
    private static void EnsureClaimStringFits(string? text)
    {
        if (text is null)
        {
            return;
        }

        if (text.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException(
                $"JWT claim JSON exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                nameof(text));
        }

        // Utf8JsonWriter replaces an unpaired UTF-16 surrogate with a
        // replacement character. Never sign a claim name or value different
        // from what a direct caller supplied.
        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsHighSurrogate(text[i]))
            {
                if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1]))
                {
                    throw new ArgumentException("JWT claim contains invalid UTF-16.", nameof(text));
                }

                i++; // Skip the low surrogate in a valid pair.
            }
            else if (char.IsLowSurrogate(text[i]))
            {
                throw new ArgumentException("JWT claim contains invalid UTF-16.", nameof(text));
            }
        }
    }

    /// <summary>
    /// Writes a value of unknown type to Utf8JsonWriter.
    /// Supports primitives, JsonElement, dictionaries, and collections for AOT compatibility.
    /// </summary>
    private static void WriteValue(Utf8JsonWriter writer, object value)
    {
        switch (value)
        {
            case string s:
                EnsureClaimStringFits(s);
                writer.WriteStringValue(s);
                break;
            case int i:
                writer.WriteNumberValue(i);
                break;
            case long l:
                writer.WriteNumberValue(l);
                break;
            case uint ui:
                writer.WriteNumberValue(ui);
                break;
            case ulong ul:
                writer.WriteNumberValue(ul);
                break;
            case short sh:
                writer.WriteNumberValue(sh);
                break;
            case ushort ush:
                writer.WriteNumberValue(ush);
                break;
            case byte by:
                writer.WriteNumberValue(by);
                break;
            case sbyte sby:
                writer.WriteNumberValue(sby);
                break;
            case double d:
                writer.WriteNumberValue(d);
                break;
            case float f:
                writer.WriteNumberValue(f);
                break;
            case decimal dec:
                writer.WriteNumberValue(dec);
                break;
            case bool b:
                writer.WriteBooleanValue(b);
                break;
            case Guid guid:
                writer.WriteStringValue(guid);
                break;
            case DateTime dateTime:
                writer.WriteStringValue(dateTime);
                break;
            case DateTimeOffset dateTimeOffset:
                writer.WriteStringValue(dateTimeOffset);
                break;
            case Uri uri:
                EnsureClaimStringFits(uri.OriginalString);
                writer.WriteStringValue(uri.OriginalString);
                break;
            case JsonElement je:
                // A valid signature must not sign ambiguous claim values that
                // the verifier will reject (including escaped-name aliases).
                if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(je))
                {
                    throw new ArgumentException(
                        "JWT claim value contains duplicate or invalid JSON object member names.",
                        nameof(value));
                }

                je.WriteTo(writer);
                break;
            case JsonNode node:
                ValidateJsonNode(node);
                node.WriteTo(writer);
                break;
            case null:
                writer.WriteNullValue();
                break;
            case Dictionary<string, object> nestedDict:
                writer.WriteStartObject();
                foreach (var kvp in nestedDict)
                {
                    EnsureClaimStringFits(kvp.Key);
                    writer.WritePropertyName(kvp.Key);
                    WriteValue(writer, kvp.Value);
                }
                writer.WriteEndObject();
                break;
            case Dictionary<string, string> stringDict:
                writer.WriteStartObject();
                foreach (var kvp in stringDict)
                {
                    if (writer.BytesCommitted + writer.BytesPending > Constants.MAX_JWT_SIZE_BYTES)
                    {
                        throw new ArgumentException($"JWT exceeds maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes", nameof(value));
                    }

                    EnsureClaimStringFits(kvp.Key);
                    writer.WritePropertyName(kvp.Key);
                    EnsureClaimStringFits(kvp.Value);
                    writer.WriteStringValue(kvp.Value);
                }
                writer.WriteEndObject();
                break;
            case System.Collections.IDictionary dictionary:
                // Other string-keyed dictionaries (for example Dictionary<string, int>
                // and Hashtable) are JSON objects, not arrays of Key/Value entries.
                // Handle them before IEnumerable to preserve the caller's claim shape.
                writer.WriteStartObject();
                foreach (System.Collections.DictionaryEntry entry in dictionary)
                {
                    if (entry.Key is not string name)
                    {
                        throw new ArgumentException("JSON claim dictionary keys must be strings.", nameof(value));
                    }

                    EnsureClaimStringFits(name);

                    writer.WritePropertyName(name);
#pragma warning disable IDE0370 // netstandard2.0 DictionaryEntry.Value is unannotated
                    WriteValue(writer, entry.Value!);
#pragma warning restore IDE0370
                }

                writer.WriteEndObject();
                break;
            case IReadOnlyDictionary<string, object> readOnlyObjectDict:
                writer.WriteStartObject();
                foreach (var kvp in readOnlyObjectDict)
                {
                    EnsureClaimStringFits(kvp.Key);
                    writer.WritePropertyName(kvp.Key);
                    WriteValue(writer, kvp.Value);
                }

                writer.WriteEndObject();
                break;
            case IReadOnlyDictionary<string, string> readOnlyStringDict:
                writer.WriteStartObject();
                foreach (var kvp in readOnlyStringDict)
                {
                    if (writer.BytesCommitted + writer.BytesPending > Constants.MAX_JWT_SIZE_BYTES)
                    {
                        throw new ArgumentException($"JWT exceeds maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes", nameof(value));
                    }

                    EnsureClaimStringFits(kvp.Key);
                    writer.WritePropertyName(kvp.Key);
                    EnsureClaimStringFits(kvp.Value);
                    writer.WriteStringValue(kvp.Value);
                }

                writer.WriteEndObject();
                break;
            case System.Collections.IEnumerable enumerable when value is not string:
                writer.WriteStartArray();
                foreach (var item in enumerable)
                {
                    WriteValue(writer, item);
                }
                writer.WriteEndArray();
                break;
            case Models.Digest digest:
                // A caller-supplied Digest is still an untrusted signed string:
                // apply the same UTF-16 and size checks as other claim values.
                EnsureClaimStringFits(digest.Value);
                writer.WriteStartObject();
                writer.WriteString("...", digest.Value);
                writer.WriteEndObject();
                break;
            default:
                throw new NotSupportedException(
                    $"Reflection-based JSON serialization of '{value.GetType().FullName}' is not supported in AOT-safe mode. " +
                    "Use a primitive, Dictionary<string, object>, IEnumerable, JsonElement, JsonNode, or SdJwtIssuerBuilder.WithClaim<T>(name, value, JsonTypeInfo<T>).");
        }

        // Each recursive WriteValue completes after writing one claim value.
        // Check the actual UTF-8 writer budget here so a lazy or unbounded
        // nested IEnumerable cannot allocate arbitrarily large JSON before
        // CreateJwt gets a chance to enforce the compact-token size limit.
        // Any verifiable compact JWT is at most this size, and base64url
        // encoding only makes it larger.
        if (writer.BytesCommitted + writer.BytesPending > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException(
                $"JWT claim JSON exceeds the maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes.",
                nameof(value));
        }
    }

    private static void ValidateJsonNode(JsonNode? node, int depth = 0)
    {
        if (depth > MAX_VERIFIER_JSON_DEPTH)
        {
            throw new ArgumentException(
                $"JWT claim nesting exceeds the maximum allowed depth of {MAX_VERIFIER_JSON_DEPTH}.",
                nameof(node));
        }

        switch (node)
        {
            case null:
                break;
            case JsonObject obj:
                foreach (var property in obj)
                {
                    EnsureClaimStringFits(property.Key);
                    ValidateJsonNode(property.Value, depth + 1);
                }

                break;
            case JsonArray array:
                foreach (var item in array)
                {
                    ValidateJsonNode(item, depth + 1);
                }

                break;
            case JsonValue val when val.TryGetValue<string>(out var text):
                EnsureClaimStringFits(text);
                break;
            case JsonValue val when val.TryGetValue<JsonElement>(out var element):
                if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(element))
                {
                    throw new ArgumentException(
                        "JWT claim value contains duplicate or invalid JSON object member names.",
                        nameof(node));
                }

                break;
            default:
                break;
        }
    }
}

