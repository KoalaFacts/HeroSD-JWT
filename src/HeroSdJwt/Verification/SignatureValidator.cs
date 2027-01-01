using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Verification;

/// <summary>
/// Validates JWT signatures using cryptographic verification.
/// ECDSA signatures (ES256/ES384/ES512) verify JOSE raw R||S using IEEE P1363 encoding.
/// </summary>
public sealed class SignatureValidator : ISignatureValidator
{
    /// <summary>
    /// Verifies the signature of a JWT.
    /// </summary>
    /// <param name="jwt">The JWT in format: header.payload.signature</param>
    /// <param name="publicKey">Public key or shared secret; Ed25519 accepts 32 raw bytes or RFC 8410 SubjectPublicKeyInfo.</param>
    /// <returns>True if signature is valid; otherwise, false.</returns>
    /// <exception cref="ArgumentNullException">Thrown when jwt or publicKey is null.</exception>
    /// <exception cref="AlgorithmConfusionException">Thrown when algorithm is "none" or case variant.</exception>
    /// <exception cref="AlgorithmNotSupportedException">Thrown when algorithm is not supported.</exception>
    /// <exception cref="SdJwtException">Thrown when JWT format is invalid.</exception>
    public bool VerifyJwtSignature(string jwt, byte[] publicKey)
        => VerifyJwtSignature(jwt, publicKey, VerificationKeyType.Asymmetric);

    /// <summary>
    /// Verifies the signature of a JWT against an explicit expected key type to prevent
    /// asymmetric-to-HMAC algorithm confusion (CVE-2015-9235).
    /// </summary>
    public bool VerifyJwtSignature(string jwt, byte[] publicKey, VerificationKeyType expectedKeyType)
    {
        ArgumentNullException.ThrowIfNull(jwt);
        ArgumentNullException.ThrowIfNull(publicKey);

        // Standalone callers bypass the SD-JWT presentation size gate.
        // Reject oversized inputs before Split, JSON decoding or crypto work.
        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        // Reject malformed compact JWT shape without allocating segment strings.
        if (!CompactJwtSplitter.TryFindSeparators(jwt.AsSpan(), out var firstDot, out var secondDot))
        {
            throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);
        }

        var headerSpan = jwt.AsSpan(0, firstDot);
        var payloadSpan = jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1);
        var signatureSpan = jwt.AsSpan(secondDot + 1);

        // A correct signature over non-canonical payload text is still not a
        // valid compact JWS. Validate the encoded segment without decoding or
        // allocating a temporary payload, including before a remote key lookup.
        if (!HasCanonicalBase64UrlEncoding(payloadSpan))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        // Decode and parse header directly via zero-allocation Utf8JsonReader.
        var header = ParseAndValidateHeader(headerSpan, extractKeyId: false);

        // Reject unsupported or unsafe algorithms before signature work.
        var algorithm = ValidateSupportedAlgorithm(header.HasAlgorithm, header.Algorithm);
        ValidateAlgorithmMatchesKeyType(algorithm, expectedKeyType);

        return VerifyParsedJwtSignature(jwt, secondDot, signatureSpan, algorithm, publicKey);
    }

    /// <summary>
    /// Verifies a JWT signature span using a reusable, algorithm-pinned <see cref="SdJwtVerificationKey"/> handle.
    /// Zero heap allocations for HMAC, RSA, Ed25519, and ML-DSA keys.
    /// </summary>
    public bool VerifyJwtSignature(ReadOnlySpan<char> jwt, SdJwtVerificationKey verificationKey)
    {
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        if (!CompactJwtSplitter.TryFindSeparators(jwt, out var firstDot, out var secondDot))
        {
            throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);
        }

        var headerSpan = jwt[..firstDot];
        var payloadSpan = jwt.Slice(firstDot + 1, secondDot - firstDot - 1);
        var signatureSpan = jwt[(secondDot + 1)..];

        if (!HasCanonicalBase64UrlEncoding(payloadSpan))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        var header = ParseAndValidateHeader(headerSpan, extractKeyId: false);
        var algorithm = ValidateSupportedAlgorithm(header.HasAlgorithm, header.Algorithm);
        if (!MatchesAlgorithm(algorithm, verificationKey.Algorithm))
        {
            return false;
        }

        return VerifyParsedJwtSignatureWithHandle(jwt, secondDot, signatureSpan, algorithm, verificationKey);
    }

    /// <summary>
    /// Verifies a JWT signature span using a zero-allocation <see cref="Primitives.VerificationKeyResolver"/>
    /// that receives the <c>kid</c> header as a <see cref="ReadOnlySpan{T}"/> without allocating a string.
    /// </summary>
    public bool VerifyJwtSignature(
        ReadOnlySpan<char> jwt,
        Primitives.VerificationKeyResolver? keyResolver,
        SdJwtVerificationKey? fallbackKey = null)
    {
        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        if (!CompactJwtSplitter.TryFindSeparators(jwt, out var firstDot, out var secondDot))
        {
            throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);
        }

        var headerSpan = jwt[..firstDot];
        var payloadSpan = jwt.Slice(firstDot + 1, secondDot - firstDot - 1);
        var signatureSpan = jwt[(secondDot + 1)..];

        if (!HasCanonicalBase64UrlEncoding(payloadSpan))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        Span<char> kidBuffer = stackalloc char[256];
        var header = ParseAndValidateHeader(headerSpan, kidBuffer, out var kidLength);
        var algorithm = ValidateSupportedAlgorithm(header.HasAlgorithm, header.Algorithm);

        SdJwtVerificationKey verificationKey;
        if (header.HasKeyId)
        {
            if (header.KeyIdTooLong)
            {
                throw new SdJwtException(
                    "JWT 'kid' length exceeds maximum allowed length of 256 characters",
                    ErrorCode.KeyIdTooLong);
            }

            var kidSpan = kidBuffer[..kidLength];
            KeyIdGuard.EnsureValid(kidSpan);

            if (keyResolver is null)
            {
                throw new SdJwtException(
                    "JWT contains 'kid' parameter but no key resolver was provided",
                    ErrorCode.KeyResolverMissing);
            }

            if (!HasCanonicalBase64UrlEncoding(signatureSpan))
            {
                throw new SdJwtException(
                    "JWT signature has invalid base64url encoding",
                    ErrorCode.InvalidInput);
            }

            if (HasImpossibleEncodedSignatureLength(algorithm, signatureSpan.Length))
            {
                return false;
            }

            SdJwtVerificationKey? resolvedKey;
            try
            {
                resolvedKey = keyResolver(kidSpan);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new SdJwtException(
                    "Key resolver failed while resolving a key identifier",
                    ErrorCode.KeyResolverFailed);
            }

            if (resolvedKey is null)
            {
                var missingKid = kidSpan.ToString();
                throw new SdJwtException(
                    $"Key resolver could not find key for kid '{missingKid}'",
                    ErrorCode.KeyIdNotFound);
            }

            verificationKey = resolvedKey;
        }
        else
        {
            verificationKey = fallbackKey
                ?? throw new SdJwtException(
                    "JWT has no 'kid' parameter and no fallback key was provided",
                    ErrorCode.KeyResolverMissing);
        }

        verificationKey.ThrowIfDisposed();

        if (!MatchesAlgorithm(algorithm, verificationKey.Algorithm))
        {
            return false;
        }

        return VerifyParsedJwtSignatureWithHandle(jwt, secondDot, signatureSpan, algorithm, verificationKey);
    }

    internal static bool VerifyPreValidatedJwtSignatureWithHandle(
        ReadOnlySpan<char> jwt,
        int secondDot,
        ReadOnlySpan<char> signatureSpan,
        string algorithm,
        SdJwtVerificationKey verificationKey)
    {
        var validatedAlgorithm = ValidateSupportedAlgorithm(hasAlgorithm: true, algorithm);
        if (!MatchesAlgorithm(validatedAlgorithm, verificationKey.Algorithm))
        {
            return false;
        }

        return VerifyParsedJwtSignatureWithHandle(jwt, secondDot, signatureSpan, validatedAlgorithm, verificationKey);
    }

    private static bool MatchesAlgorithm(string headerAlgorithm, Primitives.SignatureAlgorithm keyAlgorithm) =>
        keyAlgorithm switch
        {
            Primitives.SignatureAlgorithm.HS256 => headerAlgorithm == "HS256",
            Primitives.SignatureAlgorithm.HS384 => headerAlgorithm == "HS384",
            Primitives.SignatureAlgorithm.HS512 => headerAlgorithm == "HS512",
            Primitives.SignatureAlgorithm.RS256 => headerAlgorithm == "RS256",
            Primitives.SignatureAlgorithm.PS256 => headerAlgorithm == "PS256",
            Primitives.SignatureAlgorithm.ES256 => headerAlgorithm == "ES256",
            Primitives.SignatureAlgorithm.ES384 => headerAlgorithm == "ES384",
            Primitives.SignatureAlgorithm.ES512 => headerAlgorithm == "ES512",
            Primitives.SignatureAlgorithm.EdDSA => headerAlgorithm == "EdDSA",
#if NET10_0_OR_GREATER
            Primitives.SignatureAlgorithm.MLDSA65 => headerAlgorithm == "MLDSA65",
            Primitives.SignatureAlgorithm.MLDSA87 => headerAlgorithm == "MLDSA87",
#endif
            _ => false
        };

    private static JoseHeaderReader.ParsedJoseHeader ParseAndValidateHeader(
        ReadOnlySpan<char> headerSpan,
        Span<char> keyIdDestination,
        out int keyIdLength)
    {
        const int StackHeaderLimit = 512;
        Span<byte> headerScratch = stackalloc byte[StackHeaderLimit];
        JoseHeaderReader.ParsedJoseHeader header;
        bool parsed;

        if (Base64UrlEncoder.TryDecodeUtf8Bytes(headerSpan, headerScratch, out var headerLen))
        {
            parsed = JoseHeaderReader.TryParse(headerScratch[..headerLen], keyIdDestination, out keyIdLength, out header);
        }
        else
        {
            using var headerLease = Base64UrlEncoder.DecodeUtf8Pooled(headerSpan);
            parsed = JoseHeaderReader.TryParse(headerLease.Span, keyIdDestination, out keyIdLength, out header);
        }

        if (!parsed)
        {
            throw new SdJwtException("Invalid JWT header JSON", ErrorCode.InvalidInput);
        }

        if (header.HasInvalidOrUnsupportedParameters)
        {
            throw new SdJwtException(
                "JWT protected header has invalid or unsupported parameters",
                ErrorCode.InvalidInput);
        }

        return header;
    }

    private static bool VerifyParsedJwtSignatureWithHandle(
        ReadOnlySpan<char> jwt,
        int secondDot,
        ReadOnlySpan<char> signatureSpan,
        string algorithm,
        SdJwtVerificationKey verificationKey)
    {
        const int StackSignatureLimit = 512;
        var maxDecodedLength = 0;
        byte[]? rentedSignature = null;
        try
        {
            Span<byte> signatureScratch = stackalloc byte[StackSignatureLimit];
            if (Base64UrlEncoder.TryDecodeBytes(signatureSpan, signatureScratch, out var signatureLength))
            {
                return VerifyWithDecodedSignatureHandle(jwt, secondDot, signatureScratch[..signatureLength], algorithm, verificationKey);
            }

            maxDecodedLength = Base64UrlEncoder.GetMaxDecodedLength(signatureSpan.Length);
            rentedSignature = ArrayPool<byte>.Shared.Rent(maxDecodedLength);
            if (!Base64UrlEncoder.TryDecodeBytes(signatureSpan, rentedSignature.AsSpan(0, maxDecodedLength), out signatureLength))
            {
                throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
            }

            return VerifyWithDecodedSignatureHandle(jwt, secondDot, rentedSignature.AsSpan(0, signatureLength), algorithm, verificationKey);
        }
        finally
        {
            if (rentedSignature is not null)
            {
                if (maxDecodedLength > 0)
                {
                    CryptographicOperations.ZeroMemory(rentedSignature.AsSpan(0, maxDecodedLength));
                }

                ArrayPool<byte>.Shared.Return(rentedSignature);
            }
        }
    }

    private static bool VerifyWithDecodedSignatureHandle(
        ReadOnlySpan<char> jwt,
        int secondDot,
        ReadOnlySpan<byte> signatureBytes,
        string algorithm,
        SdJwtVerificationKey verificationKey)
    {
        if (HasUnexpectedFixedSignatureLength(algorithm, signatureBytes.Length))
        {
            return false;
        }

        const int StackSigningInputLimit = 1024;
        var signingInputText = jwt[..secondDot];
        if (secondDot <= StackSigningInputLimit)
        {
            Span<byte> signingInputScratch = stackalloc byte[StackSigningInputLimit * 3];
            var written = System.Text.Encoding.UTF8.GetBytes(signingInputText, signingInputScratch);
            return verificationKey.Verify(signingInputScratch[..written], signatureBytes);
        }

        var byteCount = System.Text.Encoding.UTF8.GetByteCount(signingInputText);
        var bytesWritten = 0;
        var rentedSigningInput = ArrayPool<byte>.Shared.Rent(byteCount);
        try
        {
            bytesWritten = System.Text.Encoding.UTF8.GetBytes(signingInputText, rentedSigningInput);
            return verificationKey.Verify(rentedSigningInput.AsSpan(0, bytesWritten), signatureBytes);
        }
        finally
        {
            if (bytesWritten > 0)
            {
                CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, bytesWritten));
            }

            ArrayPool<byte>.Shared.Return(rentedSigningInput);
        }
    }

    internal static bool VerifyPreValidatedJwtSignature(
        string jwt,
        int secondDot,
        ReadOnlySpan<char> signatureSpan,
        string algorithm,
        byte[] publicKey)
    {
        var validatedAlgorithm = ValidateSupportedAlgorithm(hasAlgorithm: true, algorithm);
        return VerifyParsedJwtSignature(jwt, secondDot, signatureSpan, validatedAlgorithm, publicKey);
    }

    private static JoseHeaderReader.ParsedJoseHeader ParseAndValidateHeader(
        ReadOnlySpan<char> headerSpan,
        bool extractKeyId)
    {
        const int StackHeaderLimit = 512;
        Span<byte> headerScratch = stackalloc byte[StackHeaderLimit];
        JoseHeaderReader.ParsedJoseHeader header;
        bool parsed;

        if (Base64UrlEncoder.TryDecodeUtf8Bytes(headerSpan, headerScratch, out var headerLen))
        {
            parsed = JoseHeaderReader.TryParse(headerScratch[..headerLen], extractKeyId, out header);
        }
        else
        {
            using var headerLease = Base64UrlEncoder.DecodeUtf8Pooled(headerSpan);
            parsed = JoseHeaderReader.TryParse(headerLease.Span, extractKeyId, out header);
        }

        if (!parsed)
        {
            throw new SdJwtException("Invalid JWT header JSON", ErrorCode.InvalidInput);
        }

        if (header.HasInvalidOrUnsupportedParameters)
        {
            throw new SdJwtException(
                "JWT protected header has invalid or unsupported parameters",
                ErrorCode.InvalidInput);
        }

        return header;
    }

    private static bool VerifyParsedJwtSignature(
        string jwt,
        int secondDot,
        ReadOnlySpan<char> signatureSpan,
        string algorithm,
        byte[] publicKey)
    {
        // Decode the signature into stack storage (covering HS256/384/512,
        // ES256/384/512, and EdDSA) or pooled storage for larger RSA/ML-DSA
        // signatures, avoiding heap byte[] allocations on every check.
        const int StackSignatureLimit = 132;
        var maxDecodedLength = 0;
        byte[]? rentedSignature = null;
        try
        {
            Span<byte> signatureScratch = stackalloc byte[StackSignatureLimit];
            if (Base64UrlEncoder.TryDecodeBytes(signatureSpan, signatureScratch, out var signatureLength))
            {
                return VerifyWithDecodedSignature(jwt, secondDot, signatureScratch[..signatureLength], algorithm, publicKey);
            }

            var remainder = signatureSpan.Length % 4;
            maxDecodedLength = (signatureSpan.Length / 4) * 3 + (remainder == 2 ? 1 : remainder == 3 ? 2 : 0);
            rentedSignature = ArrayPool<byte>.Shared.Rent(maxDecodedLength);
            if (!Base64UrlEncoder.TryDecodeBytes(signatureSpan, rentedSignature.AsSpan(0, maxDecodedLength), out signatureLength))
            {
                throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
            }

            return VerifyWithDecodedSignature(jwt, secondDot, rentedSignature.AsSpan(0, signatureLength), algorithm, publicKey);
        }
        finally
        {
            if (rentedSignature is not null)
            {
                if (maxDecodedLength > 0)
                {
                    CryptographicOperations.ZeroMemory(rentedSignature.AsSpan(0, maxDecodedLength));
                }

                ArrayPool<byte>.Shared.Return(rentedSignature);
            }
        }
    }

    private static bool VerifyWithDecodedSignature(
        string jwt,
        int secondDot,
        ReadOnlySpan<byte> signatureBytes,
        string algorithm,
        byte[] publicKey)
    {
        // Reject impossible HMAC / EdDSA / ML-DSA lengths before UTF-8 encoding.
        // ECDSA must first validate the supplied curve, preserving its
        // existing wrong-curve error contract.
        if (algorithm is not ("ES256" or "ES384" or "ES512") &&
            HasUnexpectedFixedSignatureLength(algorithm, signatureBytes.Length))
        {
            return false;
        }

        // Encode the exact compact header.payload prefix into stack or pooled
        // storage without allocating an intermediate string or byte[].
        const int StackSigningInputLimit = 1024;
        var signingInputText = jwt.AsSpan(0, secondDot);
        if (secondDot <= StackSigningInputLimit)
        {
            Span<byte> signingInputScratch = stackalloc byte[StackSigningInputLimit * 3];
            var written = System.Text.Encoding.UTF8.GetBytes(signingInputText, signingInputScratch);
            return VerifyWithSpans(signingInputScratch[..written], signatureBytes, algorithm, publicKey);
        }

        var byteCount = System.Text.Encoding.UTF8.GetByteCount(signingInputText);
        var bytesWritten = 0;
        var rentedSigningInput = ArrayPool<byte>.Shared.Rent(byteCount);
        try
        {
            bytesWritten = System.Text.Encoding.UTF8.GetBytes(jwt, 0, secondDot, rentedSigningInput, 0);
            return VerifyWithSpans(rentedSigningInput.AsSpan(0, bytesWritten), signatureBytes, algorithm, publicKey);
        }
        finally
        {
            if (bytesWritten > 0)
            {
                CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, bytesWritten));
            }

            ArrayPool<byte>.Shared.Return(rentedSigningInput);
        }
    }

    private static bool VerifyWithSpans(
        ReadOnlySpan<byte> signingInputBytes,
        ReadOnlySpan<byte> signatureBytes,
        string algorithm,
        byte[] publicKey) =>
        algorithm switch
        {
            "HS256" => CryptoBackend.VerifyHmacSha256(signingInputBytes, signatureBytes, publicKey),
            "HS384" => CryptoBackend.VerifyHmacSha384(signingInputBytes, signatureBytes, publicKey),
            "HS512" => CryptoBackend.VerifyHmacSha512(signingInputBytes, signatureBytes, publicKey),
            "RS256" => CryptoBackend.VerifyRsa256(signingInputBytes, signatureBytes, publicKey, RSASignaturePadding.Pkcs1),
            "PS256" => CryptoBackend.VerifyRsa256(signingInputBytes, signatureBytes, publicKey, RSASignaturePadding.Pss),
            "ES256" => CryptoBackend.VerifyEcdsa(signingInputBytes, signatureBytes, publicKey, HashAlgorithmName.SHA256, CryptoBackend.P256_OID, 64, "ES256", "P-256 (secp256r1)"),
            "ES384" => CryptoBackend.VerifyEcdsa(signingInputBytes, signatureBytes, publicKey, HashAlgorithmName.SHA384, CryptoBackend.P384_OID, 96, "ES384", "P-384 (secp384r1)"),
            "ES512" => CryptoBackend.VerifyEcdsa(signingInputBytes, signatureBytes, publicKey, HashAlgorithmName.SHA512, CryptoBackend.P521_OID, 132, "ES512", "P-521 (secp521r1)"),
            "EdDSA" => CryptoBackend.VerifyEd25519(signingInputBytes, signatureBytes, publicKey),
#if NET10_0_OR_GREATER
            "MLDSA65" => CryptoBackend.VerifyMlDsa65(signingInputBytes, signatureBytes, publicKey),
            "MLDSA87" => CryptoBackend.VerifyMlDsa87(signingInputBytes, signatureBytes, publicKey),
#endif
            _ => throw new AlgorithmNotSupportedException($"Algorithm '{algorithm}' verification not implemented")
        };

    /// <summary>
    /// Verifies the signature of a JWT using key resolution.
    /// Extracts the 'kid' (key ID) from JWT header and uses the resolver to obtain the verification key.
    /// </summary>
    /// <param name="jwt">The JWT in format: header.payload.signature</param>
    /// <param name="keyResolver">Delegate to resolve key IDs to verification keys. Called only if JWT contains 'kid'.</param>
    /// <param name="fallbackKey">Optional fallback key to use when JWT has no 'kid' parameter (backward compatibility).</param>
    /// <returns>True if signature is valid; otherwise, false.</returns>
    /// <exception cref="SdJwtException">Thrown when JWT contains kid but resolver returns null (KeyIdNotFound), or when kid is present but no resolver/fallback provided (KeyResolverMissing), or when resolver throws an exception other than cancellation (KeyResolverFailed).</exception>
    /// <exception cref="OperationCanceledException">Thrown when the key resolver cancels or times out.</exception>
    public bool VerifyJwtSignature(string jwt, Primitives.KeyResolver? keyResolver, byte[]? fallbackKey = null)
        => VerifyJwtSignature(jwt, keyResolver, fallbackKey, VerificationKeyType.Asymmetric);

    /// <summary>
    /// Verifies the signature of a JWT using key resolution and an explicit expected key type.
    /// </summary>
    public bool VerifyJwtSignature(
        string jwt,
        Primitives.KeyResolver? keyResolver,
        byte[]? fallbackKey,
        VerificationKeyType expectedKeyType)
    {
        ArgumentNullException.ThrowIfNull(jwt);

        // Reject oversized JWTs before splitting, parsing or invoking an
        // application key resolver (which may call an external service).
        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        // Reject malformed compact JWT shape without allocating segment strings.
        if (!CompactJwtSplitter.TryFindSeparators(jwt.AsSpan(), out var firstDot, out var secondDot))
        {
            throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);
        }

        var headerSpan = jwt.AsSpan(0, firstDot);
        var payloadSpan = jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1);
        var signatureSpan = jwt.AsSpan(secondDot + 1);

        // A correct signature over non-canonical payload text is still not a
        // valid compact JWS. Validate the encoded segment without decoding or
        // allocating a temporary payload, including before a remote key lookup.
        if (!HasCanonicalBase64UrlEncoding(payloadSpan))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        // Decode and parse header directly via zero-allocation Utf8JsonReader.
        var header = ParseAndValidateHeader(headerSpan, extractKeyId: true);

        // The resolver may be backed by an external service. Reject an
        // unsafe/malformed algorithm before it is allowed to run.
        var algorithm = ValidateSupportedAlgorithm(header.HasAlgorithm, header.Algorithm);
        ValidateAlgorithmMatchesKeyType(algorithm, expectedKeyType);

        // Check if kid is present in header
        byte[] verificationKey;
        if (header.HasKeyId && header.KeyId is not null)
        {
            var keyId = header.KeyId;

            KeyIdGuard.EnsureValid(keyId);
            var resolvedKeyId = keyId;

            // Kid is present - must use resolver
            if (keyResolver == null)
            {
                throw new SdJwtException(
                    "JWT contains 'kid' parameter but no key resolver was provided",
                    ErrorCode.KeyResolverMissing);
            }

            // Badly encoded signatures must not trigger external key-store or
            // KMS lookups just because their encoded length is plausible.
            if (!HasCanonicalBase64UrlEncoding(signatureSpan))
            {
                throw new SdJwtException(
                    "JWT signature has invalid base64url encoding",
                    ErrorCode.InvalidInput);
            }

            // Keep malformed-kid and missing-resolver errors authoritative.
            // Only structurally valid key IDs may reach a remote resolver,
            // and impossible fixed-width signatures must never trigger it.
            if (HasImpossibleEncodedSignatureLength(algorithm, signatureSpan.Length))
            {
                return false;
            }

            // Resolve key ID to verification key. Backend exceptions can contain
            // database/KMS secrets; neither the public message nor an inner
            // exception may expose their diagnostics.
            byte[]? resolvedKey;
            try
            {
                resolvedKey = keyResolver(resolvedKeyId);
            }
            catch (OperationCanceledException)
            {
                // Preserve cancellation for callers and retry policies.
                throw;
            }
            catch (Exception)
            {
                throw new SdJwtException(
                    "Key resolver failed while resolving a key identifier",
                    ErrorCode.KeyResolverFailed);
            }

            verificationKey = resolvedKey
                ?? throw new SdJwtException(
                    "Key resolver could not find key for the requested kid",
                    ErrorCode.KeyIdNotFound);
        }
        else
        {
            // No kid present - use fallback key
            if (fallbackKey == null)
            {
                throw new SdJwtException(
                    "JWT has no 'kid' parameter and no fallback key was provided",
                    ErrorCode.KeyResolverMissing);
            }

            verificationKey = fallbackKey;
        }

        // Verify signature directly without re-splitting or re-parsing header JSON.
        return VerifyParsedJwtSignature(jwt, secondDot, signatureSpan, algorithm, verificationKey);
    }

    internal static void ValidateAlgorithmMatchesKeyType(string alg, VerificationKeyType expectedKeyType)
    {
        if (expectedKeyType is not (VerificationKeyType.Symmetric or VerificationKeyType.Asymmetric))
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedKeyType),
                expectedKeyType,
                "Expected key type must be Symmetric or Asymmetric.");
        }

        if (string.IsNullOrWhiteSpace(alg))
        {
            throw new SdJwtException("JWT 'alg' claim cannot be empty", ErrorCode.InvalidInput);
        }

        if (alg.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            throw new AlgorithmConfusionException("The 'none' algorithm is not allowed for security reasons");
        }

        bool isHmac = alg.StartsWith("HS", StringComparison.OrdinalIgnoreCase);
        bool isAsymmetric =
            alg.StartsWith("RS", StringComparison.OrdinalIgnoreCase) ||
            alg.StartsWith("PS", StringComparison.OrdinalIgnoreCase) ||
            alg.StartsWith("ES", StringComparison.OrdinalIgnoreCase) ||
            alg.Equals("EdDSA", StringComparison.OrdinalIgnoreCase) ||
            alg.Equals("Ed25519", StringComparison.OrdinalIgnoreCase) ||
            alg.Equals("Ed448", StringComparison.OrdinalIgnoreCase) ||
            alg.StartsWith("MLDSA", StringComparison.OrdinalIgnoreCase) ||
            alg.StartsWith("ML-DSA-", StringComparison.OrdinalIgnoreCase);

        if (expectedKeyType == VerificationKeyType.Asymmetric && isHmac)
        {
            throw new AlgorithmConfusionException(
                "HMAC-based algorithms (HS*) are not allowed when using asymmetric verification keys.");
        }

        if (expectedKeyType == VerificationKeyType.Symmetric && isAsymmetric)
        {
            throw new AlgorithmConfusionException(
                "Asymmetric algorithms (RS/PS/ES/EdDSA/MLDSA) are not allowed when using symmetric verification keys.");
        }
    }

    /// <summary>
    /// Validates the signed JOSE algorithm selection before cryptographic work
    /// or invocation of an application-provided key resolver.
    /// </summary>
    internal static string ValidateSupportedAlgorithm(JsonElement header)
    {
        if (!header.TryGetProperty("alg", out var algElement))
        {
            throw new SdJwtException(
                "JWT header missing required 'alg' claim",
                ErrorCode.InvalidInput);
        }

        if (algElement.ValueKind == JsonValueKind.String)
        {
            // Match UTF-8 literals directly to return interned constants with zero string allocation.
            var matched = MatchSupportedAlgorithm(algElement);
            if (matched is not null)
            {
                return matched;
            }
        }

        return ValidateSupportedAlgorithm(hasAlgorithm: true, algElement.GetString());
    }

    internal static string ValidateSupportedAlgorithm(bool hasAlgorithm, string? algorithm)
    {
        if (!hasAlgorithm)
        {
            throw new SdJwtException(
                "JWT header missing required 'alg' claim",
                ErrorCode.InvalidInput);
        }

        if (algorithm is null || string.IsNullOrWhiteSpace(algorithm))
        {
            throw new SdJwtException(
                "JWT 'alg' claim cannot be empty",
                ErrorCode.InvalidInput);
        }

        if (algorithm.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            throw new AlgorithmConfusionException(
                "The 'none' algorithm is not allowed for security reasons");
        }

        if (!IsSupportedAlgorithm(algorithm))
        {
            throw new AlgorithmNotSupportedException(
#if NET10_0_OR_GREATER
                $"Algorithm '{algorithm}' is not supported. Supported algorithms: HS256, HS384, HS512, RS256, PS256, ES256, ES384, ES512, EdDSA, MLDSA65, MLDSA87");
#else
                $"Algorithm '{algorithm}' is not supported. Supported algorithms: HS256, HS384, HS512, RS256, PS256, ES256, ES384, ES512, EdDSA");
#endif
        }

        return algorithm;
    }

    private static string? MatchSupportedAlgorithm(JsonElement algElement)
    {
        if (algElement.ValueEquals("HS256"u8))
        {
            return "HS256";
        }

        if (algElement.ValueEquals("ES256"u8))
        {
            return "ES256";
        }

        if (algElement.ValueEquals("RS256"u8))
        {
            return "RS256";
        }

        if (algElement.ValueEquals("PS256"u8))
        {
            return "PS256";
        }

        if (algElement.ValueEquals("EdDSA"u8))
        {
            return "EdDSA";
        }

        if (algElement.ValueEquals("HS384"u8))
        {
            return "HS384";
        }

        if (algElement.ValueEquals("HS512"u8))
        {
            return "HS512";
        }

        if (algElement.ValueEquals("ES384"u8))
        {
            return "ES384";
        }

        if (algElement.ValueEquals("ES512"u8))
        {
            return "ES512";
        }

#if NET10_0_OR_GREATER
        if (algElement.ValueEquals("MLDSA65"u8))
        {
            return "MLDSA65";
        }

        if (algElement.ValueEquals("MLDSA87"u8))
        {
            return "MLDSA87";
        }
#endif

        return null;
    }

    // Length-only admission protects remote key resolution without allocating
    // a signature buffer on the valid path. An unknown size (e.g. RSA) is
    // intentionally left to the cryptographic verifier.
    internal static bool HasImpossibleEncodedSignatureLength(string algorithm, int encodedLength)
    {
        // RS256/PS256 keys must be at least 2048 bits. Any shorter signature
        // is impossible, regardless of which RSA key a remote resolver returns.
        // Larger RSA signatures are variable-width; do not reject them by size.
        if (algorithm is "RS256" or "PS256")
        {
            return encodedLength < (256 * 8 + 5) / 6;
        }

        var expectedBytes = FixedSignatureLengthInBytes(algorithm);
        return expectedBytes > 0 && encodedLength != (expectedBytes * 8 + 5) / 6;
    }

    private static bool HasUnexpectedFixedSignatureLength(string algorithm, int byteLength)
    {
        var expectedBytes = FixedSignatureLengthInBytes(algorithm);
        return expectedBytes > 0 && byteLength != expectedBytes;
    }

    private static int FixedSignatureLengthInBytes(string algorithm) => algorithm switch
    {
        "HS256" => 32,
        "HS384" => 48,
        "HS512" or "ES256" or "EdDSA" => 64,
        "ES384" => 96,
        "ES512" => 132,
#if NET10_0_OR_GREATER
        "MLDSA65" => 3309,
        "MLDSA87" => 4627,
#endif
        _ => 0
    };

    /// <summary>
    /// Checks if an algorithm is supported for signature verification.
    /// </summary>
    private static bool IsSupportedAlgorithm(string algorithm)
    {
        return algorithm switch
        {
            "HS256" => true,
            "HS384" => true,
            "HS512" => true,
            "RS256" => true,
            "PS256" => true,
            "ES256" => true,
            "ES384" => true,
            "ES512" => true,
            "EdDSA" => true,
#if NET10_0_OR_GREATER
            "MLDSA65" => true,
            "MLDSA87" => true,
#endif
            _ => false
        };
    }

    // Compact JWS payload and signature segments must be unpadded ASCII
    // base64url with zero unused bits. Validate their original text before
    // resolving a key, not only the decoded bytes after resolution.
    internal static bool HasCanonicalBase64UrlEncoding(ReadOnlySpan<char> segment)
    {
        // An empty string is valid base64url for zero bytes, but not a compact JWT
        // payload or signature. Reject it before a remote key lookup.
        if (segment.IsEmpty || segment.Length % 4 == 1)
        {
            return false;
        }

        var lastSextet = 0;
        foreach (var character in segment)
        {
            lastSextet = character switch
            {
                >= 'A' and <= 'Z' => character - 'A',
                >= 'a' and <= 'z' => character - 'a' + 26,
                >= '0' and <= '9' => character - '0' + 52,
                '-' => 62,
                '_' => 63,
                _ => -1
            };

            if (lastSextet < 0)
            {
                return false;
            }
        }

        return (segment.Length % 4) switch
        {
            2 => (lastSextet & 0x0F) == 0,
            3 => (lastSextet & 0x03) == 0,
            _ => true
        };
    }

}

