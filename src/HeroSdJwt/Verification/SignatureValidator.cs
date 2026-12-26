using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Internal.Ed25519;
using System.Security.Cryptography;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Verification;

/// <summary>
/// Validates JWT signatures using cryptographic verification.
/// ECDSA signatures (ES256/ES384/ES512) verify JOSE raw R||S using IEEE P1363 encoding.
/// </summary>
public class SignatureValidator : ISignatureValidator
{
    // RFC 8410 Ed25519 SPKI DER prefix (the 32-byte raw public key follows).
    private static readonly byte[] _ed25519SpkiPrefix =
        [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];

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
    {
        ArgumentNullException.ThrowIfNull(jwt);
        ArgumentNullException.ThrowIfNull(publicKey);

        // Standalone callers bypass the SD-JWT presentation size gate.
        // Reject oversized inputs before Split, JSON decoding or crypto work.
        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        // Reject malformed compact JWT shape without collecting all dot offsets.
        var parts = CompactJwtSplitter.Split(jwt)
            ?? throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);

        // A correct signature over non-canonical payload text is still not a
        // valid compact JWS. Validate the encoded segment without decoding or
        // allocating a temporary payload, including before a remote key lookup.
        if (!HasCanonicalBase64UrlEncoding(parts[1]))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        var headerBase64 = parts[0];
        var payloadBase64 = parts[1];
        var signatureBase64 = parts[2];

        // Decode and parse header
        var headerJson = Base64UrlEncoder.DecodeString(headerBase64);
        using var headerDocument = ParseHeaderDocument(headerJson);
        var header = headerDocument.RootElement;

        if (JoseHeaderGuard.HasInvalidOrUnsupportedParameters(header))
        {
            throw new SdJwtException(
                "JWT protected header has invalid or unsupported parameters",
                ErrorCode.InvalidInput);
        }

        // Reject unsupported or unsafe algorithms before signature work.
        var algorithm = ValidateSupportedAlgorithm(header);

        // Verify the exact compact header.payload prefix, without allocating
        // an interpolated input string for every signature check.
        var signatureBytes = Base64UrlEncoder.DecodeBytes(signatureBase64);
        // Reject impossible HMAC / EdDSA lengths before UTF-8 allocation.
        // ECDSA must first validate the supplied curve, preserving its
        // existing wrong-curve error contract.
        if (algorithm is not ("ES256" or "ES384" or "ES512") &&
            HasUnexpectedFixedSignatureLength(algorithm, signatureBytes.Length))
        {
            return false;
        }

        var signingInputLength = jwt.Length - signatureBase64.Length - 1;

        // HMAC is the hot path for symmetric deployments. Encode directly
        // into bounded stack storage rather than allocating a UTF-8 byte[].
        // Keep UTF-8 semantics for standalone callers even if a payload
        // contains non-ASCII characters (the claim verifier validates JSON).
        const int StackSigningInputLimit = 1024;
        if (signingInputLength <= StackSigningInputLimit &&
            (algorithm is "HS256" or "HS384" or "HS512"))
        {
            Span<byte> signingInputScratch = stackalloc byte[StackSigningInputLimit * 3];
            var written = System.Text.Encoding.UTF8.GetBytes(
                jwt.AsSpan(0, signingInputLength), signingInputScratch);
            var input = signingInputScratch[..written];

            return algorithm switch
            {
                "HS256" => VerifyHmacSha256(input, signatureBytes, publicKey),
                "HS384" => VerifyHmacSha384(input, signatureBytes, publicKey),
                _ => VerifyHmacSha512(input, signatureBytes, publicKey)
            };
        }

        // Public-key algorithms still use a managed input buffer; all paths
        // avoid concatenating duplicate header and payload strings.
        var signingInputText = jwt.AsSpan(0, signingInputLength);
        var signingInputBytes = new byte[System.Text.Encoding.UTF8.GetByteCount(signingInputText)];
        _ = System.Text.Encoding.UTF8.GetBytes(signingInputText, signingInputBytes);

        return algorithm switch
        {
            "HS256" => VerifyHmacSha256(signingInputBytes, signatureBytes, publicKey),
            "HS384" => VerifyHmacSha384(signingInputBytes, signatureBytes, publicKey),
            "HS512" => VerifyHmacSha512(signingInputBytes, signatureBytes, publicKey),
            "RS256" => VerifyRsa256(signingInputBytes, signatureBytes, publicKey),
            "PS256" => VerifyPss256(signingInputBytes, signatureBytes, publicKey),
            "ES256" => VerifyEcdsa256(signingInputBytes, signatureBytes, publicKey),
            "ES384" => VerifyEcdsa384(signingInputBytes, signatureBytes, publicKey),
            "ES512" => VerifyEcdsa512(signingInputBytes, signatureBytes, publicKey),
            "EdDSA" => VerifyEdDsa(signingInputBytes, signatureBytes, publicKey),
#if NET10_0_OR_GREATER
            "MLDSA65" => VerifyMlDsa65(signingInputBytes, signatureBytes, publicKey),
            "MLDSA87" => VerifyMlDsa87(signingInputBytes, signatureBytes, publicKey),
#endif
            _ => throw new AlgorithmNotSupportedException($"Algorithm '{algorithm}' verification not implemented")
        };
    }

    /// <summary>
    /// Verifies an HMAC-SHA256 signature using constant-time comparison.
    /// </summary>
    private static bool VerifyHmacSha256(ReadOnlySpan<byte> data, byte[] signature, byte[] key)
    {
        // RFC 7518 Section 3.2 forbids authenticating HMAC JWTs with
        // keys shorter than the algorithm's digest, even when the MAC matches.
        if (key.Length < 32 || signature.Length != 32)
        {
            return false;
        }

        // Compute into stack memory: neither an HMAC instance nor a digest
        // byte array is needed for this high-frequency verification path.
        Span<byte> computedSignature = stackalloc byte[32];
        _ = HMACSHA256.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }


    /// <summary>
    /// Verifies an HMAC-SHA384 signature using constant-time comparison.
    /// </summary>
    private static bool VerifyHmacSha384(ReadOnlySpan<byte> data, byte[] signature, byte[] key)
    {
        // RFC 7518 Section 3.2 forbids authenticating HMAC JWTs with
        // keys shorter than the algorithm's digest, even when the MAC matches.
        if (key.Length < 48 || signature.Length != 48)
        {
            return false;
        }

        // Compute into stack memory: neither an HMAC instance nor a digest
        // byte array is needed for this high-frequency verification path.
        Span<byte> computedSignature = stackalloc byte[48];
        _ = HMACSHA384.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }

    /// <summary>
    /// Verifies an HMAC-SHA512 signature using constant-time comparison.
    /// </summary>
    private static bool VerifyHmacSha512(ReadOnlySpan<byte> data, byte[] signature, byte[] key)
    {
        // RFC 7518 Section 3.2 forbids authenticating HMAC JWTs with
        // keys shorter than the algorithm's digest, even when the MAC matches.
        if (key.Length < 64 || signature.Length != 64)
        {
            return false;
        }

        // Compute into stack memory: neither an HMAC instance nor a digest
        // byte array is needed for this high-frequency verification path.
        Span<byte> computedSignature = stackalloc byte[64];
        _ = HMACSHA512.HashData(key, data, computedSignature);
        return CryptographicOperations.FixedTimeEquals(computedSignature, signature);
    }

    /// <summary>
    /// Verifies an RSA-SHA256 signature.
    /// Requires minimum 2048-bit RSA keys for security.
    /// </summary>
    private static bool VerifyRsa256(byte[] data, byte[] signature, byte[] publicKeyBytes)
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

            // Validate minimum key size (2048 bits per NIST recommendations)
            const int MinimumRsaKeySize = 2048;
            return rsa.KeySize >= MinimumRsaKeySize
                ? rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : throw new SdJwtException(
                    $"RSA key size {rsa.KeySize} is below minimum required size of {MinimumRsaKeySize} bits",
                    ErrorCode.InvalidInput);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch (CryptographicException)
        {
            // Signature verification failed - legitimate cryptographic failure
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid key format
            return false;
        }
        catch
        {
            // Other unexpected errors - fail safely
            return false;
        }
    }

    /// <summary>
    /// Verifies an RSA-PSS signature with SHA-256.
    /// Requires minimum 2048-bit RSA keys for security.
    /// </summary>
    private static bool VerifyPss256(byte[] data, byte[] signature, byte[] publicKeyBytes)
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

            // Validate minimum key size (2048 bits per NIST recommendations)
            const int MinimumRsaKeySize = 2048;
            return rsa.KeySize >= MinimumRsaKeySize
                ? rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                : throw new SdJwtException(
                    $"RSA key size {rsa.KeySize} is below minimum required size of {MinimumRsaKeySize} bits",
                    ErrorCode.InvalidInput);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch (CryptographicException)
        {
            // Signature verification failed - legitimate cryptographic failure
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid key format
            return false;
        }
        catch
        {
            // Other unexpected errors - fail safely
            return false;
        }
    }

    /// <summary>
    /// Verifies an ECDSA-SHA256 signature.
    /// Validates that the curve is P-256 (secp256r1) as required for ES256.
    /// </summary>
    private static bool VerifyEcdsa256(byte[] data, byte[] signature, byte[] publicKeyBytes)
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

            // Validate curve parameters for ES256 (must be P-256/secp256r1)
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.2.840.10045.3.1.7") // P-256 OID
            {
                throw new SdJwtException(
                    "ES256 requires P-256 (secp256r1) curve",
                    ErrorCode.InvalidInput);
            }

            // JOSE ECDSA signatures use fixed-width R||S (IEEE P1363), not DER.
            // Reject invalid signatures without a second cryptographic attempt.
            return signature.Length == 64 &&
                ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch (CryptographicException)
        {
            // Signature verification failed - legitimate cryptographic failure
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid key format
            return false;
        }
        catch
        {
            // Other unexpected errors - fail safely
            return false;
        }
    }

    /// <summary>
    /// Verifies an ECDSA-SHA384 signature.
    /// Validates that the curve is P-384 (secp384r1) as required for ES384.
    /// </summary>
    private static bool VerifyEcdsa384(byte[] data, byte[] signature, byte[] publicKeyBytes)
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

            // Validate curve parameters for ES384 (must be P-384/secp384r1)
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.3.132.0.34") // P-384 OID
            {
                throw new SdJwtException(
                    "ES384 requires P-384 (secp384r1) curve",
                    ErrorCode.InvalidInput);
            }

            // JOSE ECDSA signatures use fixed-width R||S (IEEE P1363), not DER.
            // Reject invalid signatures without a second cryptographic attempt.
            return signature.Length == 96 &&
                ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA384,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch (CryptographicException)
        {
            // Signature verification failed - legitimate cryptographic failure
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid key format
            return false;
        }
        catch
        {
            // Other unexpected errors - fail safely
            return false;
        }
    }

    /// <summary>
    /// Verifies an ECDSA-SHA512 signature.
    /// Validates that the curve is P-521 (secp521r1) as required for ES512.
    /// </summary>
    private static bool VerifyEcdsa512(byte[] data, byte[] signature, byte[] publicKeyBytes)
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

            // Validate curve parameters for ES512 (must be P-521/secp521r1)
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.3.132.0.35") // P-521 OID
            {
                throw new SdJwtException(
                    "ES512 requires P-521 (secp521r1) curve",
                    ErrorCode.InvalidInput);
            }

            // JOSE ECDSA signatures use fixed-width R||S (IEEE P1363), not DER.
            // Reject invalid signatures without a second cryptographic attempt.
            return signature.Length == 132 &&
                ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA512,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch (CryptographicException)
        {
            // Signature verification failed - legitimate cryptographic failure
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid key format
            return false;
        }
        catch
        {
            // Other unexpected errors - fail safely
            return false;
        }
    }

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
    {
        ArgumentNullException.ThrowIfNull(jwt);

        // Reject oversized JWTs before splitting, parsing or invoking an
        // application key resolver (which may call an external service).
        if (jwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("JWT exceeds the maximum allowed size", ErrorCode.InvalidInput);
        }

        // Reject malformed compact JWT shape without collecting all dot offsets.
        var parts = CompactJwtSplitter.Split(jwt)
            ?? throw new SdJwtException(
                "Invalid JWT format: expected 3 parts separated by dots",
                ErrorCode.InvalidInput);

        // A correct signature over non-canonical payload text is still not a
        // valid compact JWS. Validate the encoded segment without decoding or
        // allocating a temporary payload, including before a remote key lookup.
        if (!HasCanonicalBase64UrlEncoding(parts[1]))
        {
            throw new SdJwtException(
                "JWT payload has invalid base64url encoding",
                ErrorCode.InvalidInput);
        }

        var headerBase64 = parts[0];

        // Decode and parse header
        var headerJson = Base64UrlEncoder.DecodeString(headerBase64);
        using var headerDocument = ParseHeaderDocument(headerJson);
        var header = headerDocument.RootElement;

        if (JoseHeaderGuard.HasInvalidOrUnsupportedParameters(header))
        {
            throw new SdJwtException(
                "JWT protected header has invalid or unsupported parameters",
                ErrorCode.InvalidInput);
        }

        // The resolver may be backed by an external service. Reject an
        // unsafe/malformed algorithm before it is allowed to run.
        var algorithm = ValidateSupportedAlgorithm(header);

        // Check if kid is present in header
        byte[] verificationKey;
        if (header.TryGetProperty("kid", out var kidElement) && kidElement.ValueKind == JsonValueKind.String)
        {
            var keyId = kidElement.GetString();

            KeyIdGuard.EnsureValid(keyId);
            var resolvedKeyId = keyId!;

            // Kid is present - must use resolver
            if (keyResolver == null)
            {
                throw new SdJwtException(
                    "JWT contains 'kid' parameter but no key resolver was provided",
                    ErrorCode.KeyResolverMissing);
            }

            // Keep malformed-kid and missing-resolver errors authoritative.
            // Only structurally valid key IDs may reach a remote resolver,
            // and impossible fixed-width signatures must never trigger it.
            if (HasImpossibleEncodedSignatureLength(algorithm, parts[2].Length))
            {
                _ = Base64UrlEncoder.DecodeBytes(parts[2]);
                return false;
            }

            // Badly encoded signatures must not trigger external key-store or
            // KMS lookups just because their encoded length is plausible.
            if (!HasCanonicalBase64UrlEncoding(parts[2]))
            {
                throw new SdJwtException(
                    "JWT signature has invalid base64url encoding",
                    ErrorCode.InvalidInput);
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
                    $"Key resolver could not find key for kid '{resolvedKeyId}'",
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

        // Verify signature using resolved/fallback key
        return VerifyJwtSignature(jwt, verificationKey);
    }

    /// <summary>
    /// Verifies an EdDSA signature using Ed25519.
    /// </summary>
    private static bool VerifyEdDsa(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        try
        {
            // An RFC 8410 Ed25519 SubjectPublicKeyInfo is exactly 44 bytes
            // of DER: SEQUENCE, Ed25519 OID with absent parameters, then a
            // BIT STRING with zero unused bits and the raw 32-byte key.
            // Require the complete canonical prefix rather than accepting
            // a permissively parsed SPKI or a trailing ASN.1 object.
            if (publicKeyBytes.Length == 44 &&
                publicKeyBytes.AsSpan(0, _ed25519SpkiPrefix.Length).SequenceEqual(_ed25519SpkiPrefix))
            {
                publicKeyBytes = publicKeyBytes.AsSpan(_ed25519SpkiPrefix.Length).ToArray();
            }
            else if (publicKeyBytes.Length != 32)
            {
                throw new SdJwtException(
                    $"Ed25519 public key must be 32 raw bytes or a 44-byte RFC 8410 SPKI. Provided key is {publicKeyBytes.Length} bytes.",
                    ErrorCode.InvalidInput);
            }

            // Validate signature size
            if (signature.Length != 64)
            {
                return false; // Invalid signature length
            }

            return Ed25519Operations.CryptoSignVerify(signature, 0, data, 0, data.Length, publicKeyBytes, 0);
        }
        catch (SdJwtException)
        {
            throw; // Re-throw our validation exceptions
        }
        catch
        {
            // Any other error - fail safely
            return false;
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

        var algorithm = algElement.GetString();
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
                $"Algorithm '{algorithm}' is not supported. Supported algorithms: HS256, HS384, HS512, RS256, PS256, ES256, ES384, ES512, EdDSA");
        }

        return algorithm;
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
            _ => false
        };
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// Verifies an ML-DSA-65 post-quantum digital signature.
    /// Public key must be in binary format per FIPS 204.
    /// </summary>
    /// <param name="data">Data that was signed.</param>
    /// <param name="signature">ML-DSA-65 signature (~3,309 bytes).</param>
    /// <param name="publicKeyBytes">ML-DSA-65 public key (~1,952 bytes).</param>
    /// <returns>True if signature is valid; otherwise, false.</returns>
    private static bool VerifyMlDsa65(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        throw new NotSupportedException(
            "ML-DSA-65 verification requires the HeroCrypt PQC package (pending release).");

        // Expected implementation (when .NET 10 PQC APIs are available):
        // try
        // {
        //     using var mlDsa = MLDsa65.Create();
        //     mlDsa.ImportPublicKey(publicKeyBytes);
        //     return mlDsa.VerifyData(data, signature);
        // }
        // catch (CryptographicException)
        // {
        //     // Invalid key format or verification failure
        //     return false;
        // }
    }

    /// <summary>
    /// Verifies an ML-DSA-87 post-quantum digital signature.
    /// Public key must be in binary format per FIPS 204.
    /// </summary>
    /// <param name="data">Data that was signed.</param>
    /// <param name="signature">ML-DSA-87 signature (~4,627 bytes).</param>
    /// <param name="publicKeyBytes">ML-DSA-87 public key (~2,592 bytes).</param>
    /// <returns>True if signature is valid; otherwise, false.</returns>
    private static bool VerifyMlDsa87(byte[] data, byte[] signature, byte[] publicKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        throw new NotSupportedException(
            "ML-DSA-87 verification requires the HeroCrypt PQC package (pending release).");

        // Expected implementation (when .NET 10 PQC APIs are available):
        // try
        // {
        //     using var mlDsa = MLDsa87.Create();
        //     mlDsa.ImportPublicKey(publicKeyBytes);
        //     return mlDsa.VerifyData(data, signature);
        // }
        // catch (CryptographicException)
        // {
        //     // Invalid key format or verification failure
        //     return false;
        // }
    }
#endif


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

    private static JsonDocument ParseHeaderDocument(string headerJson)
    {
        try
        {
            return JsonDocument.Parse(headerJson);
        }
        catch (JsonException ex)
        {
            throw new SdJwtException("Invalid JWT header JSON", ErrorCode.InvalidInput, ex);
        }
    }

}

