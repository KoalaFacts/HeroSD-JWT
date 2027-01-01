using HeroSdJwt.Encoding;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HeroSdJwt.Cryptography.Jwks;

/// <summary>
/// AOT-safe, zero-reflection RFC 7517 JSON Web Key Set (JWKS) parser that produces
/// validated, algorithm-pinned <see cref="SdJwtVerificationKey"/> handles.
/// </summary>
public static class JwksParser
{
    private const int MAX_RSA_MODULUS_BYTES = 1024; // 8192-bit ceiling
    private const int MAX_RSA_EXPONENT_BYTES = 8;
    private const int MAX_ENCODED_COORDINATE_CHARS = 1536;
    private static readonly UTF8Encoding _strictUtf8 = new(false, true);
    private static readonly JwksParserOptions _defaultOptions = new();

    /// <summary>
    /// Parses a JWKS JSON string into an immutable, disposable <see cref="JwksDocument"/>.
    /// </summary>
    public static JwksDocument Parse(string jwksJson, JwksParserOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(jwksJson);
        var effectiveOptions = options ?? _defaultOptions;
        effectiveOptions.Validate();

        if (jwksJson.Length > effectiveOptions.MaxPayloadBytes)
        {
            throw new ArgumentException(
                $"JWKS payload exceeds the maximum allowed size of {effectiveOptions.MaxPayloadBytes} bytes.",
                nameof(jwksJson));
        }

        int maxBytes;
        try
        {
            maxBytes = _strictUtf8.GetMaxByteCount(jwksJson.Length);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new ArgumentException("JWKS payload size is invalid.", nameof(jwksJson), ex);
        }

        var rented = ArrayPool<byte>.Shared.Rent(maxBytes);
        int bytesWritten = 0;
        try
        {
            bytesWritten = _strictUtf8.GetBytes(jwksJson, 0, jwksJson.Length, rented, 0);
            return Parse(rented.AsSpan(0, bytesWritten), effectiveOptions);
        }
        catch (EncoderFallbackException ex)
        {
            throw new ArgumentException("JWKS payload contains invalid UTF-16 characters.", nameof(jwksJson), ex);
        }
        finally
        {
            if (bytesWritten > 0)
            {
                Array.Clear(rented, 0, bytesWritten);
            }

            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Parses a UTF-8 encoded JWKS JSON payload into an immutable, disposable <see cref="JwksDocument"/>.
    /// </summary>
    public static JwksDocument Parse(ReadOnlySpan<byte> jwksUtf8, JwksParserOptions? options = null)
    {
        var effectiveOptions = options ?? _defaultOptions;
        effectiveOptions.Validate();

        if (jwksUtf8.IsEmpty)
        {
            throw new ArgumentException("JWKS payload cannot be empty.", nameof(jwksUtf8));
        }

        if (jwksUtf8.Length > effectiveOptions.MaxPayloadBytes)
        {
            throw new ArgumentException(
                $"JWKS payload exceeds the maximum allowed size of {effectiveOptions.MaxPayloadBytes} bytes.",
                nameof(jwksUtf8));
        }

        // JsonDocument.Parse requires ReadOnlyMemory<byte>; copy bounded UTF-8 into a pooled buffer.
        var rented = ArrayPool<byte>.Shared.Rent(jwksUtf8.Length);
        var entries = new List<JwkKeyEntry>();
        try
        {
            jwksUtf8.CopyTo(rented);
            using var document = JsonDocument.Parse(
                rented.AsMemory(0, jwksUtf8.Length),
                new JsonDocumentOptions { MaxDepth = 16 });

            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(root))
            {
                throw new ArgumentException("JWKS must be a JSON object with unique, valid member names.", nameof(jwksUtf8));
            }

            if (!root.TryGetProperty("keys", out var keysElement) || keysElement.ValueKind != JsonValueKind.Array)
            {
                throw new ArgumentException("JWKS must contain a 'keys' array.", nameof(jwksUtf8));
            }

            var seenKeyIds = new HashSet<string>(StringComparer.Ordinal);
            var keyCount = 0;

            foreach (var keyElement in keysElement.EnumerateArray())
            {
                keyCount++;
                if (keyCount > effectiveOptions.MaxKeys)
                {
                    throw new ArgumentException(
                        $"JWKS exceeds the maximum allowed key count of {effectiveOptions.MaxKeys}.",
                        nameof(jwksUtf8));
                }

                if (keyElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("Each entry in JWKS 'keys' must be a JSON object.", nameof(jwksUtf8));
                }

                var entry = ParseSingleKey(keyElement, effectiveOptions, seenKeyIds);
                if (entry is not null)
                {
                    entries.Add(entry);
                }
            }

            return new JwksDocument(entries);
        }
        catch (JsonException ex)
        {
            DisposeEntries(entries);
            throw new ArgumentException("JWKS contains malformed JSON.", nameof(jwksUtf8), ex);
        }
        catch
        {
            DisposeEntries(entries);
            throw;
        }
        finally
        {
            Array.Clear(rented, 0, jwksUtf8.Length);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static JwkKeyEntry? ParseSingleKey(
        JsonElement jwk,
        JwksParserOptions options,
        HashSet<string> seenKeyIds)
    {
        // Reject embedded private key material on every key entry (even skipped ones).
        RejectPrivateKeyMembers(jwk);

        // Validate kid (if present) and enforce uniqueness across the entire JWKS.
        string? keyId = null;
        if (jwk.TryGetProperty("kid", out var kidElement))
        {
            if (kidElement.ValueKind != JsonValueKind.String)
            {
                throw new ArgumentException("JWK 'kid' member must be a string.");
            }

            keyId = ReadValidatedString(kidElement, "kid");
            KeyIdGuard.EnsureValid(keyId);
            if (!seenKeyIds.Add(keyId))
            {
                throw new ArgumentException($"JWKS contains duplicate key identifier '{keyId}'.");
            }
        }

        // Validate use / key_ops metadata before importing cryptographic material.
        if (!IsAllowedForSignatureVerification(jwk, options))
        {
            return null;
        }

        if (!jwk.TryGetProperty("kty", out var ktyElement) || ktyElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("JWK must contain a string 'kty' member.");
        }

        var kty = ReadValidatedString(ktyElement, "kty");
        string? algString = null;
        if (jwk.TryGetProperty("alg", out var algElement))
        {
            if (algElement.ValueKind != JsonValueKind.String)
            {
                throw new ArgumentException("JWK 'alg' member must be a string.");
            }

            algString = ReadValidatedString(algElement, "alg");
        }

        return kty switch
        {
            "EC" => ParseEcKey(jwk, keyId, algString, options),
            "RSA" => ParseRsaKey(jwk, keyId, algString, options),
            "OKP" => ParseOkpKey(jwk, keyId, algString, options),
            "oct" => ParseOctKey(jwk, keyId, algString, options),
            _ => options.SkipUnsupportedKeys
                ? null
                : throw new ArgumentException($"Unsupported JWK key type '{kty}'.")
        };
    }

    private static void RejectPrivateKeyMembers(JsonElement jwk)
    {
        // RFC 7518 private/secret parameters for EC/OKP (d) and RSA (d, p, q, dp, dq, qi, oth).
        if (jwk.TryGetProperty("d", out _) ||
            jwk.TryGetProperty("p", out _) ||
            jwk.TryGetProperty("q", out _) ||
            jwk.TryGetProperty("dp", out _) ||
            jwk.TryGetProperty("dq", out _) ||
            jwk.TryGetProperty("qi", out _) ||
            jwk.TryGetProperty("oth", out _))
        {
            throw new ArgumentException("JWKS must not contain private key material.");
        }
    }

    private static bool IsAllowedForSignatureVerification(JsonElement jwk, JwksParserOptions options)
    {
        if (jwk.TryGetProperty("use", out var useElement))
        {
            if (useElement.ValueKind != JsonValueKind.String)
            {
                throw new ArgumentException("JWK 'use' member must be a string.");
            }

            var use = ReadValidatedString(useElement, "use");
            if (use == "enc")
            {
                return options.SkipNonSignatureKeys
                    ? false
                    : throw new ArgumentException("JWK 'use' must be 'sig' for verification keys.");
            }

            if (use != "sig")
            {
                throw new ArgumentException($"Unsupported JWK 'use' value '{use}'.");
            }
        }

        if (jwk.TryGetProperty("key_ops", out var keyOpsElement))
        {
            if (keyOpsElement.ValueKind != JsonValueKind.Array)
            {
                throw new ArgumentException("JWK 'key_ops' member must be an array of strings.");
            }

            var hasVerify = false;
            foreach (var opElement in keyOpsElement.EnumerateArray())
            {
                if (opElement.ValueKind != JsonValueKind.String)
                {
                    throw new ArgumentException("JWK 'key_ops' entries must be strings.");
                }

                var op = ReadValidatedString(opElement, "key_ops");
                if (op == "verify")
                {
                    hasVerify = true;
                }
            }

            if (!hasVerify)
            {
                return options.SkipNonSignatureKeys
                    ? false
                    : throw new ArgumentException("JWK 'key_ops' must include 'verify' for verification keys.");
            }
        }

        return true;
    }

    private static JwkKeyEntry? ParseEcKey(
        JsonElement jwk,
        string? keyId,
        string? algString,
        JwksParserOptions options)
    {
        if (!jwk.TryGetProperty("crv", out var crvElement) || crvElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("EC JWK must contain a string 'crv' member.");
        }

        var crv = ReadValidatedString(crvElement, "crv");
        SignatureAlgorithm algorithm;
        int coordLength;
        string expectedAlg;
        switch (crv)
        {
            case "P-256":
                algorithm = SignatureAlgorithm.ES256;
                coordLength = 32;
                expectedAlg = "ES256";
                break;
            case "P-384":
                algorithm = SignatureAlgorithm.ES384;
                coordLength = 48;
                expectedAlg = "ES384";
                break;
            case "P-521":
                algorithm = SignatureAlgorithm.ES512;
                coordLength = 66;
                expectedAlg = "ES512";
                break;
            default:
                return options.SkipUnsupportedKeys
                    ? null
                    : throw new ArgumentException($"Unsupported EC curve '{crv}'.");
        }

        if (algString is not null && algString != expectedAlg)
        {
            throw new ArgumentException($"EC JWK curve '{crv}' does not match algorithm '{algString}'.");
        }

        var xBytes = DecodeRequiredCoordinate(jwk, "x", coordLength);
        var yBytes = DecodeRequiredCoordinate(jwk, "y", coordLength);
        var spki = DerSpkiEncoder.EncodeEcPublicKeySpki(crv, xBytes, yBytes);
        var handle = SdJwtVerificationKey.FromEcdsa(spki, algorithm);
        return new JwkKeyEntry(keyId, "EC", algorithm, handle, spki);
    }

    private static JwkKeyEntry? ParseRsaKey(
        JsonElement jwk,
        string? keyId,
        string? algString,
        JwksParserOptions options)
    {
        SignatureAlgorithm algorithm;
        switch (algString)
        {
            case null or "RS256":
                algorithm = SignatureAlgorithm.RS256;
                break;
            case "PS256":
                algorithm = SignatureAlgorithm.PS256;
                break;
            default:
                return options.SkipUnsupportedKeys
                    ? null
                    : throw new ArgumentException($"Unsupported RSA algorithm '{algString}'.");
        }

        var modulus = DecodeRequiredBase64Url(jwk, "n", MAX_RSA_MODULUS_BYTES);
        if (modulus.Length == 0 || modulus[0] == 0x00)
        {
            throw new ArgumentException("RSA JWK modulus 'n' must be non-empty and canonically encoded without leading zero bytes.");
        }

        var exponent = DecodeRequiredBase64Url(jwk, "e", MAX_RSA_EXPONENT_BYTES);
        if (exponent.Length == 0 || exponent[0] == 0x00 || (exponent[^1] & 1) == 0 ||
            (exponent.Length == 1 && exponent[0] < 3))
        {
            throw new ArgumentException("RSA JWK exponent 'e' must be an odd canonical integer >= 3.");
        }

        var spki = DerSpkiEncoder.EncodeRsaPublicKeySpki(modulus, exponent);
        var handle = SdJwtVerificationKey.FromRsa(spki, algorithm);
        return new JwkKeyEntry(keyId, "RSA", algorithm, handle, spki);
    }

    private static JwkKeyEntry? ParseOkpKey(
        JsonElement jwk,
        string? keyId,
        string? algString,
        JwksParserOptions options)
    {
        if (!jwk.TryGetProperty("crv", out var crvElement) || crvElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("OKP JWK must contain a string 'crv' member.");
        }

        var crv = ReadValidatedString(crvElement, "crv");
        if (crv != "Ed25519")
        {
            return options.SkipUnsupportedKeys
                ? null
                : throw new ArgumentException($"Unsupported OKP curve '{crv}'.");
        }

        if (algString is not null && algString != "EdDSA")
        {
            throw new ArgumentException($"OKP Ed25519 JWK does not match algorithm '{algString}'.");
        }

        var xBytes = DecodeRequiredCoordinate(jwk, "x", 32);
        var handle = SdJwtVerificationKey.FromEd25519(xBytes);
        return new JwkKeyEntry(keyId, "OKP", SignatureAlgorithm.EdDSA, handle, xBytes);
    }

    private static JwkKeyEntry ParseOctKey(
        JsonElement jwk,
        string? keyId,
        string? algString,
        JwksParserOptions options)
    {
        if (!options.AllowSymmetricKeys)
        {
            throw new ArgumentException("Symmetric ('oct') keys are not allowed in JWKS by default.");
        }

        var algorithm = algString switch
        {
            "HS256" => SignatureAlgorithm.HS256,
            "HS384" => SignatureAlgorithm.HS384,
            "HS512" => SignatureAlgorithm.HS512,
            _ => throw new ArgumentException("Symmetric ('oct') JWK must explicitly specify 'alg' as HS256, HS384, or HS512.")
        };

        var kBytes = DecodeRequiredBase64Url(jwk, "k", 512);
        try
        {
            var handle = SdJwtVerificationKey.FromHmac(kBytes, algorithm);
            return new JwkKeyEntry(keyId, "oct", algorithm, handle, kBytes);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(kBytes);
            throw;
        }
    }

    private static byte[] DecodeRequiredCoordinate(JsonElement jwk, string memberName, int expectedByteLength)
    {
        var bytes = DecodeRequiredBase64Url(jwk, memberName, expectedByteLength);
        if (bytes.Length != expectedByteLength)
        {
            throw new ArgumentException($"JWK '{memberName}' must decode to exactly {expectedByteLength} bytes.");
        }

        return bytes;
    }

    private static byte[] DecodeRequiredBase64Url(JsonElement jwk, string memberName, int maxByteLength)
    {
        if (!jwk.TryGetProperty(memberName, out var element) || element.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"JWK must contain a string '{memberName}' member.");
        }

        var encoded = ReadValidatedString(element, memberName);
        if (encoded.Length == 0 || encoded.Length > MAX_ENCODED_COORDINATE_CHARS)
        {
            throw new ArgumentException($"JWK '{memberName}' length is outside allowed bounds.");
        }

        var maxDecoded = Base64UrlEncoder.GetMaxDecodedLength(encoded.Length);
        var rented = ArrayPool<byte>.Shared.Rent(maxDecoded);
        try
        {
            if (!Base64UrlEncoder.TryDecodeBytes(encoded.AsSpan(), rented, out var bytesWritten))
            {
                throw new ArgumentException($"JWK '{memberName}' is not valid canonical base64url.");
            }

            if (bytesWritten > maxByteLength)
            {
                throw new ArgumentException($"JWK '{memberName}' exceeds maximum allowed length of {maxByteLength} bytes.");
            }

            var result = new byte[bytesWritten];
            rented.AsSpan(0, bytesWritten).CopyTo(result);
            return result;
        }
        finally
        {
            Array.Clear(rented, 0, maxDecoded);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static string ReadValidatedString(JsonElement element, string memberName)
    {
        try
        {
            return element.GetString()
                ?? throw new ArgumentException($"JWK '{memberName}' member cannot be null.");
        }
        catch (InvalidOperationException ex)
        {
            throw new ArgumentException($"JWK '{memberName}' member contains invalid Unicode.", ex);
        }
    }

    private static void DisposeEntries(List<JwkKeyEntry> entries)
    {
        foreach (var entry in entries)
        {
            entry.VerificationKey.Dispose();
            entry.ClearOwnedKeyBytes();
        }
    }
}
