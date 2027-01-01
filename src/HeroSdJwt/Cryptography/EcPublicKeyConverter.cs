using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;

namespace HeroSdJwt.Cryptography;

/// <summary>
/// Converts between ECDSA public keys and JSON Web Key (JWK) format per RFC 7517.
/// Handles P-256 elliptic curve keys for SD-JWT key binding.
/// </summary>
public sealed class EcPublicKeyConverter : IEcPublicKeyConverter
{
    /// <summary>
    /// Converts an ECDSA public key to JWK (JSON Web Key) format.
    /// </summary>
    /// <param name="publicKeyBytes">The public key in SubjectPublicKeyInfo format.</param>
    /// <returns>A dictionary representing the JWK with kty, crv, x, y parameters.</returns>
    /// <exception cref="ArgumentException">If the key is invalid or not P-256.</exception>
    public Dictionary<string, object> ToJwk(byte[] publicKeyBytes)
    {
        ArgumentNullException.ThrowIfNull(publicKeyBytes);

        Span<byte> x = stackalloc byte[32];
        Span<byte> y = stackalloc byte[32];
        try
        {
            CryptoBackend.ExtractEcdsaP256Coordinates(publicKeyBytes, x, y);
        }
        catch (PlatformNotSupportedException ex)
        {
            // Unsupported curves must not bypass the ES256 key policy.
            throw new ArgumentException("Unsupported ECDSA public key curve", nameof(publicKeyBytes), ex);
        }
        catch (CryptographicException ex) when (CryptoBackend.IsEcCurveMismatch(ex))
        {
            var keySize = CryptoBackend.TryGetActualKeySizeBits(ex);
            var message = keySize.HasValue
                ? $"Only P-256 (256-bit) elliptic curve is supported. Provided key is {keySize.Value}-bit; ES256 requires the named NIST P-256 curve."
                : "Only P-256 (256-bit) elliptic curve is supported; ES256 requires the named NIST P-256 curve.";
            throw new ArgumentException(message, nameof(publicKeyBytes), ex);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("Invalid ECDSA public key format", nameof(publicKeyBytes), ex);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("Invalid ECDSA public key format", nameof(publicKeyBytes), ex);
        }

        // Per RFC 7518 section 6.2.1, EC public key JWK contains:
        // - kty: Key Type (EC for Elliptic Curve)
        // - crv: Curve (P-256 for ES256)
        // - x: X coordinate (base64url encoded)
        // - y: Y coordinate (base64url encoded)
        return new Dictionary<string, object>
        {
            { "kty", "EC" },
            { "crv", "P-256" },
            { "x", Base64UrlEncoder.Encode(x) },
            { "y", Base64UrlEncoder.Encode(y) }
        };
    }

    /// <summary>
    /// Converts a JWK (JSON Web Key) to ECDSA public key format.
    /// </summary>
    /// <param name="jwk">The JWK as a JsonElement.</param>
    /// <returns>The public key bytes in SubjectPublicKeyInfo format.</returns>
    /// <exception cref="ArgumentException">If the JWK is invalid or not P-256.</exception>
    public byte[] FromJwk(JsonElement jwk)
    {
        // JSON member lookup is last-wins. Reject repeated top-level names first,
        // bound x/y coordinate lengths before decoding any string (preventing multi-MB
        // allocations from adversarial JWK coordinates), then validate nested members.
        if (jwk.ValueKind != JsonValueKind.Object ||
            JsonObjectMemberGuard.HasInvalidOrDuplicateNames(jwk))
        {
            throw new ArgumentException("JWK must be an object with unique, valid member names", nameof(jwk));
        }

        if (jwk.TryGetProperty("x", out var xPrecheck) && xPrecheck.ValueKind == JsonValueKind.String)
        {
            EnsureCoordinateWithinLimit(xPrecheck, "x");
        }

        if (jwk.TryGetProperty("y", out var yPrecheck) && yPrecheck.ValueKind == JsonValueKind.String)
        {
            EnsureCoordinateWithinLimit(yPrecheck, "y");
        }

        if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(jwk))
        {
            throw new ArgumentException("JWK must be an object with unique, valid member names", nameof(jwk));
        }

        // RFC 7800's asymmetric holder confirmation uses the public JWK.
        // Never accept embedded EC private key material in the JWT's cnf.
        if (jwk.TryGetProperty("d", out _))
        {
            throw new ArgumentException("Holder confirmation JWK must not contain private key material", nameof(jwk));
        }

        // Holder confirmation uses a public ES256 verification key. Do not
        // accept hidden symmetric material or JWK metadata authorizing a
        // different algorithm or operation.
        ValidatePublicVerificationMetadata(jwk);

        // Validate required fields
        if (!jwk.TryGetProperty("kty", out var ktyElement) || ktyElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("JWK must have kty=EC for Elliptic Curve keys");
        }

        if (ktyElement.GetString() != "EC")
        {
            throw new ArgumentException("JWK must have kty=EC for Elliptic Curve keys");
        }

        if (!jwk.TryGetProperty("crv", out var crvElement) || crvElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("Only P-256 curve is supported");
        }

        if (crvElement.GetString() != "P-256")
        {
            throw new ArgumentException("Only P-256 curve is supported");
        }

        if (!jwk.TryGetProperty("x", out var xElement) || xElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("JWK must contain 'x' coordinate");
        }

        if (!jwk.TryGetProperty("y", out var yElement) || yElement.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException("JWK must contain 'y' coordinate");
        }

        // Decode coordinates on the stack and delegate affine P-256 curve validation to HeroCrypt 1.5.1.
        return EncodeValidatedP256Coordinates(xElement.GetString()!, yElement.GetString()!);
    }

    /// <summary>
    /// Converts a JWK from various formats (Dictionary or JsonElement) to ECDSA public key.
    /// Used when JWK is nested in cnf claim.
    /// </summary>
    /// <param name="jwkObject">The JWK as Dictionary or JsonElement.</param>
    /// <returns>The public key bytes in SubjectPublicKeyInfo format.</returns>
    public byte[] FromJwkObject(object jwkObject)
    {
        if (jwkObject is JsonElement jsonElement)
        {
            return FromJwk(jsonElement);
        }

        if (jwkObject is Dictionary<string, object> dict)
        {
            // Parse directly from dictionary for AOT compatibility
            return FromJwkDictionary(dict);
        }

        throw new ArgumentException("JWK must be a JsonElement or Dictionary<string, object>");
    }

    /// <summary>
    /// Converts a JWK dictionary to ECDSA public key (AOT-compatible, no JSON serialization).
    /// </summary>
    private byte[] FromJwkDictionary(Dictionary<string, object> dict)
    {
        // RFC 7517 member names are case-sensitive, independently of the
        // comparer chosen by callers. Keep ordinary ordinal dictionaries on
        // the no-allocation path; snapshot only custom comparer dictionaries.
        if (!ReferenceEquals(dict.Comparer, StringComparer.Ordinal) &&
            !ReferenceEquals(dict.Comparer, EqualityComparer<string>.Default))
        {
            dict = new Dictionary<string, object>(dict, StringComparer.Ordinal);
        }

        // Apply the same public-only rule to dictionary-based JWK inputs.
        if (dict.ContainsKey("d"))
        {
            throw new ArgumentException("Holder confirmation JWK must not contain private key material", nameof(dict));
        }

        // Validate any JsonElement values recursively for duplicate names or unpaired surrogates.
        foreach (var kvp in dict)
        {
            if (kvp.Value is JsonElement jsonValue &&
                JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(jsonValue))
            {
                throw new ArgumentException("Holder confirmation JWK contains invalid or duplicate member names", nameof(dict));
            }
        }

        ValidatePublicVerificationMetadata(dict);

        // Validate required fields
        if (!dict.TryGetValue("kty", out var ktyObj))
        {
            throw new ArgumentException("JWK must have kty=EC for Elliptic Curve keys");
        }

        if (GetJwkString(ktyObj) != "EC")
        {
            throw new ArgumentException("JWK must have kty=EC for Elliptic Curve keys");
        }

        if (!dict.TryGetValue("crv", out var crvObj))
        {
            throw new ArgumentException("Only P-256 curve is supported");
        }

        if (GetJwkString(crvObj) != "P-256")
        {
            throw new ArgumentException("Only P-256 curve is supported");
        }

        if (!dict.TryGetValue("x", out var xObj))
        {
            throw new ArgumentException("JWK must contain 'x' coordinate as a string");
        }

        if (xObj is JsonElement xJson && xJson.ValueKind == JsonValueKind.String)
        {
            EnsureCoordinateWithinLimit(xJson, "x");
        }

        if (GetJwkString(xObj) is not string xStr)
        {
            throw new ArgumentException("JWK must contain 'x' coordinate as a string");
        }

        if (!dict.TryGetValue("y", out var yObj))
        {
            throw new ArgumentException("JWK must contain 'y' coordinate as a string");
        }

        if (yObj is JsonElement yJson && yJson.ValueKind == JsonValueKind.String)
        {
            EnsureCoordinateWithinLimit(yJson, "y");
        }

        if (GetJwkString(yObj) is not string yStr)
        {
            throw new ArgumentException("JWK must contain 'y' coordinate as a string");
        }

        if (xStr.Length > 43 || yStr.Length > 43)
        {
            throw new ArgumentException("P-256 JWK coordinates must be canonical 32-byte base64url strings");
        }

        // Decode coordinates on the stack and delegate affine P-256 curve validation to HeroCrypt 1.5.1.
        return EncodeValidatedP256Coordinates(xStr, yStr);
    }

    private const int MAX_COORDINATE_JSON_BYTES = 512;

    private static void EnsureCoordinateWithinLimit(JsonElement coordinate, string name)
    {
        var writerState = BoundedLengthWriter.Acquire();
        try
        {
            using var jsonWriter = new Utf8JsonWriter(writerState);
            coordinate.WriteTo(jsonWriter);
            jsonWriter.Flush();
        }
        catch (CoordinateTooLargeException)
        {
            throw new ArgumentException($"P-256 '{name}' coordinate exceeds maximum allowed length.", nameof(coordinate));
        }
        catch (InvalidOperationException ex)
        {
            throw new ArgumentException($"JWK '{name}' coordinate contains invalid Unicode.", nameof(coordinate), ex);
        }
        finally
        {
            writerState.Reset();
        }
    }

    private sealed class CoordinateTooLargeException : Exception;

    private sealed class BoundedLengthWriter : IBufferWriter<byte>
    {
        [ThreadStatic]
        private static BoundedLengthWriter? _cached;

        private readonly byte[] _scratch = new byte[MAX_COORDINATE_JSON_BYTES];
        private int _totalWritten;

        internal static BoundedLengthWriter Acquire()
        {
            var instance = _cached ??= new BoundedLengthWriter();
            instance._totalWritten = 0;
            return instance;
        }

        internal void Reset() => _totalWritten = 0;

        public void Advance(int count)
        {
            _totalWritten += count;
            if (_totalWritten > MAX_COORDINATE_JSON_BYTES)
            {
                throw new CoordinateTooLargeException();
            }
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            var remaining = MAX_COORDINATE_JSON_BYTES - _totalWritten;
            if (remaining <= 0 || sizeHint > remaining)
            {
                throw new CoordinateTooLargeException();
            }

            return _scratch.AsMemory(_totalWritten, remaining);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            var remaining = MAX_COORDINATE_JSON_BYTES - _totalWritten;
            if (remaining <= 0 || sizeHint > remaining)
            {
                throw new CoordinateTooLargeException();
            }

            return _scratch.AsSpan(_totalWritten, remaining);
        }
    }

    private static byte[] EncodeValidatedP256Coordinates(string xStr, string yStr)
    {
        Span<byte> x = stackalloc byte[32];
        Span<byte> y = stackalloc byte[32];
        int xLen;
        int yLen;
        try
        {
            if (!Base64UrlEncoder.TryDecodeBytes(xStr.AsSpan(), x, out xLen) ||
                !Base64UrlEncoder.TryDecodeBytes(yStr.AsSpan(), y, out yLen))
            {
                // Keep invalid-base64url vs wrong-length error classification exact without allocating large buffers.
                if (!SignatureValidator.HasCanonicalBase64UrlEncoding(xStr.AsSpan()) ||
                    !SignatureValidator.HasCanonicalBase64UrlEncoding(yStr.AsSpan()))
                {
                    throw new ArgumentException("Invalid base64url encoding in JWK coordinates");
                }

                var actualXLen = Base64UrlEncoder.GetMaxDecodedLength(xStr.Length);
                var actualYLen = Base64UrlEncoder.GetMaxDecodedLength(yStr.Length);
                throw new ArgumentException($"P-256 coordinates must be 32 bytes each. Got x={actualXLen}, y={actualYLen}");
            }
        }
        catch (Exception ex) when (ex is FormatException or SdJwtException)
        {
            throw new ArgumentException("Invalid base64url encoding in JWK coordinates", ex);
        }

        if (xLen != 32 || yLen != 32)
        {
            throw new ArgumentException($"P-256 coordinates must be 32 bytes each. Got x={xLen}, y={yLen}");
        }

        try
        {
            return CryptoBackend.EncodeEcdsaP256Spki(x, y);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("Invalid EC public key parameters", ex);
        }
    }

    private static void ValidatePublicVerificationMetadata(JsonElement jwk)
    {
        if (jwk.TryGetProperty("k", out _))
        {
            throw new ArgumentException("An EC public JWK must not contain symmetric key material", nameof(jwk));
        }

        if (jwk.TryGetProperty("use", out var use) &&
            (use.ValueKind != JsonValueKind.String || use.GetString() != "sig"))
        {
            throw new ArgumentException("Holder JWK use must be sig when present", nameof(jwk));
        }

        if (jwk.TryGetProperty("alg", out var alg) &&
            (alg.ValueKind != JsonValueKind.String || alg.GetString() != "ES256"))
        {
            throw new ArgumentException("Holder JWK alg must be ES256 when present", nameof(jwk));
        }

        if (jwk.TryGetProperty("key_ops", out var operations) &&
            !HasOnlyVerifyOperation(operations))
        {
            throw new ArgumentException("Holder public JWK key_ops must contain only verify", nameof(jwk));
        }
    }

    private static void ValidatePublicVerificationMetadata(Dictionary<string, object> jwk)
    {
        if (jwk.ContainsKey("k"))
        {
            throw new ArgumentException("An EC public JWK must not contain symmetric key material", nameof(jwk));
        }

        if (jwk.TryGetValue("use", out var use) && GetJwkString(use) != "sig")
        {
            throw new ArgumentException("Holder JWK use must be sig when present", nameof(jwk));
        }

        if (jwk.TryGetValue("alg", out var alg) && GetJwkString(alg) != "ES256")
        {
            throw new ArgumentException("Holder JWK alg must be ES256 when present", nameof(jwk));
        }

        if (jwk.TryGetValue("key_ops", out var operations) &&
            !HasOnlyVerifyOperation(operations))
        {
            throw new ArgumentException("Holder public JWK key_ops must contain only verify", nameof(jwk));
        }
    }

    // System.Text.Json's Dictionary<string, object> deserializer retains scalar
    // values as JsonElement. Honor the same string-only JWK policy for either
    // representation without enabling arbitrary ToString() coercions.
    private static string? GetJwkString(object? value)
    {
        if (value is string text)
        {
            return text;
        }

        if (value is JsonElement { ValueKind: JsonValueKind.String } element)
        {
            try
            {
                return element.GetString();
            }
            catch (InvalidOperationException ex)
            {
                throw new ArgumentException("JWK string contains invalid Unicode.", nameof(value), ex);
            }
        }

        return null;
    }

    private static bool HasOnlyVerifyOperation(JsonElement operations)
    {
        if (operations.ValueKind != JsonValueKind.Array ||
            operations.GetArrayLength() != 1 ||
            operations[0].ValueKind != JsonValueKind.String)
        {
            return false;
        }

        try
        {
            return operations[0].GetString() == "verify";
        }
        catch (InvalidOperationException ex)
        {
            throw new ArgumentException("Holder public JWK key_ops contains invalid Unicode.", nameof(operations), ex);
        }
    }

    private static bool HasOnlyVerifyOperation(object? operations)
    {
        if (operations is JsonElement json)
        {
            return HasOnlyVerifyOperation(json);
        }

        if (operations is not System.Collections.IEnumerable enumerable)
        {
            return false;
        }

        var found = false;
        foreach (var item in enumerable)
        {
            if (found)
            {
                return false;
            }

            if (item is "verify")
            {
                found = true;
                continue;
            }

            if (item is not JsonElement element || element.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            try
            {
                if (element.GetString() != "verify")
                {
                    return false;
                }
            }
            catch (InvalidOperationException ex)
            {
                throw new ArgumentException("Holder public JWK key_ops contains invalid Unicode.", nameof(operations), ex);
            }

            found = true;
        }

        return found;
    }
}
