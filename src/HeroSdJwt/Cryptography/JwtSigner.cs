using HeroSdJwt.Encoding;
using HeroSdJwt.Internal.Ed25519;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Formats.Asn1;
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
public class JwtSigner : IJwtSigner
{
    // JsonDocument.Parse in SdJwtVerifier accepts at most 64 nested JSON levels.
    private const int MAX_VERIFIER_JSON_DEPTH = 64;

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
        string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(signingKey);

        // Reject empty keys for security
        if (signingKey.Length == 0)
        {
            throw new ArgumentException("Signing key cannot be empty", nameof(signingKey));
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

        var header = new Dictionary<string, object>
        {
            { "alg", algName },
            { "typ", "JWT" }
        };

        // Add key ID if provided (RFC 7515 Section 4.1.4)
        if (keyId is not null && !string.IsNullOrWhiteSpace(keyId))
        {
            // Only emit key IDs that the verifier and revocation stores accept.
            KeyIdValidator.Validate(keyId);
            header["kid"] = keyId;
        }

        // Encode header and payload using AOT-compatible serialization
        // Utf8JsonWriter already produces the exact UTF-8 JSON bytes. Encode
        // those bytes directly, avoiding a temporary UTF-16 JSON string and
        // a second UTF-8 byte[] for each signed header and payload.
        var headerBase64 = SerializeDictionaryBase64Url(header);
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
        // Write them into the signing buffer directly instead of allocating
        // an intermediate concatenated string before encoding it to UTF-8.
        var signingInputBytes = new byte[headerBase64.Length + 1 + payloadBase64.Length];
        var headerBytesWritten = System.Text.Encoding.ASCII.GetBytes(
            headerBase64.AsSpan(), signingInputBytes);
        signingInputBytes[headerBytesWritten] = (byte)'.';
        _ = System.Text.Encoding.ASCII.GetBytes(
            payloadBase64.AsSpan(), signingInputBytes.AsSpan(headerBytesWritten + 1));

        // Sign based on algorithm
        byte[] signatureBytes = algorithm switch
        {
            SignatureAlgorithm.HS256 => SignHmacSha256(signingInputBytes, signingKey),
            SignatureAlgorithm.RS256 => SignRsa256(signingInputBytes, signingKey),
            SignatureAlgorithm.ES256 => SignEcdsa256(signingInputBytes, signingKey),
            SignatureAlgorithm.EdDSA => SignEdDsa(signingInputBytes, signingKey),
            SignatureAlgorithm.HS384 => SignHmacSha384(signingInputBytes, signingKey),
            SignatureAlgorithm.HS512 => SignHmacSha512(signingInputBytes, signingKey),
            SignatureAlgorithm.PS256 => SignPss256(signingInputBytes, signingKey),
            SignatureAlgorithm.ES384 => SignEcdsa384(signingInputBytes, signingKey),
            SignatureAlgorithm.ES512 => SignEcdsa512(signingInputBytes, signingKey),
#if NET10_0_OR_GREATER
            SignatureAlgorithm.MLDSA65 => SignMlDsa65(signingInputBytes, signingKey),
            SignatureAlgorithm.MLDSA87 => SignMlDsa87(signingInputBytes, signingKey),
#endif
            _ => throw new ArgumentException($"Algorithm {algorithm} not implemented", nameof(algorithm))
        };

        var signatureBase64 = Base64UrlEncoder.Encode(signatureBytes);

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

    /// <summary>
    /// Signs data using HMAC-SHA256 (symmetric).
    /// </summary>
    private static byte[] SignHmacSha256(byte[] data, byte[] key)
    {
        return HMACSHA256.HashData(key, data);
    }

    /// <summary>
    /// Signs data using RSA-SHA256 with PKCS#1 v1.5 padding (asymmetric).
    /// Key must be in PKCS#8 PrivateKeyInfo format.
    /// </summary>
    private static byte[] SignRsa256(byte[] data, byte[] privateKeyBytes)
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
                    nameof(privateKeyBytes));
            }

            // Validate minimum key size (2048 bits per NIST recommendations)
            const int MinimumRsaKeySize = 2048;
            ArgumentOutOfRangeException.ThrowIfLessThan(rsa.KeySize, MinimumRsaKeySize, nameof(privateKeyBytes));

            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                nameof(privateKeyBytes),
                ex);
        }
    }

    /// <summary>
    /// Signs data using ECDSA-SHA256 with P-256 curve (asymmetric).
    /// Key must be in PKCS#8 PrivateKeyInfo format with P-256 curve.
    /// </summary>
    private static byte[] SignEcdsa256(byte[] data, byte[] privateKeyBytes)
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
                    nameof(privateKeyBytes));
            }

            // Validate curve is P-256 (secp256r1) as required for ES256
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.2.840.10045.3.1.7") // P-256 OID
            {
                throw new ArgumentException(
                    "ES256 requires P-256 (secp256r1) curve. Provided key uses a different curve.",
                    nameof(privateKeyBytes));
            }

            // .NET emits the JOSE-required IEEE P1363 signature directly.
            // Do not copy or DER-convert the signing result.
            return ecdsa.SignData(data, HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            throw new ArgumentException(
                "Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with P-256 curve.",
                nameof(privateKeyBytes),
                ex);
        }
    }

    /// <summary>
    /// Signs with a 64-byte seed-prefixed Ed25519 secret key or an
    /// RFC 8410 PKCS#8 PrivateKeyInfo (version 0) containing a 32-byte seed.
    /// The nonce prefix is always derived from the seed: a 64-byte key's
    /// trailing bytes are not trusted because some formats store a public key there.
    /// </summary>
    private static byte[] SignEdDsa(byte[] data, byte[] privateKeyBytes)
    {
        if (privateKeyBytes.Length == 64)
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
                    nameof(privateKeyBytes));
            }

            var algorithm = privateKeyInfo.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != "1.3.101.112" || algorithm.HasData)
            {
                throw new ArgumentException(
                    "Private key must use Ed25519 OID without parameters.",
                    nameof(privateKeyBytes));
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
                    nameof(privateKeyBytes));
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
                nameof(privateKeyBytes), ex);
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


    /// <summary>
    /// Signs data using HMAC-SHA384 (symmetric).
    /// </summary>
    private static byte[] SignHmacSha384(byte[] data, byte[] key)
    {
        return HMACSHA384.HashData(key, data);
    }

    /// <summary>
    /// Signs data using HMAC-SHA512 (symmetric).
    /// </summary>
    private static byte[] SignHmacSha512(byte[] data, byte[] key)
    {
        return HMACSHA512.HashData(key, data);
    }

    /// <summary>
    /// Signs data using RSA-SHA256 with PSS padding (asymmetric).
    /// Key must be in PKCS#8 PrivateKeyInfo format.
    /// </summary>
    private static byte[] SignPss256(byte[] data, byte[] privateKeyBytes)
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
                    nameof(privateKeyBytes));
            }

            // Validate minimum key size (2048 bits per NIST recommendations)
            const int MinimumRsaKeySize = 2048;
            ArgumentOutOfRangeException.ThrowIfLessThan(rsa.KeySize, MinimumRsaKeySize, nameof(privateKeyBytes));

            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(
                "Invalid RSA private key format. Expected PKCS#8 PrivateKeyInfo format.",
                nameof(privateKeyBytes),
                ex);
        }
    }

    /// <summary>
    /// Signs data using ECDSA-SHA384 with P-384 curve (asymmetric).
    /// Key must be in PKCS#8 PrivateKeyInfo format with P-384 curve.
    /// </summary>
    private static byte[] SignEcdsa384(byte[] data, byte[] privateKeyBytes)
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
                    nameof(privateKeyBytes));
            }

            // Validate curve is P-384 (secp384r1) as required for ES384
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.3.132.0.34") // P-384 OID
            {
                throw new ArgumentException(
                    "ES384 requires P-384 (secp384r1) curve. Provided key uses a different curve.",
                    nameof(privateKeyBytes));
            }

            // .NET emits the JOSE-required IEEE P1363 signature directly.
            // Do not copy or DER-convert the signing result.
            return ecdsa.SignData(data, HashAlgorithmName.SHA384);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            throw new ArgumentException(
                "Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with P-384 curve.",
                nameof(privateKeyBytes),
                ex);
        }
    }

    /// <summary>
    /// Signs data using ECDSA-SHA512 with P-521 curve (asymmetric).
    /// Key must be in PKCS#8 PrivateKeyInfo format with P-521 curve.
    /// </summary>
    private static byte[] SignEcdsa512(byte[] data, byte[] privateKeyBytes)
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
                    nameof(privateKeyBytes));
            }

            // Validate curve is P-521 (secp521r1) as required for ES512
            var parameters = ecdsa.ExportParameters(false);
            if (parameters.Curve.Oid?.Value != "1.3.132.0.35") // P-521 OID
            {
                throw new ArgumentException(
                    "ES512 requires P-521 (secp521r1) curve. Provided key uses a different curve.",
                    nameof(privateKeyBytes));
            }

            // .NET emits the JOSE-required IEEE P1363 signature directly.
            // Do not copy or DER-convert the signing result.
            return ecdsa.SignData(data, HashAlgorithmName.SHA512);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            throw new ArgumentException(
                "Invalid ECDSA private key format. Expected PKCS#8 PrivateKeyInfo format with P-521 curve.",
                nameof(privateKeyBytes),
                ex);
        }
    }

    /// <summary>
    /// Serializes a dictionary to JSON using Utf8JsonWriter for AOT compatibility.
    /// Handles string, number, boolean, and JsonElement values.
    /// </summary>
    private static string SerializeDictionaryBase64Url(Dictionary<string, object> dict)
    {
        var buffer = new ArrayBufferWriter<byte>();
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
                // For any other type, fall back to JsonSerializer.SerializeToElement
                // Suppression: Fallback for edge cases at API boundary (rarely hit).
#pragma warning disable IL2026, IL3050 // JsonSerializer.SerializeToElement fallback
                var element = JsonSerializer.SerializeToElement(value);
#pragma warning restore IL2026, IL3050
                if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(element))
                {
                    throw new ArgumentException(
                        "JWT claim value contains duplicate or invalid JSON object member names.",
                        nameof(value));
                }

                element.WriteTo(writer);
                break;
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

#if NET10_0_OR_GREATER
    /// <summary>
    /// Signs data using ML-DSA-65 post-quantum digital signature algorithm.
    /// Key must be in binary format per FIPS 204.
    /// </summary>
    /// <param name="data">Data to sign.</param>
    /// <param name="privateKeyBytes">ML-DSA-65 private key (~2,560 bytes).</param>
    /// <returns>ML-DSA-65 signature (~3,309 bytes).</returns>
    private static byte[] SignMlDsa65(byte[] data, byte[] privateKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        throw new NotSupportedException(
            "ML-DSA-65 signing requires the HeroCrypt PQC package (pending release).");

        // Expected implementation (when .NET 10 PQC APIs are available):
        // try
        // {
        //     using var mlDsa = MLDsa65.Create();
        //     mlDsa.ImportPrivateKey(privateKeyBytes);
        //     return mlDsa.SignData(data);
        // }
        // catch (CryptographicException ex)
        // {
        //     throw new ArgumentException(
        //         "Invalid ML-DSA-65 private key format. Expected binary format per FIPS 204.",
        //         nameof(privateKeyBytes),
        //         ex);
        // }
    }

    /// <summary>
    /// Signs data using ML-DSA-87 post-quantum digital signature algorithm.
    /// Key must be in binary format per FIPS 204.
    /// </summary>
    /// <param name="data">Data to sign.</param>
    /// <param name="privateKeyBytes">ML-DSA-87 private key (~4,896 bytes).</param>
    /// <returns>ML-DSA-87 signature (~4,627 bytes).</returns>
    private static byte[] SignMlDsa87(byte[] data, byte[] privateKeyBytes)
    {
        // Placeholder for HeroCrypt integration once available
        throw new NotSupportedException(
            "ML-DSA-87 signing requires the HeroCrypt PQC package (pending release).");

        // Expected implementation (when .NET 10 PQC APIs are available):
        // try
        // {
        //     using var mlDsa = MLDsa87.Create();
        //     mlDsa.ImportPrivateKey(privateKeyBytes);
        //     return mlDsa.SignData(data);
        // }
        // catch (CryptographicException ex)
        // {
        //     throw new ArgumentException(
        //         "Invalid ML-DSA-87 private key format. Expected binary format per FIPS 204.",
        //         nameof(privateKeyBytes),
        //         ex);
        // }
    }
#endif
}

