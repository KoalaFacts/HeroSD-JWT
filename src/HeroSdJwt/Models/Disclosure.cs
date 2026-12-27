using HeroSdJwt.Encoding;
using HeroSdJwt.Internal;
using HeroSdJwt.Verification;
using System.Text.Json;

namespace HeroSdJwt.Models;

/// <summary>
/// Represents a single disclosure in an SD-JWT.
/// A disclosure can be either:
/// - Object property: [salt, claim_name, claim_value] (3-element array)
/// - Array element: [salt, claim_value] (2-element array)
/// Immutable value type for thread safety. Clones incoming JSON values to avoid
/// depending on the lifetime of a caller-owned JsonDocument.
/// </summary>
public readonly struct Disclosure : IEquatable<Disclosure>
{
    /// <summary>
    /// Gets the cryptographically random salt (128+ bits recommended).
    /// Base64url-encoded string.
    /// </summary>
    public string Salt { get; }

    /// <summary>
    /// Gets the name of the claim being disclosed.
    /// Null for array element disclosures (2-element format).
    /// </summary>
    public string? ClaimName { get; }

    /// <summary>
    /// Gets the value of the claim being disclosed.
    /// Can be any JSON-serializable type.
    /// </summary>
    public JsonElement ClaimValue { get; }

    /// <summary>
    /// Gets a value indicating whether this is an array element disclosure (2-element format).
    /// True for array elements, false for object properties.
    /// </summary>
    public bool IsArrayElement => ClaimName == null;

    /// <summary>
    /// Initializes a new instance of the <see cref="Disclosure"/> struct for an object property (3-element format).
    /// </summary>
    /// <param name="salt">The cryptographic salt (base64url-encoded).</param>
    /// <param name="claimName">The claim name.</param>
    /// <param name="claimValue">The claim value.</param>
    /// <exception cref="ArgumentNullException">Thrown when salt or claimName is null.</exception>
    /// <exception cref="ArgumentException">Thrown when salt or claimName is empty or whitespace, or claimName is reserved.</exception>
    public Disclosure(string salt, string claimName, JsonElement claimValue)
    {
        ArgumentNullException.ThrowIfNull(salt);
        ArgumentNullException.ThrowIfNull(claimName);

        if (string.IsNullOrWhiteSpace(salt))
        {
            throw new ArgumentException("Salt cannot be empty or whitespace.", nameof(salt));
        }

        ValidateUtf16(salt, nameof(salt));

        if (string.IsNullOrWhiteSpace(claimName))
        {
            throw new ArgumentException("Claim name cannot be empty or whitespace.", nameof(claimName));
        }

        ValidateUtf16(claimName, nameof(claimName));

        // Protocol controls are never object-property disclosure names.
        // Guard the shared model constructor so public generators and direct
        // callers cannot create disclosures the parser must reject.
        if (claimName is "_sd" or "_sd_alg" or "...")
        {
            throw new ArgumentException("Claim name is reserved for SD-JWT protocol controls.", nameof(claimName));
        }

        Salt = salt;
        ClaimName = claimName;
        ClaimValue = CloneValidatedClaimValue(claimValue);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Disclosure"/> struct for an array element (2-element format).
    /// </summary>
    /// <param name="salt">The cryptographic salt (base64url-encoded).</param>
    /// <param name="claimValue">The claim value.</param>
    /// <exception cref="ArgumentNullException">Thrown when salt is null.</exception>
    /// <exception cref="ArgumentException">Thrown when salt is empty or whitespace.</exception>
    public Disclosure(string salt, JsonElement claimValue)
    {
        ArgumentNullException.ThrowIfNull(salt);

        if (string.IsNullOrWhiteSpace(salt))
        {
            throw new ArgumentException("Salt cannot be empty or whitespace.", nameof(salt));
        }

        ValidateUtf16(salt, nameof(salt));

        Salt = salt;
        ClaimName = null;
        ClaimValue = CloneValidatedClaimValue(claimValue);
    }

    // Utf8JsonWriter would replace an unpaired surrogate when signing a
    // disclosure. Reject it so neither the salt nor the claim name changes
    // between the caller's input and the authenticated JSON bytes.
    private static void ValidateUtf16(string value, string parameterName)
    {
        for (var i = 0; i < value.Length; i++)
        {
            var codeUnit = value[i];
            if (!char.IsSurrogate(codeUnit))
            {
                continue;
            }

            if (!char.IsHighSurrogate(codeUnit) ||
                i + 1 == value.Length ||
                !char.IsLowSurrogate(value[i + 1]))
            {
                throw new ArgumentException(
                    "Disclosure metadata contains invalid UTF-16.",
                    parameterName);
            }

            i++; // Skip the low surrogate of a valid Unicode scalar.
        }
    }

    private static JsonElement CloneValidatedClaimValue(JsonElement claimValue)
    {
        // Undefined is not a JSON value. Reject it at the public API boundary
        // instead of leaking JsonElement.Clone's InvalidOperationException.
        if (claimValue.ValueKind == JsonValueKind.Undefined)
        {
            throw new ArgumentException(
                "Disclosure claim value must be a defined JSON value.",
                nameof(claimValue));
        }

        // The parser and verifier reject ambiguous member names. Keep direct
        // constructors and generators from producing unusable disclosures.
        if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(claimValue))
        {
            throw new ArgumentException(
                "Disclosure claim value contains duplicate JSON member names or invalid Unicode.",
                nameof(claimValue));
        }

        return claimValue.Clone();
    }

    /// <summary>
    /// Returns the JSON array representation of this disclosure.
    /// Format: [salt, claim_name, claim_value] for object properties (3-element)
    /// or [salt, claim_value] for array elements (2-element).
    /// AOT-compatible: Uses Utf8JsonWriter instead of reflection-based serialization.
    /// </summary>
    /// <returns>JSON string representation.</returns>
    public string ToJson()
    {
        using var buffer = PooledByteBufferWriter.Rent(256);
        WriteUtf8(buffer);
        return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    // The issuer needs the encoded disclosure, not an intermediate JSON string.
    // Encode the writer's UTF-8 bytes directly to avoid a string/byte[] round trip.
    internal string ToBase64Url()
    {
        using var buffer = PooledByteBufferWriter.Rent(256);
        WriteUtf8(buffer);
        return Base64UrlEncoder.Encode(buffer.WrittenSpan);
    }

    private void WriteUtf8(PooledByteBufferWriter buffer)
    {
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartArray();
        writer.WriteStringValue(Salt);

        if (!IsArrayElement)
        {
            // Object property disclosure: [salt, claim_name, claim_value]
            writer.WriteStringValue(ClaimName);
        }

        // Write the JsonElement value
        ClaimValue.WriteTo(writer);

        writer.WriteEndArray();
        writer.Flush();
    }

    /// <inheritdoc/>
    public bool Equals(Disclosure other)
    {
        return Salt == other.Salt &&
               ClaimName == other.ClaimName &&
               ClaimValue.ValueKind == other.ClaimValue.ValueKind &&
               string.Equals(GetNormalizedClaimValue(), other.GetNormalizedClaimValue(), StringComparison.Ordinal);
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj)
    {
        return obj is Disclosure other && Equals(other);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        return HashCode.Combine(Salt, ClaimName, ClaimValue.ValueKind, GetNormalizedClaimValue());
    }

    private string GetNormalizedClaimValue()
    {
        if (ClaimValue.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
        {
            return ClaimValue.ToString();
        }

        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            ClaimValue.WriteTo(writer);
        }

        return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>
    /// Determines whether two <see cref="Disclosure"/> instances are equal.
    /// </summary>
    public static bool operator ==(Disclosure left, Disclosure right)
    {
        return left.Equals(right);
    }

    /// <summary>
    /// Determines whether two <see cref="Disclosure"/> instances are not equal.
    /// </summary>
    public static bool operator !=(Disclosure left, Disclosure right)
    {
        return !left.Equals(right);
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        // A diagnostic string must not leak the random salt or private claim
        // name when application logging formats a Disclosure implicitly.
        if (Salt is null)
        {
            return "Disclosure(Uninitialized)";
        }

        return IsArrayElement
            ? "Disclosure(ArrayElement)"
            : "Disclosure(ObjectProperty)";
    }
}
