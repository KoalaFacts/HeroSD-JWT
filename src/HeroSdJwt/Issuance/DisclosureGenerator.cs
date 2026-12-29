using System.Buffers.Text;
using HeroSdJwt.Models;
using System.Security.Cryptography;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;

namespace HeroSdJwt.Issuance;

/// <summary>
/// Generates disclosure documents with cryptographically secure salts.
/// Supports both object property and array element disclosures.
/// </summary>
public sealed class DisclosureGenerator : IDisclosureGenerator
{

    /// <summary>
    /// Generates a base64url-encoded disclosure for an object property (3-element format).
    /// Format: Base64url(JSON([salt, claim_name, claim_value]))
    /// AOT-compatible: Uses Disclosure.ToJson() with Utf8JsonWriter.
    /// </summary>
    /// <param name="claimName">The name of the claim.</param>
    /// <param name="claimValue">The value of the claim.</param>
    /// <returns>Base64url-encoded disclosure string.</returns>
    public string GenerateDisclosure(string claimName, JsonElement claimValue)
    {
        ArgumentNullException.ThrowIfNull(claimName);

        if (string.IsNullOrWhiteSpace(claimName))
        {
            throw new ArgumentException("Claim name cannot be empty or whitespace.", nameof(claimName));
        }

        // Generate cryptographically secure random salt (128 bits = 16 bytes minimum)
        // Keep the fixed 128-bit random salt off the managed heap. The BCL
        // base64url encoder accepts the span directly, without a byte[] copy.
        Span<byte> saltBytes = stackalloc byte[Constants.MINIMUM_SALT_LENGTH_BYTES];
        RandomNumberGenerator.Fill(saltBytes);

        var salt = Base64Url.EncodeToString(saltBytes);
        CryptographicOperations.ZeroMemory(saltBytes);

        // Create disclosure and serialize to JSON using AOT-compatible method
        var disclosure = new Disclosure(salt, claimName, claimValue);
        // Encode the serialized UTF-8 directly without re-encoding a JSON string.
        return disclosure.ToBase64Url();
    }

    /// <summary>
    /// Generates a base64url-encoded disclosure for an array element (2-element format).
    /// Format: Base64url(JSON([salt, claim_value]))
    /// Per SD-JWT spec section 4.2.4, array elements don't include a claim name.
    /// AOT-compatible: Uses Disclosure.ToJson() with Utf8JsonWriter.
    /// </summary>
    /// <param name="claimValue">The value of the array element.</param>
    /// <returns>Base64url-encoded disclosure string.</returns>
    public string GenerateArrayElementDisclosure(JsonElement claimValue)
    {
        // Generate cryptographically secure random salt (128 bits = 16 bytes minimum)
        // Keep the fixed 128-bit random salt off the managed heap. The BCL
        // base64url encoder accepts the span directly, without a byte[] copy.
        Span<byte> saltBytes = stackalloc byte[Constants.MINIMUM_SALT_LENGTH_BYTES];
        RandomNumberGenerator.Fill(saltBytes);

        var salt = Base64Url.EncodeToString(saltBytes);
        CryptographicOperations.ZeroMemory(saltBytes);

        // Create disclosure and serialize to JSON using AOT-compatible method
        var disclosure = new Disclosure(salt, claimValue);
        // Encode the serialized UTF-8 directly without re-encoding a JSON string.
        return disclosure.ToBase64Url();
    }
}
