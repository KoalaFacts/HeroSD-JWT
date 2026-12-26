using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using System.Text.Json;

namespace HeroSdJwt.Presentation;

/// <summary>
/// Parses disclosure documents from base64url-encoded format.
/// </summary>
public class DisclosureParser : IDisclosureParser
{

    /// <summary>
    /// Parses a base64url-encoded disclosure and extracts the disclosure information.
    /// Supports both formats:
    /// - Object property: Base64url(JSON([salt, claim_name, claim_value])) - 3 elements
    /// - Array element: Base64url(JSON([salt, claim_value])) - 2 elements
    /// </summary>
    /// <param name="base64UrlDisclosure">The base64url-encoded disclosure.</param>
    /// <returns>The Disclosure object.</returns>
    public Disclosure Parse(string base64UrlDisclosure)
    {
        ArgumentNullException.ThrowIfNull(base64UrlDisclosure);

        // A disclosure in a verifiable combined presentation cannot exceed
        // the presentation's 64-KiB encoded wire limit. Direct parser callers
        // must reject oversized input before decoding or allocating JSON.
        if (base64UrlDisclosure.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new MalformedDisclosureException(
                $"Disclosure exceeds the maximum encoded length of {Constants.MAX_JWT_SIZE_BYTES} bytes.");
        }

        // Decode from base64url directly to validated UTF-8 bytes to avoid a
        // redundant UTF-16 JSON string allocation and re-encoding during parse.
        byte[] jsonUtf8;
        try
        {
            jsonUtf8 = Base64UrlEncoder.DecodeUtf8Bytes(base64UrlDisclosure);
        }
        catch (SdJwtException ex)
        {
            throw new MalformedDisclosureException("Disclosure contains invalid base64url or UTF-8 encoding", ex);
        }

        // Reject non-canonical base64url (e.g., nonzero unused trailing bits)
        // after decoding so malformed alphabet/padding/empty inputs retain
        // their existing inner-exception contracts.
        if (base64UrlDisclosure.Length > 0 &&
            !Verification.SignatureValidator.HasCanonicalBase64UrlEncoding(base64UrlDisclosure))
        {
            throw new MalformedDisclosureException(
                "Disclosure contains non-canonical base64url encoding.");
        }

        // Parse JSON array
        using var document = ParseJsonDocument(jsonUtf8);
        var jsonArray = document.RootElement;

        if (jsonArray.ValueKind != JsonValueKind.Array)
        {
            throw new MalformedDisclosureException(
                "Disclosure must be a JSON array");
        }

        var arrayLength = jsonArray.GetArrayLength();

        // Per SD-JWT spec section 4.2.4:
        // - 3-element array: [salt, claim_name, claim_value] for object properties
        // - 2-element array: [salt, claim_value] for array elements
        if (arrayLength is not 2 and not 3)
        {
            throw new MalformedDisclosureException(
                "Disclosure must be a JSON array with 2 elements (array element) or 3 elements (object property)");
        }

        var saltElement = jsonArray[0];
        if (saltElement.ValueKind == JsonValueKind.Null)
        {
            throw new MalformedDisclosureException("Disclosure salt cannot be null");
        }

        if (saltElement.ValueKind != JsonValueKind.String)
        {
            throw new MalformedDisclosureException("Disclosure salt must be a string");
        }

        var salt = ReadMetadataString(saltElement, "salt");
        if (salt is null || string.IsNullOrWhiteSpace(salt))
        {
            throw new MalformedDisclosureException("Disclosure salt cannot be empty or whitespace");
        }

        if (arrayLength == 2)
        {
            // Array element disclosure: [salt, claim_value]
            var claimValue = jsonArray[1];
            return CreateValidatedDisclosure(salt, claimName: null, claimValue);
        }
        else
        {
            // Object property disclosure: [salt, claim_name, claim_value]
            var claimNameElement = jsonArray[1];
            if (claimNameElement.ValueKind == JsonValueKind.Null)
            {
                throw new MalformedDisclosureException("Disclosure claim name cannot be null");
            }

            if (claimNameElement.ValueKind != JsonValueKind.String)
            {
                throw new MalformedDisclosureException("Disclosure claim name must be a string");
            }

            var claimName = ReadMetadataString(claimNameElement, "claim name");
            if (claimName is null || string.IsNullOrWhiteSpace(claimName))
            {
                throw new MalformedDisclosureException("Disclosure claim name cannot be empty or whitespace");
            }

            // RFC 9901 Sections 4.1.1 and 4.2.1: _sd_alg is an issuer JWT
            // top-level control, while _sd and ... are digest control members.
            if (claimName is "_sd" or "..." or "_sd_alg")
            {
                throw new MalformedDisclosureException("Disclosure claim name is reserved");
            }

            var claimValue = jsonArray[2];
            return CreateValidatedDisclosure(salt, claimName, claimValue);
        }
    }

    // Disclosure owns and validates its JsonElement. Running a separate recursive
    // member-name scan before construction doubles work for nested claim values;
    // cloning here also duplicates the constructor's ownership step. Convert its
    // validation errors to the parser's existing public exception contract.
    private static Disclosure CreateValidatedDisclosure(
        string salt, string? claimName, JsonElement claimValue)
    {
        try
        {
            return claimName is null
                ? new Disclosure(salt, claimValue)
                : new Disclosure(salt, claimName, claimValue);
        }
        catch (ArgumentException ex)
        {
            throw new MalformedDisclosureException(
                "Disclosure claim value contains duplicate JSON member names or invalid Unicode", ex);
        }
    }

    private static JsonDocument ParseJsonDocument(ReadOnlyMemory<byte> jsonUtf8)
    {
        try
        {
            return JsonDocument.Parse(jsonUtf8);
        }
        catch (JsonException ex)
        {
            throw new MalformedDisclosureException("Disclosure contains malformed JSON", ex);
        }
    }

    private static string? ReadMetadataString(JsonElement element, string fieldName)
    {
        try
        {
            return element.GetString();
        }
        catch (InvalidOperationException)
        {
            // System.Text.Json accepts escaped lone surrogates at parse time,
            // but GetString throws on them. Keep untrusted disclosures within
            // the domain's explicit malformed-input error contract.
            throw new MalformedDisclosureException(
                $"Disclosure {fieldName} contains invalid Unicode");
        }
    }

    /// <summary>
    /// Extracts just the claim name from a disclosure without full parsing.
    /// Returns null for array element disclosures (2-element format).
    /// </summary>
    /// <param name="base64UrlDisclosure">The base64url-encoded disclosure.</param>
    /// <returns>The claim name, or null for array elements.</returns>
    public string? GetClaimName(string base64UrlDisclosure)
    {
        var disclosure = Parse(base64UrlDisclosure);
        return disclosure.ClaimName;
    }
}
