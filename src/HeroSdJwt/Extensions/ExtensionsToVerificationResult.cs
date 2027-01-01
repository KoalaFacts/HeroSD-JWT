using HeroSdJwt.Internal;
using HeroSdJwt.Models;
using System.Text.Json;

// ReSharper disable once CheckNamespace
#pragma warning disable IDE0130 // Namespace does not match folder structure - intentional for extension methods
namespace HeroSdJwt.Extensions;
#pragma warning restore IDE0130

/// <summary>
/// Extension methods for <see cref="VerificationResult"/> providing claim reconstruction capabilities.
/// </summary>
public static class ExtensionsToVerificationResult
{
    /// <summary>
    /// Reconstructs an array from disclosed array element claims.
    /// </summary>
    /// <param name="result">The verification result containing disclosed claims. Must not be null and IsValid must be true.</param>
    /// <param name="claimName">The base name of the array claim (e.g., "degrees" for "degrees[0]", "degrees[1]"). Must not be null or whitespace.</param>
    /// <returns>
    /// A JsonElement of type JsonValueKind.Array containing disclosed elements at their original indices.
    /// Sparse arrays use null for non-disclosed indices.
    /// Returns null if the claim name does not exist in DisclosedClaims.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown when result is null.</exception>
    /// <exception cref="ArgumentException">Thrown when claimName is null or whitespace.</exception>
    /// <exception cref="InvalidOperationException">Thrown when result.IsValid is false.</exception>
    public static JsonElement? GetDisclosedArray(this VerificationResult result, string claimName)
    {
        ArgumentNullException.ThrowIfNull(result, nameof(result));

        if (string.IsNullOrWhiteSpace(claimName))
        {
            throw new ArgumentException("Claim name cannot be null or whitespace.", nameof(claimName));
        }

        if (!result.IsValid)
        {
            throw new InvalidOperationException("Cannot reconstruct claims from an invalid verification result. IsValid must be true.");
        }

        // Find all array element claims for this base name
        var arrayElements = new Dictionary<int, JsonElement>();
        var maxIndex = -1;
        var arrayPrefix = $"{claimName}[";

        foreach (var (key, value) in result.DisclosedClaims)
        {
            if (result.StructuralArrayElementPaths is not null && !result.StructuralArrayElementPaths.Contains(key))
            {
                continue;
            }

            // Opaque claims (such as URI-named JSON claims) are not array paths.
            if (!key.StartsWith(arrayPrefix, StringComparison.Ordinal) ||
                !TryParseReconstructionPath(key, out var path))
            {
                continue;
            }

            if (path.BaseName == claimName && path.IsArrayElement)
            {
                var index = path.ArrayIndex!.Value;
                arrayElements[index] = value;
                if (index > maxIndex)
                {
                    maxIndex = index;
                }
            }
        }

        // If no array elements found, return null
        if (arrayElements.Count == 0)
        {
            return null;
        }

        // Build sparse array directly with Utf8JsonWriter over a pooled buffer (no intermediate JsonNode/string DOM).
        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartArray();
            for (int i = 0; i <= maxIndex; i++)
            {
                if (arrayElements.TryGetValue(i, out var element))
                {
                    element.WriteTo(writer);
                }
                else
                {
                    writer.WriteNullValue();
                }
            }

            writer.WriteEndArray();
        }

        using var document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }

    /// <summary>
    /// Reconstructs a hierarchical object from disclosed nested property claims.
    /// </summary>
    /// <param name="result">The verification result containing disclosed claims. Must not be null and IsValid must be true.</param>
    /// <param name="claimName">The base name of the object claim (e.g., "address" for "address.street", "address.city"). Must not be null or whitespace.</param>
    /// <returns>
    /// A JsonElement of type JsonValueKind.Object containing disclosed properties in hierarchical structure.
    /// Nested paths are reconstructed as nested objects (e.g., "a.b.c" → { a: { b: { c: value } } }).
    /// Returns null if the claim name does not exist in DisclosedClaims.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown when result is null.</exception>
    /// <exception cref="ArgumentException">Thrown when claimName is null or whitespace.</exception>
    /// <exception cref="InvalidOperationException">Thrown when result.IsValid is false.</exception>
    public static JsonElement? GetDisclosedObject(this VerificationResult result, string claimName)
    {
        ArgumentNullException.ThrowIfNull(result, nameof(result));

        if (string.IsNullOrWhiteSpace(claimName))
        {
            throw new ArgumentException("Claim name cannot be null or whitespace.", nameof(claimName));
        }

        if (!result.IsValid)
        {
            throw new InvalidOperationException("Cannot reconstruct claims from an invalid verification result. IsValid must be true.");
        }

        // Find all nested property claims for this base name
        var nestedProperties = new List<(string[] path, JsonElement value)>();
        var selectedPaths = new HashSet<string>(StringComparer.Ordinal);
        var objectPrefix = $"{claimName}.";

        foreach (var (key, value) in result.DisclosedClaims)
        {
            if (result.StructuralNestedPaths is not null && !result.StructuralNestedPaths.Contains(key))
            {
                continue;
            }

            if (!key.StartsWith(objectPrefix, StringComparison.Ordinal) ||
                !TryParseReconstructionPath(key, out var path))
            {
                continue;
            }

            if (path.BaseName == claimName && path.IsNested)
            {
                nestedProperties.Add((path.PathComponents, value));
                _ = selectedPaths.Add(key);
            }
        }

        // If no nested properties found, return null
        if (nestedProperties.Count == 0)
        {
            return null;
        }

        // Build hierarchical object directly without JsonNode/string round-trips
        // and detect overlapping ancestor/descendant paths in O(total components).
        var rootObject = new Dictionary<string, object>(StringComparer.Ordinal);

        foreach (var (pathComponents, value) in nestedProperties)
        {
            if (pathComponents.Length > ClaimPath.MAX_PATH_DEPTH)
            {
                throw new InvalidOperationException($"Cannot reconstruct claim path exceeding maximum depth of {ClaimPath.MAX_PATH_DEPTH}.");
            }

            var currentObject = rootObject;

            for (int i = 1; i < pathComponents.Length - 1; i++)
            {
                var component = pathComponents[i];

                if (!currentObject.TryGetValue(component, out var existing))
                {
                    var child = new Dictionary<string, object>(StringComparer.Ordinal);
                    currentObject[component] = child;
                    currentObject = child;
                }
                else
                {
                    currentObject = existing is Dictionary<string, object> existingChild
                        ? existingChild
                        : throw new InvalidOperationException("Cannot reconstruct overlapping disclosed claim paths.");
                }
            }

            var leafKey = pathComponents[^1];
            if (currentObject.ContainsKey(leafKey))
            {
                throw new InvalidOperationException("Cannot reconstruct overlapping disclosed claim paths.");
            }

            currentObject[leafKey] = value;
        }

        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            WriteReconstructedObject(writer, rootObject);
        }

        using var document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }

    private static void WriteReconstructedObject(Utf8JsonWriter writer, Dictionary<string, object> obj)
    {
        writer.WriteStartObject();
        foreach (var (key, val) in obj)
        {
            writer.WritePropertyName(key);
            if (val is Dictionary<string, object> child)
            {
                WriteReconstructedObject(writer, child);
            }
            else
            {
                ((JsonElement)val).WriteTo(writer);
            }
        }

        writer.WriteEndObject();
    }

    /// <summary>
    /// Discovers which claims in the verification result can be reconstructed as arrays or objects.
    /// </summary>
    /// <param name="result">The verification result containing disclosed claims. Must not be null and IsValid must be true.</param>
    /// <returns>
    /// A dictionary mapping base claim names to their reconstruction type (Array or Object).
    /// Only includes claims with array or nested structure (excludes simple claims).
    /// Returns an empty dictionary if no reconstructible claims found.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown when result is null.</exception>
    /// <exception cref="InvalidOperationException">Thrown when result.IsValid is false.</exception>
    public static IReadOnlyDictionary<string, ReconstructibleClaimType> GetReconstructibleClaims(this VerificationResult result)
    {
        ArgumentNullException.ThrowIfNull(result, nameof(result));

        if (!result.IsValid)
        {
            throw new InvalidOperationException("Cannot discover claims from an invalid verification result. IsValid must be true.");
        }

        var reconstructible = new Dictionary<string, ReconstructibleClaimType>();

        foreach (var (key, _) in result.DisclosedClaims)
        {
            if (!TryParseReconstructionPath(key, out var path))
            {
                continue;
            }

            // Skip if we've already categorized this base name
            if (reconstructible.ContainsKey(path.BaseName))
            {
                continue;
            }

            // Categorize based on claim type (respecting structural provenance when available)
            if (path.IsArrayElement &&
                (result.StructuralArrayElementPaths is null || result.StructuralArrayElementPaths.Contains(key)))
            {
                reconstructible[path.BaseName] = ReconstructibleClaimType.Array;
            }
            else if (path.IsNested &&
                (result.StructuralNestedPaths is null || result.StructuralNestedPaths.Contains(key)))
            {
                reconstructible[path.BaseName] = ReconstructibleClaimType.Object;
            }
            // else: simple claim, exclude from results
        }

        return reconstructible;
    }

    // Only dotted property and canonical array selectors belong to this convenience
    // API. Arbitrary JSON claim names (including URI claims) remain valid in a
    // verification result and must not stop reconstruction of other claims.
    private static bool TryParseReconstructionPath(string name, out ClaimPath path)
    {
        // RFC 7519 URI claim names (including dotted URNs) are opaque JSON
        // member names, not dotted paths for convenience reconstruction.
        if (Uri.TryCreate(name, UriKind.Absolute, out _))
        {
            path = default;
            return false;
        }

        try
        {
            path = ClaimPath.Parse(name);
            return true;
        }
        catch (ArgumentException)
        {
            path = default;
            return false;
        }
    }
}
