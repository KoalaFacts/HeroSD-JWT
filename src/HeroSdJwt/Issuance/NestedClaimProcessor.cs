using HeroSdJwt.Cryptography;
using HeroSdJwt.Models;
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Issuance;

/// <summary>
/// Processes nested claims and builds objects with selective disclosure at multiple levels.
/// Supports nested _sd arrays within objects per SD-JWT spec.
/// </summary>
internal class NestedClaimProcessor(IDisclosureGenerator disclosureGenerator, IDigestCalculator digestCalculator)
{
    private readonly IDisclosureGenerator _disclosureGenerator = disclosureGenerator;
    private readonly IDigestCalculator _digestCalculator = digestCalculator;

    // Security: Maximum nesting depth to prevent stack overflow attacks
    private const int MAX_NESTING_DEPTH = 10;


    /// <summary>
    /// Processes nested claims and returns modified claims with _sd arrays at appropriate levels.
    /// </summary>
    /// <param name="claims">Original claims dictionary</param>
    /// <param name="nestedClaimPaths">Parsed paths for nested claims (e.g., "address.city")</param>
    /// <param name="hashAlgorithm">Hash algorithm for digests</param>
    /// <param name="disclosures">Output list for generated disclosures</param>
    /// <returns>Modified claims dictionary with nested _sd arrays</returns>
    public Dictionary<string, object> ProcessNestedClaims(
        Dictionary<string, object> claims,
        List<ClaimPath> nestedClaimPaths,
        HashAlgorithm hashAlgorithm,
        List<string> disclosures)
    {
        if (nestedClaimPaths.Count == 0)
        {
            return claims;
        }

        var modifiedClaims = new Dictionary<string, object>(claims);

        // Group nested paths by base name without LINQ allocations.
        var groupedByBase = new Dictionary<string, List<ClaimPath>>(StringComparer.Ordinal);
        for (var i = 0; i < nestedClaimPaths.Count; i++)
        {
            var path = nestedClaimPaths[i];
            if (!groupedByBase.TryGetValue(path.BaseName, out var list))
            {
                list = [];
                groupedByBase[path.BaseName] = list;
            }

            list.Add(path);
        }

        foreach (var (baseName, paths) in groupedByBase)
        {
            if (!claims.TryGetValue(baseName, out var baseValue))
            {
                // Silently ignoring an explicitly requested path can cause an
                // issuer to return a credential with a different disclosure
                // policy than the caller intended.
                throw new ArgumentException(
                    $"Requested nested claim path '{paths[0].OriginalSpec}' has no base claim '{baseName}'.",
                    nameof(nestedClaimPaths));
            }

            // Convert to JsonElement using the signer's AOT-safe Utf8JsonWriter path.
            var baseElement = JwtSigner.ToJsonElement(baseValue, out var baseDoc);
            using (baseDoc)
            {
                if (baseElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException(
                        $"Claim '{baseName}' is specified with nested property syntax (e.g., '{baseName}.property'), " +
                        "but the actual value is not an object.",
                        nameof(nestedClaimPaths));
                }

                // Validate every requested path before generating disclosures.
                // If an intermediate value is a scalar/array or a leaf is absent,
                // the recursive builder would otherwise disclose its whole parent
                // while silently failing to protect the requested leaf.
                EnsureRequestedPathsExist(baseElement, paths);

                // Build modified object with _sd array
                var modifiedObject = BuildObjectWithSelectiveDisclosure(
                    baseElement,
                    paths,
                    hashAlgorithm,
                    disclosures);

                modifiedClaims[baseName] = modifiedObject;
            }
        }

        return modifiedClaims;
    }

    private static void EnsureRequestedPathsExist(JsonElement baseElement, IReadOnlyList<ClaimPath> paths)
    {
        foreach (var path in paths)
        {
            var element = baseElement;
            for (var index = 1; index < path.PathComponents.Length; index++)
            {
                if (element.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException(
                        $"Cannot selectively disclose '{path.OriginalSpec}': " +
                        $"'{path.PathComponents[index - 1]}' is not an object.",
                        nameof(paths));
                }

                if (!element.TryGetProperty(path.PathComponents[index], out var next))
                {
                    throw new ArgumentException(
                        $"Cannot selectively disclose '{path.OriginalSpec}': " +
                        $"property '{path.PathComponents[index]}' does not exist.",
                        nameof(paths));
                }

                element = next;
            }
        }
    }

    /// <summary>
    /// Builds an object with selective disclosure for specified nested paths.
    /// Adds _sd array to the object containing digests for selectively disclosable properties.
    /// Recursively processes multi-level nesting (e.g., "address.geo.lat").
    /// </summary>
    private Dictionary<string, object> BuildObjectWithSelectiveDisclosure(
        JsonElement originalObject,
        List<ClaimPath> nestedPaths,
        HashAlgorithm hashAlgorithm,
        List<string> disclosures,
        int depth = 0)
    {
        // Security: Prevent stack overflow with deeply nested structures
        if (depth > MAX_NESTING_DEPTH)
        {
            throw new ArgumentException($"Maximum nesting depth of {MAX_NESTING_DEPTH} exceeded. This may indicate a malformed or malicious JSON structure.");
        }
        var result = new Dictionary<string, object>();
        var sdDigests = new List<string>();

        // Get all properties from the original object
        var allProperties = new Dictionary<string, JsonElement>();
        foreach (var property in originalObject.EnumerateObject())
        {
            allProperties[property.Name] = property.Value;
        }

        // Group paths by first nested level (e.g., "address.geo.lat" -> "geo")
        var pathsByProperty = new Dictionary<string, List<ClaimPath>>();
        foreach (var path in nestedPaths)
        {
            var firstNestedProperty = path.PathComponents[1];
            if (!pathsByProperty.ContainsKey(firstNestedProperty))
            {
                pathsByProperty[firstNestedProperty] = [];
            }
            pathsByProperty[firstNestedProperty].Add(path);
        }

        foreach (var (propertyName, propertyValue) in allProperties)
        {
            if (pathsByProperty.TryGetValue(propertyName, out var pathsForThisProperty))
            {
                // This property has selective disclosure requirements.
                // Check if there are deeper nested paths (e.g., "address.geo.lat" has depth > 2)
                // and whether this property itself was explicitly requested (depth == 2).
                // Per RFC 9901 §6.2, intermediate objects whose own property name was NOT
                // requested stay inline in the parent so non-selective sibling claims remain visible.
                List<ClaimPath>? shiftedPaths = null;
                var disclosePropertyItself = propertyValue.ValueKind != JsonValueKind.Object;
                if (propertyValue.ValueKind == JsonValueKind.Object)
                {
                    for (var i = 0; i < pathsForThisProperty.Count; i++)
                    {
                        var path = pathsForThisProperty[i];
                        if (path.PathComponents.Length == 2)
                        {
                            disclosePropertyItself = true;
                        }
                        else if (path.PathComponents.Length > 2 && path.NestedPath is not null)
                        {
                            shiftedPaths ??= [];
                            shiftedPaths.Add(ClaimPath.Parse(path.NestedPath));
                        }
                    }
                }

                JsonDocument? ownedDisclosureDoc = null;
                JsonElement valueToDisclose;

                if (shiftedPaths is not null)
                {
                    // Recursively build the nested object (increment depth)
                    var nestedObject = BuildObjectWithSelectiveDisclosure(
                        propertyValue,
                        shiftedPaths,
                        hashAlgorithm,
                        disclosures,
                        depth + 1);

                    if (!disclosePropertyItself)
                    {
                        // RFC 9901 §6.2 structured disclosure: keep intermediate object inline
                        // so non-selective sibling properties remain visible in the signed payload.
                        result[propertyName] = nestedObject;
                        continue;
                    }

                    // RFC 9901 §6.3 recursive disclosure: caller requested the object itself.
                    ownedDisclosureDoc = JwtSigner.SerializeClaimValueDocument(nestedObject);
                    valueToDisclose = ownedDisclosureDoc.RootElement;
                }
                else
                {
                    // Leaf property or simple value - disclose as-is
                    valueToDisclose = propertyValue;
                }

                // Generate disclosure for this property (with potentially modified nested value)
                string disclosure;
                using (ownedDisclosureDoc)
                {
                    disclosure = _disclosureGenerator.GenerateDisclosure(propertyName, valueToDisclose);
                }

                disclosures.Add(disclosure);

                // Compute digest
                var digest = _digestCalculator.ComputeDigest(disclosure, hashAlgorithm);
                sdDigests.Add(digest);

                // Don't add this property to the result object - it's now hidden in disclosure
            }
            else
            {
                // Keep an independent JSON value without a reflection-based roundtrip.
                // Preserve the existing JSON null -> CLR null payload representation.
                result[propertyName] = propertyValue.ValueKind == JsonValueKind.Null ? null! : propertyValue.Clone();
            }
        }

        // Add _sd array if there are selective disclosures, always CSPRNG-shuffled
        // per RFC 9901 §4.2.5 / §9.8 to avoid leaking schema positions.
        if (sdDigests.Count > 0)
        {
            for (var i = sdDigests.Count - 1; i > 0; i--)
            {
                var j = RandomNumberGenerator.GetInt32(i + 1);
                (sdDigests[i], sdDigests[j]) = (sdDigests[j], sdDigests[i]);
            }

            result["_sd"] = sdDigests;
        }

        return result;
    }
}
