using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Models;
using HeroSdJwt.Verification;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Presentation;

/// <summary>
/// Maps claim paths (e.g., "address.street") to their corresponding disclosures
/// by analyzing the JWT structure and matching disclosure digests.
/// Per SD-JWT spec, the holder must maintain this mapping for presentation creation.
/// </summary>
/// <remarks>
/// Initializes a new instance of the <see cref="DisclosureClaimPathMapper"/> class with dependencies.
/// </remarks>
public sealed class DisclosureClaimPathMapper(IDigestCalculator digestCalculator, IDisclosureParser disclosureParser) : IDisclosureClaimPathMapper
{
    private const int MAX_NESTING_DEPTH = 64;
    internal static readonly DisclosureClaimPathMapper Shared = new();
    private readonly IDigestCalculator _digestCalculator = digestCalculator ?? throw new ArgumentNullException(nameof(digestCalculator));
    private readonly IDisclosureParser _disclosureParser = disclosureParser ?? throw new ArgumentNullException(nameof(disclosureParser));

    /// <summary>
    /// Initializes a new instance of the <see cref="DisclosureClaimPathMapper"/> class.
    /// </summary>
    public DisclosureClaimPathMapper()
        : this(new DigestCalculator(), new DisclosureParser())
    {
    }

    /// <summary>
    /// Builds a mapping from user-friendly claim paths to disclosure indices.
    /// This enables ToPresentation() to work with nested and array element claims.
    /// </summary>
    /// <param name="sdJwt">The SD-JWT containing JWT and disclosures.</param>
    /// <returns>Dictionary mapping claim paths to disclosure indices.</returns>
    public Dictionary<string, int> BuildClaimPathMapping(SdJwt sdJwt) =>
        BuildClaimPathMapping(sdJwt, nestedPaths: null, structuralNestedPaths: null, structuralArrayElementPaths: null);

    // A dotted top-level claim name is opaque, even if it ends in a familiar
    // short suffix. Record only paths reached through real nested structure.
    // Recompute this provenance only when the holder uses short-name fallback.
    internal IReadOnlyDictionary<string, int> BuildNestedClaimPathMapping(SdJwt sdJwt)
    {
        var nestedPaths = new Dictionary<string, int>(StringComparer.Ordinal);
        _ = BuildClaimPathMapping(sdJwt, nestedPaths, structuralNestedPaths: null, structuralArrayElementPaths: null);
        return nestedPaths;
    }

    internal (Dictionary<string, int> Mapping, HashSet<string> StructuralNestedPaths, HashSet<string> StructuralArrayElementPaths)
        BuildClaimPathMappingWithProvenance(SdJwt sdJwt)
    {
        var structuralNestedPaths = new HashSet<string>(StringComparer.Ordinal);
        var structuralArrayElementPaths = new HashSet<string>(StringComparer.Ordinal);
        var mapping = BuildClaimPathMapping(sdJwt, nestedPaths: null, structuralNestedPaths, structuralArrayElementPaths);
        return (mapping, structuralNestedPaths, structuralArrayElementPaths);
    }

    private Dictionary<string, int> BuildClaimPathMapping(
        SdJwt sdJwt,
        Dictionary<string, int>? nestedPaths,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths)
    {
        ArgumentNullException.ThrowIfNull(sdJwt);

        var disclosureCount = sdJwt.Disclosures.Count;
        var mapping = new Dictionary<string, int>(disclosureCount, StringComparer.Ordinal);

        // Avoid allocating a component per separator. Mapping also runs during
        // issuance, so it must not impose the verifier's token-size policy.
        if (!CompactJwtSplitter.TryFindSeparators(sdJwt.Jwt.AsSpan(), out var firstDot, out var secondDot))
        {
            throw new ArgumentException("Invalid JWT format", nameof(sdJwt));
        }

        var payloadSpan = sdJwt.Jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1);
        if (!SignatureValidator.HasCanonicalBase64UrlEncoding(payloadSpan))
        {
            throw new ArgumentException("JWT payload has invalid base64url encoding.", nameof(sdJwt));
        }

        using var payloadLease = Base64UrlEncoder.DecodeUtf8Pooled(payloadSpan);
        using var payloadDocument = JsonDocument.Parse(payloadLease.Memory);
        var payload = payloadDocument.RootElement;

        // The holder must not derive claim paths from ambiguous issuer JSON.
        // Apply the verifier's duplicate-name policy even for standalone mapping.
        if (payload.ValueKind != JsonValueKind.Object ||
            JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(payload))
        {
            throw new ArgumentException(
                "JWT payload must be an object with unique, valid JSON member names.",
                nameof(sdJwt));
        }

        // The signed payload determines the disclosure hash algorithm.
        // An imported SdJwt's algorithm metadata must agree before mapping.
        var wireAlgorithm = HashAlgorithm.Sha256;
        if (payload.TryGetProperty("_sd_alg", out var sdAlg))
        {
            if (sdAlg.ValueKind != JsonValueKind.String)
            {
                throw new MalformedDisclosureException("The root _sd_alg must be a string.");
            }

            string? declaredAlgorithm;
            try
            {
                declaredAlgorithm = sdAlg.GetString();
            }
            catch (InvalidOperationException ex)
            {
                throw new MalformedDisclosureException("The root _sd_alg contains invalid Unicode.", ex);
            }

            wireAlgorithm = declaredAlgorithm switch
            {
                "sha-256" => HashAlgorithm.Sha256,
                "sha-384" => HashAlgorithm.Sha384,
                "sha-512" => HashAlgorithm.Sha512,
                _ => throw new MalformedDisclosureException("The root _sd_alg is unsupported.")
            };
        }

        if (wireAlgorithm != sdJwt.HashAlgorithm)
        {
            throw new MalformedDisclosureException(
                "The root _sd_alg does not match the SD-JWT hash algorithm.");
        }

        // Build digest-to-disclosure-index map (skip allocation when no disclosures exist)
        Dictionary<string, int>? digestToIndex = null;
        if (disclosureCount > 0)
        {
            digestToIndex = new Dictionary<string, int>(disclosureCount, StringComparer.Ordinal);
            for (int i = 0; i < disclosureCount; i++)
            {
                var digest = _digestCalculator.ComputeDigest(sdJwt.Disclosures[i], sdJwt.HashAlgorithm);
                if (!digestToIndex.TryAdd(digest, i))
                {
                    throw new MalformedDisclosureException("Duplicate disclosure detected in SD-JWT.");
                }
            }
        }

        // RFC 9901 forbids reusing any digest, including decoys and array slots.
        // Digest equality compares decoded bytes, so padded aliases cannot evade this check.
        // Allocate lazily only if the payload actually contains _sd or array placeholders.
        HashSet<Digest>? seenDigests = null;

        // Recursively process payload to find all _sd arrays and map them
        ProcessElement(payload, "", digestToIndex, sdJwt.Disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, sdJwt.HashAlgorithm);

        return mapping;
    }

    /// <summary>
    /// Recursively processes a JSON element to find _sd arrays and build path mappings.
    /// </summary>
    private void ProcessElement(
        JsonElement element,
        string currentPath,
        Dictionary<string, int>? digestToIndex,
        IReadOnlyList<string> disclosures,
        Dictionary<string, int> mapping,
        Dictionary<string, int>? nestedPaths,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths,
        ref HashSet<Digest>? seenDigests,
        HashAlgorithm algorithm,
        int depth = 0)
    {
        if (depth > MAX_NESTING_DEPTH)
        {
            throw new MalformedDisclosureException(
                $"Maximum disclosure nesting depth of {MAX_NESTING_DEPTH} exceeded.");
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            ProcessObject(element, currentPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth);
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            ProcessArray(element, currentPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth);
        }
    }

    /// <summary>
    /// Processes a JSON object to find _sd array and map nested claims.
    /// </summary>
    private void ProcessObject(
        JsonElement obj,
        string currentPath,
        Dictionary<string, int>? digestToIndex,
        IReadOnlyList<string> disclosures,
        Dictionary<string, int> mapping,
        Dictionary<string, int>? nestedPaths,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths,
        ref HashSet<Digest>? seenDigests,
        HashAlgorithm algorithm,
        int depth)
    {
        List<string>? sdDigests = null;

        foreach (var property in obj.EnumerateObject())
        {
            if (property.Name == "_sd")
            {
                // RFC 7800 §3.1: confirmation objects must never carry selectively
                // disclosed members that bypass single-confirmation exclusivity checks.
                if (depth == 1 && currentPath == "cnf")
                {
                    throw new MalformedDisclosureException(
                        "The confirmation (cnf) claim must not contain an _sd array.");
                }

                // The verifier rejects malformed digest metadata. The holder
                // must not silently omit it and derive an incomplete path map.
                if (property.Value.ValueKind != JsonValueKind.Array)
                {
                    throw new MalformedDisclosureException(
                        "An object _sd member must contain an array of digest strings.");
                }

                sdDigests = [];
                foreach (var digest in property.Value.EnumerateArray())
                {
                    if (digest.ValueKind != JsonValueKind.String)
                    {
                        throw new MalformedDisclosureException(
                            "An object _sd array must contain only digest strings.");
                    }

                    sdDigests.Add(ReadDigestString(digest));
                }
            }
            else if (property.Name == "...")
            {
                // RFC 9901 permits this control only as the sole property of
                // an array slot. ProcessArray handles valid placeholders.
                throw new MalformedDisclosureException(
                    "An array element placeholder cannot be used as an ordinary object member.");
            }
            else if (property.Name == "_sd_alg")
            {
                // RFC 9901 permits _sd_alg only at the root of the issuer
                // payload. Do not silently ignore it inside a signed nested
                // object or a referenced Disclosure value.
                if (depth > 0)
                {
                    throw new MalformedDisclosureException(
                        "The _sd_alg member is only permitted at the root issuer payload.");
                }
            }
            else
            {
                // An empty-string property name cannot be represented unambiguously in
                // dotted claim paths and would promote nested _sd disclosures to top-level
                // claims, bypassing root collision checks. Reject if it contains SD controls.
                if (property.Name.Length == 0 && ContainsSdControls(property.Value, depth + 1))
                {
                    throw new MalformedDisclosureException(
                        "An empty-string property name must not contain selective disclosure controls.");
                }

                // Recursively process nested structures
                var newPath = depth == 0
                    ? property.Name
                    : $"{currentPath}.{property.Name}";
                ProcessElement(property.Value, newPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth + 1);
            }
        }

        // Process _sd array if found at this level
        if (sdDigests != null)
        {
            foreach (var digest in sdDigests)
            {
                RejectRepeatedDigestReference(ref seenDigests, digest, algorithm, disclosures.Count);
                if (digestToIndex is not null && digestToIndex.TryGetValue(digest, out var disclosureIndex))
                {
                    // Parse the disclosure to get the claim name and value
                    var disclosure = _disclosureParser.Parse(disclosures[disclosureIndex]);
                    if (disclosure.ClaimName is null)
                    {
                        // Object digests name properties. Array-element disclosures
                        // are only valid behind an array's "..." placeholder.
                        throw new MalformedDisclosureException(
                            "An object digest must reference a three-element Disclosure.");
                    }

                    if (disclosure.ClaimName != null)
                    {
                        // Security-critical registered JWT claims must never be carried in
                        // top-level _sd disclosures, where they would bypass ClaimValidator,
                        // revocation, replay, and confirmation checks.
                        if (depth == 0 && Primitives.Constants.IsReservedClaim(disclosure.ClaimName))
                        {
                            throw new MalformedDisclosureException(
                                "A reserved security-critical claim must not be selectively disclosed at the root level.");
                        }

                        // RFC 9901 Section 7.1 prohibits a disclosure from replacing a
                        // permanently disclosed claim at the same object level.
                        if (obj.TryGetProperty(disclosure.ClaimName, out _))
                        {
                            throw new MalformedDisclosureException(
                                "A disclosed claim cannot replace a permanently disclosed claim.");
                        }

                        // Build the full path: currentPath + claim name
                        var fullPath = depth == 0
                            ? disclosure.ClaimName
                            : $"{currentPath}.{disclosure.ClaimName}";

                        // Add to mapping (including intermediate objects - they're needed for presentations)
                        AddUnambiguousMapping(mapping, fullPath, disclosureIndex);
                        if (structuralNestedPaths is not null && depth > 0)
                        {
                            _ = structuralNestedPaths.Add(fullPath);
                        }

                        // A member literally named "contact.email" is opaque even
                        // beneath "profile": "email" is not its final member name.
                        if (nestedPaths is not null &&
                            depth > 0 &&
                            !disclosure.ClaimName.Contains('.'))
                        {
                            nestedPaths[fullPath] = disclosureIndex;
                        }

                        // Recursively process the disclosure value if it's an object or array
                        // This handles nested _sd arrays within selectively disclosable claims
                        ProcessElement(disclosure.ClaimValue, fullPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth + 1);
                    }
                }
            }
        }
    }

    private static bool ContainsSdControls(JsonElement element, int depth)
    {
        if (depth > MAX_NESTING_DEPTH)
        {
            return true;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Name is "_sd" or "..." or "_sd_alg" || ContainsSdControls(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (ContainsSdControls(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Processes a JSON array to find array element placeholders.
    /// </summary>
    private void ProcessArray(
        JsonElement array,
        string currentPath,
        Dictionary<string, int>? digestToIndex,
        IReadOnlyList<string> disclosures,
        Dictionary<string, int> mapping,
        Dictionary<string, int>? nestedPaths,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths,
        ref HashSet<Digest>? seenDigests,
        HashAlgorithm algorithm,
        int depth)
    {
        var index = 0;
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object &&
                item.TryGetProperty("...", out var digestProp) &&
                digestProp.ValueKind == JsonValueKind.String &&
                HasSingleProperty(item))
            {
                // This is an array element placeholder
                var digest = ReadDigestString(digestProp);
                RejectRepeatedDigestReference(ref seenDigests, digest, algorithm, disclosures.Count);
                if (digestToIndex is not null && digestToIndex.TryGetValue(digest, out var disclosureIndex))
                {
                    // Array element path: "claimName[index]"
                    var arrayPath = $"{currentPath}[{index}]";
                    AddUnambiguousMapping(mapping, arrayPath, disclosureIndex);
                    if (structuralArrayElementPaths is not null)
                    {
                        _ = structuralArrayElementPaths.Add(arrayPath);
                    }
                    // The main mapping already rejects ambiguous collisions.
                    // Repeated identical references need no second entry.
                    _ = nestedPaths?.TryAdd(arrayPath, disclosureIndex);

                    // Recursively process the array element value
                    var disclosure = _disclosureParser.Parse(disclosures[disclosureIndex]);
                    if (disclosure.ClaimName is not null)
                    {
                        throw new MalformedDisclosureException(
                            "An array digest must reference a two-element Disclosure.");
                    }

                    ProcessElement(disclosure.ClaimValue, arrayPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth + 1);
                }
            }
            else
            {
                // Recursively process nested elements
                var newPath = $"{currentPath}[{index}]";
                ProcessElement(item, newPath, digestToIndex, disclosures, mapping, nestedPaths, structuralNestedPaths, structuralArrayElementPaths, ref seenDigests, algorithm, depth + 1);
            }

            index++;
        }
    }

    private static string ReadDigestString(JsonElement element)
    {
        try
        {
            return element.GetString()
                ?? throw new MalformedDisclosureException("An SD-JWT digest value cannot be null.");
        }
        catch (InvalidOperationException ex)
        {
            throw new MalformedDisclosureException("An SD-JWT digest value contains invalid Unicode.", ex);
        }
    }

    private static void RejectRepeatedDigestReference(
        ref HashSet<Digest>? seenDigests, string digest, HashAlgorithm algorithm, int disclosureCount)
    {
        if (!SdJwtVerifier.HasCanonicalDigestEncoding(digest, algorithm))
        {
            throw new MalformedDisclosureException(
                "An SD-JWT digest value has invalid or non-canonical base64url encoding.");
        }

#if NETSTANDARD2_0
        seenDigests ??= [];
#else
        seenDigests ??= [with(Math.Max(4, disclosureCount))];
#endif
        if (!seenDigests.Add(new Digest(digest, algorithm)))
        {
            throw new MalformedDisclosureException(
                "An SD-JWT digest value cannot appear more than once.");
        }
    }

    private static bool HasSingleProperty(JsonElement obj)
    {
        var enumerator = obj.EnumerateObject();
        return enumerator.MoveNext() && !enumerator.MoveNext();
    }

    private static void AddUnambiguousMapping(Dictionary<string, int> mapping, string path, int disclosureIndex)
    {
        if (mapping.TryGetValue(path, out var existingIndex) && existingIndex != disclosureIndex)
        {
            throw new InvalidOperationException(
                $"Ambiguous claim path '{path}' refers to multiple disclosures.");
        }

        mapping[path] = disclosureIndex;
    }
}
