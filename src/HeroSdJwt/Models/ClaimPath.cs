namespace HeroSdJwt.Models;

/// <summary>
/// Represents a parsed claim path that can include nested properties and array indices.
/// Examples: "email", "address.street", "degrees[1]", "address.geo.coordinates"
/// </summary>
internal readonly struct ClaimPath
{
    /// <summary>
    /// Gets the base claim name (first component before any dot or array index).
    /// Example: "address" from "address.street" or "degrees" from "degrees[1]"
    /// </summary>
    public string BaseName { get; }

    /// <summary>
    /// Gets the array index if this is an array element reference, otherwise null.
    /// Example: 1 from "degrees[1]"
    /// </summary>
    public int? ArrayIndex { get; }

    /// <summary>
    /// Gets the nested property path after the base name (if any).
    /// Example: "street" from "address.street", or "geo.coordinates" from "address.geo.coordinates"
    /// Null if there's no nesting.
    /// </summary>
    public string? NestedPath { get; }

    /// <summary>
    /// Gets the path components split by dots.
    /// Example: ["address", "street"] for "address.street"
    /// </summary>
    public string[] PathComponents { get; }

    /// <summary>
    /// Gets a value indicating whether this represents an array element.
    /// </summary>
    public bool IsArrayElement => ArrayIndex.HasValue;

    /// <summary>
    /// Gets a value indicating whether this represents a nested property.
    /// </summary>
    public bool IsNested => NestedPath != null;

    /// <summary>
    /// Gets the original claim specification.
    /// </summary>
    public string OriginalSpec { get; }

    private ClaimPath(string originalSpec, string baseName, int? arrayIndex, string? nestedPath, string[] pathComponents)
    {
        OriginalSpec = originalSpec;
        BaseName = baseName;
        ArrayIndex = arrayIndex;
        NestedPath = nestedPath;
        PathComponents = pathComponents;
    }

    /// <summary>
    /// Treats an exact top-level JWT member name as a single claim, even when
    /// it is an absolute URI containing characters used by path notation.
    /// </summary>
    internal static ClaimPath ForLiteralTopLevelName(string claimName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(claimName);
        return new ClaimPath(claimName, claimName, null, null, [claimName]);
    }

    /// <summary>
    /// Maximum nesting depth permitted for dotted claim path expressions.
    /// Prevents quadratic memory amplification and stack overflow during reconstruction.
    /// </summary>
    public const int MAX_PATH_DEPTH = 32;

    /// <summary>
    /// Parses a claim specification into a ClaimPath.
    /// Supports formats:
    /// - Simple: "claimName"
    /// - Nested: "address.street", "address.geo.coordinates"
    /// - Array: "degrees[1]"
    /// Note: Nested properties in arrays (e.g., "education[0].institution") not yet supported.
    /// </summary>
    /// <param name="claimSpec">The claim specification string.</param>
    /// <returns>Parsed ClaimPath.</returns>
    /// <exception cref="ArgumentException">Thrown when the format is invalid.</exception>
    public static ClaimPath Parse(string claimSpec)
    {
        ArgumentNullException.ThrowIfNull(claimSpec);

        if (string.IsNullOrWhiteSpace(claimSpec))
        {
            throw new ArgumentException("Claim specification cannot be empty or whitespace.", nameof(claimSpec));
        }

        // Security: Prevent path traversal attacks
        if (claimSpec.Contains("..") || claimSpec.Contains('/') || claimSpec.Contains('\\'))
        {
            throw new ArgumentException($"Invalid claim specification '{claimSpec}': path traversal patterns and path separators are not allowed", nameof(claimSpec));
        }

        // Check for array syntax: claimName[index]
        var openBracket = claimSpec.IndexOf('[');

        if (openBracket == -1)
        {
            // No array syntax - check for nested property (dot notation)
            var dotIndex = claimSpec.IndexOf('.');

            if (dotIndex == -1)
            {
                // Simple claim name without array index or nesting
                return new ClaimPath(claimSpec, claimSpec, null, null, [claimSpec]);
            }
            else
            {
                // Nested property path
                if (dotIndex == 0)
                {
                    throw new ArgumentException($"Invalid claim specification '{claimSpec}': cannot start with '.'", nameof(claimSpec));
                }

                if (dotIndex == claimSpec.Length - 1)
                {
                    throw new ArgumentException($"Invalid claim specification '{claimSpec}': cannot end with '.'", nameof(claimSpec));
                }

                var pathComponents = claimSpec.Split('.');

                if (pathComponents.Length > MAX_PATH_DEPTH)
                {
                    throw new ArgumentException($"Invalid claim specification '{claimSpec}': exceeds maximum path depth of {MAX_PATH_DEPTH}", nameof(claimSpec));
                }

                // Validate each component is non-empty
                foreach (var component in pathComponents)
                {
                    if (string.IsNullOrWhiteSpace(component))
                    {
                        throw new ArgumentException($"Invalid claim specification '{claimSpec}': empty path component", nameof(claimSpec));
                    }
                }

                var baseName = pathComponents[0];
                var nestedPath = claimSpec[(dotIndex + 1)..];

                return new ClaimPath(claimSpec, baseName, null, nestedPath, pathComponents);
            }
        }
        else
        {
            // Array syntax found
            if (openBracket == 0)
            {
                throw new ArgumentException($"Invalid claim specification '{claimSpec}': must have a claim name before '['", nameof(claimSpec));
            }

            var baseName = claimSpec[..openBracket];
            if (string.IsNullOrWhiteSpace(baseName))
            {
                throw new ArgumentException($"Invalid claim specification '{claimSpec}': claim name before '[' cannot be whitespace", nameof(claimSpec));
            }

            // Find closing bracket
            var closeBracket = claimSpec.IndexOf(']', openBracket);
            if (closeBracket == -1)
            {
                throw new ArgumentException($"Invalid claim specification '{claimSpec}': missing closing ']'", nameof(claimSpec));
            }

            // Verify nothing after closing bracket (nested properties in arrays not yet supported)
            if (closeBracket != claimSpec.Length - 1)
            {
                throw new ArgumentException(
                    $"Invalid claim specification '{claimSpec}': nested properties in arrays are not yet supported. " +
                    "Use simple array element syntax like 'degrees[1]'",
                    nameof(claimSpec));
            }

            // Extract and parse index without allocating a substring on .NET 8+.
#if NET8_0_OR_GREATER
            var indexSpan = claimSpec.AsSpan(openBracket + 1, closeBracket - openBracket - 1);
            if (indexSpan.IsWhiteSpace())
#else
            var indexSpan = claimSpec[(openBracket + 1)..closeBracket];
            if (string.IsNullOrWhiteSpace(indexSpan))
#endif
            {
                throw new ArgumentException($"Invalid claim specification '{claimSpec}': array index cannot be empty", nameof(claimSpec));
            }

            if (!int.TryParse(indexSpan, out var index))
            {
                throw new ArgumentException($"Invalid claim specification '{claimSpec}': array index must be a valid integer", nameof(claimSpec));
            }

            ArgumentOutOfRangeException.ThrowIfNegative(index, nameof(index));

            // The presenter maps array paths using the canonical decimal
            // index (e.g. "items[1]"). Accepting aliases like "[01]", "[+1]"
            // or "[ 1]" makes a selector valid during issuance but unusable
            // with the same spelling during presentation.
            var canonicalIndex = indexSpan.Length == 1 || indexSpan[0] != '0';
            foreach (var digit in indexSpan)
            {
                if (digit is < '0' or > '9')
                {
                    canonicalIndex = false;
                    break;
                }
            }

            if (!canonicalIndex)
            {
                throw new ArgumentException(
                    $"Invalid claim specification '{claimSpec}': array index must use canonical ASCII decimal notation.",
                    nameof(claimSpec));
            }

            // Security: Prevent DoS attacks with unreasonably large array indices
            ArgumentOutOfRangeException.ThrowIfGreaterThan(index, 10000, nameof(index));

            return new ClaimPath(claimSpec, baseName, index, null, [baseName]);
        }
    }

    public override string ToString()
    {
        return OriginalSpec;
    }
}
