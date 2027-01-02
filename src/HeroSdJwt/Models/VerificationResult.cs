using System.Collections.ObjectModel;
using System.Text.Json;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Models;

/// <summary>
/// Represents the result of an SD-JWT verification operation.
/// Contains validation status, disclosed claims, and any errors encountered.
/// </summary>
public sealed class VerificationResult
{
    private static readonly IReadOnlyDictionary<string, JsonElement> _emptyClaims =
        new ReadOnlyDictionary<string, JsonElement>(new Dictionary<string, JsonElement>(0, StringComparer.Ordinal));

    /// <summary>
    /// Shared immutable empty provenance set (distinct from <see langword="null"/>, which marks
    /// results constructed via the public constructor without structural provenance tracking).
    /// </summary>
    internal static readonly HashSet<string> EmptyProvenanceSet = [with(StringComparer.Ordinal)];

    private static readonly VerificationResult _validEmpty =
        new(_emptyClaims, EmptyProvenanceSet, EmptyProvenanceSet, cloneClaims: false);
    /// <summary>
    /// Gets a value indicating whether the verification succeeded.
    /// </summary>
    public bool IsValid { get; }

    /// <summary>
    /// Gets the list of error codes encountered during verification.
    /// Empty if IsValid is true.
    /// </summary>
    public IReadOnlyList<ErrorCode> Errors { get; }

    /// <summary>
    /// Gets the disclosed claims from the verified SD-JWT.
    /// Only populated if IsValid is true.
    /// </summary>
    public IReadOnlyDictionary<string, JsonElement> DisclosedClaims { get; }

    /// <summary>
    /// Gets additional error details for debugging.
    /// Only populated when errors occur.
    /// </summary>
    public string? ErrorDetails { get; }

    /// <summary>
    /// Paths mapped through genuine nested JSON objects (depth &gt; 0).
    /// Null when constructed directly via the public constructor.
    /// </summary>
    internal HashSet<string>? StructuralNestedPaths { get; }

    /// <summary>
    /// Paths mapped through genuine JSON array element placeholders.
    /// Null when constructed directly via the public constructor.
    /// </summary>
    internal HashSet<string>? StructuralArrayElementPaths { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="VerificationResult"/> class for a successful verification.
    /// </summary>
    /// <param name="disclosedClaims">The disclosed claims.</param>
    public VerificationResult(IReadOnlyDictionary<string, JsonElement> disclosedClaims)
        : this(disclosedClaims, structuralNestedPaths: null, structuralArrayElementPaths: null)
    {
    }

    internal VerificationResult(
        IReadOnlyDictionary<string, JsonElement> disclosedClaims,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths)
        : this(disclosedClaims, structuralNestedPaths, structuralArrayElementPaths, cloneClaims: true)
    {
    }

    private VerificationResult(
        IReadOnlyDictionary<string, JsonElement> disclosedClaims,
        HashSet<string>? structuralNestedPaths,
        HashSet<string>? structuralArrayElementPaths,
        bool cloneClaims)
    {
        ArgumentNullException.ThrowIfNull(disclosedClaims);

        IReadOnlyDictionary<string, JsonElement> readOnlyClaims;
        if (cloneClaims)
        {
            // A successful result must be a stable record of what was actually
            // verified. Do not expose the caller's mutable dictionary (even through
            // an IReadOnlyDictionary property, which can be cast back to IDictionary).
            var verifiedClaims = new Dictionary<string, JsonElement>(disclosedClaims.Count, StringComparer.Ordinal);
            foreach (var (name, value) in disclosedClaims)
            {
                // Clone borrowed JsonElement values so disposing the source document
                // cannot invalidate a previously successful verification result.
                verifiedClaims.Add(name, value.Clone());
            }

            readOnlyClaims = new ReadOnlyDictionary<string, JsonElement>(verifiedClaims);
        }
        else
        {
            if (disclosedClaims is ReadOnlyDictionary<string, JsonElement> ro)
            {
                readOnlyClaims = ro;
            }
            else if (disclosedClaims is IDictionary<string, JsonElement> dict)
            {
                readOnlyClaims = new ReadOnlyDictionary<string, JsonElement>(dict);
            }
            else
            {
                var copy = new Dictionary<string, JsonElement>(disclosedClaims.Count, StringComparer.Ordinal);
                foreach (var (k, v) in disclosedClaims)
                {
                    copy[k] = v;
                }

                readOnlyClaims = new ReadOnlyDictionary<string, JsonElement>(copy);
            }
        }

        IsValid = true;
        Errors = [];
        DisclosedClaims = readOnlyClaims;
        ErrorDetails = null;
        StructuralNestedPaths = structuralNestedPaths;
        StructuralArrayElementPaths = structuralArrayElementPaths;
    }

    internal static VerificationResult CreateVerifiedEmpty() => _validEmpty;

    internal static VerificationResult CreateVerifiedOwned(
        Dictionary<string, JsonElement> ownedClonedClaims,
        HashSet<string> structuralNestedPaths,
        HashSet<string> structuralArrayElementPaths)
    {
        if (ownedClonedClaims.Count == 0 &&
            structuralNestedPaths.Count == 0 &&
            structuralArrayElementPaths.Count == 0)
        {
            return _validEmpty;
        }

        return new VerificationResult(
            new ReadOnlyDictionary<string, JsonElement>(ownedClonedClaims),
            structuralNestedPaths,
            structuralArrayElementPaths,
            cloneClaims: false);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VerificationResult"/> class for a failed verification.
    /// </summary>
    /// <param name="errors">The list of error codes.</param>
    /// <param name="errorDetails">Optional error details.</param>
    public VerificationResult(IEnumerable<ErrorCode> errors, string? errorDetails = null)
    {
        ArgumentNullException.ThrowIfNull(errors);

        var errorList = errors.ToList();
        if (errorList.Count == 0)
        {
            throw new ArgumentException("At least one error code must be provided for failed verification.", nameof(errors));
        }

        IsValid = false;
        Errors = new ReadOnlyCollection<ErrorCode>(errorList);
        DisclosedClaims = _emptyClaims;
        ErrorDetails = errorDetails;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VerificationResult"/> class for a failed verification with a single error.
    /// </summary>
    /// <param name="error">The error code.</param>
    /// <param name="errorDetails">Optional error details.</param>
    public VerificationResult(ErrorCode error, string? errorDetails = null)
        : this([error], errorDetails)
    {
    }

    /// <summary>
    /// Returns a string representation of this verification result.
    /// </summary>
    public override string ToString()
    {
        return IsValid
            ? $"VerificationResult(Valid, Claims={DisclosedClaims.Count})"
            : $"VerificationResult(Invalid, Errors=[{string.Join(", ", Errors)}])";
    }
}
