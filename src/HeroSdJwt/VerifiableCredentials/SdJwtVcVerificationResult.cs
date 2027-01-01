using HeroSdJwt.Models;
using System.Collections.ObjectModel;
using System.Text.Json;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Represents the result of verifying an SD-JWT VC presentation and optional Token Status List check.
/// </summary>
public sealed class SdJwtVcVerificationResult
{
    private static readonly IReadOnlyDictionary<string, JsonElement> _emptyClaims =
        new ReadOnlyDictionary<string, JsonElement>(new Dictionary<string, JsonElement>());

    internal SdJwtVcVerificationResult(
        VerificationResult coreResult,
        string? mediaType,
        string? verifiableCredentialType,
        string? vctIntegrity,
        StatusListReference? statusReference,
        TokenStatus? tokenStatus)
    {
        CoreResult = coreResult;
        IsValid = coreResult.IsValid;
        Errors = coreResult.Errors;
        ErrorDetails = coreResult.ErrorDetails;
        DisclosedClaims = coreResult.DisclosedClaims;
        MediaType = mediaType;
        VerifiableCredentialType = verifiableCredentialType;
        VctIntegrity = vctIntegrity;
        StatusReference = statusReference;
        TokenStatus = tokenStatus;
    }

    private SdJwtVcVerificationResult(
        VerificationResult? coreResult,
        ErrorCode error,
        string errorDetails,
        string? mediaType,
        string? verifiableCredentialType,
        string? vctIntegrity,
        StatusListReference? statusReference,
        TokenStatus? tokenStatus)
    {
        CoreResult = coreResult;
        IsValid = false;
        Errors = new ReadOnlyCollection<ErrorCode>([error]);
        ErrorDetails = errorDetails;
        DisclosedClaims = _emptyClaims;
        MediaType = mediaType;
        VerifiableCredentialType = verifiableCredentialType;
        VctIntegrity = vctIntegrity;
        StatusReference = statusReference;
        TokenStatus = tokenStatus;
    }

    /// <summary>
    /// Gets the underlying RFC 9901 core <see cref="VerificationResult"/>, if core verification ran.
    /// </summary>
    public VerificationResult? CoreResult { get; }

    /// <summary>
    /// Gets a value indicating whether both SD-JWT VC and status checks succeeded.
    /// </summary>
    public bool IsValid { get; }

    /// <summary>
    /// Gets the error codes encountered during verification.
    /// </summary>
    public IReadOnlyList<ErrorCode> Errors { get; }

    /// <summary>
    /// Gets optional diagnostic details when <see cref="IsValid"/> is <see langword="false"/>.
    /// </summary>
    public string? ErrorDetails { get; }

    /// <summary>
    /// Gets the verified disclosed claims when <see cref="IsValid"/> is <see langword="true"/>.
    /// </summary>
    public IReadOnlyDictionary<string, JsonElement> DisclosedClaims { get; }

    /// <summary>
    /// Gets the JOSE <c>typ</c> media type extracted from the issuer JWT header.
    /// </summary>
    public string? MediaType { get; }

    /// <summary>
    /// Gets the non-selective <c>vct</c> claim value extracted from the issuer JWT payload.
    /// </summary>
    public string? VerifiableCredentialType { get; }

    /// <summary>
    /// Gets the optional non-selective <c>vct#integrity</c> SRI digest.
    /// </summary>
    public string? VctIntegrity { get; }

    /// <summary>
    /// Gets the parsed <c>status.status_list</c> reference if present.
    /// </summary>
    public StatusListReference? StatusReference { get; }

    /// <summary>
    /// Gets the resolved <see cref="TokenStatus"/> if a status list check was executed.
    /// Populated on both <see cref="TokenStatus.Valid"/> and failure states such as
    /// <see cref="TokenStatus.Invalid"/> or <see cref="TokenStatus.Suspended"/>.
    /// </summary>
    public TokenStatus? TokenStatus { get; }

    internal static SdJwtVcVerificationResult Failure(
        ErrorCode error,
        string details,
        VerificationResult? coreResult = null,
        string? mediaType = null,
        string? vct = null,
        string? vctIntegrity = null,
        StatusListReference? statusReference = null,
        TokenStatus? tokenStatus = null) =>
        new(coreResult, error, details, mediaType, vct, vctIntegrity, statusReference, tokenStatus);
}
