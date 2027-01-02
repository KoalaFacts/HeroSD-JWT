using HeroSdJwt.Cryptography;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Configuration options for <see cref="SdJwtVcVerifier"/>.
/// </summary>
public sealed class SdJwtVcVerificationOptions
{
    /// <summary>
    /// Gets or sets the expected JOSE <c>typ</c> media type. Defaults to <c>"dc+sd-jwt"</c>.
    /// </summary>
    public string ExpectedMediaType { get; init; } = SdJwtVcConstants.DEFAULT_MEDIA_TYPE;

    /// <summary>
    /// Gets or sets whether the legacy <c>"vc+sd-jwt"</c> (and <c>"application/vc+sd-jwt"</c>)
    /// media type is accepted in addition to <see cref="ExpectedMediaType"/>. Defaults to <see langword="false"/>.
    /// </summary>
    public bool AllowLegacyMediaType { get; init; } = false;

    /// <summary>
    /// Gets or sets an optional exact expected <c>vct</c> claim value (ordinal comparison).
    /// </summary>
    public string? ExpectedVct { get; init; }

    /// <summary>
    /// Gets or sets an optional allow-list of acceptable <c>vct</c> claim values (ordinal comparison).
    /// </summary>
    public IReadOnlyCollection<string>? AllowedVcts { get; init; }

    /// <summary>
    /// Gets or sets an optional expected canonical SRI digest for <c>vct#integrity</c>.
    /// Compared in constant time when configured.
    /// </summary>
    public string? ExpectedVctIntegrity { get; init; }

    /// <summary>
    /// Gets or sets whether every credential must carry a <c>status.status_list</c> reference
    /// that is fetched, verified, and confirmed to be <see cref="TokenStatus.Valid"/>.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool RequireStatusCheck { get; init; } = false;

    /// <summary>
    /// Gets or sets whether the Status List Token <c>iss</c> must match the credential's <c>iss</c>
    /// when <see cref="ExpectedStatusListIssuer"/> is not explicitly set. Defaults to <see langword="true"/>.
    /// </summary>
    public bool RequireStatusListIssuerMatch { get; init; } = true;

    /// <summary>
    /// Gets or sets an explicit expected <c>iss</c> for Status List Tokens.
    /// Overrides <see cref="RequireStatusListIssuerMatch"/> when non-null.
    /// </summary>
    public string? ExpectedStatusListIssuer { get; init; }

    /// <summary>
    /// Gets or sets whether fetched Status List Tokens must carry an <c>exp</c> claim.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool RequireStatusListExpiration { get; init; } = false;

    /// <summary>
    /// Gets or sets the behavior when fetching a Status List Token fails due to a provider error.
    /// Defaults to <see cref="RevocationFailureMode.FailClosed"/>.
    /// </summary>
    public RevocationFailureMode StatusListFailureMode { get; init; } = RevocationFailureMode.FailClosed;

    /// <summary>
    /// Gets or sets the maximum allowed compressed status list bitstring size in bytes.
    /// </summary>
    public int MaxStatusListCompressedBytes { get; init; } = StatusListBitstring.DEFAULT_MAX_COMPRESSED_BYTES;

    /// <summary>
    /// Gets or sets the maximum allowed decompressed status list bitstring size in bytes.
    /// </summary>
    public int MaxStatusListDecompressedBytes { get; init; } = StatusListBitstring.DEFAULT_MAX_DECOMPRESSED_BYTES;

    /// <summary>
    /// Gets or sets an optional timestamp override used when validating Status List Token expiration.
    /// </summary>
    public DateTimeOffset? StatusListReferenceTimeUtc { get; init; }

    /// <summary>
    /// Gets or sets optional X.509 <c>x5c</c> certificate chain validation options used by
    /// <see cref="SdJwtVcVerifier.VerifyWithX5cAsync"/> and <see cref="SdJwtVcVerifier.TryVerifyWithX5cAsync"/>.
    /// </summary>
    public X5cValidationOptions? X5cValidation { get; init; }

    /// <summary>
    /// Gets or sets the underlying RFC 9901 SD-JWT verification options.
    /// </summary>
    public SdJwtVerificationOptions CoreOptions { get; init; } = new();

    /// <summary>
    /// Validates all options and throws if configuration is invalid or unsafe.
    /// </summary>
    public void Validate()
    {
        JwtSigner.ValidateMediaType(ExpectedMediaType);

        if (ExpectedVct is not null && string.IsNullOrWhiteSpace(ExpectedVct))
        {
            throw new ArgumentException("ExpectedVct cannot be empty or whitespace.", nameof(ExpectedVct));
        }

        if (AllowedVcts is not null)
        {
            foreach (var vct in AllowedVcts)
            {
                if (string.IsNullOrWhiteSpace(vct))
                {
                    throw new ArgumentException("AllowedVcts cannot contain null, empty, or whitespace entries.", nameof(AllowedVcts));
                }
            }
        }

        if (ExpectedVctIntegrity is not null)
        {
            SdJwtVcIntegrity.ValidateFormat(ExpectedVctIntegrity, nameof(ExpectedVctIntegrity));
        }

        if (ExpectedStatusListIssuer is not null && string.IsNullOrWhiteSpace(ExpectedStatusListIssuer))
        {
            throw new ArgumentException("ExpectedStatusListIssuer cannot be empty or whitespace.", nameof(ExpectedStatusListIssuer));
        }

        if (StatusListFailureMode is not (RevocationFailureMode.FailClosed or RevocationFailureMode.FailOpen))
        {
            throw new ArgumentOutOfRangeException(
                nameof(StatusListFailureMode),
                StatusListFailureMode,
                "StatusListFailureMode must be FailClosed or FailOpen.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxStatusListCompressedBytes, nameof(MaxStatusListCompressedBytes));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxStatusListDecompressedBytes, nameof(MaxStatusListDecompressedBytes));

        X5cValidation?.Validate();

        if (CoreOptions is null)
        {
            throw new ArgumentNullException(nameof(CoreOptions));
        }

        CoreOptions.Validate();
    }
}
