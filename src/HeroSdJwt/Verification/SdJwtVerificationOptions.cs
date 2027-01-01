using HeroSdJwt.Primitives;
using HeroSdJwt.Verification.Revocation;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Verification;

/// <summary>
/// Configuration options for SD-JWT presentation verification.
/// This class is immutable after construction to prevent race conditions.
/// </summary>
public class SdJwtVerificationOptions
{
    /// <summary>
    /// Gets the maximum allowed clock skew for temporal claim validation.
    /// Default is 5 minutes (300 seconds).
    /// Valid range: 0-300 seconds per constitution requirements.
    /// </summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets whether the issuer-signed JWT must contain an expiration claim.
    /// Defaults to true to reject open-ended credentials. Set to false only
    /// when a trusted application profile enforces validity through a separate
    /// lifetime policy. An exp claim, when present, is always validated.
    /// </summary>
    public bool RequireExpiration { get; init; } = true;

    /// <summary>
    /// Gets whether key binding JWT is required.
    /// When true, presentations without key binding will fail verification.
    /// Default is false (key binding is optional unless explicitly enabled).
    /// </summary>
    public bool RequireKeyBinding { get; init; } = false;

    /// <summary>
    /// Gets the expected issuer (iss claim).
    /// When set, presentations with different issuer will fail verification.
    /// Default is null (issuer not validated).
    /// </summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>
    /// Gets the expected audience (aud claim).
    /// When set, presentations without this audience will fail verification.
    /// Default is null (audience not validated).
    /// </summary>
    public string? ExpectedAudience { get; init; }

    /// <summary>
    /// Gets the set of acceptable audiences (aud claim).
    /// When provided, presentations must contain at least one of these audiences.
    /// Default is null/empty (audience not validated).
    /// </summary>
    public IReadOnlyList<string>? ExpectedAudiences { get; init; }

    /// <summary>
    /// Gets the expected verifier audience for the holder-signed Key Binding JWT.
    /// Required whenever key binding is enabled or a KB-JWT is validated; never
    /// falls back to <see cref="ExpectedAudience"/> or <see cref="ExpectedAudiences"/>.
    /// </summary>
    public string? ExpectedKeyBindingAudience { get; init; }

    /// <summary>
    /// Gets the expected hash algorithm for disclosure digests.
    /// When set, presentations using different hash algorithm will fail verification.
    /// Default is null (any standard algorithm accepted).
    /// </summary>
    public HashAlgorithm? ExpectedHashAlgorithm { get; init; }

    /// <summary>
    /// Gets the expected nonce for key binding JWT validation.
    /// Required whenever key binding is enabled or a KB-JWT is validated.
    /// </summary>
    public string? ExpectedNonce { get; init; }

    /// <summary>
    /// Gets the expected type of verification key. Defaults to Asymmetric to prevent HS*/SPKI confusion.
    /// Set to Symmetric when verifying HMAC-based tokens.
    /// </summary>
    public VerificationKeyType ExpectedKeyType { get; init; } = VerificationKeyType.Asymmetric;

    /// <summary>
    /// Gets the revocation options for token revocation checking.
    /// Revocation is always enabled when a RevocationStore is provided to the verifier.
    /// </summary>
    public RevocationOptions Revocation { get; init; } = new();

    /// <summary>
    /// Validates the options and throws if configuration is invalid.
    /// </summary>
    /// <exception cref="ArgumentException">Thrown when clock skew exceeds maximum allowed value.</exception>
    public void Validate()
    {
        if (ClockSkew < TimeSpan.Zero)
        {
            throw new ArgumentException("Clock skew cannot be negative", nameof(ClockSkew));
        }

        if (ClockSkew > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentException(
                "Clock skew cannot exceed 5 minutes per security requirements",
                nameof(ClockSkew));
        }

        // An undefined numeric enum value (including default(0)) must fail closed.
        // This setting is a security boundary between HS* and asymmetric keys.
        if (ExpectedKeyType is not (VerificationKeyType.Symmetric or VerificationKeyType.Asymmetric))
        {
            throw new ArgumentOutOfRangeException(
                nameof(ExpectedKeyType),
                ExpectedKeyType,
                "Expected key type must be Symmetric or Asymmetric.");
        }

        // Unknown numeric values must not silently select an outage policy.
        // Reject them when constructing the verifier, before handling tokens.
        if (Revocation is { FailureMode: not (RevocationFailureMode.FailClosed or RevocationFailureMode.FailOpen) })
        {
            throw new ArgumentOutOfRangeException(
                nameof(RevocationOptions.FailureMode),
                Revocation.FailureMode,
                "Revocation failure mode must be FailClosed or FailOpen.");
        }

        if (ExpectedHashAlgorithm.HasValue &&
            ExpectedHashAlgorithm.Value is not (HashAlgorithm.Sha256 or HashAlgorithm.Sha384 or HashAlgorithm.Sha512))
        {
            throw new ArgumentOutOfRangeException(
                nameof(ExpectedHashAlgorithm),
                ExpectedHashAlgorithm.Value,
                "Expected hash algorithm must be Sha256, Sha384, or Sha512.");
        }

        if (ExpectedIssuer is not null && string.IsNullOrWhiteSpace(ExpectedIssuer))
        {
            throw new ArgumentException("Expected issuer cannot be empty or whitespace when specified.", nameof(ExpectedIssuer));
        }

        if (ExpectedAudience is not null && string.IsNullOrWhiteSpace(ExpectedAudience))
        {
            throw new ArgumentException("Expected audience cannot be empty or whitespace when specified.", nameof(ExpectedAudience));
        }

        if (ExpectedAudiences is not null)
        {
            foreach (var audience in ExpectedAudiences)
            {
                if (string.IsNullOrWhiteSpace(audience))
                {
                    throw new ArgumentException("Expected audiences cannot contain null, empty, or whitespace entries.", nameof(ExpectedAudiences));
                }
            }
        }

        if (ExpectedKeyBindingAudience is not null && string.IsNullOrWhiteSpace(ExpectedKeyBindingAudience))
        {
            throw new ArgumentException("Expected key binding audience cannot be empty or whitespace when specified.", nameof(ExpectedKeyBindingAudience));
        }

        if (ExpectedNonce is not null && string.IsNullOrWhiteSpace(ExpectedNonce))
        {
            throw new ArgumentException("Expected nonce cannot be empty or whitespace when specified.", nameof(ExpectedNonce));
        }

        if (RequireKeyBinding)
        {
            if (string.IsNullOrWhiteSpace(ExpectedKeyBindingAudience))
            {
                throw new ArgumentException(
                    "Key binding requires ExpectedKeyBindingAudience to identify the verifier.",
                    nameof(ExpectedKeyBindingAudience));
            }

            if (string.IsNullOrWhiteSpace(ExpectedNonce))
            {
                throw new ArgumentException(
                    "Key binding requires an expected nonce value.",
                    nameof(ExpectedNonce));
            }
        }
        else if (ExpectedKeyBindingAudience is not null || ExpectedNonce is not null)
        {
            throw new ArgumentException(
                "RequireKeyBinding must be true when ExpectedKeyBindingAudience or ExpectedNonce is configured to prevent KB-JWT stripping.",
                nameof(RequireKeyBinding));
        }
    }

    /// <summary>
    /// Returns the configured expected audiences, normalized and deduplicated.
    /// Combines the singular ExpectedAudience with the plural ExpectedAudiences.
    /// </summary>
    internal IReadOnlyList<string> GetExpectedAudiences()
    {
        var audiences = new List<string>();

        if (ExpectedAudience is not null && !string.IsNullOrWhiteSpace(ExpectedAudience))
        {
            audiences.Add(ExpectedAudience);
        }

        if (ExpectedAudiences is { Count: > 0 })
        {
            foreach (var audience in ExpectedAudiences)
            {
                if (!string.IsNullOrWhiteSpace(audience))
                {
                    audiences.Add(audience);
                }
            }
        }

        return audiences.Count == 0
            ? Array.Empty<string>()
            : audiences
                .Distinct(StringComparer.Ordinal)
                .ToList();
    }
}
