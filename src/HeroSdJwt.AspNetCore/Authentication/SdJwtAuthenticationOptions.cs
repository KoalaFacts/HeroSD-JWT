using HeroSdJwt.Cryptography;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;

namespace HeroSdJwt.AspNetCore.Authentication;

/// <summary>
/// Options for configuring SD-JWT authentication in ASP.NET Core.
/// </summary>
public class SdJwtAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// Gets or sets the complete verification policy for this authentication scheme.
    /// </summary>
    /// <remarks>
    /// The handler derives a verifier for this policy from the request-scoped registered
    /// <see cref="ISdJwtVerifier"/>. Custom verifier implementations must also implement
    /// <see cref="ISdJwtVerifierFactory"/>; otherwise authentication fails closed. The factory
    /// must apply these options while retaining customized validators, replay and revocation services.
    /// Existing <see cref="SdJwtVerifier"/> registrations support this contract automatically.
    /// </remarks>
    public SdJwtVerificationOptions VerificationOptions { get; set; } = new SdJwtVerificationOptions
    {
        ClockSkew = TimeSpan.FromMinutes(5),
        RequireKeyBinding = false,
        ExpectedKeyType = VerificationKeyType.Asymmetric
    };

    /// <summary>
    /// Gets or sets the key resolver function.
    /// This function is called to resolve the verification key based on the key ID (kid) from the JWT header.
    /// Required if JWTs contain a 'kid' header parameter.
    /// </summary>
    /// <remarks>
    /// The resolver should return the appropriate verification key (public key or shared secret) for the given key ID.
    /// Return null if the key ID is not recognized.
    /// </remarks>
    public KeyResolver? KeyResolver { get; set; }

    /// <summary>
    /// Gets or sets the fallback verification key.
    /// Used when the JWT does not contain a 'kid' header parameter.
    /// This supports backward compatibility with systems that don't implement key rotation.
    /// </summary>
    public byte[]? FallbackKey { get; set; }

    /// <summary>
    /// Gets or sets an optional asynchronous key resolver returning a reusable, algorithm-pinned
    /// <see cref="SdJwtVerificationKey"/> handle for the JWT's <c>kid</c> header without blocking.
    /// </summary>
    public Func<string, CancellationToken, ValueTask<SdJwtVerificationKey?>>? AsyncKeyResolver { get; set; }

    /// <summary>
    /// Gets or sets whether the authentication handler resolves keys asynchronously using the
    /// DI-registered <c>IJwksKeyResolver</c> (configured via <c>AddSdJwtJwksKeyResolver</c>).
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool UseJwksKeyResolver { get; set; } = false;

    /// <summary>
    /// Gets or sets optional SD-JWT VC (<c>draft-ietf-oauth-sd-jwt-vc</c>) verification settings.
    /// When configured, incoming tokens are verified via <see cref="SdJwtVcVerifier"/> using
    /// <see cref="VerificationOptions"/> as <see cref="SdJwtVcVerificationOptions.CoreOptions"/>,
    /// enforcing JOSE <c>typ</c>, non-selective <c>vct</c>, optional <c>vct#integrity</c>,
    /// optional <c>x5c</c> chain validation, and optional Token Status List checks via DI-registered
    /// <see cref="IStatusListProvider"/>.
    /// </summary>
    public SdJwtVcVerificationOptions? VerifiableCredential { get; set; }

    /// <summary>
    /// Gets or sets the name of the authorization header scheme.
    /// Default is "Bearer".
    /// The authentication handler will look for tokens in the format: "Bearer {token}".
    /// </summary>
    public string TokenScheme { get; set; } = SdJwtAuthenticationDefaults.BEARER_SCHEME;

    /// <summary>
    /// Gets or sets whether to save the verified SD-JWT token in the AuthenticationProperties.
    /// Default is false.
    /// When true, the original presentation string can be accessed via context.Properties.
    /// </summary>
    public bool SaveToken { get; set; } = false;

    /// <summary>
    /// Gets or sets the claim type to use for the user's name.
    /// Default is "name" (standard JWT claim).
    /// This claim will be used to populate HttpContext.User.Identity.Name.
    /// </summary>
    public string NameClaimType { get; set; } = "name";

    /// <summary>
    /// Gets or sets the claim type to use for the user's role.
    /// Default is "role" (standard JWT claim).
    /// This claim will be used for role-based authorization.
    /// </summary>
    public string RoleClaimType { get; set; } = "role";

    /// <summary>
    /// Validates the configuration and throws if invalid.
    /// Called by ASP.NET Core during authentication handler initialization.
    /// </summary>
    public override void Validate()
    {
        base.Validate();

        // Reject an absent verification policy during configuration, before
        // the authentication handler tries to use it for a live request.
        if (VerificationOptions is null)
        {
            throw new InvalidOperationException("VerificationOptions must be configured.");
        }

        VerificationOptions.Validate();

        VerifiableCredential?.Validate();

        // This value is both an Authorization scheme and part of a
        // WWW-Authenticate header. HTTP auth-scheme uses RFC 9110 token syntax.
        if (!IsValidHttpToken(TokenScheme))
        {
            throw new InvalidOperationException("TokenScheme must be a valid HTTP authentication token.");
        }

        // Validate key configuration
        var hasKeySource =
            KeyResolver != null ||
            FallbackKey != null ||
            AsyncKeyResolver != null ||
            UseJwksKeyResolver ||
            VerifiableCredential?.X5cValidation != null;
        if (!hasKeySource)
        {
            throw new InvalidOperationException(
                "Either KeyResolver or FallbackKey must be configured. " +
                "Provide a KeyResolver for key rotation support, or FallbackKey for simple scenarios.");
        }
    }

    private static bool IsValidHttpToken(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (var character in value)
        {
            var isLetterOrDigit =
                character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9';

            if (!isLetterOrDigit && !"!#$%&'*+-.^_`|~".Contains(character))
            {
                return false;
            }
        }

        return true;
    }
}
