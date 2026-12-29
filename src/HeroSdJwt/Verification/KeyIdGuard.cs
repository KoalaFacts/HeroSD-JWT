using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;

namespace HeroSdJwt.Verification;

/// <summary>
/// Centralized validation for JWT key identifiers (kid) on the verifier side.
/// </summary>
internal static class KeyIdGuard
{
    private const int MAX_KEY_ID_LENGTH = 256;

    /// <summary>
    /// Validates a kid value and throws <see cref="SdJwtException"/> with a specific error code when invalid.
    /// </summary>
    public static void EnsureValid(string? keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        EnsureValid(keyId.AsSpan());
    }

    /// <summary>
    /// Validates a kid span without allocating and throws <see cref="SdJwtException"/> when invalid.
    /// </summary>
    public static void EnsureValid(ReadOnlySpan<char> keyId)
    {
        if (keyId.IsEmpty || keyId.IsWhiteSpace())
        {
            throw new SdJwtException("JWT header contains empty 'kid' claim", ErrorCode.KeyIdEmpty);
        }

        if (keyId.Length > MAX_KEY_ID_LENGTH)
        {
            throw new SdJwtException(
                $"JWT 'kid' length ({keyId.Length}) exceeds maximum allowed length of {MAX_KEY_ID_LENGTH} characters",
                ErrorCode.KeyIdTooLong);
        }

        // Only printable ASCII (32-126) is allowed to prevent control-character injection in logs/metrics.
        for (var i = 0; i < keyId.Length; i++)
        {
            if (keyId[i] is < ' ' or > '~')
            {
                throw new SdJwtException(
                    "JWT 'kid' contains non-printable characters. Only ASCII 32-126 are allowed.",
                    ErrorCode.KeyIdInvalidCharacters);
            }
        }
    }
}
