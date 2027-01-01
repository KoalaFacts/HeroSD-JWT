namespace HeroSdJwt.Cryptography.Jwks;

/// <summary>
/// Options controlling <see cref="JwksParser"/> admission limits and key filtering policies.
/// </summary>
public sealed class JwksParserOptions
{
    /// <summary>
    /// Gets the maximum accepted JWKS payload size in UTF-8 bytes.
    /// Defaults to 256 KiB (262,144 bytes). Valid range: 1,024 to 4,194,304 bytes.
    /// </summary>
    public int MaxPayloadBytes { get; init; } = 262_144;

    /// <summary>
    /// Gets the maximum number of key objects allowed in the JWKS <c>keys</c> array.
    /// Defaults to 64. Valid range: 1 to 512.
    /// </summary>
    public int MaxKeys { get; init; } = 64;

    /// <summary>
    /// Gets whether symmetric (<c>kty: "oct"</c>) keys are permitted in the JWKS.
    /// Defaults to <see langword="false"/> to prevent public-JWKS HMAC algorithm confusion.
    /// </summary>
    public bool AllowSymmetricKeys { get; init; } = false;

    /// <summary>
    /// Gets whether non-signature keys (<c>use: "enc"</c> or <c>key_ops</c> without <c>"verify"</c>)
    /// are skipped instead of throwing. Defaults to <see langword="true"/>.
    /// </summary>
    public bool SkipNonSignatureKeys { get; init; } = true;

    /// <summary>
    /// Gets whether unsupported key types, curves, or algorithms are skipped instead of throwing.
    /// Security violations (private key members, duplicate <c>kid</c>, duplicate JSON members,
    /// invalid UTF-16, or disallowed symmetric keys) always throw regardless of this setting.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool SkipUnsupportedKeys { get; init; } = true;

    /// <summary>
    /// Validates option ranges and throws <see cref="ArgumentOutOfRangeException"/> if invalid.
    /// </summary>
    public void Validate()
    {
        if (MaxPayloadBytes is < 1024 or > 4_194_304)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxPayloadBytes),
                MaxPayloadBytes,
                "MaxPayloadBytes must be between 1,024 and 4,194,304 bytes.");
        }

        if (MaxKeys is < 1 or > 512)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxKeys),
                MaxKeys,
                "MaxKeys must be between 1 and 512.");
        }
    }
}
