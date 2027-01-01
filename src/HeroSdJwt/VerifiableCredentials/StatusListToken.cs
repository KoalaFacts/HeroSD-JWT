using HeroSdJwt.Cryptography;
using HeroSdJwt.Primitives;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Represents a verified Token Status List JWT (<c>statuslist+jwt</c>) per <c>draft-ietf-oauth-status-list</c>.
/// </summary>
public sealed class StatusListToken
{
    /// <summary>
    /// Initializes a new instance of <see cref="StatusListToken"/>.
    /// </summary>
    public StatusListToken(
        string? issuer,
        string subject,
        DateTimeOffset issuedAt,
        DateTimeOffset? expiresAt,
        TimeSpan? timeToLive,
        StatusListBitstring bitstring)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        ArgumentNullException.ThrowIfNull(bitstring);

        Issuer = issuer;
        Subject = subject;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
        TimeToLive = timeToLive;
        Bitstring = bitstring;
    }

    /// <summary>
    /// Gets the optional issuer (<c>iss</c>) claim.
    /// </summary>
    public string? Issuer { get; }

    /// <summary>
    /// Gets the subject URI (<c>sub</c>) identifying this Status List Token.
    /// </summary>
    public string Subject { get; }

    /// <summary>
    /// Gets the issued-at timestamp (<c>iat</c>).
    /// </summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>
    /// Gets the optional expiration timestamp (<c>exp</c>).
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; }

    /// <summary>
    /// Gets the optional recommended cache lifetime (<c>ttl</c>).
    /// </summary>
    public TimeSpan? TimeToLive { get; }

    /// <summary>
    /// Gets the decoded status list bitstring.
    /// </summary>
    public StatusListBitstring Bitstring { get; }

    /// <summary>
    /// Creates and signs a Token Status List JWT (<c>typ: "statuslist+jwt"</c>) using a reusable signing key handle.
    /// </summary>
    public static string Create(
        string subjectUri,
        ReadOnlySpan<TokenStatus> statuses,
        int bits,
        SdJwtSigningKey signingKey,
        string? issuer = null,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expiresAt = null,
        TimeSpan? timeToLive = null,
        string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        var payload = BuildPayload(subjectUri, statuses, bits, issuer, issuedAt, expiresAt, timeToLive);
        return new JwtSigner().CreateJwt(payload, signingKey, keyId, SdJwtVcConstants.STATUS_LIST_MEDIA_TYPE);
    }

    /// <summary>
    /// Creates and signs a Token Status List JWT (<c>typ: "statuslist+jwt"</c>) using raw signing key bytes.
    /// </summary>
    public static string Create(
        string subjectUri,
        ReadOnlySpan<TokenStatus> statuses,
        int bits,
        byte[] signingKey,
        SignatureAlgorithm algorithm,
        string? issuer = null,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expiresAt = null,
        TimeSpan? timeToLive = null,
        string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        var payload = BuildPayload(subjectUri, statuses, bits, issuer, issuedAt, expiresAt, timeToLive);
        return new JwtSigner().CreateJwt(payload, signingKey, algorithm, keyId, SdJwtVcConstants.STATUS_LIST_MEDIA_TYPE);
    }

    private static Dictionary<string, object> BuildPayload(
        string subjectUri,
        ReadOnlySpan<TokenStatus> statuses,
        int bits,
        string? issuer,
        DateTimeOffset? issuedAt,
        DateTimeOffset? expiresAt,
        TimeSpan? timeToLive)
    {
        if (string.IsNullOrWhiteSpace(subjectUri) ||
            !Uri.TryCreate(subjectUri, UriKind.Absolute, out var parsedUri) ||
            (!string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(parsedUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Status list subject URI must be an absolute HTTP or HTTPS URI.", nameof(subjectUri));
        }

        if (timeToLive is { } ttl && ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeToLive), "TTL must be positive when specified.");
        }

        var encodedList = StatusListBitstring.Encode(statuses, bits);
        var effectiveIssuedAt = issuedAt ?? DateTimeOffset.UtcNow;

        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["sub"] = subjectUri,
            ["iat"] = effectiveIssuedAt.ToUnixTimeSeconds(),
            [SdJwtVcConstants.STATUS_LIST_CLAIM_NAME] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [SdJwtVcConstants.STATUS_LIST_BITS_PROPERTY] = bits,
                [SdJwtVcConstants.STATUS_LIST_LIST_PROPERTY] = encodedList
            }
        };

        if (issuer is not null && !string.IsNullOrWhiteSpace(issuer))
        {
            payload["iss"] = issuer;
        }

        if (expiresAt is { } exp)
        {
            payload["exp"] = exp.ToUnixTimeSeconds();
        }

        if (timeToLive is { } validTtl)
        {
            payload[SdJwtVcConstants.STATUS_LIST_TTL_PROPERTY] = (long)Math.Ceiling(validTtl.TotalSeconds);
        }

        return payload;
    }
}
