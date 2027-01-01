namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Constants defined by <c>draft-ietf-oauth-sd-jwt-vc</c> and <c>draft-ietf-oauth-status-list</c>.
/// </summary>
public static class SdJwtVcConstants
{
    /// <summary>
    /// Current JOSE <c>typ</c> media type value for SD-JWT VC credentials (<c>"dc+sd-jwt"</c>).
    /// </summary>
    public const string DEFAULT_MEDIA_TYPE = "dc+sd-jwt";

    /// <summary>
    /// Full MIME media type form for SD-JWT VC credentials (<c>"application/dc+sd-jwt"</c>).
    /// </summary>
    public const string APPLICATION_DEFAULT_MEDIA_TYPE = "application/dc+sd-jwt";

    /// <summary>
    /// Legacy JOSE <c>typ</c> media type value for earlier SD-JWT VC drafts (<c>"vc+sd-jwt"</c>).
    /// </summary>
    public const string LEGACY_MEDIA_TYPE = "vc+sd-jwt";

    /// <summary>
    /// Full MIME media type form for legacy SD-JWT VC drafts (<c>"application/vc+sd-jwt"</c>).
    /// </summary>
    public const string APPLICATION_LEGACY_MEDIA_TYPE = "application/vc+sd-jwt";

    /// <summary>
    /// JOSE <c>typ</c> media type value for Token Status List JWTs (<c>"statuslist+jwt"</c>).
    /// </summary>
    public const string STATUS_LIST_MEDIA_TYPE = "statuslist+jwt";

    /// <summary>
    /// Full MIME media type form for Token Status List JWTs (<c>"application/statuslist+jwt"</c>).
    /// </summary>
    public const string APPLICATION_STATUS_LIST_MEDIA_TYPE = "application/statuslist+jwt";

    /// <summary>
    /// Claim name for the verifiable credential type (<c>"vct"</c>).
    /// </summary>
    public const string VCT_CLAIM_NAME = "vct";

    /// <summary>
    /// Claim name for the optional Subresource Integrity digest of the <c>vct</c> metadata (<c>"vct#integrity"</c>).
    /// </summary>
    public const string VCT_INTEGRITY_CLAIM_NAME = "vct#integrity";

    /// <summary>
    /// Claim name for the status container object (<c>"status"</c>).
    /// </summary>
    public const string STATUS_CLAIM_NAME = "status";

    /// <summary>
    /// Property/claim name for the status list entry (<c>"status_list"</c>).
    /// </summary>
    public const string STATUS_LIST_CLAIM_NAME = "status_list";

    /// <summary>
    /// Property name for the status list token URI inside <c>status.status_list</c> (<c>"uri"</c>).
    /// </summary>
    public const string STATUS_LIST_URI_PROPERTY = "uri";

    /// <summary>
    /// Property name for the status list bitstring index inside <c>status.status_list</c> (<c>"idx"</c>).
    /// </summary>
    public const string STATUS_LIST_INDEX_PROPERTY = "idx";

    /// <summary>
    /// Property name for bit width per status entry inside a status list token (<c>"bits"</c>).
    /// </summary>
    public const string STATUS_LIST_BITS_PROPERTY = "bits";

    /// <summary>
    /// Property name for the base64url-encoded ZLib-compressed bitstring inside a status list token (<c>"lst"</c>).
    /// </summary>
    public const string STATUS_LIST_LIST_PROPERTY = "lst";

    /// <summary>
    /// Optional claim name for cache lifetime in seconds inside a status list token (<c>"ttl"</c>).
    /// </summary>
    public const string STATUS_LIST_TTL_PROPERTY = "ttl";

    private const string APPLICATION_PREFIX = "application/";

    /// <summary>
    /// Strips an optional case-insensitive <c>application/</c> prefix from a JOSE media type string.
    /// </summary>
    internal static string NormalizeMediaType(string mediaType) =>
        mediaType.StartsWith(APPLICATION_PREFIX, StringComparison.OrdinalIgnoreCase)
            ? mediaType[APPLICATION_PREFIX.Length..]
            : mediaType;

    /// <summary>
    /// Determines whether <paramref name="mediaType"/> matches either the current or legacy SD-JWT VC media type.
    /// </summary>
    internal static bool IsVcMediaType(string mediaType)
    {
        var normalized = NormalizeMediaType(mediaType);
        return string.Equals(normalized, DEFAULT_MEDIA_TYPE, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, LEGACY_MEDIA_TYPE, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Determines whether <paramref name="actual"/> matches <paramref name="expected"/>, ignoring ASCII case
    /// and an optional <c>application/</c> prefix per RFC 7515 §4.1.9.
    /// </summary>
    internal static bool MediaTypeMatches(string actual, string expected) =>
        string.Equals(NormalizeMediaType(actual), NormalizeMediaType(expected), StringComparison.OrdinalIgnoreCase);
}
