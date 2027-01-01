using System.Text.Json;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Represents a <c>status.status_list</c> reference inside a referenced token (such as an SD-JWT VC).
/// </summary>
public sealed class StatusListReference
{
    /// <summary>
    /// Initializes a new instance of <see cref="StatusListReference"/>.
    /// </summary>
    /// <param name="uri">Absolute HTTP or HTTPS URI identifying the Status List Token.</param>
    /// <param name="index">Non-negative index within the status list bitstring.</param>
    public StatusListReference(Uri uri, int index)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.IsAbsoluteUri ||
            (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Status list URI must be an absolute HTTP or HTTPS URI.", nameof(uri));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(index, nameof(index));
        Uri = uri;
        Index = index;
    }

    /// <summary>
    /// Gets the absolute URI of the Status List Token.
    /// </summary>
    public Uri Uri { get; }

    /// <summary>
    /// Gets the non-negative index into the status list bitstring.
    /// </summary>
    public int Index { get; }

    /// <summary>
    /// Parses a <c>status</c> claim JSON object containing a <c>status_list</c> reference.
    /// </summary>
    /// <param name="statusClaim">The <c>status</c> claim element from the credential payload.</param>
    /// <param name="reference">The parsed reference on success; otherwise <see langword="null"/>.</param>
    /// <param name="error">A descriptive error message on failure; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if valid; otherwise <see langword="false"/>.</returns>
    public static bool TryParse(
        JsonElement statusClaim,
        out StatusListReference? reference,
        out string? error)
    {
        reference = null;
        error = null;

        if (statusClaim.ValueKind != JsonValueKind.Object)
        {
            error = "The 'status' claim must be a JSON object.";
            return false;
        }

        if (!statusClaim.TryGetProperty(SdJwtVcConstants.STATUS_LIST_CLAIM_NAME, out var statusListElement) ||
            statusListElement.ValueKind != JsonValueKind.Object)
        {
            error = "The 'status' claim must contain a 'status_list' JSON object.";
            return false;
        }

        if (!statusListElement.TryGetProperty(SdJwtVcConstants.STATUS_LIST_URI_PROPERTY, out var uriElement) ||
            uriElement.ValueKind != JsonValueKind.String)
        {
            error = "The 'status.status_list.uri' member must be a string.";
            return false;
        }

        var uriString = uriElement.GetString();
        if (string.IsNullOrWhiteSpace(uriString) ||
            !Uri.TryCreate(uriString, UriKind.Absolute, out var uri) ||
            (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)))
        {
            error = "The 'status.status_list.uri' member must be a valid absolute HTTP or HTTPS URI.";
            return false;
        }

        if (!statusListElement.TryGetProperty(SdJwtVcConstants.STATUS_LIST_INDEX_PROPERTY, out var idxElement) ||
            idxElement.ValueKind != JsonValueKind.Number ||
            !idxElement.TryGetInt32(out var index) ||
            index < 0)
        {
            error = "The 'status.status_list.idx' member must be a non-negative 32-bit integer.";
            return false;
        }

        reference = new StatusListReference(uri, index);
        return true;
    }
}
