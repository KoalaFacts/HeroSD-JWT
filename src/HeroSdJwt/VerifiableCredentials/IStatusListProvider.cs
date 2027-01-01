namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Resolves a compact Token Status List JWT (<c>statuslist+jwt</c>) for the given status list URI.
/// </summary>
public interface IStatusListProvider
{
    /// <summary>
    /// Retrieves the compact serialized Status List Token JWT referenced by <paramref name="statusListUri"/>.
    /// </summary>
    /// <param name="statusListUri">The absolute URI from <c>status.status_list.uri</c>.</param>
    /// <param name="cancellationToken">A cancellation token for the operation.</param>
    /// <returns>The compact JWT string representing the Status List Token.</returns>
    ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default);
}
