using HeroSdJwt.Cryptography;

namespace HeroSdJwt.AspNetCore.Verification.Jwks;

/// <summary>
/// Resolves and caches verification keys from a remote RFC 7517 JWKS endpoint
/// with single-flight refresh, rate limiting, and deferred handle disposal.
/// </summary>
public interface IJwksKeyResolver : IDisposable
{
    /// <summary>
    /// Resolves a reusable <see cref="SdJwtVerificationKey"/> handle for <paramref name="keyId"/>,
    /// refreshing the cache if expired or rate-limit-eligible on a cache miss.
    /// </summary>
    ValueTask<SdJwtVerificationKey?> ResolveVerificationKeyAsync(
        string keyId,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Resolves a defensive copy of the public key bytes for <paramref name="keyId"/>,
    /// refreshing the cache if expired or rate-limit-eligible on a cache miss.
    /// </summary>
    ValueTask<byte[]?> ResolveKeyBytesAsync(
        string keyId,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Synchronously resolves a cached <see cref="SdJwtVerificationKey"/> handle without performing I/O.
    /// </summary>
    SdJwtVerificationKey? TryResolveCachedVerificationKey(ReadOnlySpan<char> keyId);

    /// <summary>
    /// Synchronously resolves a defensive copy of cached public key bytes without performing I/O.
    /// </summary>
    byte[]? TryResolveCachedKeyBytes(string keyId);

    /// <summary>
    /// Forces an immediate refresh of the remote JWKS snapshot (bypassing TTL and rate-limit cooldown).
    /// </summary>
    Task ForceRefreshAsync(CancellationToken cancellationToken = default);
}
