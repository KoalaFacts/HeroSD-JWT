using HeroSdJwt.Primitives;
using HeroSdJwt.Verification.ReplayProtection;
using Microsoft.Extensions.Caching.Distributed;

namespace HeroSdJwt.AspNetCore.Verification.ReplayProtection;

/// <summary>
/// Distributed replay protection backed by an <see cref="IAtomicDistributedCache"/>.
/// Ordinary distributed caches are rejected because read-then-write admission is not atomic.
/// </summary>
public sealed class DistributedJtiCache : IJtiCache
{
    private static readonly byte[] _markerBytes = [1];

    private readonly IAtomicDistributedCache _cache;
    private readonly string _keyPrefix;

    /// <summary>
    /// Creates an adapter that requires backend-atomic create-if-absent with expiration.
    /// </summary>
    /// <param name="cache">A cache implementing <see cref="IAtomicDistributedCache"/>.</param>
    /// <param name="keyPrefix">The shared replay-marker namespace.</param>
    /// <exception cref="ArgumentNullException">The cache is null.</exception>
    /// <exception cref="NotSupportedException">The cache does not expose the atomic capability.</exception>
    public DistributedJtiCache(IDistributedCache cache, string keyPrefix = "sdjwt:jti")
    {
        ArgumentNullException.ThrowIfNull(cache);
        _cache = cache as IAtomicDistributedCache
            ?? throw new NotSupportedException(
                "Distributed replay protection requires IAtomicDistributedCache with backend-atomic " +
                "create-if-absent and TTL. Register an atomic provider or a direct IJtiCache implementation.");
        _keyPrefix = string.IsNullOrWhiteSpace(keyPrefix) ? "sdjwt:jti" : keyPrefix.Trim();
    }

    /// <inheritdoc />
    public async Task<bool> TryAddAsync(
        string issuer,
        string jti,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        ValidateParameters(issuer, jti, ttl);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKey(issuer, jti);

        var added = await _cache.TryAddAsync(key, _markerBytes, ttl, cancellationToken).ConfigureAwait(false);
        // A backend may commit the marker and then ignore caller cancellation.
        // Never report a result from a canceled admission.
        cancellationToken.ThrowIfCancellationRequested();
        return added;
    }

    /// <inheritdoc />
    public async Task<bool> ExistsAsync(
        string issuer,
        string jti,
        CancellationToken cancellationToken = default)
    {
        ValidateKeyParts(issuer, jti);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKey(issuer, jti);
        var value = await _cache.GetAsync(key, cancellationToken).ConfigureAwait(false);
        // A backend may return normally after cancellation. Do not expose
        // its stale answer as a valid replay-marker lookup.
        cancellationToken.ThrowIfCancellationRequested();
        return value != null;
    }

    /// <inheritdoc />
    public async Task RemoveAsync(
        string issuer,
        string jti,
        CancellationToken cancellationToken = default)
    {
        ValidateKeyParts(issuer, jti);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKey(issuer, jti);
        await _cache.RemoveAsync(key, cancellationToken).ConfigureAwait(false);
        // A backend may complete the removal despite caller cancellation.
        // Do not report successful completion of the canceled operation.
        cancellationToken.ThrowIfCancellationRequested();
    }

    private string BuildKey(string issuer, string jti)
    {
        // Length-prefix every component, including the namespace, so embedded colons
        // cannot alias a different (prefix, issuer, jti) tuple. Keep lengths culture-independent.
        return FormattableString.Invariant($"sdjwt:jti:v2:{_keyPrefix.Length}:{_keyPrefix}:{issuer.Length}:{issuer}:{jti.Length}:{jti}");
    }

    private static void ValidateParameters(string issuer, string jti, TimeSpan ttl)
    {
        ValidateKeyParts(issuer, jti);

        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentException("TTL must be greater than zero", nameof(ttl));
        }
    }

    private static void ValidateKeyParts(string issuer, string jti)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(jti);

        if (string.IsNullOrWhiteSpace(issuer))
        {
            throw new ArgumentException("Issuer cannot be empty or whitespace", nameof(issuer));
        }

        if (string.IsNullOrWhiteSpace(jti))
        {
            throw new ArgumentException("JTI cannot be empty or whitespace", nameof(jti));
        }

        if (issuer.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException($"Issuer exceeds maximum allowed length of {Constants.MAX_JWT_SIZE_BYTES}", nameof(issuer));
        }

        if (jti.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException($"JTI exceeds maximum allowed length of {Constants.MAX_JWT_SIZE_BYTES}", nameof(jti));
        }
    }
}
