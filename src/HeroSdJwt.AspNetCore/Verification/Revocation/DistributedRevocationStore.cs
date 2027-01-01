using HeroSdJwt.Primitives;
using HeroSdJwt.Verification.Revocation;
using Microsoft.Extensions.Caching.Distributed;

namespace HeroSdJwt.AspNetCore.Verification.Revocation;

/// <summary>
/// Distributed <see cref="IRevocationStore"/> backed by <see cref="IDistributedCache"/> for multi-node deployments.
/// </summary>
public sealed class DistributedRevocationStore : IRevocationStore
{
    private static readonly byte[] _markerBytes = [(byte)'1'];

    private readonly IAtomicRevocationCache _atomicCache;
    private readonly string _keyPrefix;

    /// <summary>
    /// Creates a distributed revocation store backed by an <see cref="IAtomicRevocationCache"/>.
    /// Ordinary <see cref="IDistributedCache"/> instances are rejected fail-closed at construction time.
    /// </summary>
    public DistributedRevocationStore(IDistributedCache cache, string keyPrefix = "sdjwt:revocation")
    {
        ArgumentNullException.ThrowIfNull(cache);
        _atomicCache = cache as IAtomicRevocationCache
            ?? throw new NotSupportedException(
                "Distributed revocation requires IAtomicRevocationCache with backend-atomic " +
                "create-or-extend expiration and permanent marker storage. Register a compliant provider or an IRevocationStore implementation.");
        _keyPrefix = string.IsNullOrWhiteSpace(keyPrefix) ? "sdjwt:revocation" : keyPrefix.Trim();
    }

    /// <inheritdoc />
    public async Task RevokeJtiAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ValidateId(jti, nameof(jti));
        cancellationToken.ThrowIfCancellationRequested();

        // The verifier may accept exp for up to five minutes of clock skew.
        // A revoked token must remain blocked throughout that same window.
        // Convert to UTC and saturate to avoid overflowing the timestamp.
        var utcExpiration = expiresAt.ToUniversalTime();
        var maximumSkew = TimeSpan.FromMinutes(5);
        var latestSafeExpiration = DateTimeOffset.MaxValue - maximumSkew;
        var retentionExpiresAt = utcExpiration > latestSafeExpiration
            ? DateTimeOffset.MaxValue
            : utcExpiration + maximumSkew;

        if (retentionExpiresAt <= DateTimeOffset.UtcNow)
        {
            // The token is no longer acceptable, even with maximum clock skew.
            return;
        }

        var key = BuildJtiKey(jti);
        await _atomicCache.SetOrExtendAsync(
            key, _markerBytes, retentionExpiresAt, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc />
    public async Task<bool> IsJtiRevokedAsync(string jti, CancellationToken cancellationToken = default)
    {
        ValidateId(jti, nameof(jti));
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildJtiKey(jti);
        var value = await _atomicCache.GetAsync(key, cancellationToken).ConfigureAwait(false);
        // A backend can return normally after the caller canceled its read.
        // Never expose that stale result as a revocation decision.
        cancellationToken.ThrowIfCancellationRequested();
        return value != null;
    }

    /// <inheritdoc />
    public async Task RevokeKeyAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKeyIdKey(keyId);
        await _atomicCache.SetPermanentAsync(key, _markerBytes, cancellationToken).ConfigureAwait(false);
        // A backend can commit the revocation despite cancellation.
        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc />
    public async Task<bool> IsKeyRevokedAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKeyIdKey(keyId);
        var value = await _atomicCache.GetAsync(key, cancellationToken).ConfigureAwait(false);
        // A backend can return normally after the caller canceled its read.
        // Never expose that stale result as a revocation decision.
        cancellationToken.ThrowIfCancellationRequested();
        return value != null;
    }

    /// <inheritdoc />
    public async Task UnrevokeKeyAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildKeyIdKey(keyId);
        await _atomicCache.RemoveAsync(key, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc />
    public async Task RevokeUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildUserIdKey(userId);
        await _atomicCache.SetPermanentAsync(key, _markerBytes, cancellationToken).ConfigureAwait(false);
        // A backend can commit the revocation despite cancellation.
        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc />
    public async Task<bool> IsUserRevokedAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildUserIdKey(userId);
        var value = await _atomicCache.GetAsync(key, cancellationToken).ConfigureAwait(false);
        // A backend can return normally after the caller canceled its read.
        // Never expose that stale result as a revocation decision.
        cancellationToken.ThrowIfCancellationRequested();
        return value != null;
    }

    /// <inheritdoc />
    public async Task UnrevokeUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        var key = BuildUserIdKey(userId);
        await _atomicCache.RemoveAsync(key, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <inheritdoc />
    public Task CleanupExpiredEntriesAsync(CancellationToken cancellationToken = default)
    {
        // Even though distributed-cache cleanup is a no-op, callers must not
        // observe success after requesting cancellation.
        cancellationToken.ThrowIfCancellationRequested();

        // Distributed caches handle expiration internally; no-op.
        return Task.CompletedTask;
    }

    private string BuildJtiKey(string jti)
    {
        return FormattableString.Invariant($"sdjwt:revocation:v2:{_keyPrefix.Length}:{_keyPrefix}:jti:{jti.Length}:{jti}");
    }

    private string BuildKeyIdKey(string keyId)
    {
        return FormattableString.Invariant($"sdjwt:revocation:v2:{_keyPrefix.Length}:{_keyPrefix}:kid:{keyId.Length}:{keyId}");
    }

    private string BuildUserIdKey(string userId)
    {
        return FormattableString.Invariant($"sdjwt:revocation:v2:{_keyPrefix.Length}:{_keyPrefix}:sub:{userId.Length}:{userId}");
    }

    private static void ValidateId(string value, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"{paramName} cannot be empty or whitespace", paramName);
        }

        if (value.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException($"{paramName} exceeds maximum allowed length of {Constants.MAX_JWT_SIZE_BYTES}", paramName);
        }
    }
}
