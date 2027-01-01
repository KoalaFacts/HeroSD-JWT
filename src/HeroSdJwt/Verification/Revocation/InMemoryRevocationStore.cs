using HeroSdJwt.Primitives;
namespace HeroSdJwt.Verification.Revocation;

/// <summary>
/// In-memory implementation of <see cref="IRevocationStore"/> for single-process scenarios.
/// Uses concurrent dictionaries for thread-safe operations and automatic cleanup timer.
/// </summary>
/// <remarks>
/// <para>
/// **Performance Characteristics**:
/// - Lookups: O(1) average case via hash table
/// - Memory: ~80 bytes per revoked JTI entry
/// - Throughput: 10,000+ lookups/sec per core
/// </para>
/// <para>
/// **Automatic Cleanup**: Expired JTI entries are removed every 5 minutes via background timer.
/// </para>
/// <para>
/// **Thread Safety**: All operations are thread-safe using ConcurrentDictionary.
/// </para>
/// <para>
/// **Scalability Limits**: Suitable for single-instance deployments with &lt;100k active revocations.
/// For distributed scenarios, implement custom <see cref="IRevocationStore"/> with Redis/SQL.
/// </para>
/// </remarks>
public sealed class InMemoryRevocationStore : IRevocationStore, IDisposable
{
    /// <summary>
    /// Default maximum number of active entries allowed per revocation dimension (JTI, key ID, and user ID).
    /// </summary>
    public const int DEFAULT_MAX_ENTRIES = 100_000;

    // Storage for revoked JTIs with expiration times
    private readonly Dictionary<string, DateTimeOffset> _revokedJtis = [];

    // Storage for revoked key IDs (no expiration, manual cleanup only)
    private readonly Dictionary<string, DateTimeOffset> _revokedKeys = [];

    // Storage for revoked user IDs (no expiration, manual cleanup only)
    private readonly Dictionary<string, DateTimeOffset> _revokedUsers = [];

#if NET9_0_OR_GREATER
    private readonly Lock _sync = new();
#else
    private readonly object _sync = new();
#endif
    private readonly int _maxEntries;

    // Background cleanup loop for automatic cleanup of expired JTI entries
    private readonly CancellationTokenSource _cleanupCts = new();
    private readonly Task _cleanupTask;
    private bool _disposed;

    // Cleanup interval (default: 5 minutes)
    private static readonly TimeSpan _cleanupInterval = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryRevocationStore"/> class
    /// with <see cref="DEFAULT_MAX_ENTRIES"/> capacity per revocation dimension.
    /// Starts the background cleanup timer.
    /// </summary>
    public InMemoryRevocationStore()
        : this(DEFAULT_MAX_ENTRIES)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryRevocationStore"/> class
    /// with a bounded capacity per revocation dimension.
    /// </summary>
    /// <param name="maxEntries">Maximum number of active entries per dimension (JTI, key ID, user ID).</param>
    public InMemoryRevocationStore(int maxEntries)
    {
        if (maxEntries <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries), maxEntries, "Maximum entries must be greater than zero.");
        }

        _maxEntries = maxEntries;
        using (ExecutionContext.SuppressFlow())
        {
            _cleanupTask = RunCleanupLoopAsync(_cleanupCts.Token);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // JTI Revocation Implementation
    // ═══════════════════════════════════════════════════════════════════════

    /// <inheritdoc />
    public Task RevokeJtiAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ValidateId(jti, nameof(jti));

        cancellationToken.ThrowIfCancellationRequested();

        // A repeated revocation must never shorten an existing live marker.
        // Otherwise an earlier expiry supplied by a concurrent caller could
        // cause cleanup to re-admit a credential that is still revoked.
        // The verifier may accept exp for up to five minutes of clock skew.
        // A revoked token must remain blocked throughout that same window.
        // Convert to UTC and saturate to avoid overflowing the timestamp.
        var utcExpiration = expiresAt.ToUniversalTime();
        var maximumSkew = TimeSpan.FromMinutes(5);
        var latestSafeExpiration = DateTimeOffset.MaxValue - maximumSkew;
        var retentionExpiresAt = utcExpiration > latestSafeExpiration
            ? DateTimeOffset.MaxValue
            : utcExpiration + maximumSkew;

        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            ThrowIfDisposed();

            if (retentionExpiresAt <= now)
            {
                return Task.CompletedTask;
            }

            if (_revokedJtis.TryGetValue(jti, out var previousExpiry))
            {
                if (retentionExpiresAt > previousExpiry)
                {
                    _revokedJtis[jti] = retentionExpiresAt;
                }

                return Task.CompletedTask;
            }

            if (_revokedJtis.Count >= _maxEntries)
            {
                CleanupExpiredJtisLocked(now);
                if (_revokedJtis.Count >= _maxEntries)
                {
                    throw new InvalidOperationException(
                        "In-memory revocation store JTI capacity reached; refusing to evict active revocations.");
                }
            }

            _revokedJtis[jti] = retentionExpiresAt;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsJtiRevokedAsync(string jti, CancellationToken cancellationToken = default)
    {
        ValidateId(jti, nameof(jti));
        cancellationToken.ThrowIfCancellationRequested();

        // Expiration is effective at read time, not only when the five-minute
        // background cleanup removes the dictionary entry. Match the semantics
        // of distributed stores that expire revocation markers on read.
        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            ThrowIfDisposed();
            return Task.FromResult(_revokedJtis.TryGetValue(jti, out var expiresAt) && expiresAt > now);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Key ID Revocation Implementation
    // ═══════════════════════════════════════════════════════════════════════

    /// <inheritdoc />
    public Task RevokeKeyAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        var revokedAt = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            ThrowIfDisposed();

            if (!_revokedKeys.ContainsKey(keyId) && _revokedKeys.Count >= _maxEntries)
            {
                throw new InvalidOperationException(
                    "In-memory revocation store key capacity reached; refusing to evict active revocations.");
            }

            _revokedKeys[keyId] = revokedAt;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsKeyRevokedAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            ThrowIfDisposed();
            return Task.FromResult(_revokedKeys.ContainsKey(keyId));
        }
    }

    /// <inheritdoc />
    public Task UnrevokeKeyAsync(string keyId, CancellationToken cancellationToken = default)
    {
        KeyIdValidator.Validate(keyId);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            ThrowIfDisposed();
            _ = _revokedKeys.Remove(keyId);
        }

        return Task.CompletedTask;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // User ID Revocation Implementation
    // ═══════════════════════════════════════════════════════════════════════

    /// <inheritdoc />
    public Task RevokeUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        var revokedAt = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            ThrowIfDisposed();

            if (!_revokedUsers.ContainsKey(userId) && _revokedUsers.Count >= _maxEntries)
            {
                throw new InvalidOperationException(
                    "In-memory revocation store user capacity reached; refusing to evict active revocations.");
            }

            _revokedUsers[userId] = revokedAt;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsUserRevokedAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            ThrowIfDisposed();
            return Task.FromResult(_revokedUsers.ContainsKey(userId));
        }
    }

    /// <inheritdoc />
    public Task UnrevokeUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            ThrowIfDisposed();
            _ = _revokedUsers.Remove(userId);
        }

        return Task.CompletedTask;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Cleanup Implementation
    // ═══════════════════════════════════════════════════════════════════════

    /// <inheritdoc />
    public Task CleanupExpiredEntriesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_sync)
        {
            ThrowIfDisposed();
            CleanupExpiredJtisLocked(DateTimeOffset.UtcNow);
        }

        return Task.CompletedTask;
    }

    private void CleanupExpiredJtisLocked(DateTimeOffset now)
    {
#if NETSTANDARD
        List<string>? expired = null;
        foreach (var entry in _revokedJtis)
        {
            if (entry.Value <= now)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                _ = _revokedJtis.Remove(key);
            }
        }
#else
        foreach (var entry in _revokedJtis)
        {
            if (entry.Value <= now)
            {
                _ = _revokedJtis.Remove(entry.Key);
            }
        }
#endif
    }

    // Called only while holding _sync.
    // A disposed revocation store must not return a potentially stale allow
    // decision or accept writes after its background maintenance has stopped.
    private void ThrowIfDisposed()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(InMemoryRevocationStore));
        }
    }

    private static void ValidateId(string value, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value, paramName);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"{paramName} cannot be empty or whitespace", paramName);
        }

        if (value.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new ArgumentException($"{paramName} exceeds maximum allowed length of {Constants.MAX_JWT_SIZE_BYTES}", paramName);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // IDisposable Implementation
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Disposes the background cleanup timer and releases resources.
    /// </summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _revokedJtis.Clear();
            _revokedKeys.Clear();
            _revokedUsers.Clear();
        }

        _cleanupCts.Cancel();
        try
        {
            // Dispose is synchronous; wait for the background loop to finish before releasing resources.
            _cleanupTask.GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            // expected during disposal
        }
        _cleanupCts.Dispose();
    }

    private async Task RunCleanupLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timer = new PeriodicTimer(_cleanupInterval);
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                await CleanupExpiredEntriesAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // graceful shutdown
        }
        catch (ObjectDisposedException)
        {
            // Disposal can race a timer tick between its cancellation check
            // and the public cleanup guard. Do not let Dispose fault.
        }
    }
}
