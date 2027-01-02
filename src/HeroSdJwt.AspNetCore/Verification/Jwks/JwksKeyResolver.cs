using HeroSdJwt.Cryptography;
using HeroSdJwt.Cryptography.Jwks;
using HeroSdJwt.Diagnostics;

namespace HeroSdJwt.AspNetCore.Verification.Jwks;

/// <summary>
/// Thread-safe, AOT-compatible RFC 7517 JWKS key resolver with single-flight refresh,
/// <c>Cache-Control: max-age</c> clamping, unknown-<c>kid</c> refresh-storm rate limiting,
/// bounded HTTP reading, and deferred snapshot disposal.
/// </summary>
public sealed class JwksKeyResolver : IJwksKeyResolver
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly JwksKeyResolverOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
#if NET9_0_OR_GREATER
    private readonly Lock _retiredLock = new();
#else
    private readonly object _retiredLock = new();
#endif
    private readonly List<(JwksDocument Document, DateTimeOffset RetireAfterUtc)> _retiredDocuments = [];

    private JwksDocument? _currentDocument;
    private DateTimeOffset _lastRefreshUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _expiresAtUtc = DateTimeOffset.MinValue;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of <see cref="JwksKeyResolver"/>.
    /// </summary>
    public JwksKeyResolver(
        IHttpClientFactory httpClientFactory,
        JwksKeyResolverOptions options,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        _httpClientFactory = httpClientFactory;
        _options = options;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public async ValueTask<SdJwtVerificationKey?> ResolveVerificationKeyAsync(
        string keyId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(keyId);

        var snapshot = await EnsureSnapshotAsync(keyId, cancellationToken).ConfigureAwait(false);
        return snapshot.TryGetVerificationKey(keyId.AsSpan(), out var key) ? key : null;
    }

    /// <inheritdoc />
    public async ValueTask<byte[]?> ResolveKeyBytesAsync(
        string keyId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(keyId);

        var snapshot = await EnsureSnapshotAsync(keyId, cancellationToken).ConfigureAwait(false);
        return snapshot.ResolvePublicKeyBytes(keyId);
    }

    /// <inheritdoc />
    public SdJwtVerificationKey? TryResolveCachedVerificationKey(ReadOnlySpan<char> keyId)
    {
        ThrowIfDisposed();
        var snapshot = Volatile.Read(ref _currentDocument);
        if (snapshot is null)
        {
            return null;
        }

        return snapshot.TryGetVerificationKey(keyId, out var key) ? key : null;
    }

    /// <inheritdoc />
    public byte[]? TryResolveCachedKeyBytes(string keyId)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(keyId);
        var snapshot = Volatile.Read(ref _currentDocument);
        return snapshot?.ResolvePublicKeyBytes(keyId);
    }

    /// <inheritdoc />
    public async Task ForceRefreshAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            _ = await FetchAndSwapAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async ValueTask<JwksDocument> EnsureSnapshotAsync(string keyId, CancellationToken cancellationToken)
    {
        var now = _timeProvider.GetUtcNow();
        var snapshot = Volatile.Read(ref _currentDocument);

        // Fast path: cached snapshot is still fresh and contains the requested key.
        if (snapshot is not null && now < _expiresAtUtc && snapshot.TryGetKey(keyId, out _))
        {
            SdJwtTelemetry.RecordJwksCache("hit");
            return snapshot;
        }

        // Rate-limit unknown-kid misses when the snapshot is still fresh.
        if (snapshot is not null &&
            now < _expiresAtUtc &&
            now - _lastRefreshUtc < _options.MinRefreshInterval)
        {
            SdJwtTelemetry.RecordJwksCache("rate_limited");
            return snapshot;
        }

        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            now = _timeProvider.GetUtcNow();
            snapshot = Volatile.Read(ref _currentDocument);

            // Re-check after acquiring the single-flight lock.
            if (snapshot is not null && now < _expiresAtUtc && snapshot.TryGetKey(keyId, out _))
            {
                SdJwtTelemetry.RecordJwksCache("hit");
                return snapshot;
            }

            if (snapshot is not null &&
                now < _expiresAtUtc &&
                now - _lastRefreshUtc < _options.MinRefreshInterval)
            {
                SdJwtTelemetry.RecordJwksCache("rate_limited");
                return snapshot;
            }

            if (snapshot is not null &&
                now >= _expiresAtUtc &&
                now - _lastRefreshUtc < _options.MinRefreshInterval)
            {
                SdJwtTelemetry.RecordJwksCache("rate_limited");
                return snapshot;
            }

            return await FetchAndSwapAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<JwksDocument> FetchAndSwapAsync(CancellationToken cancellationToken)
    {
        var jwksUri = _options.JwksUri!;
        JwksUriGuard.EnsureAllowedUri(jwksUri, _options);

        var client = _httpClientFactory.CreateClient(_options.HttpClientName);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.RequestTimeout);

        using var request = new HttpRequestMessage(HttpMethod.Get, jwksUri);
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);
        }
        catch
        {
            SdJwtTelemetry.RecordJwksCache("error");
            throw;
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                SdJwtTelemetry.RecordJwksCache("error");
                throw new HttpRequestException(
                    $"JWKS endpoint returned non-success status code {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength is { } contentLength &&
                contentLength > _options.MaxResponseBytes)
            {
                SdJwtTelemetry.RecordJwksCache("error");
                throw new InvalidOperationException(
                    $"JWKS response Content-Length ({contentLength}) exceeds MaxResponseBytes ({_options.MaxResponseBytes}).");
            }

            JwksDocument nextDocument;
            try
            {
                var bytes = await ReadBoundedAsync(response.Content, _options.MaxResponseBytes, timeoutCts.Token)
                    .ConfigureAwait(false);
                nextDocument = JwksParser.Parse(bytes, _options.ParserOptions);
            }
            catch
            {
                SdJwtTelemetry.RecordJwksCache("error");
                throw;
            }

            var now = _timeProvider.GetUtcNow();
            var cacheDuration = ComputeCacheDuration(response);

            var previous = Interlocked.Exchange(ref _currentDocument, nextDocument);
            _lastRefreshUtc = now;
            _expiresAtUtc = now + cacheDuration;

            if (previous is not null)
            {
                RetireAndReap(previous, now);
            }

            SdJwtTelemetry.RecordJwksCache("refresh");
            return nextDocument;
        }
    }

    private TimeSpan ComputeCacheDuration(HttpResponseMessage response)
    {
        if (response.Headers.CacheControl?.MaxAge is { } maxAge && maxAge > TimeSpan.Zero)
        {
            if (maxAge < _options.MinRefreshInterval)
            {
                return _options.MinRefreshInterval;
            }

            if (maxAge > _options.MaxCacheDuration)
            {
                return _options.MaxCacheDuration;
            }

            return maxAge;
        }

        return _options.DefaultCacheDuration;
    }

    private static async Task<byte[]> ReadBoundedAsync(
        HttpContent content,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var output = new MemoryStream();
        var buffer = new byte[Math.Min(8192, maxBytes)];
        var totalRead = 0;

        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException(
                    $"JWKS response body exceeds MaxResponseBytes ({maxBytes}).");
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    private void RetireAndReap(JwksDocument retired, DateTimeOffset now)
    {
        List<JwksDocument>? toDispose = null;
        lock (_retiredLock)
        {
            _retiredDocuments.Add((retired, now + _options.MinRefreshInterval));
            for (var i = _retiredDocuments.Count - 1; i >= 0; i--)
            {
                if (_retiredDocuments[i].RetireAfterUtc <= now)
                {
                    toDispose ??= [];
                    toDispose.Add(_retiredDocuments[i].Document);
                    _retiredDocuments.RemoveAt(i);
                }
            }
        }

        if (toDispose is not null)
        {
            foreach (var doc in toDispose)
            {
                doc.Dispose();
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        var current = Interlocked.Exchange(ref _currentDocument, null);
        current?.Dispose();

        List<JwksDocument> toDispose;
        lock (_retiredLock)
        {
            toDispose = [.. _retiredDocuments.Select(static r => r.Document)];
            _retiredDocuments.Clear();
        }

        foreach (var doc in toDispose)
        {
            doc.Dispose();
        }

        _refreshLock.Dispose();
    }

    private void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
}
