using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.VerifiableCredentials;
using System.Collections.Concurrent;
using System.Net.Http.Headers;

namespace HeroSdJwt.AspNetCore.Verification.StatusList;

/// <summary>
/// Thread-safe, AOT-compatible HTTP <see cref="IStatusListProvider"/> reusing <see cref="JwksUriGuard"/>
/// for SSRF/DNS-rebinding protection, bounded streaming reads, single-flight coalescing per URI,
/// and bounded <see cref="TimeProvider"/>-driven caching honoring <c>Cache-Control</c>.
/// </summary>
public sealed class HttpStatusListProvider : IStatusListProvider, IDisposable
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly HttpStatusListProviderOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _uriGates = new(StringComparer.Ordinal);
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of <see cref="HttpStatusListProvider"/>.
    /// </summary>
    public HttpStatusListProvider(
        IHttpClientFactory httpClientFactory,
        HttpStatusListProviderOptions options,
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
    public async ValueTask<string> GetStatusListTokenAsync(
        Uri statusListUri,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(statusListUri);

        // Enforce SSRF, scheme, and host allow-list on every request prior to cache lookup or I/O.
        JwksUriGuard.EnsureAllowedUri(
            statusListUri,
            _options.RequireHttps,
            _options.AllowPrivateNetworkAddresses,
            _options.AllowedHosts);

        var cacheKey = statusListUri.AbsoluteUri;
        var now = _timeProvider.GetUtcNow();
        if (_cache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAtUtc > now)
        {
            SdJwtTelemetry.RecordStatusListCache("hit");
            return cached.Token;
        }

        var gate = GetOrCreateGate(cacheKey);
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();

            now = _timeProvider.GetUtcNow();
            if (_cache.TryGetValue(cacheKey, out cached) && cached.ExpiresAtUtc > now)
            {
                SdJwtTelemetry.RecordStatusListCache("hit");
                return cached.Token;
            }

            string token;
            TimeSpan cacheDuration;
            try
            {
                (token, cacheDuration) = await FetchStatusListAsync(statusListUri, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch
            {
                SdJwtTelemetry.RecordStatusListCache("error");
                throw;
            }

            if (cacheDuration > TimeSpan.Zero)
            {
                StoreInBoundedCache(cacheKey, new CacheEntry(token, _timeProvider.GetUtcNow() + cacheDuration));
                SdJwtTelemetry.RecordStatusListCache("fetch");
            }
            else
            {
                _ = _cache.TryRemove(cacheKey, out _);
                SdJwtTelemetry.RecordStatusListCache("no_store");
            }

            return token;
        }
        finally
        {
            _ = gate.Release();
        }
    }

    private async Task<(string Token, TimeSpan CacheDuration)> FetchStatusListAsync(
        Uri statusListUri,
        CancellationToken cancellationToken)
    {
        var client = _httpClientFactory.CreateClient(_options.HttpClientName);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.RequestTimeout);

        using var request = new HttpRequestMessage(HttpMethod.Get, statusListUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(SdJwtVcConstants.APPLICATION_STATUS_LIST_MEDIA_TYPE));

        using var response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            timeoutCts.Token).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"Status list endpoint returned non-success status code {(int)response.StatusCode}.");
        }

        if (response.Content.Headers.ContentLength is { } contentLength &&
            contentLength > _options.MaxResponseBytes)
        {
            throw new InvalidOperationException(
                $"Status list response Content-Length ({contentLength}) exceeds MaxResponseBytes ({_options.MaxResponseBytes}).");
        }

        var bytes = await ReadBoundedAsync(response.Content, _options.MaxResponseBytes, timeoutCts.Token)
            .ConfigureAwait(false);
        var token = System.Text.Encoding.UTF8.GetString(bytes).Trim();
        if (string.IsNullOrEmpty(token))
        {
            throw new InvalidOperationException("Status list endpoint returned an empty response body.");
        }

        var cacheDuration = ComputeCacheDuration(response);
        return (token, cacheDuration);
    }

    private TimeSpan ComputeCacheDuration(HttpResponseMessage response)
    {
        var cacheControl = response.Headers.CacheControl;
        if (cacheControl is not null)
        {
            if (cacheControl.NoStore || cacheControl.NoCache)
            {
                return TimeSpan.Zero;
            }

            if (cacheControl.MaxAge is { } maxAge)
            {
                if (maxAge <= TimeSpan.Zero)
                {
                    return TimeSpan.Zero;
                }

                return maxAge > _options.MaxCacheDuration ? _options.MaxCacheDuration : maxAge;
            }
        }

        return _options.DefaultCacheDuration > _options.MaxCacheDuration
            ? _options.MaxCacheDuration
            : _options.DefaultCacheDuration;
    }

    private SemaphoreSlim GetOrCreateGate(string cacheKey)
    {
        if (_uriGates.Count >= _options.MaxCachedLists * 2)
        {
            // Keep gate dictionary bounded without disposing semaphores currently held by waiters.
            foreach (var kvp in _uriGates)
            {
                if (!_cache.ContainsKey(kvp.Key) && kvp.Value.CurrentCount == 1)
                {
                    _ = _uriGates.TryRemove(kvp.Key, out _);
                }
            }
        }

        return _uriGates.GetOrAdd(cacheKey, static _ => new SemaphoreSlim(1, 1));
    }

    private void StoreInBoundedCache(string cacheKey, CacheEntry entry)
    {
        if (!_cache.ContainsKey(cacheKey) && _cache.Count >= _options.MaxCachedLists)
        {
            var now = _timeProvider.GetUtcNow();
            string? earliestKey = null;
            var earliestExpiry = DateTimeOffset.MaxValue;

            foreach (var kvp in _cache)
            {
                if (kvp.Value.ExpiresAtUtc <= now)
                {
                    _ = _cache.TryRemove(kvp.Key, out _);
                }
                else if (kvp.Value.ExpiresAtUtc < earliestExpiry)
                {
                    earliestExpiry = kvp.Value.ExpiresAtUtc;
                    earliestKey = kvp.Key;
                }
            }

            if (_cache.Count >= _options.MaxCachedLists && earliestKey is not null)
            {
                _ = _cache.TryRemove(earliestKey, out _);
            }
        }

        _cache[cacheKey] = entry;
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
                    $"Status list response body exceeds MaxResponseBytes ({maxBytes}).");
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _cache.Clear();
        _uriGates.Clear();
    }

    private void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    private readonly record struct CacheEntry(string Token, DateTimeOffset ExpiresAtUtc);
}
