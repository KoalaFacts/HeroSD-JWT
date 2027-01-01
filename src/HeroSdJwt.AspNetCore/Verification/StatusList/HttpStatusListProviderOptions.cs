namespace HeroSdJwt.AspNetCore.Verification.StatusList;

/// <summary>
/// Configuration options for <see cref="HttpStatusListProvider"/>.
/// </summary>
public sealed class HttpStatusListProviderOptions
{
    /// <summary>
    /// Gets or sets whether HTTPS is strictly required for status list URIs.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>
    /// Gets or sets whether loopback, link-local, RFC 1918, and other private/special network
    /// addresses are permitted. Defaults to <see langword="false"/> to mitigate SSRF and DNS rebinding.
    /// </summary>
    public bool AllowPrivateNetworkAddresses { get; set; } = false;

    /// <summary>
    /// Gets or sets an optional case-insensitive allow-list of host names permitted for status list fetches.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedHosts { get; set; }

    /// <summary>
    /// Gets or sets the maximum HTTP response body size in bytes.
    /// Defaults to 128 KiB (131,072 bytes). Valid range: 1 to 1,048,576 bytes.
    /// </summary>
    public int MaxResponseBytes { get; set; } = 131_072;

    /// <summary>
    /// Gets or sets the fallback cache duration when no <c>Cache-Control: max-age</c> header is returned.
    /// Defaults to 5 minutes.
    /// </summary>
    public TimeSpan DefaultCacheDuration { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum cache duration clamp applied to <c>Cache-Control: max-age</c>.
    /// Defaults to 24 hours.
    /// </summary>
    public TimeSpan MaxCacheDuration { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Gets or sets the per-request HTTP timeout. Defaults to 10 seconds.
    /// </summary>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the maximum number of distinct status list tokens retained in the in-memory cache.
    /// Defaults to 256.
    /// </summary>
    public int MaxCachedLists { get; set; } = 256;

    /// <summary>
    /// Gets or sets the named <see cref="HttpClient"/> registered with <see cref="IHttpClientFactory"/>.
    /// Defaults to <c>"HeroSdJwt.StatusList"</c>.
    /// </summary>
    public string HttpClientName { get; set; } = "HeroSdJwt.StatusList";

    /// <summary>
    /// Validates all options and throws if configuration is unsafe or inconsistent.
    /// </summary>
    public void Validate()
    {
        if (MaxResponseBytes is < 1 or > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxResponseBytes),
                MaxResponseBytes,
                "MaxResponseBytes must be between 1 and 1,048,576 bytes.");
        }

        if (DefaultCacheDuration < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(DefaultCacheDuration), "DefaultCacheDuration cannot be negative.");
        }

        if (MaxCacheDuration <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxCacheDuration), "MaxCacheDuration must be positive.");
        }

        if (DefaultCacheDuration > MaxCacheDuration)
        {
            throw new ArgumentOutOfRangeException(nameof(DefaultCacheDuration), "DefaultCacheDuration cannot exceed MaxCacheDuration.");
        }

        if (RequestTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(RequestTimeout), "RequestTimeout must be positive.");
        }

        if (MaxCachedLists < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxCachedLists), "MaxCachedLists must be at least 1.");
        }

        if (string.IsNullOrWhiteSpace(HttpClientName))
        {
            throw new ArgumentException("HttpClientName cannot be empty or whitespace.", nameof(HttpClientName));
        }

        if (AllowedHosts is not null)
        {
            foreach (var host in AllowedHosts)
            {
                if (string.IsNullOrWhiteSpace(host))
                {
                    throw new ArgumentException("AllowedHosts cannot contain null, empty, or whitespace entries.", nameof(AllowedHosts));
                }
            }
        }
    }
}
