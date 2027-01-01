using HeroSdJwt.Cryptography.Jwks;

namespace HeroSdJwt.AspNetCore.Verification.Jwks;

/// <summary>
/// Configuration options for <see cref="JwksKeyResolver"/>.
/// </summary>
public sealed class JwksKeyResolverOptions
{
    /// <summary>
    /// Gets or sets the absolute JWKS endpoint URI. Required.
    /// </summary>
    public Uri? JwksUri { get; set; }

    /// <summary>
    /// Gets or sets whether HTTPS is strictly required for <see cref="JwksUri"/>.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>
    /// Gets or sets whether loopback, link-local, RFC 1918, and other private/special network
    /// addresses are allowed. Defaults to <see langword="false"/> to mitigate SSRF and DNS rebinding.
    /// </summary>
    public bool AllowPrivateNetworkAddresses { get; set; } = false;

    /// <summary>
    /// Gets or sets an optional case-insensitive allow-list of host names permitted for <see cref="JwksUri"/>.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedHosts { get; set; }

    /// <summary>
    /// Gets or sets the maximum HTTP response body size in bytes.
    /// Defaults to 256 KiB (262,144 bytes). Valid range: 1,024 to 4,194,304 bytes.
    /// </summary>
    public int MaxResponseBytes { get; set; } = 262_144;

    /// <summary>
    /// Gets or sets the cache lifetime when no <c>Cache-Control: max-age</c> header is returned.
    /// Defaults to 1 hour.
    /// </summary>
    public TimeSpan DefaultCacheDuration { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Gets or sets the maximum cache lifetime clamp applied to <c>Cache-Control: max-age</c>.
    /// Defaults to 24 hours.
    /// </summary>
    public TimeSpan MaxCacheDuration { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Gets or sets the minimum interval between outbound JWKS refresh attempts, protecting
    /// against unknown-<c>kid</c> cache-busting DoS storms. Defaults to 5 minutes.
    /// </summary>
    public TimeSpan MinRefreshInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the per-request HTTP timeout for fetching JWKS documents.
    /// Defaults to 10 seconds.
    /// </summary>
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the <see cref="JwksParserOptions"/> applied when parsing fetched JWKS documents.
    /// </summary>
    public JwksParserOptions ParserOptions { get; set; } = new();

    /// <summary>
    /// Gets or sets the named <see cref="HttpClient"/> registered with <see cref="IHttpClientFactory"/>.
    /// Defaults to <c>"HeroSdJwt.Jwks"</c>.
    /// </summary>
    public string HttpClientName { get; set; } = "HeroSdJwt.Jwks";

    /// <summary>
    /// Validates all options and throws if configuration is unsafe or inconsistent.
    /// </summary>
    public void Validate()
    {
        if (JwksUri is null)
        {
            throw new InvalidOperationException("JwksUri must be configured.");
        }

        JwksUriGuard.EnsureAllowedUri(JwksUri, this);

        if (MaxResponseBytes is < 1024 or > 4_194_304)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxResponseBytes),
                MaxResponseBytes,
                "MaxResponseBytes must be between 1,024 and 4,194,304 bytes.");
        }

        if (MinRefreshInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(MinRefreshInterval), "MinRefreshInterval must be positive.");
        }

        if (DefaultCacheDuration < MinRefreshInterval || DefaultCacheDuration > MaxCacheDuration)
        {
            throw new ArgumentOutOfRangeException(
                nameof(DefaultCacheDuration),
                "DefaultCacheDuration must be between MinRefreshInterval and MaxCacheDuration.");
        }

        if (MaxCacheDuration < MinRefreshInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxCacheDuration),
                "MaxCacheDuration cannot be less than MinRefreshInterval.");
        }

        if (RequestTimeout <= TimeSpan.Zero || RequestTimeout > TimeSpan.FromMinutes(2))
        {
            throw new ArgumentOutOfRangeException(
                nameof(RequestTimeout),
                "RequestTimeout must be positive and no greater than 2 minutes.");
        }

        if (ParserOptions is null)
        {
            throw new InvalidOperationException("ParserOptions must not be null.");
        }

        ParserOptions.Validate();

        if (string.IsNullOrWhiteSpace(HttpClientName))
        {
            throw new InvalidOperationException("HttpClientName must not be blank.");
        }
    }
}
