using HeroSdJwt.Cryptography;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.AspNetCore.Verification.ReplayProtection;
using HeroSdJwt.AspNetCore.Verification.Revocation;
using HeroSdJwt.AspNetCore.Verification.StatusList;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection.Extensions;

#pragma warning disable IDE0130 // Namespace does not match folder structure
namespace Microsoft.Extensions.DependencyInjection;
#pragma warning restore IDE0130 // Namespace does not match folder structure

/// <summary>
/// Extension methods for setting up SD-JWT services in an <see cref="IServiceCollection" />.
/// </summary>
public static class SdJwtServiceCollectionExtensions
{
    /// <summary>
    /// Adds SD-JWT services to the specified <see cref="IServiceCollection" />.
    /// Registers all core SD-JWT components for dependency injection.
    /// </summary>
    /// <param name="services">The <see cref="IServiceCollection" /> to add services to.</param>
    /// <returns>The <see cref="IServiceCollection"/> so that additional calls can be chained.</returns>
    /// <remarks>
    /// The core verifier is scoped so that customized validators and optional replay/revocation
    /// services can retain their request lifetime. Built-in service lifetimes are:
    /// <list type="bullet">
    /// <item><description><see cref="ISdJwtVerifier"/> - Scoped core verification service</description></item>
    /// <item><description><see cref="ISdJwtIssuer"/> - Core issuance service</description></item>
    /// <item><description><see cref="ISdJwtPresenter"/> - Presentation creation service</description></item>
    /// <item><description>All cryptographic and validation services</description></item>
    /// </list>
    /// </remarks>
    /// <example>
    /// <code>
    /// services.AddSdJwtServices();
    /// </code>
    /// </example>
    public static IServiceCollection AddSdJwtServices(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        // Register verification services (stateless, thread-safe - use singleton)
        services.TryAddSingleton<IEcPublicKeyConverter, EcPublicKeyConverter>();
        services.TryAddSingleton<ISignatureValidator, SignatureValidator>();
        services.TryAddSingleton<IDigestValidator, DigestValidator>();
        services.TryAddSingleton<IKeyBindingValidator, KeyBindingValidator>();
        services.TryAddSingleton<IClaimValidator, ClaimValidator>();

        // Register core verifiers (sync + async interface on same instance)
        services.TryAddScoped<ISdJwtVerifier>(serviceProvider =>
        {
            // Standalone defaults; authentication derives a verifier with its own scheme policy.
            var options = new SdJwtVerificationOptions
            {
                ClockSkew = TimeSpan.FromMinutes(5)
            };

            return new SdJwtVerifier(
                options,
                serviceProvider.GetRequiredService<IEcPublicKeyConverter>(),
                serviceProvider.GetRequiredService<ISignatureValidator>(),
                serviceProvider.GetRequiredService<IDigestValidator>(),
                serviceProvider.GetRequiredService<IKeyBindingValidator>(),
                serviceProvider.GetRequiredService<IClaimValidator>(),
                serviceProvider.GetService<JtiValidator>(),
                serviceProvider.GetService<IRevocationStore>()
            );
        });
        services.TryAddScoped(sp =>
            (ISdJwtVerifierAsync)sp.GetRequiredService<ISdJwtVerifier>());

        // Register issuance services (for applications that need to issue SD-JWTs)
        services.TryAddSingleton<IDisclosureGenerator, DisclosureGenerator>();
        services.TryAddSingleton<IDigestCalculator, DigestCalculator>();
        services.TryAddSingleton<IJwtSigner, JwtSigner>();
        services.TryAddSingleton<IDecoyDigestGenerator, DecoyDigestGenerator>();

        // Register core issuer (depends on services above)
        services.TryAddSingleton<ISdJwtIssuer>(serviceProvider =>
        {
            return new SdJwtIssuer(
                serviceProvider.GetRequiredService<IDisclosureGenerator>(),
                serviceProvider.GetRequiredService<IDigestCalculator>(),
                serviceProvider.GetRequiredService<IEcPublicKeyConverter>(),
                serviceProvider.GetRequiredService<IJwtSigner>()
            );
        });

        // Register presentation services
        services.TryAddSingleton<IDisclosureClaimPathMapper, DisclosureClaimPathMapper>();
        services.TryAddSingleton<ISdJwtPresenter>(serviceProvider =>
        {
            return new SdJwtPresenter(
                serviceProvider.GetRequiredService<IDisclosureClaimPathMapper>()
            );
        });

        // Register key generation helper
        services.TryAddSingleton<IKeyGenerator, KeyGenerator>();

        return services;
    }

    /// <summary>
    /// Adds enabled replay protection with a scoped adapter and validator.
    /// The configured <see cref="IDistributedCache"/> must implement <see cref="IAtomicDistributedCache"/>.
    /// Existing <see cref="IJtiCache"/>, <see cref="JtiValidator"/>, and <see cref="ReplayProtectionOptions"/>
    /// registrations are preserved; ordinary caches fail closed when the adapter is resolved.
    /// </summary>
    public static IServiceCollection AddSdJwtDistributedReplayProtection(this IServiceCollection services, string keyPrefix = "sdjwt:jti")
        => services.AddSdJwtDistributedReplayProtection(configure: null, keyPrefix);

    /// <summary>
    /// Adds enabled replay protection with a scoped adapter, configured options, and validator.
    /// The configured <see cref="IDistributedCache"/> must implement <see cref="IAtomicDistributedCache"/>.
    /// </summary>
    public static IServiceCollection AddSdJwtDistributedReplayProtection(
        this IServiceCollection services,
        Action<ReplayProtectionOptions>? configure,
        string keyPrefix = "sdjwt:jti")
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IJtiCache>(sp => new DistributedJtiCache(
            sp.GetRequiredService<IDistributedCache>(),
            keyPrefix));
        if (configure is not null)
        {
            var options = new ReplayProtectionOptions { Enabled = true };
            configure(options);
            options.Validate();
            services.AddSingleton(options);
        }
        else
        {
            services.TryAddSingleton(new ReplayProtectionOptions { Enabled = true });
        }
        services.TryAddScoped<JtiValidator>();
        return services;
    }

    /// <summary>
    /// Adds distributed revocation store using the configured <see cref="IDistributedCache"/>.
    /// </summary>
    public static IServiceCollection AddSdJwtDistributedRevocation(this IServiceCollection services, string keyPrefix = "sdjwt:revocation")
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IRevocationStore>(sp => new DistributedRevocationStore(
            sp.GetRequiredService<IDistributedCache>(),
            keyPrefix));
        return services;
    }

    /// <summary>
    /// Registers an auto-rotating RFC 7517 <see cref="IJwksKeyResolver"/> backed by a hardened
    /// named <see cref="HttpClient"/> (redirects disabled, SSRF/DNS-rebinding blocked by default).
    /// </summary>
    public static IServiceCollection AddSdJwtJwksKeyResolver(
        this IServiceCollection services,
        Action<JwksKeyResolverOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new JwksKeyResolverOptions();
        configure(options);
        options.Validate();

        var httpBuilder = services.AddHttpClient(options.HttpClientName, client =>
        {
            client.Timeout = options.RequestTimeout;
        });

        httpBuilder.ConfigurePrimaryHttpMessageHandler(() =>
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };

            if (!options.AllowPrivateNetworkAddresses)
            {
                handler.ConnectCallback = JwksUriGuard.ConnectPublicOnlyAsync;
            }

            return handler;
        });

        services.TryAddSingleton(options);
        services.TryAddSingleton<IJwksKeyResolver>(sp => new JwksKeyResolver(
            sp.GetRequiredService<IHttpClientFactory>(),
            options,
            sp.GetService<TimeProvider>()));

        return services;
    }

    /// <summary>
    /// Registers a hardened <see cref="IStatusListProvider"/> backed by a named <see cref="HttpClient"/>
    /// (redirects disabled, SSRF/DNS-rebinding blocked by default, bounded streaming reads, and TTL caching).
    /// </summary>
    public static IServiceCollection AddSdJwtHttpStatusListProvider(
        this IServiceCollection services,
        Action<HttpStatusListProviderOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var options = new HttpStatusListProviderOptions();
        configure?.Invoke(options);
        options.Validate();

        var httpBuilder = services.AddHttpClient(options.HttpClientName, client =>
        {
            client.Timeout = options.RequestTimeout;
        });

        httpBuilder.ConfigurePrimaryHttpMessageHandler(() =>
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };

            if (!options.AllowPrivateNetworkAddresses)
            {
                handler.ConnectCallback = JwksUriGuard.ConnectPublicOnlyAsync;
            }

            return handler;
        });

        services.TryAddSingleton(options);
        services.TryAddSingleton<IStatusListProvider>(sp => new HttpStatusListProvider(
            sp.GetRequiredService<IHttpClientFactory>(),
            options,
            sp.GetService<TimeProvider>()));

        return services;
    }

}
