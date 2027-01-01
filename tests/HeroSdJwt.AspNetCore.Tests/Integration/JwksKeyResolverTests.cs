using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.Encoding;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// Integration and security tests for <see cref="JwksKeyResolver"/> and SSRF guards.
/// </summary>
public class JwksKeyResolverTests
{
    [Fact]
    public async Task ResolveVerificationKeyAsync_RotatesKeys_SingleFlight_AndRateLimitsUnknownKid()
    {
        using var k1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var k2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwksV1 = BuildEcJwks("kid-1", k1);
        var jwksV2 = BuildEcJwks("kid-2", k2);

        var currentBody = jwksV1;
        var fetchCount = 0;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var useGate = true;

        using var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var n = Interlocked.Increment(ref fetchCount);
            if (useGate && n == 1)
            {
                await gate.Task.WaitAsync(ct);
            }

            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(currentBody, System.Text.Encoding.UTF8, "application/json")
            };
            resp.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(10) };
            return resp;
        });

        var clock = new FakeTimeProvider(DateTimeOffset.Parse("2027-01-02T00:00:00Z"));
        var options = new JwksKeyResolverOptions
        {
            JwksUri = new Uri("https://issuer.example.com/.well-known/jwks.json"),
            MinRefreshInterval = TimeSpan.FromMinutes(2),
            DefaultCacheDuration = TimeSpan.FromMinutes(10),
            MaxCacheDuration = TimeSpan.FromHours(1)
        };

        using var resolver = new JwksKeyResolver(new StubHttpClientFactory(handler), options, clock);

        // 32 concurrent cache misses trigger exactly ONE outbound HTTP request (single-flight).
        var ct = TestContext.Current.CancellationToken;
        var tasks = Enumerable.Range(0, 32)
            .Select(_ => resolver.ResolveVerificationKeyAsync("kid-1", ct).AsTask());
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, fetchCount);
        Assert.All(results, static r => Assert.NotNull(r));
        Assert.NotNull(resolver.TryResolveCachedVerificationKey("kid-1".AsSpan()));
        Assert.NotNull(resolver.TryResolveCachedKeyBytes("kid-1"));

        // Rotate upstream to kid-2, but query unknown kids within MinRefreshInterval -> rate limited (0 extra fetches).
        useGate = false;
        currentBody = jwksV2;
        Assert.Null(await resolver.ResolveVerificationKeyAsync("unknown-a", ct));
        Assert.Null(await resolver.ResolveVerificationKeyAsync("unknown-b", ct));
        Assert.Null(await resolver.ResolveVerificationKeyAsync("kid-2", ct));
        Assert.Equal(1, fetchCount);

        // Advance past MinRefreshInterval -> unknown-kid miss now refreshes and resolves kid-2!
        clock.Advance(TimeSpan.FromMinutes(3));
        var rotatedKey = await resolver.ResolveVerificationKeyAsync("kid-2", ct);
        Assert.NotNull(rotatedKey);
        Assert.Equal(2, fetchCount);

        // ForceRefreshAsync bypasses cooldown and refreshes immediately.
        await resolver.ForceRefreshAsync(ct);
        Assert.Equal(3, fetchCount);

        resolver.Dispose();
        Assert.Throws<ObjectDisposedException>(() => resolver.TryResolveCachedVerificationKey("kid-2".AsSpan()));
    }

    [Theory]
    [InlineData("http://issuer.example.com/jwks.json")]
    [InlineData("https://localhost/jwks.json")]
    [InlineData("https://sub.localhost/jwks.json")]
    [InlineData("https://meta.local/jwks.json")]
    [InlineData("https://svc.internal/jwks.json")]
    [InlineData("https://127.0.0.1/jwks.json")]
    [InlineData("https://169.254.169.254/latest/meta-data/")]
    [InlineData("https://10.0.0.1/jwks.json")]
    [InlineData("https://172.16.0.5/jwks.json")]
    [InlineData("https://192.168.1.10/jwks.json")]
    [InlineData("https://100.64.0.1/jwks.json")]
    [InlineData("https://[::1]/jwks.json")]
    [InlineData("https://[::ffff:127.0.0.1]/jwks.json")]
    [InlineData("https://[fc00::1]/jwks.json")]
    [InlineData("https://[fe80::1]/jwks.json")]
    [InlineData("https://user:pass@issuer.example.com/jwks.json")]
    public void Validate_RejectsUnsafeOrSsrfUris(string uri)
    {
        var options = new JwksKeyResolverOptions { JwksUri = new Uri(uri) };
        Assert.Throws<ArgumentException>(options.Validate);
    }

    [Fact]
    public void Validate_EnforcesAllowedHosts()
    {
        var options = new JwksKeyResolverOptions
        {
            JwksUri = new Uri("https://evil.example.org/jwks.json"),
            AllowedHosts = ["issuer.example.com"]
        };
        Assert.Throws<ArgumentException>(options.Validate);
    }

    [Fact]
    public async Task Fetch_RejectsOversizedBodyAndRedirects()
    {
        var options = new JwksKeyResolverOptions
        {
            JwksUri = new Uri("https://issuer.example.com/jwks.json"),
            MaxResponseBytes = 1024
        };

        using var redirectHandler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Found)
            {
                Headers = { Location = new Uri("https://other.example.com/jwks.json") }
            }));
        using var redirectResolver = new JwksKeyResolver(new StubHttpClientFactory(redirectHandler), options);
        var ct = TestContext.Current.CancellationToken;
        await Assert.ThrowsAsync<HttpRequestException>(() => redirectResolver.ForceRefreshAsync(ct));

        using var oversizedHandler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(new string('a', 2048))))
            }));
        using var oversizedResolver = new JwksKeyResolver(new StubHttpClientFactory(oversizedHandler), options);
        await Assert.ThrowsAsync<InvalidOperationException>(() => oversizedResolver.ForceRefreshAsync(ct));
    }

    [Fact]
    public void AddSdJwtJwksKeyResolver_RegistersSingletonAndValidatesEagerly()
    {
        var services = new ServiceCollection();
        services.AddSdJwtServices();
        services.AddSdJwtJwksKeyResolver(opts =>
        {
            opts.JwksUri = new Uri("https://issuer.example.com/.well-known/jwks.json");
            opts.AllowedHosts = ["issuer.example.com"];
        });

        using var provider = services.BuildServiceProvider();
        var resolver = provider.GetRequiredService<IJwksKeyResolver>();
        Assert.Same(resolver, provider.GetRequiredService<IJwksKeyResolver>());

        var badServices = new ServiceCollection();
        Assert.Throws<ArgumentException>(() => badServices.AddSdJwtJwksKeyResolver(opts =>
        {
            opts.JwksUri = new Uri("http://127.0.0.1/jwks.json");
        }));
    }

    private static string BuildEcJwks(string kid, ECDsa ecdsa)
    {
        var pub = ecdsa.ExportParameters(false);
        return JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = "EC",
                    kid,
                    use = "sig",
                    alg = "ES256",
                    crv = "P-256",
                    x = Base64UrlEncoder.Encode(pub.Q.X!),
                    y = Base64UrlEncoder.Encode(pub.Q.Y!)
                }
            }
        });
    }

    private sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> sendAsync) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            sendAsync(request, cancellationToken);
    }

    private sealed class FakeTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow += delta;
    }
}
