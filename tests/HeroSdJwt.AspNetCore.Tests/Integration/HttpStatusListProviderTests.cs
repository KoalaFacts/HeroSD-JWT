using HeroSdJwt.AspNetCore.Verification.StatusList;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http.Headers;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// Integration and security tests for <see cref="HttpStatusListProvider"/>.
/// </summary>
public class HttpStatusListProviderTests
{
    [Theory]
    [InlineData("http://status.example.com/list/1")]
    [InlineData("https://localhost/list/1")]
    [InlineData("https://127.0.0.1/list/1")]
    [InlineData("https://169.254.169.254/latest/meta-data/")]
    [InlineData("https://10.0.0.1/list/1")]
    [InlineData("https://[::1]/list/1")]
    [InlineData("https://[::ffff:127.0.0.1]/list/1")]
    [InlineData("https://user:pass@status.example.com/list/1")]
    public async Task GetStatusListTokenAsync_RejectsUnsafeUris(string uri)
    {
        using var handler = new StubHandler((_, _) => throw new InvalidOperationException("HTTP must not be invoked."));
        using var provider = new HttpStatusListProvider(
            new StubFactory(handler),
            new HttpStatusListProviderOptions());

        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await provider.GetStatusListTokenAsync(new Uri(uri), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GetStatusListTokenAsync_EnforcesAllowedHosts()
    {
        var fetchCount = 0;
        using var handler = new StubHandler((_, _) =>
        {
            Interlocked.Increment(ref fetchCount);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("header.payload.sig", System.Text.Encoding.UTF8, SdJwtVcConstants.APPLICATION_STATUS_LIST_MEDIA_TYPE)
            });
        });

        using var provider = new HttpStatusListProvider(
            new StubFactory(handler),
            new HttpStatusListProviderOptions
            {
                AllowedHosts = ["status.trusted.example"]
            });

        var ct = TestContext.Current.CancellationToken;
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await provider.GetStatusListTokenAsync(new Uri("https://status.untrusted.example/list/1"), ct));
        Assert.Equal(0, fetchCount);

        var token = await provider.GetStatusListTokenAsync(new Uri("https://status.trusted.example/list/1"), ct);
        Assert.Equal("header.payload.sig", token);
        Assert.Equal(1, fetchCount);
    }

    [Fact]
    public async Task GetStatusListTokenAsync_RejectsRedirects_NonSuccess_AndOversizedStreams()
    {
        var status = HttpStatusCode.Found;
        var body = "header.payload.sig";

        using var handler = new StubHandler((_, _) =>
        {
            var response = new HttpResponseMessage(status)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/statuslist+jwt")
            };
            if (status == HttpStatusCode.Found)
            {
                response.Headers.Location = new Uri("https://status.example.com/other");
            }

            return Task.FromResult(response);
        });

        using var provider = new HttpStatusListProvider(
            new StubFactory(handler),
            new HttpStatusListProviderOptions { MaxResponseBytes = 32 });

        var ct = TestContext.Current.CancellationToken;

        // 302 redirect rejected (no redirect following).
        await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await provider.GetStatusListTokenAsync(new Uri("https://status.example.com/list/redirect"), ct));

        // 404 rejected.
        status = HttpStatusCode.NotFound;
        await Assert.ThrowsAsync<HttpRequestException>(async () =>
            await provider.GetStatusListTokenAsync(new Uri("https://status.example.com/list/missing"), ct));

        // Oversized streaming body rejected.
        status = HttpStatusCode.OK;
        body = new string('a', 64);
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetStatusListTokenAsync(new Uri("https://status.example.com/list/large"), ct));
    }

    [Fact]
    public async Task GetStatusListTokenAsync_HonorsCacheControl_NoStore_AndMaxCachedLists()
    {
        var fetchCount = 0;
        var currentBody = "tok-v1";
        CacheControlHeaderValue? currentCacheControl = new() { MaxAge = TimeSpan.FromMinutes(10) };

        using var handler = new StubHandler((_, _) =>
        {
            Interlocked.Increment(ref fetchCount);
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(currentBody, System.Text.Encoding.UTF8, "application/statuslist+jwt")
            };
            if (currentCacheControl is not null)
            {
                response.Headers.CacheControl = currentCacheControl;
            }

            return Task.FromResult(response);
        });

        var clock = new FakeClock(DateTimeOffset.Parse("2027-01-02T00:00:00Z"));
        using var provider = new HttpStatusListProvider(
            new StubFactory(handler),
            new HttpStatusListProviderOptions
            {
                MaxCachedLists = 2,
                DefaultCacheDuration = TimeSpan.FromMinutes(5),
                MaxCacheDuration = TimeSpan.FromHours(1)
            },
            clock);

        var ct = TestContext.Current.CancellationToken;
        var uri1 = new Uri("https://status.example.com/lists/1");
        var uri2 = new Uri("https://status.example.com/lists/2");
        var uri3 = new Uri("https://status.example.com/lists/3");

        // First call fetches and caches for 10 min.
        Assert.Equal("tok-v1", await provider.GetStatusListTokenAsync(uri1, ct));
        currentBody = "tok-v2";
        Assert.Equal("tok-v1", await provider.GetStatusListTokenAsync(uri1, ct));
        Assert.Equal(1, fetchCount);

        // Advance past max-age -> re-fetches.
        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal("tok-v2", await provider.GetStatusListTokenAsync(uri1, ct));
        Assert.Equal(2, fetchCount);

        // Cache-Control: no-store bypasses caching completely.
        currentCacheControl = new CacheControlHeaderValue { NoStore = true };
        currentBody = "nostore-1";
        Assert.Equal("nostore-1", await provider.GetStatusListTokenAsync(uri2, ct));
        currentBody = "nostore-2";
        Assert.Equal("nostore-2", await provider.GetStatusListTokenAsync(uri2, ct));
        Assert.Equal(4, fetchCount);

        // Bounded cache eviction (MaxCachedLists = 2).
        currentCacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(10) };
        currentBody = "list-2";
        _ = await provider.GetStatusListTokenAsync(uri2, ct);
        clock.Advance(TimeSpan.FromSeconds(5));
        currentBody = "list-3";
        _ = await provider.GetStatusListTokenAsync(uri3, ct);
        Assert.Equal(6, fetchCount);

        // uri1 had earliest expiry among cached entries, so it was evicted.
        currentBody = "list-1-refetched";
        Assert.Equal("list-1-refetched", await provider.GetStatusListTokenAsync(uri1, ct));
        Assert.Equal(7, fetchCount);
    }

    [Fact]
    public async Task AddSdJwtHttpStatusListProvider_WiresDiEndToEndWithSdJwtVcVerifier()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);
        using var issuerVerify = SdJwtVerificationKey.FromEcdsa(issuerKp.PublicKey, SignatureAlgorithm.ES256);

        const string statusUri = "https://status.di.example/lists/42";
        var statusJwt = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid, TokenStatus.Invalid],
            bits: 2,
            issuerSign,
            issuer: "https://issuer.di.example",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));

        using var stubHandler = new StubHandler((req, _) =>
        {
            Assert.Equal(statusUri, req.RequestUri?.AbsoluteUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(statusJwt, System.Text.Encoding.UTF8, SdJwtVcConstants.APPLICATION_STATUS_LIST_MEDIA_TYPE)
            });
        });

        var services = new ServiceCollection();
        services.AddSdJwtHttpStatusListProvider(opts =>
        {
            opts.AllowedHosts = ["status.di.example"];
            opts.HttpClientName = "TestStatusList";
        });
        services.AddHttpClient("TestStatusList")
            .ConfigurePrimaryHttpMessageHandler(() => stubHandler);

        await using var sp = services.BuildServiceProvider();
        var provider = sp.GetRequiredService<IStatusListProvider>();

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.di.example")
            .WithClaim("sub", "user-42")
            .WithClaim("name", "Grace")
            .WithVerifiableCredentialType("https://credentials.di.example/badge")
            .WithStatusListReference(statusUri, index: 0)
            .MakeSelective("name")
            .SignWith(issuerSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var presentation = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["name"]));

        var verifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions
            {
                ExpectedVct = "https://credentials.di.example/badge",
                RequireStatusCheck = true,
                CoreOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.di.example"
                }
            },
            provider);

        var result = await verifier.VerifyAsync(presentation, issuerVerify, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(result.IsValid);
        Assert.Equal(TokenStatus.Valid, result.TokenStatus);
        Assert.Equal("Grace", result.DisclosedClaims["name"].GetString());
    }

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request, cancellationToken);
    }

    private sealed class FakeClock(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now += delta;
    }
}
