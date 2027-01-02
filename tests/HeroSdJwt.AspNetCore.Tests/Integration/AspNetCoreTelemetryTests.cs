using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.AspNetCore.Verification.StatusList;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.Encoding;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// Verifies <see cref="SdJwtTelemetry"/> metrics emitted by <see cref="JwksKeyResolver"/>
/// and <see cref="HttpStatusListProvider"/>.
/// </summary>
public class AspNetCoreTelemetryTests
{
    [Fact]
    public async Task Resolvers_EmitJwksAndStatusListCacheTelemetryOutcomes()
    {
        var jwksRefresh = 0;
        var jwksHit = 0;
        var jwksRateLimited = 0;
        var jwksError = 0;
        var slFetch = 0;
        var slHit = 0;
        var slNoStore = 0;
        var slError = 0;

        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == SdJwtTelemetry.METER_NAME &&
                instrument.Name is "herosdjwt.jwks.cache" or "herosdjwt.statuslist.cache")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
        {
            string? outcome = null;
            foreach (var tag in tags)
            {
                if (tag.Key == "outcome")
                {
                    outcome = tag.Value as string;
                }
            }

            if (instrument.Name == "herosdjwt.jwks.cache")
            {
                switch (outcome)
                {
                    case "refresh": Interlocked.Add(ref jwksRefresh, (int)measurement); break;
                    case "hit": Interlocked.Add(ref jwksHit, (int)measurement); break;
                    case "rate_limited": Interlocked.Add(ref jwksRateLimited, (int)measurement); break;
                    case "error": Interlocked.Add(ref jwksError, (int)measurement); break;
                    default: break;
                }
            }
            else if (instrument.Name == "herosdjwt.statuslist.cache")
            {
                switch (outcome)
                {
                    case "fetch": Interlocked.Add(ref slFetch, (int)measurement); break;
                    case "hit": Interlocked.Add(ref slHit, (int)measurement); break;
                    case "no_store": Interlocked.Add(ref slNoStore, (int)measurement); break;
                    case "error": Interlocked.Add(ref slError, (int)measurement); break;
                    default: break;
                }
            }
        });
        listener.Start();

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ec.ExportParameters(false);
        var jwksBody = "{\"keys\":[{\"kty\":\"EC\",\"kid\":\"k1\",\"use\":\"sig\",\"alg\":\"ES256\",\"crv\":\"P-256\",\"x\":\"" +
                       Base64UrlEncoder.Encode(p.Q.X!) + "\",\"y\":\"" + Base64UrlEncoder.Encode(p.Q.Y!) + "\"}]}";

        var jwksStatus = HttpStatusCode.OK;
        using var jwksHandler = new StubHandler((_, _) =>
        {
            var r = new HttpResponseMessage(jwksStatus)
            {
                Content = new StringContent(jwksBody, System.Text.Encoding.UTF8, "application/json")
            };
            r.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(10) };
            return Task.FromResult(r);
        });

        using var jwksResolver = new JwksKeyResolver(
            new StubFactory(jwksHandler),
            new JwksKeyResolverOptions
            {
                JwksUri = new Uri("https://issuer.metrics.example/.well-known/jwks.json"),
                MinRefreshInterval = TimeSpan.FromMinutes(5),
                DefaultCacheDuration = TimeSpan.FromMinutes(10),
                MaxCacheDuration = TimeSpan.FromHours(1)
            });

        var ct = TestContext.Current.CancellationToken;
        Assert.NotNull(await jwksResolver.ResolveVerificationKeyAsync("k1", ct)); // refresh
        Assert.NotNull(await jwksResolver.ResolveVerificationKeyAsync("k1", ct)); // hit
        Assert.Null(await jwksResolver.ResolveVerificationKeyAsync("missing", ct)); // rate_limited
        jwksStatus = HttpStatusCode.InternalServerError;
        await Assert.ThrowsAsync<HttpRequestException>(() => jwksResolver.ForceRefreshAsync(ct)); // error

        var slStatus = HttpStatusCode.OK;
        var slNoStoreFlag = false;
        using var slHandler = new StubHandler((_, _) =>
        {
            var r = new HttpResponseMessage(slStatus)
            {
                Content = new StringContent("hdr.pay.sig", System.Text.Encoding.UTF8, "application/statuslist+jwt")
            };
            r.Headers.CacheControl = slNoStoreFlag
                ? new CacheControlHeaderValue { NoStore = true }
                : new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(5) };
            return Task.FromResult(r);
        });

        using var slProvider = new HttpStatusListProvider(
            new StubFactory(slHandler),
            new HttpStatusListProviderOptions());

        var cachedUri = new Uri("https://status.metrics.example/cached");
        var noStoreUri = new Uri("https://status.metrics.example/nostore");
        var errUri = new Uri("https://status.metrics.example/err");

        Assert.Equal("hdr.pay.sig", await slProvider.GetStatusListTokenAsync(cachedUri, ct)); // fetch
        Assert.Equal("hdr.pay.sig", await slProvider.GetStatusListTokenAsync(cachedUri, ct)); // hit
        slNoStoreFlag = true;
        Assert.Equal("hdr.pay.sig", await slProvider.GetStatusListTokenAsync(noStoreUri, ct)); // no_store
        slStatus = HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<HttpRequestException>(async () => await slProvider.GetStatusListTokenAsync(errUri, ct)); // error

        Assert.True(jwksRefresh >= 1);
        Assert.True(jwksHit >= 1);
        Assert.True(jwksRateLimited >= 1);
        Assert.True(jwksError >= 1);
        Assert.True(slFetch >= 1);
        Assert.True(slHit >= 1);
        Assert.True(slNoStore >= 1);
        Assert.True(slError >= 1);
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
}
