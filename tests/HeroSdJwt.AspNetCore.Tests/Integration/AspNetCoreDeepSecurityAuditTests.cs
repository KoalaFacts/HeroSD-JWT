using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.AspNetCore.Verification.ReplayProtection;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// ASP.NET Core regression tests for the v3.0.0 deep red-team security audit.
/// </summary>
public class AspNetCoreDeepSecurityAuditTests
{
    private static readonly byte[] _hmacKey = [.. Enumerable.Range(11, 32).Select(static i => (byte)i)];

    [Theory]
    [InlineData("role[0]")]
    [InlineData("role[+0]")]
    [InlineData("role[ 0 ]")]
    public async Task Authenticate_DoesNotProjectBracketedObjectClaimIntoArrayRole(string spoofedClaimName)
    {
        var disclosure = Base64UrlEncoder.Encode($"[\"salt-value\",\"{spoofedClaimName}\",\"admin\"]");
        var digest = new DigestCalculator().ComputeDigest(disclosure, HashAlgorithm.Sha256);
        var payload = $"{{\"exp\":4102444800,\"sub\":\"alice\",\"role\":[\"user\"],\"_sd\":[\"{digest}\"]}}";
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""");
        var signingInput = $"{header}.{Base64UrlEncoder.Encode(payload)}";
        var sig = Base64UrlEncoder.Encode(HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(signingInput)));
        var presentation = $"{signingInput}.{sig}~{disclosure}~";

        var result = await AuthenticateAsync(presentation);
        Assert.True(result.Succeeded);
        Assert.False(result.Principal.IsInRole("admin"));
        Assert.True(result.Principal.IsInRole("user"));
    }

    [Fact]
    public void AddSdJwtDistributedReplayProtection_ConfigureOverloadEnablesAndAppliesOptions()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDistributedCache, DummyAtomicDistributedCache>();
        services.AddSdJwtDistributedReplayProtection(options =>
        {
            options.MaximumTtl = TimeSpan.FromHours(2);
            options.ClockSkewTolerance = TimeSpan.FromSeconds(10);
        });

        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<ReplayProtectionOptions>();
        Assert.True(options.Enabled);
        Assert.Equal(TimeSpan.FromHours(2), options.MaximumTtl);
        Assert.Equal(TimeSpan.FromSeconds(10), options.ClockSkewTolerance);
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(string presentation)
    {
        var services = new ServiceCollection();
        services.AddSdJwtServices();
        services.AddLogging();
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var options = new SdJwtAuthenticationOptions
        {
            FallbackKey = _hmacKey,
            VerificationOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Symmetric
            }
        };
        var monitor = new StaticOptionsMonitor(options);
        var handler = new SdJwtAuthenticationHandler(
            monitor,
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            scope.ServiceProvider.GetRequiredService<ISdJwtVerifier>());

        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Headers.Authorization = $"Bearer {presentation}";
        await handler.InitializeAsync(new AuthenticationScheme("Bearer", null, typeof(SdJwtAuthenticationHandler)), context);
        return await handler.AuthenticateAsync();
    }

    private sealed class StaticOptionsMonitor(SdJwtAuthenticationOptions options) : IOptionsMonitor<SdJwtAuthenticationOptions>
    {
        public SdJwtAuthenticationOptions CurrentValue => options;
        public SdJwtAuthenticationOptions Get(string? name) => options;
        public IDisposable? OnChange(Action<SdJwtAuthenticationOptions, string?> listener) => null;
    }

    private sealed class DummyAtomicDistributedCache : IAtomicDistributedCache
    {
        public Task<bool> TryAddAsync(string key, byte[] value, TimeSpan ttl, CancellationToken cancellationToken = default) => Task.FromResult(true);
        public byte[]? Get(string key) => null;
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult<byte[]?>(null);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) { }
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => Task.CompletedTask;
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) { }
        public Task RemoveAsync(string key, CancellationToken token = default) => Task.CompletedTask;
    }
}
