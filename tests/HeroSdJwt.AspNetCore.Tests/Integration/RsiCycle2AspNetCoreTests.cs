using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.AspNetCore.Verification.Revocation;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Text.Encodings.Web;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

public class RsiCycle2AspNetCoreTests
{
    private static readonly byte[] _hmacKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    [Fact]
    public async Task Should_StripSdMetadataAndProjectDisclosedArrayRole_When_Authenticating()
    {
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "user-42")
            .WithClaim("roles", new[] { "viewer", "admin", "auditor" })
            .WithClaim("flags", new[] { true, false })
            .WithClaim("profile", new Dictionary<string, object> { ["name"] = "Alice", ["secret"] = "hidden" })
            .MakeSelective("roles[1]", "roles[2]", "profile.secret")
            .SignWithHmac(_hmacKey)
            .Build();

        // Disclose only roles[1] ("admin"); leave roles[2] and profile.secret undisclosed.
        var presentation = sdJwt.ToPresentation("roles[1]");

        var services = new ServiceCollection();
        _ = services.AddLogging();
        _ = services.AddSdJwtServices();
        _ = services.AddAuthentication(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME)
            .AddSdJwt(options =>
            {
                options.VerificationOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Symmetric,
                    RequireKeyBinding = false
                };
                options.FallbackKey = _hmacKey;
                options.RoleClaimType = "roles";
            });

        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var scope = provider.CreateScope();

        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Headers.Authorization = $"Bearer {presentation}";

        var scheme = new AuthenticationScheme(
            SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME,
            null,
            typeof(SdJwtAuthenticationHandler));
        var handler = ActivatorUtilities.CreateInstance<SdJwtAuthenticationHandler>(scope.ServiceProvider);
        await handler.InitializeAsync(scheme, context);

        var authResult = await handler.AuthenticateAsync();
        Assert.True(authResult.Succeeded);

        var principal = authResult.Principal;
        // Disclosed role is projected under base claim name so IsInRole succeeds.
        Assert.True(principal.IsInRole("admin"));
        Assert.True(principal.IsInRole("viewer"));
        Assert.False(principal.IsInRole("auditor"));

        // Undisclosed array placeholders and nested _sd arrays must not leak.
        Assert.DoesNotContain(principal.Claims, c => c.Value.Contains("\"...\"", StringComparison.Ordinal));
        Assert.DoesNotContain(principal.Claims, c => c.Value.Contains("\"_sd\"", StringComparison.Ordinal));

        // Array booleans match scalar lowercase formatting.
        var flags = principal.FindAll("flags").Select(c => c.Value).ToList();
        Assert.Equal(["true", "false"], flags);
    }

    [Fact]
    public void Should_ResolveDistributedRevocationWithScopedCache_When_ValidateScopesIsEnabled()
    {
        var services = new ServiceCollection();
        _ = services.AddScoped<IDistributedCache, FakeScopedDistributedCache>();
        _ = services.AddSdJwtServices();
        _ = services.AddSdJwtDistributedRevocation();

        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        using var scope1 = provider.CreateScope();
        using var scope2 = provider.CreateScope();

        var store1 = scope1.ServiceProvider.GetRequiredService<IRevocationStore>();
        var store2 = scope2.ServiceProvider.GetRequiredService<IRevocationStore>();
        Assert.NotNull(store1);
        Assert.NotNull(store2);
        Assert.NotSame(store1, store2);
    }

    private sealed class FakeScopedDistributedCache : IAtomicRevocationCache
    {
        public Task SetOrExtendAsync(string key, byte[] value, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task SetPermanentAsync(string key, byte[] value, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public byte[]? Get(string key) => null;
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult<byte[]?>(null);
        public void Refresh(string key) { }
        public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Remove(string key) { }
        public Task RemoveAsync(string key, CancellationToken token = default) => Task.CompletedTask;
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) { }
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => Task.CompletedTask;
    }
}
