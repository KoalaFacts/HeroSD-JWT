using HeroSdJwt.AspNetCore.Verification.Revocation;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Red-team security hardening tests for v3.0.0: constant-time KB-JWT checks,
/// JWK oversized-coordinate DoS prevention, strict RFC 7800/8705/9449 cnf exclusivity,
/// collision-proof revocation cache keys, bounded InMemoryRevocationStore capacity,
/// and fail-closed ExpectedHashAlgorithm validation.
/// </summary>
public class V3RedTeamSecurityHardeningTests
{
    private static readonly byte[] _hmacKey = KeyGenerator.Instance.GenerateHmacKey(256);

    [Fact]
    public void Should_ValidateSdHashAndNonceInConstantTime_AndRejectMismatchesAndSurrogates()
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var holderSpki = holder.ExportSubjectPublicKeyInfo();
        using var holderHandle = SdJwtVerificationKey.FromEcdsa(holderSpki, SignatureAlgorithm.ES256);
        var validator = new KeyBindingValidator();

        var expectedHash = Base64UrlEncoder.Encode(SHA256.HashData("presentation~"u8));
        var validNonce = "nonce-redteam-1";
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holder.ExportPkcs8PrivateKey(), expectedHash, "https://rp.example", validNonce);

        Assert.True(validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));
        Assert.False(validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, (expectedHash[..^1] + (expectedHash[^1] == 'A' ? 'B' : 'A')).AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));
        Assert.False(validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, (expectedHash + "A").AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));
        Assert.False(validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), "nonce-redteam-2".AsSpan()));
        Assert.False(validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), "nonce-redteam-10".AsSpan()));

        // Valid escaped nonce ("\u006eonce-redteam-1") must still match via constant-time escaped branch.
        var escapedHeader = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt"}""");
        var escapedPayload = $"{{\"sd_hash\":\"{expectedHash}\",\"aud\":\"https://rp.example\",\"nonce\":\"\\u006eonce-redteam-1\",\"iat\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}}}";
        var escapedInput = escapedHeader + "." + Base64UrlEncoder.Encode(escapedPayload);
        var escapedJwt = escapedInput + "." + Base64UrlEncoder.Encode(holder.SignData(System.Text.Encoding.UTF8.GetBytes(escapedInput), HashAlgorithmName.SHA256));
        Assert.True(validator.ValidateKeyBinding(escapedJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));

        // Escaped unpaired surrogate nonce must fail closed.
        var badPayload = $"{{\"sd_hash\":\"{expectedHash}\",\"aud\":\"https://rp.example\",\"nonce\":\"\\uD800\",\"iat\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}}}";
        var badInput = escapedHeader + "." + Base64UrlEncoder.Encode(badPayload);
        var badJwt = badInput + "." + Base64UrlEncoder.Encode(holder.SignData(System.Text.Encoding.UTF8.GetBytes(badInput), HashAlgorithmName.SHA256));
        Assert.False(validator.ValidateKeyBinding(badJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));

        // Allocation budget remains tight per OS/runtime crypto backend (OpenSSL/Apple P1363 conversion allocates more).
        var kbBudget = OperatingSystem.IsWindows()
            ? (Environment.Version.Major >= 9 ? 256L : 512L)
            : 2048L;
        var alloc = MeasurePerCall(() => validator.ValidateKeyBinding(kbJwt.AsSpan(), holderHandle, expectedHash.AsSpan(), "https://rp.example".AsSpan(), validNonce.AsSpan()));
        Assert.True(alloc <= kbBudget, $"Expected KB-JWT constant-time handle verify <= {kbBudget} B/call, got {alloc} B/call");
    }

    [Fact]
    public void Should_RejectOversizedJwkCoordinates_WithoutLargeAllocation()
    {
        var converter = new EcPublicKeyConverter();
        var oversized = new string('A', 1_000_000);
        var jwkJson = $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{oversized}\",\"y\":\"{oversized}\"}}";
        using var doc = JsonDocument.Parse(jwkJson);
        var root = doc.RootElement;

        // Warm up once before measuring allocation.
        Assert.Throws<ArgumentException>(() => converter.FromJwk(root));

        var before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Throws<ArgumentException>(() => converter.FromJwk(root));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(allocated < 8192, $"Expected oversized JWK coordinate rejection < 8 KB allocated, got {allocated} B");
    }

    [Theory]
    [InlineData("kid", "\"holder-key-1\"")]
    [InlineData("jkt", "\"abc123\"")]
    [InlineData("x5t#S256", "\"def456\"")]
    public void Should_RejectConflictingConfirmationMethodsAlongsideJwk(string extraMember, string extraJsonValue)
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = new EcPublicKeyConverter().ToJwk(holder.ExportSubjectPublicKeyInfo());
        var jwkJson = JsonSerializer.Serialize(jwk);
        var payloadJson = $"{{\"iss\":\"https://issuer.example\",\"sub\":\"u1\",\"exp\":{DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()},\"_sd_alg\":\"sha-256\",\"cnf\":{{\"jwk\":{jwkJson},\"{extraMember}\":{extraJsonValue}}}}}";
        var headerJson = /*lang=json,strict*/ """{"alg":"HS256","typ":"JWT"}""";
        var input = Base64UrlEncoder.Encode(headerJson) + "." + Base64UrlEncoder.Encode(payloadJson);
        var issuerJwt = input + "." + Base64UrlEncoder.Encode(HMACSHA256.HashData(_hmacKey, System.Text.Encoding.UTF8.GetBytes(input)));

        var basePres = issuerJwt + "~";
        var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holder.ExportPkcs8PrivateKey(), sdHash, "https://rp.example", "nonce-cnf");

        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric,
            RequireKeyBinding = true,
            ExpectedKeyBindingAudience = "https://rp.example",
            ExpectedNonce = "nonce-cnf"
        });

        var result = verifier.TryVerifyPresentation(basePres + kbJwt, _hmacKey);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, result.Errors);
    }

    [Fact]
    public async Task Should_PreventCacheKeyAliasing_AndRejectOversizedIds_InDistributedRevocationStore()
    {
        var token = TestContext.Current.CancellationToken;
        var cache = new InMemoryAtomicRevocationCache();
        var storeA = new DistributedRevocationStore(cache, keyPrefix: "a:kid");
        var storeB = new DistributedRevocationStore(cache, keyPrefix: "a");

        await storeA.RevokeKeyAsync("x", token);
        Assert.True(await storeA.IsKeyRevokedAsync("x", token));
        Assert.False(await storeB.IsKeyRevokedAsync("kid:x", token));

        var userStoreA = new DistributedRevocationStore(cache, keyPrefix: "a:sub");
        await userStoreA.RevokeUserAsync("u1", token);
        Assert.True(await userStoreA.IsUserRevokedAsync("u1", token));
        Assert.False(await storeB.IsUserRevokedAsync("sub:u1", token));

        var oversized = new string('u', Constants.MAX_JWT_SIZE_BYTES + 1);
        await Assert.ThrowsAsync<ArgumentException>(() => storeB.RevokeUserAsync(oversized, token));
        await Assert.ThrowsAsync<ArgumentException>(() => storeB.IsJtiRevokedAsync(oversized, token));
    }

    [Fact]
    public async Task Should_EnforceBoundedCapacity_AndClearOnDispose_InInMemoryRevocationStore()
    {
        var token = TestContext.Current.CancellationToken;
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryRevocationStore(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryRevocationStore(-1));

        using var store = new InMemoryRevocationStore(maxEntries: 2);
        var now = DateTimeOffset.UtcNow;

        await store.RevokeJtiAsync("j1", now.AddMinutes(10), token);
        await store.RevokeJtiAsync("j2", now.AddMinutes(10), token);
        // Extending an existing live entry must still succeed at capacity.
        await store.RevokeJtiAsync("j1", now.AddMinutes(20), token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RevokeJtiAsync("j3", now.AddMinutes(10), token));

        await store.RevokeKeyAsync("k1", token);
        await store.RevokeKeyAsync("k2", token);
        await store.RevokeKeyAsync("k1", token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RevokeKeyAsync("k3", token));

        await store.RevokeUserAsync("u1", token);
        await store.RevokeUserAsync("u2", token);
        await store.RevokeUserAsync("u1", token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RevokeUserAsync("u3", token));

        var oversized = new string('j', Constants.MAX_JWT_SIZE_BYTES + 1);
        await Assert.ThrowsAsync<ArgumentException>(() => store.RevokeJtiAsync(oversized, now.AddMinutes(5), token));

        store.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => store.IsJtiRevokedAsync("j1", token));
    }

    [Fact]
    public void Should_FailClosedOnUndefinedExpectedHashAlgorithm()
    {
        var invalidAlg = (HashAlgorithm)99;
        var options = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric,
            ExpectedHashAlgorithm = invalidAlg
        };

        Assert.Throws<ArgumentOutOfRangeException>(options.Validate);

        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "u1")
            .SignWithHmac(_hmacKey)
            .Build();
        var verifier = TestHelpers.CreateVerifier(new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric
        });

        var result = verifier.TryVerifyPresentation(sdJwt.ToCombinedFormat(), _hmacKey, invalidAlg);
        Assert.False(result.IsValid);
        Assert.Contains(ErrorCode.UnsupportedAlgorithm, result.Errors);
    }

    private static long MeasurePerCall(Func<bool> action)
    {
        const int Warmup = 64;
        const int Iterations = 200;
        for (var i = 0; i < Warmup; i++)
        {
            Assert.True(action());
        }

        // Take the minimum of 3 samples to eliminate single-run Tier-1/background jitter.
        var best = long.MaxValue;
        for (var sample = 0; sample < 3; sample++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < Iterations; i++)
            {
                Assert.True(action());
            }

            var perCall = (GC.GetAllocatedBytesForCurrentThread() - before) / Iterations;
            if (perCall < best)
            {
                best = perCall;
            }
        }

        return best;
    }

    private sealed class InMemoryAtomicRevocationCache : IAtomicRevocationCache
    {
        private readonly MemoryDistributedCache _inner = new(Options.Create(new MemoryDistributedCacheOptions()));

        public Task SetOrExtendAsync(string key, byte[] value, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
            => _inner.SetAsync(key, value, new DistributedCacheEntryOptions { AbsoluteExpiration = expiresAt }, cancellationToken);

        public Task SetPermanentAsync(string key, byte[] value, CancellationToken cancellationToken = default)
            => _inner.SetAsync(key, value, new DistributedCacheEntryOptions(), cancellationToken);

        public byte[]? Get(string key) => _inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => _inner.GetAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => _inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => _inner.SetAsync(key, value, options, token);
        public void Refresh(string key) => _inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => _inner.RefreshAsync(key, token);
        public void Remove(string key) => _inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => _inner.RemoveAsync(key, token);
    }
}
