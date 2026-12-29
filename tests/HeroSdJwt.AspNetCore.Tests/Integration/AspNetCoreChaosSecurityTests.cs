using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using System.Text;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// Deterministic chaos security tests for <see cref="SdJwtAuthenticationHandler"/>
/// covering hostile HTTP Authorization headers, secret redaction, admission gating,
/// and strict RFC 9110 printable-ASCII WWW-Authenticate challenge escaping.
/// </summary>
public sealed class AspNetCoreChaosSecurityTests
{
    private const string SECRET_SENTINEL = "ASPNET_CHAOS_SECRET_777";
    private const string VALID_SHAPE_TOKEN = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1MSJ9.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~";

    [Fact]
    public async Task AuthenticationHandler_ChaosAuthorizationHeaders_NeverThrowsAndRedactsSecrets()
    {
        var rng = new Random(20260300);
        var spyVerifier = new SpyThrowingVerifier();
        await using var provider = CreateServices(spyVerifier);

        string[] staticHostileValues =
        [
            "",
            " ",
            "Bearer",
            "Bearer ",
            "Basic abc.def.ghi~",
            "bEaReR invalid",
            "Bearer a.b.c",
            "Bearer a.b.c~d~e~",
            $"Bearer {VALID_SHAPE_TOKEN}, {VALID_SHAPE_TOKEN}",
            $"Bearer {new string('~', 150)}",
            $"Bearer {new string('.', 150)}",
            $"Bearer {new string('A', Constants.MAX_JWT_SIZE_BYTES + 64)}~",
            $"Bearer {VALID_SHAPE_TOKEN}\0",
            $"Bearer {VALID_SHAPE_TOKEN}\r\nX-Injected: 1",
            $"Bearer header.payload.sig~\uD800~",
            $"Bearer header.payload.sig~中文~",
            $"Bearer {VALID_SHAPE_TOKEN}"
        ];

        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.,~ \t\r\n\0\u007F\uD800中=";

        for (var i = 0; i < 500; i++)
        {
            await using var scope = provider.CreateAsyncScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            spyVerifier.Reset();

            var expectZeroFactoryCalls = true;
            var useCanceledToken = i % 25 == 0;

            if (i < staticHostileValues.Length)
            {
                context.Request.Headers.Authorization = staticHostileValues[i];
                expectZeroFactoryCalls = i != staticHostileValues.Length - 1;
            }
            else if (i % 10 == 1)
            {
                // Multi-value Authorization header must always fail before factory call.
                context.Request.Headers.Authorization = new StringValues([$"Bearer {VALID_SHAPE_TOKEN}", $"Bearer {VALID_SHAPE_TOKEN}"]);
                expectZeroFactoryCalls = true;
            }
            else if (i % 10 == 2)
            {
                // Structurally valid shape exercises verifier failure/exception redaction path.
                context.Request.Headers.Authorization = $"Bearer {VALID_SHAPE_TOKEN}";
                expectZeroFactoryCalls = false;
            }
            else
            {
                var length = rng.Next(0, 220);
                var sb = new StringBuilder(length + 8);
                if (rng.Next(2) == 0)
                {
                    sb.Append(rng.Next(2) == 0 ? "Bearer " : "bEaReR ");
                }

                for (var c = 0; c < length; c++)
                {
                    sb.Append(alphabet[rng.Next(alphabet.Length)]);
                }

                context.Request.Headers.Authorization = sb.ToString();
                expectZeroFactoryCalls = true;
            }

            if (useCanceledToken)
            {
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                context.RequestAborted = cts.Token;
            }

            try
            {
                var result = await context.AuthenticateAsync("SdJwt");
                Assert.False(result.Succeeded);

                if (result.Failure?.Message is { } failureMessage)
                {
                    Assert.DoesNotContain(SECRET_SENTINEL, failureMessage, StringComparison.Ordinal);
                }

                if (expectZeroFactoryCalls)
                {
                    Assert.Equal(0, spyVerifier.CreateCalls);
                }
            }
            catch (OperationCanceledException) when (useCanceledToken)
            {
                Assert.Equal(0, spyVerifier.CreateCalls);
            }
        }
    }

    [Fact]
    public async Task AuthenticationHandler_ChaosHostHeaderOnChallenge_ProducesSafeAsciiWwwAuthenticate()
    {
        var rng = new Random(20260300);
        await using var provider = CreateServices(new SpyThrowingVerifier());

        string[] staticHostileHosts =
        [
            "",
            "example.com",
            "example.com:8443",
            "evil.com\", error=\"invalid_token",
            "evil.com\\\"",
            "evil.com\r\nSet-Cookie: pwn=1",
            "evil.com\nInjected: yes",
            "evil.com\0hidden",
            "evil.com\u007Fdel",
            "evil.com\u0085nel",
            "münchen.example",
            "例え.jp",
            "evil.com\uD800",
            "\"\\\\\"\\\\"
        ];

        const string hostAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789.-:\"\\ \t\r\n\0\u001F\u007F\u0080\u009Fé中=";

        for (var i = 0; i < 200; i++)
        {
            string hostValue;
            if (i < staticHostileHosts.Length)
            {
                hostValue = staticHostileHosts[i];
            }
            else
            {
                var len = rng.Next(0, 64);
                var sb = new StringBuilder(len);
                for (var c = 0; c < len; c++)
                {
                    sb.Append(hostAlphabet[rng.Next(hostAlphabet.Length)]);
                }

                hostValue = sb.ToString();
            }

            await using var scope = provider.CreateAsyncScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers.Host = hostValue;

            await context.ChallengeAsync("SdJwt");

            Assert.Equal(401, context.Response.StatusCode);
            var header = context.Response.Headers.WWWAuthenticate.ToString();
            Assert.StartsWith("Bearer", header, StringComparison.Ordinal);

            // Every emitted character must be printable ASCII (0x20..0x7E) per RFC 9110.
            foreach (var ch in header)
            {
                Assert.InRange(ch, (char)0x20, (char)0x7E);
            }

            var hasUnsafeChar = hostValue.Any(ch => ch < 0x20 || ch > 0x7E);
            if (hasUnsafeChar)
            {
                Assert.Equal("Bearer", header);
            }
            else
            {
                const string prefix = "Bearer realm=\"";
                Assert.StartsWith(prefix, header, StringComparison.Ordinal);
                Assert.EndsWith("\"", header, StringComparison.Ordinal);

                var inner = header[prefix.Length..^1];
                // Verify every backslash and quote inside realm is strictly escaped.
                for (var j = 0; j < inner.Length; j++)
                {
                    if (inner[j] == '\\')
                    {
                        Assert.True(j + 1 < inner.Length);
                        Assert.True(inner[j + 1] is '\\' or '"');
                        j++;
                    }
                    else
                    {
                        Assert.NotEqual('"', inner[j]);
                    }
                }
            }
        }
    }

    private static ServiceProvider CreateServices(ISdJwtVerifier verifier)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSdJwtServices();
        services.AddSingleton(verifier);
        services.AddAuthentication().AddSdJwt(options =>
        {
            options.FallbackKey = new byte[32];
            options.VerificationOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Symmetric
            };
        });

        return services.BuildServiceProvider();
    }

    private sealed class SpyThrowingVerifier : ISdJwtVerifier, ISdJwtVerifierFactory
    {
        private int _createCalls;
        private int _mode;

        public int CreateCalls => Volatile.Read(ref _createCalls);

        public void Reset() => Interlocked.Exchange(ref _createCalls, 0);

        public ISdJwtVerifier CreateVerifier(SdJwtVerificationOptions options)
        {
            Interlocked.Increment(ref _createCalls);
            return this;
        }

        private VerificationResult FailOrThrow()
        {
            if (Interlocked.Increment(ref _mode) % 2 == 0)
            {
                throw new InvalidOperationException(
                    $"Backend failure: {SECRET_SENTINEL}",
                    new IOException($"Inner backend secret: {SECRET_SENTINEL}"));
            }

            return new VerificationResult(ErrorCode.InvalidSignature, $"Verifier details: {SECRET_SENTINEL}");
        }

        public VerificationResult TryVerifyPresentation(
            string presentation, byte[] publicKey, HashAlgorithm? expectedHashAlgorithm = null) => FailOrThrow();

        public VerificationResult TryVerifyPresentation(
            string presentation, KeyResolver? keyResolver, byte[]? fallbackKey = null,
            HashAlgorithm? expectedHashAlgorithm = null) => FailOrThrow();

        public VerificationResult VerifyPresentation(
            string presentation, byte[] publicKey, HashAlgorithm? expectedHashAlgorithm = null) => FailOrThrow();

        public VerificationResult VerifyPresentation(
            string presentation, KeyResolver? keyResolver, byte[]? fallbackKey = null,
            HashAlgorithm? expectedHashAlgorithm = null) => FailOrThrow();
    }
}
