using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HeroSdJwt.AspNetCore.Tests.Integration;

/// <summary>
/// End-to-end ASP.NET Core integration tests for v3.2.0 Pillar 1:
/// <c>UseJwksKeyResolver</c>, <c>AsyncKeyResolver</c>, <c>VerifiableCredential</c> +
/// <c>HttpStatusListProvider</c>, and <c>x5c</c> certificate chain authentication.
/// </summary>
public class SdJwtAuthenticationV32IntegrationTests
{
    [Fact]
    public async Task UseJwksKeyResolver_AuthenticatesWithRotatingJwks_AndRejectsUnknownOrInvalidKid()
    {
        using var k1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var k2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwksJson = BuildMultiEcJwks(("kid-1", k1), ("kid-2", k2));

        using var handler = new StubHttpHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(jwksJson, System.Text.Encoding.UTF8, "application/json")
            }));

        using var host = await CreateHostAsync(
            configureServices: services =>
            {
                services.AddSdJwtJwksKeyResolver(opts =>
                {
                    opts.JwksUri = new Uri("https://issuer.jwks.example/.well-known/jwks.json");
                    opts.AllowedHosts = ["issuer.jwks.example"];
                    opts.HttpClientName = "TestJwksAuth";
                });
                services.AddHttpClient("TestJwksAuth")
                    .ConfigurePrimaryHttpMessageHandler(() => handler);
            },
            configureAuth: options =>
            {
                options.UseJwksKeyResolver = true;
                options.VerificationOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.jwks.example"
                };
            });

        var client = host.GetTestClient();
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        string MakeToken(ECDsa key, string kid)
        {
            using var sign = SdJwtSigningKey.FromEcdsa(key.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);
            var sdJwt = SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.jwks.example")
                .WithClaim("sub", $"user-{kid}")
                .WithClaim("email", $"{kid}@example.com")
                .MakeSelective("email")
                .WithKeyId(kid)
                .SignWith(sign)
                .Build();
            return presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["email"]));
        }

        // kid-1 succeeds
        var r1 = await SendBearerAsync(client, MakeToken(k1, "kid-1"), ct);
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        Assert.Contains("kid-1@example.com", await r1.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);

        // kid-2 succeeds
        var r2 = await SendBearerAsync(client, MakeToken(k2, "kid-2"), ct);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Contains("kid-2@example.com", await r2.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);

        // Unknown kid fails closed (401)
        var rUnknown = await SendBearerAsync(client, MakeToken(k1, "kid-unknown"), ct);
        Assert.Equal(HttpStatusCode.Unauthorized, rUnknown.StatusCode);
    }

    [Fact]
    public async Task AsyncKeyResolver_AuthenticatesValidToken_AndRejectsUnknownKid()
    {
        var kp = KeyGenerator.Instance.GenerateEd25519KeyPair();
        using var sign = SdJwtSigningKey.FromEd25519(kp.PrivateKey);
        using var verify = SdJwtVerificationKey.FromEd25519(kp.PublicKey);

        using var host = await CreateHostAsync(
            configureServices: null,
            configureAuth: options =>
            {
                options.AsyncKeyResolver = (kid, _) =>
                    ValueTask.FromResult(kid == "ed-1" ? verify : null);
                options.VerificationOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.async.example"
                };
            });

        var client = host.GetTestClient();
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        var okJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.async.example")
            .WithClaim("sub", "async-user")
            .WithClaim("email", "async@example.com")
            .MakeSelective("email")
            .WithKeyId("ed-1")
            .SignWith(sign)
            .Build();
        var okRes = await SendBearerAsync(client, presenter.FormatPresentation(presenter.CreatePresentation(okJwt, ["email"])), ct);
        Assert.Equal(HttpStatusCode.OK, okRes.StatusCode);
        Assert.Contains("async@example.com", await okRes.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);

        var unknownJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.async.example")
            .WithClaim("sub", "async-user")
            .WithKeyId("ed-missing")
            .SignWith(sign)
            .Build();
        var failRes = await SendBearerAsync(client, presenter.FormatPresentation(presenter.CreatePresentation(unknownJwt, [])), ct);
        Assert.Equal(HttpStatusCode.Unauthorized, failRes.StatusCode);
    }

    [Fact]
    public async Task VerifiableCredential_WithHttpStatusListProvider_EnforcesTyp_Vct_AndStatus()
    {
        var issuerKp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var issuerSign = SdJwtSigningKey.FromEcdsa(issuerKp.PrivateKey, SignatureAlgorithm.ES256);

        const string statusUri = "https://status.vc.example/lists/1";
        const string vct = "https://credentials.vc.example/employee";
        var statusJwt = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid, TokenStatus.Invalid, TokenStatus.Suspended],
            bits: 2,
            issuerSign,
            issuer: "https://issuer.vc.example",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));

        using var statusHandler = new StubHttpHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(statusJwt, System.Text.Encoding.UTF8, SdJwtVcConstants.APPLICATION_STATUS_LIST_MEDIA_TYPE)
            }));

        using var host = await CreateHostAsync(
            configureServices: services =>
            {
                services.AddSdJwtHttpStatusListProvider(opts =>
                {
                    opts.AllowedHosts = ["status.vc.example"];
                    opts.HttpClientName = "TestStatusAuth";
                });
                services.AddHttpClient("TestStatusAuth")
                    .ConfigurePrimaryHttpMessageHandler(() => statusHandler);
            },
            configureAuth: options =>
            {
                options.FallbackKey = issuerKp.PublicKey;
                options.VerificationOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.vc.example"
                };
                options.VerifiableCredential = new SdJwtVcVerificationOptions
                {
                    ExpectedVct = vct,
                    RequireStatusCheck = true
                };
            });

        var client = host.GetTestClient();
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        string MakeVc(int statusIdx, string credentialVct = vct, string? mediaType = null)
        {
            var builder = SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.vc.example")
                .WithClaim("sub", $"emp-{statusIdx}")
                .WithClaim("email", "emp@example.com")
                .WithVerifiableCredentialType(credentialVct)
                .WithStatusListReference(statusUri, statusIdx)
                .MakeSelective("email")
                .SignWith(issuerSign);
            if (mediaType is not null)
            {
                _ = builder.WithMediaType(mediaType);
            }

            return presenter.FormatPresentation(presenter.CreatePresentation(builder.Build(), ["email"]));
        }

        // Valid status (0) -> 200 OK
        var ok = await SendBearerAsync(client, MakeVc(0), ct);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Contains("emp@example.com", await ok.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);

        // Revoked status (1) -> 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendBearerAsync(client, MakeVc(1), ct)).StatusCode);

        // Suspended status (2) -> 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendBearerAsync(client, MakeVc(2), ct)).StatusCode);

        // Wrong vct -> 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendBearerAsync(client, MakeVc(0, "https://credentials.vc.example/other"), ct)).StatusCode);

        // Plain JWT typ -> 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendBearerAsync(client, MakeVc(0, vct, "JWT"), ct)).StatusCode);
    }

    [Fact]
    public async Task VerifiableCredential_WithX5cValidation_AuthenticatesTrustedChain_AndRejectsUntrustedRoot()
    {
        var now = DateTimeOffset.UtcNow;
        using var trustedRoot = CreateRootCa("CN=Trusted Auth Root", now.AddDays(-60), now.AddDays(365));
        using var untrustedRoot = CreateRootCa("CN=Untrusted Auth Root", now.AddDays(-60), now.AddDays(365));
        using var intermediate = CreateIntermediateCa("CN=Auth Intermediate", trustedRoot, now.AddDays(-45), now.AddDays(180));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = CreateLeafCert("CN=issuer.x5c.example", leafKey, intermediate, now.AddDays(-1), now.AddDays(30), "https://issuer.x5c.example");
        using var leafSign = SdJwtSigningKey.FromEcdsa(leafKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);

        using var evilLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evilLeaf = CreateLeafCert("CN=issuer.x5c.example", evilLeafKey, untrustedRoot, now.AddDays(-1), now.AddDays(30), "https://issuer.x5c.example");
        using var evilSign = SdJwtSigningKey.FromEcdsa(evilLeafKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);

        using var host = await CreateHostAsync(
            configureServices: null,
            configureAuth: options =>
            {
                // Intentionally NO FallbackKey / KeyResolver — x5c is the sole key source.
                options.VerificationOptions = new SdJwtVerificationOptions
                {
                    ExpectedKeyType = VerificationKeyType.Asymmetric,
                    ExpectedIssuer = "https://issuer.x5c.example"
                };
                options.VerifiableCredential = new SdJwtVcVerificationOptions
                {
                    ExpectedVct = "https://credentials.x5c.example/id",
                    X5cValidation = new X5cValidationOptions
                    {
                        TrustedRootCertificates = [trustedRoot],
                        ReferenceTimeUtc = now
                    }
                };
            });

        var client = host.GetTestClient();
        var presenter = new SdJwtPresenter();
        var ct = TestContext.Current.CancellationToken;

        var validSd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.x5c.example")
            .WithClaim("sub", "x5c-user")
            .WithClaim("email", "x5c@example.com")
            .WithVerifiableCredentialType("https://credentials.x5c.example/id")
            .WithX509CertificateChain([leaf, intermediate])
            .MakeSelective("email")
            .SignWith(leafSign)
            .Build();
        var ok = await SendBearerAsync(client, presenter.FormatPresentation(presenter.CreatePresentation(validSd, ["email"])), ct);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Contains("x5c@example.com", await ok.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);

        var evilSd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.x5c.example")
            .WithClaim("sub", "x5c-evil")
            .WithVerifiableCredentialType("https://credentials.x5c.example/id")
            .WithX509CertificateChain([evilLeaf])
            .SignWith(evilSign)
            .Build();
        var fail = await SendBearerAsync(client, presenter.FormatPresentation(presenter.CreatePresentation(evilSd, [])), ct);
        Assert.Equal(HttpStatusCode.Unauthorized, fail.StatusCode);
    }

    [Fact]
    public void SdJwtAuthenticationOptions_Validate_AcceptsNewKeySources_AndRejectsEmpty()
    {
        // Empty options still throw.
        Assert.Throws<InvalidOperationException>(() => new SdJwtAuthenticationOptions().Validate());

        // AsyncKeyResolver accepted.
        new SdJwtAuthenticationOptions
        {
            AsyncKeyResolver = (_, _) => ValueTask.FromResult<SdJwtVerificationKey?>(null)
        }.Validate();

        // UseJwksKeyResolver accepted.
        new SdJwtAuthenticationOptions { UseJwksKeyResolver = true }.Validate();

        // VerifiableCredential.X5cValidation accepted.
        using var root = CreateRootCa("CN=Options Root", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        new SdJwtAuthenticationOptions
        {
            VerifiableCredential = new SdJwtVcVerificationOptions
            {
                X5cValidation = new X5cValidationOptions { TrustedRootCertificates = [root] }
            }
        }.Validate();
    }

    private static async Task<IHost> CreateHostAsync(
        Action<IServiceCollection>? configureServices,
        Action<SdJwtAuthenticationOptions> configureAuth)
    {
        var host = new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddAuthorization();
                    services.AddSdJwtServices();
                    configureServices?.Invoke(services);
                    services.AddAuthentication(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME)
                        .AddSdJwt(configureAuth);
                });
                webBuilder.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthentication();
                    app.UseAuthorization();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/protected", async context =>
                        {
                            var email = context.User.FindFirstValue("email") ?? string.Empty;
                            await context.Response.WriteAsync(email);
                        }).RequireAuthorization();
                    });
                });
            })
            .Build();

        await host.StartAsync(TestContext.Current.CancellationToken);
        return host;
    }

    private static Task<HttpResponseMessage> SendBearerAsync(HttpClient client, string token, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/protected");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client.SendAsync(req, ct);
    }

    private static string BuildMultiEcJwks(params (string Kid, ECDsa Key)[] keys)
    {
        var entries = keys.Select(k =>
        {
            var p = k.Key.ExportParameters(false);
            return "{\"kty\":\"EC\",\"kid\":\"" + k.Kid + "\",\"use\":\"sig\",\"alg\":\"ES256\",\"crv\":\"P-256\",\"x\":\"" +
                   Base64UrlEncoder.Encode(p.Q.X!) + "\",\"y\":\"" + Base64UrlEncoder.Encode(p.Q.Y!) + "\"}";
        });
        return "{\"keys\":[" + string.Join(",", entries) + "]}";
    }

    private static X509Certificate2 CreateRootCa(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 CreateIntermediateCa(string subject, X509Certificate2 issuer, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var publicOnly = req.Create(issuer, notBefore, notAfter, serial);
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static X509Certificate2 CreateLeafCert(
        string subject,
        ECDsa leafKey,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        string sanUri)
    {
        var req = new CertificateRequest(subject, leafKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(sanUri));
        req.CertificateExtensions.Add(san.Build());
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        return req.Create(issuer, notBefore, notAfter, serial);
    }

    private sealed class StubHttpHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request, cancellationToken);
    }
}
