using HeroSdJwt.Cryptography;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Security and compliance tests for JOSE <c>x5c</c> X.509 certificate chain validation
/// (<c>draft-ietf-oauth-sd-jwt-vc</c> §3.5 and RFC 7515 §4.1.6).
/// </summary>
public class X5cCertificateValidationTests
{
    [Fact]
    public async Task VerifyWithX5cAsync_ValidatesEcAndRsaChains_WithIntermediate_AndSanUriOrDns()
    {
        var now = DateTimeOffset.UtcNow;
        using var root = CreateRootCa("CN=HeroSD-JWT Test Root CA", now.AddDays(-60), now.AddDays(365));
        using var intermediate = CreateIntermediateCa("CN=HeroSD-JWT Test Intermediate CA", root, now.AddDays(-45), now.AddDays(180));

        // 1. ECDSA P-256 leaf with URI SAN matching iss
        using var ecLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecLeaf = CreateLeafCert(
            "CN=issuer.example.com",
            ecLeafKey,
            intermediate,
            now.AddDays(-1),
            now.AddDays(30),
            sanUri: "https://issuer.example.com",
            sanDns: "issuer.example.com");

        using var ecSign = SdJwtSigningKey.FromEcdsa(ecLeafKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);
        var sdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithClaim("sub", "holder-x5c")
            .WithClaim("given_name", "Ada")
            .WithVerifiableCredentialType("https://credentials.example.com/id")
            .WithX509CertificateChain([ecLeaf, intermediate])
            .MakeSelective("given_name")
            .SignWith(ecSign)
            .Build();

        var presenter = new SdJwtPresenter();
        var pres = presenter.FormatPresentation(presenter.CreatePresentation(sdJwt, ["given_name"]));

        var verifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = "https://credentials.example.com/id",
            CoreOptions = new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Asymmetric,
                ExpectedIssuer = "https://issuer.example.com"
            },
            X5cValidation = new X5cValidationOptions
            {
                TrustedRootCertificates = [root],
                ReferenceTimeUtc = now
            }
        });

        var result = await verifier.VerifyWithX5cAsync(pres, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(result.IsValid);
        Assert.Equal("Ada", result.DisclosedClaims["given_name"].GetString());

        // 2. RSA-2048 leaf with DNS SAN matching iss host
        using var rsaLeafKey = RSA.Create(2048);
        using var rsaLeaf = CreateLeafCert(
            "CN=rsa.example.com",
            rsaLeafKey,
            intermediate,
            now.AddDays(-1),
            now.AddDays(30),
            sanDns: "rsa.example.com");

        using var rsaSign = SdJwtSigningKey.FromRsa(rsaLeafKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.RS256);
        var rsaSdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://rsa.example.com")
            .WithVerifiableCredentialType("https://credentials.example.com/id")
            .WithX509CertificateChain([rsaLeaf, intermediate])
            .SignWith(rsaSign)
            .Build();
        var rsaPres = presenter.FormatPresentation(presenter.CreatePresentation(rsaSdJwt, []));

        var rsaVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
        {
            ExpectedVct = "https://credentials.example.com/id",
            X5cValidation = new X5cValidationOptions
            {
                TrustedRootCertificates = [root],
                ReferenceTimeUtc = now
            }
        });

        var rsaResult = await rsaVerifier.VerifyWithX5cAsync(rsaPres, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(rsaResult.IsValid);
    }

    [Fact]
    public async Task X5cCertificateValidator_RejectsUntrustedRoot_Expired_SelfSigned_CaLeaf_MissingKeyUsage_SanMismatch_AndAlgMismatch()
    {
        var now = DateTimeOffset.UtcNow;
        using var trustedRoot = CreateRootCa("CN=Trusted Root", now.AddDays(-60), now.AddDays(365));
        using var untrustedRoot = CreateRootCa("CN=Untrusted Root", now.AddDays(-60), now.AddDays(365));
        using var intermediate = CreateIntermediateCa("CN=Intermediate", trustedRoot, now.AddDays(-45), now.AddDays(180));

        var baseOptions = new X5cValidationOptions
        {
            TrustedRootCertificates = [trustedRoot],
            ReferenceTimeUtc = now
        };

        // 1. Untrusted root rejected
        using var untrustedLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var untrustedLeaf = CreateLeafCert("CN=issuer.example.com", untrustedLeafKey, untrustedRoot, now.AddDays(-1), now.AddDays(30), sanUri: "https://issuer.example.com");
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(untrustedLeaf.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            baseOptions));

        // 2. Expired leaf rejected
        using var expiredLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var expiredLeaf = CreateLeafCert("CN=issuer.example.com", expiredLeafKey, intermediate, now.AddDays(-30), now.AddDays(-1), sanUri: "https://issuer.example.com");
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(expiredLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            baseOptions));

        // 3. Not-yet-valid leaf rejected
        using var futureLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var futureLeaf = CreateLeafCert("CN=issuer.example.com", futureLeafKey, intermediate, now.AddDays(2), now.AddDays(30), sanUri: "https://issuer.example.com");
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(futureLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            baseOptions));

        // 4. Self-signed leaf rejected by default
        using var selfSigned = CreateRootCa("CN=issuer.example.com", now.AddDays(-1), now.AddDays(30));
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(selfSigned.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            new X5cValidationOptions { TrustedRootCertificates = [selfSigned], ReferenceTimeUtc = now }));

        // 5. CA-flagged leaf rejected
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            baseOptions));

        // 6. Missing DigitalSignature KeyUsage rejected
        using var noSigLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var noSigLeaf = CreateLeafCert("CN=issuer.example.com", noSigLeafKey, intermediate, now.AddDays(-1), now.AddDays(30), sanUri: "https://issuer.example.com", keyUsage: X509KeyUsageFlags.KeyEncipherment);
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(noSigLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://issuer.example.com",
            baseOptions));

        // 7. SAN mismatch rejected
        using var validLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var validLeaf = CreateLeafCert("CN=issuer.example.com", validLeafKey, intermediate, now.AddDays(-1), now.AddDays(30), sanUri: "https://issuer.example.com");
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(validLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://evil.example.com",
            baseOptions));

        // 8. Wildcard DNS SAN rejected by default, accepted when AllowWildcardDnsSan = true
        using var wildcardLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wildcardLeaf = CreateLeafCert("CN=*.example.com", wildcardLeafKey, intermediate, now.AddDays(-1), now.AddDays(30), sanDns: "*.example.com");
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(wildcardLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://api.example.com",
            baseOptions));
        using var wildcardAllowed = X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(wildcardLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.ES256,
            "https://api.example.com",
            new X5cValidationOptions { TrustedRootCertificates = [trustedRoot], AllowWildcardDnsSan = true, ReferenceTimeUtc = now });
        Assert.NotNull(wildcardAllowed.VerificationKey);

        // 9. Algorithm mismatch (EC leaf with RS256 header) rejected
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(
            [Convert.ToBase64String(validLeaf.RawData), Convert.ToBase64String(intermediate.RawData)],
            SignatureAlgorithm.RS256,
            "https://issuer.example.com",
            baseOptions));

        // 10. Empty / oversized chain rejected
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain([], SignatureAlgorithm.ES256, null, baseOptions));
        var tooMany = Enumerable.Repeat(Convert.ToBase64String(validLeaf.RawData), 11).ToArray();
        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain(tooMany, SignatureAlgorithm.ES256, null, baseOptions));

        // 11a. Positive URI-SAN-only leaf (validates RFC 3986 trailing-slash normalization)
        using var validLeafSign = SdJwtSigningKey.FromEcdsa(validLeafKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);
        var validUriOnlySd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithVerifiableCredentialType("https://credentials.example.com/id")
            .WithX509CertificateChain([validLeaf, intermediate])
            .SignWith(validLeafSign)
            .Build();
        var validUriOnlyPres = new SdJwtPresenter().FormatPresentation(new SdJwtPresenter().CreatePresentation(validUriOnlySd, []));
        var vcVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions { X5cValidation = baseOptions });
        var validUriOnlyRes = await vcVerifier.VerifyWithX5cAsync(validUriOnlyPres, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(validUriOnlyRes.IsValid);

        // 11b. Tampered signature rejected end-to-end by VerifyWithX5cAsync with InvalidSignature
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongSign = SdJwtSigningKey.FromEcdsa(otherKey.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);
        var forgedSd = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.example.com")
            .WithVerifiableCredentialType("https://credentials.example.com/id")
            .WithX509CertificateChain([validLeaf, intermediate])
            .SignWith(wrongSign)
            .Build();
        var forgedPres = new SdJwtPresenter().FormatPresentation(new SdJwtPresenter().CreatePresentation(forgedSd, []));
        var forgedRes = await vcVerifier.TryVerifyWithX5cAsync(forgedPres, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(forgedRes.IsValid);
        Assert.Contains(ErrorCode.InvalidSignature, forgedRes.Errors);

        // 12. Missing TrustedRootCertificates fails fast
        Assert.Throws<InvalidOperationException>(() => new X5cValidationOptions().Validate());
    }

    private static X509Certificate2 CreateRootCa(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 CreateIntermediateCa(string subject, X509Certificate2 issuer, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var publicOnly = req.Create(issuer, notBefore, notAfter, serial);
        return publicOnly.CopyWithPrivateKey(key);
    }

    private static X509Certificate2 CreateLeafCert(
        string subject,
        AsymmetricAlgorithm leafKey,
        X509Certificate2 issuer,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        string? sanUri = null,
        string? sanDns = null,
        X509KeyUsageFlags keyUsage = X509KeyUsageFlags.DigitalSignature)
    {
        var req = leafKey switch
        {
            ECDsa ec => new CertificateRequest(subject, ec, HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new NotSupportedException()
        };

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));

        if (sanUri is not null || sanDns is not null)
        {
            var sanBuilder = new SubjectAlternativeNameBuilder();
            if (sanUri is not null)
            {
                sanBuilder.AddUri(new Uri(sanUri));
            }

            if (sanDns is not null)
            {
                sanBuilder.AddDnsName(sanDns);
            }

            req.CertificateExtensions.Add(sanBuilder.Build());
        }

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (leafKey is RSA && issuer.GetECDsaPrivateKey() is { } issuerEc)
        {
            using (issuerEc)
            {
                var generator = X509SignatureGenerator.CreateForECDsa(issuerEc);
                return req.Create(issuer.SubjectName, generator, notBefore, notAfter, serial);
            }
        }

        return req.Create(issuer, notBefore, notAfter, serial);
    }
}
