using HeroSdJwt.Cryptography;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Tests.Unit.Diagnostics;

/// <summary>
/// Verifies zero-dependency BCL <see cref="Meter"/> and <see cref="ActivitySource"/>
/// telemetry and zero-allocation <see cref="ReadOnlySpan{T}"/> presentation preflight.
/// </summary>
public class SdJwtTelemetryTests
{
    [Fact]
    public async Task SdJwtTelemetry_RecordsVerification_StatusList_X5c_AndActivities()
    {
        var verificationCounts = 0;
        var verificationDurations = 0;
        var vcCounts = 0;
        var statusListValid = 0;
        var statusListInvalid = 0;
        var x5cValid = 0;
        var x5cInvalid = 0;
        var activitiesRecorded = 0;

        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == SdJwtTelemetry.METER_NAME)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
        {
            if (instrument.Name == "herosdjwt.verification.total")
            {
                string? kind = null;
                foreach (var tag in tags)
                {
                    if (tag.Key == "kind")
                    {
                        kind = tag.Value as string;
                    }
                }

                if (kind == "sd-jwt")
                {
                    Interlocked.Add(ref verificationCounts, (int)measurement);
                }
                else if (kind == "sd-jwt-vc")
                {
                    Interlocked.Add(ref vcCounts, (int)measurement);
                }
            }
            else if (instrument.Name == "herosdjwt.statuslist.checks")
            {
                foreach (var tag in tags)
                {
                    if (tag.Key == "status" && tag.Value is "valid")
                    {
                        Interlocked.Add(ref statusListValid, (int)measurement);
                    }
                    else if (tag.Key == "status" && tag.Value is "invalid")
                    {
                        Interlocked.Add(ref statusListInvalid, (int)measurement);
                    }
                }
            }
            else if (instrument.Name == "herosdjwt.x5c.validations")
            {
                foreach (var tag in tags)
                {
                    if (tag.Key == "result" && tag.Value is "valid")
                    {
                        Interlocked.Add(ref x5cValid, (int)measurement);
                    }
                    else if (tag.Key == "result" && tag.Value is "invalid")
                    {
                        Interlocked.Add(ref x5cInvalid, (int)measurement);
                    }
                }
            }
        });
        meterListener.SetMeasurementEventCallback<double>((instrument, measurement, _, _) =>
        {
            if (instrument.Name == "herosdjwt.verification.duration" && measurement >= 0)
            {
                Interlocked.Increment(ref verificationDurations);
            }
        });
        meterListener.Start();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SdJwtTelemetry.ACTIVITY_SOURCE_NAME,
            Sample = (ref _) => ActivitySamplingResult.AllData,
            ActivityStopped = _ => Interlocked.Increment(ref activitiesRecorded)
        };
        ActivitySource.AddActivityListener(activityListener);

        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var signKey = SdJwtSigningKey.FromEcdsa(kp.PrivateKey, SignatureAlgorithm.ES256);
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);
        var presenter = new SdJwtPresenter();

        // 1. Core verification (valid)
        var coreSdJwt = SdJwtIssuerBuilder.Create()
            .WithClaim("iss", "https://issuer.telemetry.example")
            .WithClaim("sub", "u1")
            .SignWith(signKey)
            .Build();
        var corePres = presenter.FormatPresentation(presenter.CreatePresentation(coreSdJwt, []));
        var coreVerifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .Build();
        Assert.True(coreVerifier.VerifyPresentation(corePres.AsSpan(), verifyKey).IsValid);

        // 2. VC verification with valid + invalid status list indices
        const string statusUri = "https://status.telemetry.example/lists/1";
        var statusJwt = StatusListToken.Create(
            statusUri,
            [TokenStatus.Valid, TokenStatus.Invalid],
            bits: 2,
            signKey,
            issuer: "https://issuer.telemetry.example",
            expiresAt: DateTimeOffset.UtcNow.AddHours(1));
        var vcVerifier = new SdJwtVcVerifier(
            new SdJwtVcVerificationOptions { RequireStatusCheck = true },
            new StaticStatusProvider(statusJwt));

        string MakeVc(int index)
        {
            var sd = SdJwtIssuerBuilder.Create()
                .WithClaim("iss", "https://issuer.telemetry.example")
                .WithVerifiableCredentialType("https://credentials.telemetry.example/id")
                .WithStatusListReference(statusUri, index)
                .SignWith(signKey)
                .Build();
            return presenter.FormatPresentation(presenter.CreatePresentation(sd, []));
        }

        var ct = TestContext.Current.CancellationToken;
        Assert.True((await vcVerifier.VerifyAsync(MakeVc(0), verifyKey, cancellationToken: ct)).IsValid);
        Assert.False((await vcVerifier.TryVerifyAsync(MakeVc(1), verifyKey, cancellationToken: ct)).IsValid);

        // 3. x5c valid + invalid metrics
        var now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=Telemetry Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var root = rootReq.CreateSelfSigned(now.AddDays(-10), now.AddDays(30));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest("CN=issuer.telemetry.example", leafKey, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri("https://issuer.telemetry.example"));
        leafReq.CertificateExtensions.Add(san.Build());
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var leaf = leafReq.Create(root, now.AddDays(-1), now.AddDays(7), serial);

        var x5cOpts = new X5cValidationOptions { TrustedRootCertificates = [root], ReferenceTimeUtc = now };
        using (X5cCertificateValidator.ValidateChain([Convert.ToBase64String(leaf.RawData)], SignatureAlgorithm.ES256, "https://issuer.telemetry.example", x5cOpts))
        {
        }

        Assert.Throws<SdJwtException>(() => X5cCertificateValidator.ValidateChain([], SignatureAlgorithm.ES256, "https://issuer.telemetry.example", x5cOpts));

        Assert.True(verificationCounts >= 1);
        Assert.True(verificationDurations >= 3);
        Assert.True(vcCounts >= 2);
        Assert.True(statusListValid >= 1);
        Assert.True(statusListInvalid >= 1);
        Assert.True(x5cValid >= 1);
        Assert.True(x5cInvalid >= 1);
        Assert.True(activitiesRecorded >= 3);
    }

    [Fact]
    public void SdJwtVerifier_SpanPreflight_RejectsMalformedPresentationsWithoutCrashing()
    {
        var kp = KeyGenerator.Instance.GenerateEcdsaKeyPair();
        using var verifyKey = SdJwtVerificationKey.FromEcdsa(kp.PublicKey, SignatureAlgorithm.ES256);
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .Build();

        // Missing '~'
        var missingSep = verifier.TryVerifyPresentation("a.b.c".AsSpan(), verifyKey);
        Assert.False(missingSep.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, missingSep.Errors);
        Assert.Throws<SdJwtException>(() => verifier.VerifyPresentation("a.b.c".AsSpan(), verifyKey));

        // Non-canonical padded payload
        var paddedPayload = verifier.TryVerifyPresentation("a.AQ==.c~".AsSpan(), verifyKey);
        Assert.False(paddedPayload.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, paddedPayload.Errors);

        // Empty intermediate disclosure slot
        var emptySlot = verifier.TryVerifyPresentation("a.b.c~~".AsSpan(), verifyKey);
        Assert.False(emptySlot.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, emptySlot.Errors);

        // Whitespace-only trailing KB-JWT
        var whitespaceKb = verifier.TryVerifyPresentation("a.b.c~   ".AsSpan(), verifyKey);
        Assert.False(whitespaceKb.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, whitespaceKb.Errors);

        // Exceeding MAX_DISCLOSURES intermediate slots
        var tooMany = "a.b.c~" + string.Join("~", Enumerable.Repeat("d", Constants.MAX_DISCLOSURES + 1)) + "~";
        var tooManyResult = verifier.TryVerifyPresentation(tooMany.AsSpan(), kp.PublicKey);
        Assert.False(tooManyResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, tooManyResult.Errors);
    }

    private sealed class StaticStatusProvider(string token) : IStatusListProvider
    {
        public ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(token);
    }
}
