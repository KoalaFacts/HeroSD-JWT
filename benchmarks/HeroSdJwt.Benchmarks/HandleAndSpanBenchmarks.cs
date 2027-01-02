using BenchmarkDotNet.Attributes;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using SdJwtHashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Benchmarks;

/// <summary>
/// v3.1 benchmarks covering reusable key handles, HeroCrypt 1.6.0 ML-DSA SIMD (on .NET 10+),
/// Span-based verification/formatting APIs, and <see cref="DisclosureClaimPathMapper"/>.
/// Kept separate from the legacy 3 CI-tracked baseline classes.
/// </summary>
[MemoryDiagnoser]
[SimpleJob(launchCount: 1, warmupCount: 3, iterationCount: 10)]
public class HandleAndSpanBenchmarks
{
    private SdJwtSigningKey _hmacSign = null!;
    private SdJwtVerificationKey _hmacVerify = null!;
    private SdJwtSigningKey _rsaSign = null!;
    private SdJwtVerificationKey _rsaVerify = null!;
    private SdJwtSigningKey _ecdsaSign = null!;
    private SdJwtVerificationKey _ecdsaVerify = null!;
    private SdJwtSigningKey _edSign = null!;
    private SdJwtVerificationKey _edVerify = null!;
#if NET10_0_OR_GREATER
    private SdJwtSigningKey? _mldsa65Sign;
    private SdJwtVerificationKey? _mldsa65Verify;
    private string? _mldsa65Presentation;
#endif

    private Dictionary<string, object> _claims5 = null!;
    private Dictionary<string, object> _claims25 = null!;
    private string[] _selective5 = null!;
    private string[] _selective25 = null!;

    private SdJwt _sdJwt5 = null!;
    private SdJwt _sdJwt25 = null!;
    private SdJwtPresentation _presentationObj = null!;
    private string _hmacPresentation = null!;
    private string _ecdsaPresentation = null!;
    private string _ecdsaKidPresentation = null!;
    private string _rsaPresentation = null!;
    private string _edPresentation = null!;
    private char[] _formatBuffer = null!;

    private SdJwtVerifier _symVerifier = null!;
    private SdJwtVerifier _asymVerifier = null!;
    private DisclosureClaimPathMapper _mapper = null!;

    [GlobalSetup]
    public void Setup()
    {
        var keyGen = KeyGenerator.Instance;
        var hmacKey = keyGen.GenerateHmacKey(256);
        var rsaKp = keyGen.GenerateRsaKeyPair(2048);
        var ecKp = keyGen.GenerateEcdsaKeyPair();
        var edKp = keyGen.GenerateEd25519KeyPair();

        _hmacSign = SdJwtSigningKey.FromHmac(hmacKey, SignatureAlgorithm.HS256);
        _hmacVerify = SdJwtVerificationKey.FromHmac(hmacKey, SignatureAlgorithm.HS256);
        _rsaSign = SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.RS256);
        _rsaVerify = SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.RS256);
        _ecdsaSign = SdJwtSigningKey.FromEcdsa(ecKp.PrivateKey, SignatureAlgorithm.ES256);
        _ecdsaVerify = SdJwtVerificationKey.FromEcdsa(ecKp.PublicKey, SignatureAlgorithm.ES256);
        _edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
        _edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);

        _claims5 = CreateClaims(5, out _selective5);
        _claims25 = CreateClaims(25, out _selective25);

        _sdJwt5 = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_ecdsaSign).Build();
        _sdJwt25 = SdJwtIssuerBuilder.Create().WithClaims(_claims25).MakeSelective(_selective25).SignWith(_ecdsaSign).Build();

        _presentationObj = new SdJwtPresenter().CreatePresentation(_sdJwt5, _selective5);
        _formatBuffer = new char[Constants.MAX_JWT_SIZE_BYTES];

        _hmacPresentation = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_hmacSign).Build().ToPresentation(_selective5);
        _ecdsaPresentation = _sdJwt5.ToPresentation(_selective5);
        _ecdsaKidPresentation = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).WithKeyId("ec-bench").SignWith(_ecdsaSign).Build().ToPresentation(_selective5);
        _rsaPresentation = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_rsaSign).Build().ToPresentation(_selective5);
        _edPresentation = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_edSign).Build().ToPresentation(_selective5);

#if NET10_0_OR_GREATER
        if (MLDsa.IsSupported)
        {
            var mldsaKp = keyGen.GenerateMlDsa65KeyPair();
            _mldsa65Sign = SdJwtSigningKey.FromMlDsa(mldsaKp.PrivateKey, SignatureAlgorithm.MLDSA65);
            _mldsa65Verify = SdJwtVerificationKey.FromMlDsa(mldsaKp.PublicKey, SignatureAlgorithm.MLDSA65);
            _mldsa65Presentation = SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_mldsa65Sign).Build().ToPresentation(_selective5);
        }
#endif

        _symVerifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .WithExpectedIssuer("https://issuer.example.com")
            .Build();
        _asymVerifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Asymmetric)
            .WithExpectedIssuer("https://issuer.example.com")
            .Build();
        _mapper = new DisclosureClaimPathMapper();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _hmacSign.Dispose();
        _hmacVerify.Dispose();
        _rsaSign.Dispose();
        _rsaVerify.Dispose();
        _ecdsaSign.Dispose();
        _ecdsaVerify.Dispose();
        _edSign.Dispose();
        _edVerify.Dispose();
#if NET10_0_OR_GREATER
        _mldsa65Sign?.Dispose();
        _mldsa65Verify?.Dispose();
#endif
    }

    private static Dictionary<string, object> CreateClaims(int selectiveCount, out string[] selective)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object>(selectiveCount + 3)
        {
            ["iss"] = "https://issuer.example.com",
            ["sub"] = "user-bench",
            ["exp"] = now + 3600
        };
        selective = new string[selectiveCount];
        for (var i = 0; i < selectiveCount; i++)
        {
            var name = $"claim_{i}";
            claims[name] = $"value_{i}";
            selective[i] = name;
        }
        return claims;
    }

    [Benchmark]
    public SdJwt IssueHmacHandle() =>
        SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_hmacSign).Build();

    [Benchmark]
    public SdJwt IssueRsaHandle() =>
        SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_rsaSign).Build();

    [Benchmark]
    public SdJwt IssueEcdsaHandle() =>
        SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_ecdsaSign).Build();

    [Benchmark]
    public SdJwt IssueEd25519Handle() =>
        SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_edSign).Build();

    [Benchmark]
    public VerificationResult VerifyHmacHandleSpan() =>
        _symVerifier.TryVerifyPresentation(_hmacPresentation.AsSpan(), _hmacVerify);

    [Benchmark]
    public VerificationResult VerifyRsaHandleSpan() =>
        _asymVerifier.TryVerifyPresentation(_rsaPresentation.AsSpan(), _rsaVerify);

    [Benchmark]
    public VerificationResult VerifyEcdsaHandleSpan() =>
        _asymVerifier.TryVerifyPresentation(_ecdsaPresentation.AsSpan(), _ecdsaVerify);

    [Benchmark]
    public VerificationResult VerifyEcdsaHandleSpanWithResolver()
    {
        return _asymVerifier.TryVerifyPresentation(_ecdsaKidPresentation.AsSpan(), ResolveEcdsa);
    }

    private SdJwtVerificationKey? ResolveEcdsa(ReadOnlySpan<char> kid) =>
        kid.SequenceEqual("ec-bench".AsSpan()) ? _ecdsaVerify : null;

    [Benchmark]
    public VerificationResult VerifyEd25519HandleSpan() =>
        _asymVerifier.TryVerifyPresentation(_edPresentation.AsSpan(), _edVerify);

#if NET10_0_OR_GREATER
    [Benchmark]
    public SdJwt? IssueMlDsa65Handle() =>
        _mldsa65Sign is null ? null : SdJwtIssuerBuilder.Create().WithClaims(_claims5).MakeSelective(_selective5).SignWith(_mldsa65Sign).Build();

    [Benchmark]
    public VerificationResult? VerifyMlDsa65HandleSpan() =>
        _mldsa65Verify is null || _mldsa65Presentation is null ? null : _asymVerifier.TryVerifyPresentation(_mldsa65Presentation.AsSpan(), _mldsa65Verify);
#endif

    [Benchmark]
    public Dictionary<string, int> MapPaths5Claims() =>
        _mapper.BuildClaimPathMapping(_sdJwt5);

    [Benchmark]
    public Dictionary<string, int> MapPaths25Claims() =>
        _mapper.BuildClaimPathMapping(_sdJwt25);

    [Benchmark]
    public int TryFormatPresentationSpan()
    {
        var presenter = new SdJwtPresenter();
        return presenter.TryFormatPresentation(_presentationObj, _formatBuffer, out var written) ? written : -1;
    }
}
