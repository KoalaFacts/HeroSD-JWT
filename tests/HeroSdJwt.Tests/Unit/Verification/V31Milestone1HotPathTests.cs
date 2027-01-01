using HeroSdJwt.Cryptography;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Collections.Concurrent;

namespace HeroSdJwt.Tests.Unit.Verification;

/// <summary>
/// Regression tests for v3.1 Milestone 1 additive zero-alloc APIs and hot-path optimizations.
/// </summary>
public class V31Milestone1HotPathTests
{
    [Fact]
    public void TryVerifyPresentation_SpanOverloads_ValidateAndRejectOversized()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        using var verifyHandle = SdJwtVerificationKey.FromHmac(key, SignatureAlgorithm.HS256);

        var issued = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "span-user")
            .WithClaim("email", "span@example.test")
            .WithClaim("exp", DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds())
            .MakeSelective("email")
            .SignWithHmac(key)
            .Build();

        var presenter = new SdJwtPresenter();
        var encoded = presenter.FormatPresentation(presenter.CreatePresentation(issued, ["email"]));
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        // Handle overloads
        var handleTry = verifier.TryVerifyPresentation(encoded.AsSpan(), verifyHandle);
        Assert.True(handleTry.IsValid);
        Assert.Equal("span@example.test", handleTry.DisclosedClaims["email"].GetString());

        var handleThrow = verifier.VerifyPresentation(encoded.AsSpan(), verifyHandle);
        Assert.True(handleThrow.IsValid);

        // Raw-key overloads
        var rawTry = verifier.TryVerifyPresentation(encoded.AsSpan(), key);
        Assert.True(rawTry.IsValid);
        var rawThrow = verifier.VerifyPresentation(encoded.AsSpan(), key);
        Assert.True(rawThrow.IsValid);

        // Oversized span rejected cleanly before allocating a string
        var oversized = new char[Constants.MAX_JWT_SIZE_BYTES + 1];
        oversized.AsSpan().Fill('a');
        Assert.False(verifier.TryVerifyPresentation(oversized, verifyHandle).IsValid);
        Assert.False(verifier.TryVerifyPresentation(oversized, key).IsValid);
        Assert.Throws<SdJwtException>(() => verifier.VerifyPresentation(oversized, verifyHandle));
        Assert.Throws<SdJwtException>(() => verifier.VerifyPresentation(oversized, key));
    }

    [Fact]
    public void VerifyPresentation_SpanOverload_DisposedHandleThrowsObjectDisposed()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var verifyHandle = SdJwtVerificationKey.FromHmac(key, SignatureAlgorithm.HS256);
        verifyHandle.Dispose();

        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        Assert.Throws<ObjectDisposedException>(() => verifier.VerifyPresentation("a.b.c~".AsSpan(), verifyHandle));
        Assert.Throws<ObjectDisposedException>(() => verifier.TryVerifyPresentation("a.b.c~".AsSpan(), verifyHandle));
    }

    [Fact]
    public void TryFormatPresentation_MatchesFormatPresentationAndEnforcesBounds()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var issued = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "fmt-user")
            .WithClaim("email", "fmt@example.test")
            .WithClaim("role", "reader")
            .MakeSelective("email", "role")
            .SignWithHmac(key)
            .Build();

        var presenter = new SdJwtPresenter();
        var presentation = presenter.CreatePresentation(issued, ["email", "role"]);
        var expected = presenter.FormatPresentation(presentation);

        var requiredLength = presenter.GetFormattedPresentationLength(presentation);
        Assert.Equal(expected.Length, requiredLength);

        // Too-small buffer returns false with charsWritten == 0
        Span<char> tooSmall = stackalloc char[requiredLength - 1];
        Assert.False(presenter.TryFormatPresentation(presentation, tooSmall, out var writtenSmall));
        Assert.Equal(0, writtenSmall);

        // Exact-size buffer succeeds with identical content
        var buffer = new char[requiredLength];
        Assert.True(presenter.TryFormatPresentation(presentation, buffer, out var written));
        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, new string(buffer, 0, written));

        // Null guard
        Assert.Throws<ArgumentNullException>(() => presenter.GetFormattedPresentationLength(null!));
        Assert.Throws<ArgumentNullException>(() => presenter.TryFormatPresentation(null!, buffer, out _));

        // Disclosure count and size limit guards enforced at presentation construction
        Assert.Throws<ArgumentException>(() => new SdJwtPresentation(issued.Jwt, [.. Enumerable.Repeat("abc", Constants.MAX_DISCLOSURES + 1)]));
        Assert.Throws<ArgumentException>(() => new SdJwtPresentation(issued.Jwt, [new string('x', Constants.MAX_JWT_SIZE_BYTES)]));
    }

    [Fact]
    public void DisclosureClaimPathMapper_EmptyDisclosures_AndParallelSharedVerifierVerification()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var plainJwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object>
            {
                ["sub"] = "plain",
                ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()
            },
            key,
            SignatureAlgorithm.HS256);

        var emptySdJwt = new SdJwt(plainJwt, [], HashAlgorithm.Sha256);
        var emptyMap = new DisclosureClaimPathMapper().BuildClaimPathMapping(emptySdJwt);
        Assert.Empty(emptyMap);

        var issued = SdJwtIssuerBuilder.Create()
            .WithClaim("sub", "parallel-user")
            .WithClaim("email", "parallel@example.test")
            .WithClaim("exp", DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds())
            .MakeSelective("email")
            .SignWithHmac(key)
            .Build();

        var presenter = new SdJwtPresenter();
        var encoded = presenter.FormatPresentation(presenter.CreatePresentation(issued, ["email"]));
        using var verifyHandle = SdJwtVerificationKey.FromHmac(key, SignatureAlgorithm.HS256);
        var verifier = SdJwtVerifierBuilder.Create()
            .WithExpectedKeyType(VerificationKeyType.Symmetric)
            .Build();

        var failures = new ConcurrentBag<string>();
        Parallel.For(0, 64, _ =>
        {
            var res = verifier.TryVerifyPresentation(encoded.AsSpan(), verifyHandle);
            if (!res.IsValid || res.DisclosedClaims["email"].GetString() != "parallel@example.test")
            {
                failures.Add("Verification failed under parallel shared mapper reuse");
            }
        });

        Assert.Empty(failures);
    }
}
