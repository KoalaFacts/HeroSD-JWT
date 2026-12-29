using HeroSdJwt.Exceptions;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// An external revocation store may include credentials in its diagnostic exceptions.
/// None of that data should escape through public verification exceptions or results.
/// </summary>
public sealed class RevocationStoreErrorDisclosureTests
{
    private const string BACKEND_SECRET = "sensitive-revocation-backend-diagnostic-marker";
    private const string KEY_ID = "revocation-error-key";
    private static readonly byte[] _signingKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    [Theory]
    [InlineData("jti", false, false)]
    [InlineData("jti", false, true)]
    [InlineData("jti", true, false)]
    [InlineData("jti", true, true)]
    [InlineData("key", false, false)]
    [InlineData("key", false, true)]
    [InlineData("key", true, false)]
    [InlineData("key", true, true)]
    [InlineData("user", false, false)]
    [InlineData("user", false, true)]
    [InlineData("user", true, false)]
    [InlineData("user", true, true)]
    public async Task Should_NotExposeBackendDiagnostics_WhenFailClosed(string failAt, bool resolveKey, bool domainException)
    {
        var store = new FaultingRevocationStore(failAt, domainException);
        var verifier = TestHelpers.CreateVerifierWithRevocation(
            new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Symmetric,
                Revocation = new RevocationOptions { FailureMode = RevocationFailureMode.FailClosed }
            }, store);
        var presentation = SdJwtIssuerBuilder.Create()
            .WithKeyId(KEY_ID)
            .WithClaim("jti", "revocation-error-token")
            .WithClaim("sub", "revocation-error-user")
            .WithClaim("exp", DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds())
            .SignWithHmac(_signingKey)
            .Build()
            .ToPresentation();

        // The throwing APIs must not retain a backend exception in InnerException:
        // Exception.ToString() includes every inner exception and may be logged.
        var syncError = Assert.Throws<SdJwtException>(() =>
        {
            if (resolveKey)
            {
                verifier.VerifyPresentation(presentation, ResolveKey);
            }
            else
            {
                verifier.VerifyPresentation(presentation, _signingKey);
            }
        });
        Assert.Equal(ErrorCode.InvalidInput, syncError.ErrorCode);
        Assert.Null(syncError.InnerException);
        Assert.DoesNotContain(BACKEND_SECRET, syncError.ToString(), StringComparison.Ordinal);

        var asyncError = await Assert.ThrowsAsync<SdJwtException>(() => (resolveKey
            ? verifier.VerifyPresentationAsync(
                presentation, ResolveKey, cancellationToken: TestContext.Current.CancellationToken)
            : verifier.VerifyPresentationAsync(
                presentation, _signingKey, cancellationToken: TestContext.Current.CancellationToken)).AsTask());
        Assert.Equal(ErrorCode.InvalidInput, asyncError.ErrorCode);
        Assert.Null(asyncError.InnerException);
        Assert.DoesNotContain(BACKEND_SECRET, asyncError.ToString(), StringComparison.Ordinal);

        var syncResult = resolveKey
            ? verifier.TryVerifyPresentation(presentation, ResolveKey)
            : verifier.TryVerifyPresentation(presentation, _signingKey);
        Assert.False(syncResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, syncResult.Errors);
        Assert.DoesNotContain(BACKEND_SECRET, syncResult.ErrorDetails ?? string.Empty, StringComparison.Ordinal);

        var asyncResult = resolveKey
            ? await verifier.TryVerifyPresentationAsync(
                presentation, ResolveKey, cancellationToken: TestContext.Current.CancellationToken)
            : await verifier.TryVerifyPresentationAsync(
                presentation, _signingKey, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(asyncResult.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, asyncResult.Errors);
        Assert.DoesNotContain(BACKEND_SECRET, asyncResult.ErrorDetails ?? string.Empty, StringComparison.Ordinal);
    }


    [Theory]
    [InlineData("jti", false)]
    [InlineData("jti", true)]
    [InlineData("key", false)]
    [InlineData("key", true)]
    [InlineData("user", false)]
    [InlineData("user", true)]
    public async Task Should_RejectProviderValidationFailures_EvenWhenRevocationFailsOpen(
        string failAt, bool domainException)
    {
        // Invalid provider input or an explicit domain rejection is not an
        // unavailable backend. Never accept an unverified revocation decision.
        var store = new FaultingRevocationStore(
            failAt, domainException, inputRejection: !domainException);
        var verifier = TestHelpers.CreateVerifierWithRevocation(
            new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Symmetric,
                Revocation = new RevocationOptions { FailureMode = RevocationFailureMode.FailOpen }
            }, store);
        var presentation = SdJwtIssuerBuilder.Create()
            .WithKeyId(KEY_ID)
            .WithClaim("jti", "invalid-revocation-input-token")
            .WithClaim("sub", "invalid-revocation-input-user")
            .SignWithHmac(_signingKey)
            .Build()
            .ToPresentation();

        var direct = verifier.TryVerifyPresentation(presentation, _signingKey);
        Assert.False(direct.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, direct.Errors);
        Assert.DoesNotContain(BACKEND_SECRET, direct.ErrorDetails ?? string.Empty, StringComparison.Ordinal);

        var resolved = await verifier.TryVerifyPresentationAsync(
            presentation, ResolveKey, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(resolved.IsValid);
        Assert.Contains(ErrorCode.InvalidInput, resolved.Errors);
        Assert.DoesNotContain(BACKEND_SECRET, resolved.ErrorDetails ?? string.Empty, StringComparison.Ordinal);
    }

    private static byte[]? ResolveKey(string keyId) => keyId == KEY_ID ? _signingKey : null;

    private sealed class FaultingRevocationStore(
        string failAt, bool domainException, bool inputRejection = false) : IRevocationStore
    {
        private Task<bool> FailedLookup() =>
            Task.FromException<bool>(inputRejection
                ? new ArgumentException(BACKEND_SECRET, "identifier")
                : domainException
                    ? new SdJwtException(BACKEND_SECRET, ErrorCode.InvalidInput)
                    : new IOException(BACKEND_SECRET));

        public Task<bool> IsJtiRevokedAsync(
            string jti, CancellationToken cancellationToken = default) =>
            failAt == "jti" ? FailedLookup() : Task.FromResult(false);

        public Task<bool> IsKeyRevokedAsync(
            string keyId, CancellationToken cancellationToken = default) =>
            failAt == "key" ? FailedLookup() : Task.FromResult(false);

        public Task<bool> IsUserRevokedAsync(
            string userId, CancellationToken cancellationToken = default) =>
            failAt == "user" ? FailedLookup() : Task.FromResult(false);

        public Task RevokeJtiAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task RevokeKeyAsync(string keyId,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnrevokeKeyAsync(string keyId,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task RevokeUserAsync(string userId,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnrevokeUserAsync(string userId,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task CleanupExpiredEntriesAsync(
            CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
