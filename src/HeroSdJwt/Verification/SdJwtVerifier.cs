using HeroSdJwt.Cryptography;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Internal;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using HeroSdJwt.Primitives;
using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Verification;

/// <summary>
/// Verifies SD-JWT presentations by validating signatures, digests, and claims.
/// Implements security measures including constant-time comparison, algorithm confusion prevention,
/// and timing attack resistance.
/// Configured hash algorithm policy and per-call hash algorithm constraints must both be satisfied.
/// </summary>
public class SdJwtVerifier : ISdJwtVerifier, ISdJwtVerifierAsync, ISdJwtVerifierFactory
{
    private readonly SdJwtVerificationOptions _options;
    private readonly IReadOnlyList<string> _expectedAudiences;
    private readonly IEcPublicKeyConverter _ecPublicKeyConverter;
    private readonly ISignatureValidator _signatureValidator;
    private readonly IDigestValidator _digestValidator;
    private readonly IKeyBindingValidator _keyBindingValidator;
    private readonly IClaimValidator _claimValidator;
    private readonly IRevocationStore? _revocationStore;
    private readonly JtiValidator? _jtiValidator;

    /// <summary>
    /// Initializes a new instance of the <see cref="SdJwtVerifier"/> class with dependencies.
    /// For simple usage: new SdJwtVerifier(new SdJwtVerificationOptions(), new EcPublicKeyConverter(), new SignatureValidator(), new DigestValidator(), new KeyBindingValidator(), new ClaimValidator())
    /// </summary>
    /// <param name="options">Verification options.</param>
    /// <param name="ecPublicKeyConverter">EC public key converter.</param>
    /// <param name="signatureValidator">Signature validator.</param>
    /// <param name="digestValidator">Digest validator.</param>
    /// <param name="keyBindingValidator">Key binding validator.</param>
    /// <param name="claimValidator">Claim validator.</param>
    /// <param name="jtiValidator">Optional JTI validator for replay attack prevention. If null, replay protection is disabled (backward compatibility).</param>
    /// <param name="revocationStore">Optional revocation store for token revocation checking. If null, revocation checks are skipped (backward compatibility).</param>
    public SdJwtVerifier(
        SdJwtVerificationOptions options,
        IEcPublicKeyConverter ecPublicKeyConverter,
        ISignatureValidator signatureValidator,
        IDigestValidator digestValidator,
        IKeyBindingValidator keyBindingValidator,
        IClaimValidator claimValidator,
        JtiValidator? jtiValidator = null,
        IRevocationStore? revocationStore = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(ecPublicKeyConverter);
        ArgumentNullException.ThrowIfNull(signatureValidator);
        ArgumentNullException.ThrowIfNull(digestValidator);
        ArgumentNullException.ThrowIfNull(keyBindingValidator);
        ArgumentNullException.ThrowIfNull(claimValidator);

        // Once configured, a verifier must not inherit later mutations to
        // caller-owned collections or the mutable revocation failure mode.
        // Snapshot before validating so the validated policy is the used policy.
        _options = new SdJwtVerificationOptions
        {
            ClockSkew = options.ClockSkew,
            RequireExpiration = options.RequireExpiration,
            RequireKeyBinding = options.RequireKeyBinding,
            ExpectedIssuer = options.ExpectedIssuer,
            ExpectedAudience = options.ExpectedAudience,
            ExpectedAudiences = options.ExpectedAudiences?.ToArray(),
            ExpectedKeyBindingAudience = options.ExpectedKeyBindingAudience,
            ExpectedHashAlgorithm = options.ExpectedHashAlgorithm,
            ExpectedNonce = options.ExpectedNonce,
            ExpectedKeyType = options.ExpectedKeyType,
            Revocation = new RevocationOptions
            {
                FailureMode = options.Revocation?.FailureMode ?? RevocationFailureMode.FailClosed
            }
        };
        _options.Validate();
        // Normalize the owned audience policy once. In particular, unauthenticated
        // malformed presentations must not rebuild a large allowlist per request.
        _expectedAudiences = _options.GetExpectedAudiences();
        _ecPublicKeyConverter = ecPublicKeyConverter;
        _signatureValidator = signatureValidator;
        _digestValidator = digestValidator;
        _keyBindingValidator = keyBindingValidator;
        _claimValidator = claimValidator;
        _jtiValidator = jtiValidator;
        _revocationStore = revocationStore;
    }

    /// <summary>
    /// Creates a verifier for a separate policy while preserving configured validators, replay
    /// protection and revocation dependencies. The source verifier's policy is never changed.
    /// </summary>
    /// <param name="options">The complete verification policy.</param>
    /// <returns>A verifier for the supplied policy.</returns>
    /// <remarks>
    /// Derived verifiers must override this method to explicitly retain their custom behavior.
    /// </remarks>
    public virtual ISdJwtVerifier CreateVerifier(SdJwtVerificationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (GetType() != typeof(SdJwtVerifier))
        {
            throw new InvalidOperationException(
                "Derived verifiers must override ISdJwtVerifierFactory.CreateVerifier to preserve custom verification behavior.");
        }

        return new SdJwtVerifier(
            options,
            _ecPublicKeyConverter,
            _signatureValidator,
            _digestValidator,
            _keyBindingValidator,
            _claimValidator,
            _jtiValidator,
            _revocationStore);
    }

    /// <summary>
    /// Verifies an SD-JWT presentation.
    /// Throws exceptions on validation failures.
    /// </summary>
    /// <param name="presentation">The combined SD-JWT presentation string (JWT~disclosure1~disclosure2~...~keyBinding).</param>
    /// <param name="publicKey">The public key or shared secret for signature verification.</param>
    /// <param name="expectedHashAlgorithm">Optional expected hash algorithm for disclosure digests.</param>
    /// <returns>Verification result with validation status and disclosed claims.</returns>
    /// <exception cref="ArgumentNullException">Thrown when presentation or publicKey is null.</exception>
    /// <exception cref="AlgorithmConfusionException">Thrown when JWT uses "none" algorithm.</exception>
    /// <exception cref="AlgorithmNotSupportedException">Thrown when JWT uses unsupported algorithm.</exception>
    /// <exception cref="SdJwtException">Thrown when validation fails.</exception>
    public VerificationResult VerifyPresentation(
        string presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(publicKey);

        // Synchronous API is retained for compatibility; it bridges to the async pipeline and blocks.
        var result = VerifyPresentationInternalAsync(
            presentation,
            publicKey,
            verificationKeyHandle: null,
            expectedHashAlgorithm,
            CancellationToken.None).GetAwaiter().GetResult();

        // Throw exception if verification failed
        // Note: Error details are sanitized to prevent information disclosure
        if (!result.IsValid)
        {
            var primaryError = result.Errors.FirstOrDefault();
            throw new SdJwtException("SD-JWT verification failed", primaryError);
        }

        return result;
    }

    /// <summary>
    /// Attempts to verify an SD-JWT presentation without throwing exceptions.
    /// Returns a result object with validation status and errors.
    /// Follows the standard .NET Try* pattern (similar to TryParse, TryGetValue).
    /// </summary>
    /// <param name="presentation">The combined SD-JWT presentation string.</param>
    /// <param name="publicKey">The public key or shared secret for signature verification.</param>
    /// <param name="expectedHashAlgorithm">Optional expected hash algorithm.</param>
    /// <returns>Verification result with validation status, errors, and disclosed claims.</returns>
    public VerificationResult TryVerifyPresentation(
        string presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            // Synchronous API is retained for compatibility; it bridges to the async pipeline and blocks.
            return VerifyPresentationInternalAsync(
                presentation,
                publicKey,
                verificationKeyHandle: null,
                expectedHashAlgorithm,
                CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex)
        {
            return new VerificationResult(ErrorCode.ReplayAttack, ex.Message);
        }
        catch (AlgorithmConfusionException ex)
        {
            return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message);
        }
        catch (AlgorithmNotSupportedException ex)
        {
            return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message);
        }
        catch (SdJwtException ex)
        {
            // Preserve the error code from SdJwtException
            return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}");
        }
        catch (Exception)
        {
            return new VerificationResult(ErrorCode.InvalidInput, "Verification failed");
        }
    }

    /// <summary>
    /// Verifies an SD-JWT presentation span using a reusable, algorithm-pinned <see cref="SdJwtVerificationKey"/> handle.
    /// Validates presentation framing, disclosure slots, and base64url payload syntax on the span
    /// before allocating a string.
    /// </summary>
    public VerificationResult VerifyPresentation(
        ReadOnlySpan<char> presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        if (!TryPreflightPresentationSpan(presentation, out _))
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp: 0, isValid: false, ErrorCode.InvalidInput);
            throw new SdJwtException("SD-JWT verification failed", ErrorCode.InvalidInput);
        }

        return VerifyPresentation(presentation.ToString(), verificationKey, expectedHashAlgorithm);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT presentation span using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// Validates presentation framing, disclosure slots, and base64url payload syntax on the span
    /// before allocating a string.
    /// </summary>
    public VerificationResult TryVerifyPresentation(
        ReadOnlySpan<char> presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        if (!TryPreflightPresentationSpan(presentation, out var errorDetail))
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp: 0, isValid: false, ErrorCode.InvalidInput);
            return new VerificationResult(ErrorCode.InvalidInput, errorDetail);
        }

        return TryVerifyPresentation(presentation.ToString(), verificationKey, expectedHashAlgorithm);
    }

    /// <summary>
    /// Verifies an SD-JWT presentation span using raw key bytes.
    /// Validates presentation framing, disclosure slots, and base64url payload syntax on the span
    /// before allocating a string.
    /// </summary>
    public VerificationResult VerifyPresentation(
        ReadOnlySpan<char> presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        if (!TryPreflightPresentationSpan(presentation, out _))
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp: 0, isValid: false, ErrorCode.InvalidInput);
            throw new SdJwtException("SD-JWT verification failed", ErrorCode.InvalidInput);
        }

        return VerifyPresentation(presentation.ToString(), publicKey, expectedHashAlgorithm);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT presentation span using raw key bytes.
    /// Validates presentation framing, disclosure slots, and base64url payload syntax on the span
    /// before allocating a string.
    /// </summary>
    public VerificationResult TryVerifyPresentation(
        ReadOnlySpan<char> presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        if (!TryPreflightPresentationSpan(presentation, out var errorDetail))
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp: 0, isValid: false, ErrorCode.InvalidInput);
            return new VerificationResult(ErrorCode.InvalidInput, errorDetail);
        }

        return TryVerifyPresentation(presentation.ToString(), publicKey, expectedHashAlgorithm);
    }

    private static bool TryPreflightPresentationSpan(ReadOnlySpan<char> presentation, out string errorDetail)
    {
        if (presentation.Length > Constants.MAX_JWT_SIZE_BYTES ||
            (presentation.Length > Constants.MAX_JWT_SIZE_BYTES / 3 &&
             System.Text.Encoding.UTF8.GetByteCount(presentation) > Constants.MAX_JWT_SIZE_BYTES))
        {
            errorDetail = "Presentation exceeds maximum allowed size";
            return false;
        }

        var firstTilde = presentation.IndexOf(Constants.COMBINED_FORMAT_SEPARATOR);
        if (firstTilde < 0)
        {
            errorDetail = "Invalid presentation format: expected at least JWT and empty slots";
            return false;
        }

        var jwt = presentation[..firstTilde];
        if (!CompactJwtSplitter.TryFindSeparators(jwt, out var firstDot, out var secondDot))
        {
            errorDetail = "Invalid JWT format";
            return false;
        }

        if (!SignatureValidator.HasCanonicalBase64UrlEncoding(jwt.Slice(firstDot + 1, secondDot - firstDot - 1)))
        {
            errorDetail = "JWT payload has invalid base64url encoding";
            return false;
        }

        var remaining = presentation[(firstTilde + 1)..];
        var disclosureSlots = 0;
        while (true)
        {
            var nextTilde = remaining.IndexOf(Constants.COMBINED_FORMAT_SEPARATOR);
            if (nextTilde < 0)
            {
                break;
            }

            if (++disclosureSlots > Constants.MAX_DISCLOSURES)
            {
                errorDetail = $"Presentation exceeds maximum of {Constants.MAX_DISCLOSURES} disclosure slots";
                return false;
            }

            var slot = remaining[..nextTilde];
            if (slot.IsEmpty || slot.IsWhiteSpace())
            {
                errorDetail = "Invalid presentation format: empty Disclosure or whitespace-only component";
                return false;
            }

            remaining = remaining[(nextTilde + 1)..];
        }

        if (!remaining.IsEmpty && remaining.IsWhiteSpace())
        {
            errorDetail = "Invalid presentation format: empty Disclosure or whitespace-only component";
            return false;
        }

        errorDetail = string.Empty;
        return true;
    }

    /// <summary>
    /// Verifies an SD-JWT presentation using a reusable, algorithm-pinned <see cref="SdJwtVerificationKey"/> handle.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public VerificationResult VerifyPresentation(
        string presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        var result = VerifyPresentationInternalAsync(
            presentation,
            publicKey: null,
            verificationKey,
            expectedHashAlgorithm,
            CancellationToken.None).GetAwaiter().GetResult();

        if (!result.IsValid)
        {
            throw new SdJwtException("SD-JWT verification failed", result.Errors.FirstOrDefault());
        }

        return result;
    }

    /// <summary>
    /// Attempts to verify an SD-JWT presentation using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// </summary>
    public VerificationResult TryVerifyPresentation(
        string presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        try
        {
            return VerifyPresentationInternalAsync(
                presentation,
                publicKey: null,
                verificationKey,
                expectedHashAlgorithm,
                CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex) { return new VerificationResult(ErrorCode.ReplayAttack, ex.Message); }
        catch (AlgorithmConfusionException ex) { return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message); }
        catch (AlgorithmNotSupportedException ex) { return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message); }
        catch (ObjectDisposedException) { throw; }
        catch (SdJwtException ex) { return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}"); }
        catch (Exception) { return new VerificationResult(ErrorCode.InvalidInput, "Verification failed"); }
    }

    /// <summary>
    /// Asynchronously verifies an SD-JWT presentation using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// </summary>
    public ValueTask<VerificationResult> VerifyPresentationAsync(
        string presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        return RequireValidAsync(VerifyPresentationInternalAsync(
            presentation,
            publicKey: null,
            verificationKey,
            expectedHashAlgorithm,
            cancellationToken));
    }

    /// <summary>
    /// Asynchronously attempts to verify an SD-JWT presentation using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// </summary>
    public async ValueTask<VerificationResult> TryVerifyPresentationAsync(
        string presentation,
        SdJwtVerificationKey verificationKey,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        try
        {
            return await VerifyPresentationInternalAsync(
                presentation,
                publicKey: null,
                verificationKey,
                expectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex) { return new VerificationResult(ErrorCode.ReplayAttack, ex.Message); }
        catch (AlgorithmConfusionException ex) { return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message); }
        catch (AlgorithmNotSupportedException ex) { return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message); }
        catch (ObjectDisposedException) { throw; }
        catch (SdJwtException ex) { return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}"); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception) { return new VerificationResult(ErrorCode.InvalidInput, "Verification failed"); }
    }

    /// <summary>
    /// Asynchronously verifies an SD-JWT presentation.
    /// Throws exceptions on validation failures.
    /// </summary>
    public ValueTask<VerificationResult> VerifyPresentationAsync(
        string presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(publicKey);

        return RequireValidAsync(VerifyPresentationInternalAsync(
            presentation,
            publicKey,
            verificationKeyHandle: null,
            expectedHashAlgorithm,
            cancellationToken));
    }

    /// <summary>
    /// Asynchronously attempts to verify an SD-JWT presentation without throwing exceptions.
    /// </summary>
    public async ValueTask<VerificationResult> TryVerifyPresentationAsync(
        string presentation,
        byte[] publicKey,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            return await VerifyPresentationInternalAsync(
                presentation,
                publicKey,
                verificationKeyHandle: null,
                expectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex) { return new VerificationResult(ErrorCode.ReplayAttack, ex.Message); }
        catch (AlgorithmConfusionException ex) { return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message); }
        catch (AlgorithmNotSupportedException ex) { return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message); }
        catch (ObjectDisposedException) { throw; }
        catch (SdJwtException ex) { return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}"); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // A canceled caller request is not an invalid credential.
            throw;
        }
        catch (Exception) { return new VerificationResult(ErrorCode.InvalidInput, "Verification failed"); }
    }

    /// <summary>
    /// Verifies an SD-JWT presentation using key resolution.
    /// Throws exceptions on validation failures.
    /// </summary>
    /// <param name="presentation">The combined SD-JWT presentation string (JWT~disclosure1~disclosure2~...~keyBinding).</param>
    /// <param name="keyResolver">Delegate to resolve key IDs to verification keys.</param>
    /// <param name="fallbackKey">Optional fallback key when JWT has no 'kid' parameter (backward compatibility).</param>
    /// <param name="expectedHashAlgorithm">Optional expected hash algorithm for disclosure digests.</param>
    /// <returns>Verification result with validation status and disclosed claims.</returns>
    /// <exception cref="ArgumentNullException">Thrown when presentation is null.</exception>
    /// <exception cref="SdJwtException">Thrown when validation fails.</exception>
    public VerificationResult VerifyPresentation(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey = null,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);

        var result = VerifyPresentationInternalWithResolverAsync(
            presentation,
            keyResolver,
            fallbackKey,
            expectedHashAlgorithm,
            CancellationToken.None).GetAwaiter().GetResult();

        if (!result.IsValid)
        {
            var primaryError = result.Errors.FirstOrDefault();
            throw new SdJwtException("SD-JWT verification failed", primaryError);
        }

        return result;
    }

    /// <summary>
    /// Attempts to verify an SD-JWT presentation using key resolution without throwing exceptions.
    /// Returns a result object with validation status and errors.
    /// Follows the standard .NET Try* pattern (similar to TryParse, TryGetValue).
    /// </summary>
    /// <param name="presentation">The combined SD-JWT presentation string.</param>
    /// <param name="keyResolver">Delegate to resolve key IDs to verification keys.</param>
    /// <param name="fallbackKey">Optional fallback key when JWT has no 'kid' parameter.</param>
    /// <param name="expectedHashAlgorithm">Optional expected hash algorithm.</param>
    /// <returns>Verification result with validation status, errors, and disclosed claims.</returns>
    public VerificationResult TryVerifyPresentation(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey = null,
        HashAlgorithm? expectedHashAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);

        try
        {
            // Synchronous API is retained for compatibility; it bridges to the async pipeline and blocks.
            return VerifyPresentationInternalWithResolverAsync(
                presentation,
                keyResolver,
                fallbackKey,
                expectedHashAlgorithm,
                CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex)
        {
            return new VerificationResult(ErrorCode.ReplayAttack, ex.Message);
        }
        catch (AlgorithmConfusionException ex)
        {
            return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message);
        }
        catch (AlgorithmNotSupportedException ex)
        {
            return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message);
        }
        catch (SdJwtException ex)
        {
            return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}");
        }
        catch (Exception)
        {
            return new VerificationResult(ErrorCode.InvalidInput, "Verification failed");
        }
    }

    /// <summary>
    /// Asynchronously verifies an SD-JWT presentation using key resolution.
    /// </summary>
    public ValueTask<VerificationResult> VerifyPresentationAsync(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey = null,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);

        return RequireValidAsync(VerifyPresentationInternalWithResolverAsync(
            presentation,
            keyResolver,
            fallbackKey,
            expectedHashAlgorithm,
            cancellationToken));
    }

    /// <summary>
    /// Asynchronously attempts to verify an SD-JWT presentation using key resolution.
    /// </summary>
    public async ValueTask<VerificationResult> TryVerifyPresentationAsync(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey = null,
        HashAlgorithm? expectedHashAlgorithm = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);

        try
        {
            return await VerifyPresentationInternalWithResolverAsync(
                presentation,
                keyResolver,
                fallbackKey,
                expectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
        }
        catch (TokenRevokedException ex) { return new VerificationResult(ex.ErrorCode, ex.Message); }
        catch (ReplayAttackException ex) { return new VerificationResult(ErrorCode.ReplayAttack, ex.Message); }
        catch (AlgorithmConfusionException ex) { return new VerificationResult(ErrorCode.AlgorithmConfusion, ex.Message); }
        catch (AlgorithmNotSupportedException ex) { return new VerificationResult(ErrorCode.UnsupportedAlgorithm, ex.Message); }
        catch (ObjectDisposedException) { throw; }
        catch (SdJwtException ex) { return new VerificationResult(ex.ErrorCode, $"Verification failed: {ex.Message}"); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // A canceled caller request is not an invalid credential.
            throw;
        }
        catch (Exception) { return new VerificationResult(ErrorCode.InvalidInput, "Verification failed"); }
    }

    // The async VerifyPresentation contract is throwing, unlike TryVerifyPresentation.
    // Keep cancellation and upstream exceptions intact while rejecting failed results.
    private static async ValueTask<VerificationResult> RequireValidAsync(ValueTask<VerificationResult> verification)
    {
        var result = await verification.ConfigureAwait(false);
        if (!result.IsValid)
        {
            throw new SdJwtException("SD-JWT verification failed", result.Errors.FirstOrDefault());
        }

        return result;
    }

    /// <summary>
    /// Internal verification logic with key resolver support.
    /// </summary>
    private async ValueTask<VerificationResult> VerifyPresentationInternalWithResolverAsync(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey,
        HashAlgorithm? expectedHashAlgorithm,
        CancellationToken cancellationToken)
    {
        var startTimestamp = SdJwtTelemetry.StartTimestamp();
#if !NETSTANDARD
        using var activity = SdJwtTelemetry.StartActivity("herosdjwt.verify");
#endif
        try
        {
            var result = await VerifyPresentationInternalWithResolverCoreAsync(
                presentation,
                keyResolver,
                fallbackKey,
                expectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
            SdJwtTelemetry.RecordVerification(
                "sd-jwt",
                startTimestamp,
                result.IsValid,
                result.Errors.Count > 0 ? result.Errors[0] : null);
            return result;
        }
        catch (SdJwtException ex)
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp, isValid: false, ex.ErrorCode);
            throw;
        }
    }

    private async ValueTask<VerificationResult> VerifyPresentationInternalWithResolverCoreAsync(
        string presentation,
        KeyResolver? keyResolver,
        byte[]? fallbackKey,
        HashAlgorithm? expectedHashAlgorithm,
        CancellationToken cancellationToken)
    {
        var errors = new List<ErrorCode>();
        var errorDetails = new List<string>();

        // Validate presentation size to prevent DoS attacks
        if (ExceedsPresentationByteLimit(presentation))
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add($"Presentation exceeds maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        // Parse presentation into parts: JWT~disclosure1~disclosure2~...~keyBinding
        var parts = SplitPresentationComponents(presentation);
        if (parts is null)
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add($"Presentation exceeds maximum of {Constants.MAX_DISCLOSURES} disclosure slots");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        if (parts.Length < 2)
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add("Invalid presentation format: expected at least JWT and empty slots");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        // Reject excess separators before allocating any component strings.
        // RFC 9901: each intermediate component must be an actual Disclosure.
        // A whitespace-only final component is not an absent Key Binding JWT.
        // Reject malformed shapes before key resolution or signature work.
        if (HasMalformedPresentationComponents(parts))
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add("Invalid presentation format: empty Disclosure or whitespace-only component");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        // RFC 9901 Section 4: reject repeated disclosures before remote key resolution.
        if (HasDuplicateDisclosures(parts))
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add("The same Disclosure must not appear more than once");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        var jwt = parts[0];

        // Step 1: Extract kid from JWT header and resolve to verification key
        byte[] verificationKey;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Parse JWT header to check for kid without allocating segment strings.
            if (!CompactJwtSplitter.TryFindSeparators(jwt.AsSpan(), out var firstDot, out var secondDot))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Invalid JWT format");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // A malformed compact payload cannot be verified by the built-in JWS
            // validator. Reject it before contacting a potentially remote key resolver.
            if (!SignatureValidator.HasCanonicalBase64UrlEncoding(jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1)))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT payload has invalid base64url encoding");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            const int StackHeaderLimit = 512;
            Span<byte> resolverHeaderScratch = stackalloc byte[StackHeaderLimit];
            JoseHeaderReader.ParsedJoseHeader header;
            bool resolverHeaderParsed;
            if (Base64UrlEncoder.TryDecodeUtf8Bytes(jwt.AsSpan(0, firstDot), resolverHeaderScratch, out var resolverHeaderLen))
            {
                resolverHeaderParsed = JoseHeaderReader.TryParse(resolverHeaderScratch[..resolverHeaderLen], extractKeyId: true, out header);
            }
            else
            {
                using var headerLease = Base64UrlEncoder.DecodeUtf8Pooled(jwt.AsSpan(0, firstDot));
                resolverHeaderParsed = JoseHeaderReader.TryParse(headerLease.Span, extractKeyId: true, out header);
            }

            if (!resolverHeaderParsed)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Invalid JWT header JSON");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            if (header.HasInvalidOrUnsupportedParameters)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT protected header has invalid or unsupported parameters");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // RFC 9901 §4.3 / §9.10: prevent cross-JWT substitution of a holder
            // KB-JWT into the issuer-signed SD-JWT verification path.
            if (header.IsKeyBindingJwtType)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Key binding JWT cannot be verified as an issuer-signed SD-JWT");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Refuse JOSE algorithm confusion before invoking an application
            // resolver: a bad algorithm must not trigger remote key lookups.
            if (!header.HasAlgorithm || header.Algorithm is null)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT header missing required 'alg' claim");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            var algorithm = header.Algorithm;
            if (algorithm.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                throw new AlgorithmConfusionException(
                    "The 'none' algorithm is not allowed for security reasons");
            }

            // The built-in signature validator knows exactly which JOSE algorithms
            // it can verify. Do not consult external key stores for any other
            // algorithm. Custom validators may support additional algorithms.
            if (_signatureValidator.GetType() == typeof(SignatureValidator))
            {
                _ = SignatureValidator.ValidateSupportedAlgorithm(header.HasAlgorithm, algorithm);
            }

            try
            {
                ValidateAlgorithmAgainstKeyType(algorithm, _options.ExpectedKeyType);
            }
            catch (SdJwtException ex)
            {
                errors.Add(ex.ErrorCode);
                errorDetails.Add(ex.Message);
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Check if kid is present
            if (header.HasKeyId && header.KeyId is not null)
            {
                var keyId = header.KeyId;

                KeyIdGuard.EnsureValid(keyId);
                var resolvedKeyId = keyId;

                // Use resolver
                if (keyResolver == null)
                {
                    throw new SdJwtException(
                        "JWT contains 'kid' parameter but no key resolver was provided",
                        ErrorCode.KeyResolverMissing);
                }

                // A plausible signature length is not enough to justify a
                // remote key lookup: padding, invalid characters and nonzero
                // unused bits still make the compact JWS impossible to verify.
                if (_signatureValidator.GetType() == typeof(SignatureValidator) &&
                    !SignatureValidator.HasCanonicalBase64UrlEncoding(jwt.AsSpan(secondDot + 1)))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("JWT signature has invalid base64url encoding");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                // Preserve algorithm/key-type, kid and resolver configuration
                // diagnostics before checking impossible JOSE signature sizes.
                // Avoid external key resolution for a signature that cannot
                // authenticate a JWT under the built-in validator.
                if (_signatureValidator.GetType() == typeof(SignatureValidator) &&
                    SignatureValidator.HasImpossibleEncodedSignatureLength(algorithm, jwt.Length - secondDot - 1))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("JWT signature has invalid length for its algorithm");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                byte[]? resolvedKey;
                try
                {
                    resolvedKey = keyResolver(resolvedKeyId);
                }
                catch (OperationCanceledException)
                {
                    // A resolver timeout or caller cancellation is not a failed key lookup.
                    throw;
                }
                catch (Exception)
                {
                    // Resolver errors can contain database or KMS secrets. Neither
                    // the public message nor an inner exception may expose them.
                    throw new SdJwtException(
                        "Key resolver failed while resolving a key identifier",
                        ErrorCode.KeyResolverFailed);
                }

                verificationKey = resolvedKey
                    ?? throw new SdJwtException(
                        "Key resolver could not find key for the requested kid",
                        ErrorCode.KeyIdNotFound);
            }
            else
            {
                // No kid - use fallback
                if (fallbackKey == null)
                {
                    throw new SdJwtException(
                        "JWT has no 'kid' parameter and no fallback key was provided",
                        ErrorCode.KeyResolverMissing);
                }

                verificationKey = fallbackKey;
            }
        }
        catch (SdJwtException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            // Preserve cancellation from the request token and key resolver.
            throw;
        }
        catch (Exception ex)
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add($"Failed to parse JWT header: {ex.Message}");
            return new VerificationResult(errors, string.Join("; ", errorDetails));
        }

        // Step 2: Delegate to existing internal method with resolved key
        // This handles signature verification, temporal claims, disclosures, key binding, etc.
        return await VerifyPresentationInternalAsync(
            presentation,
            verificationKey,
            verificationKeyHandle: null,
            expectedHashAlgorithm,
            cancellationToken).ConfigureAwait(false);
    }

    // Enforce the protocol's UTF-8 wire-byte ceiling on both direct-key and
    // key-resolver entrypoints, before any external key lookup or crypto work.
    // Every UTF-16 code unit produces at most three UTF-8 bytes, so most
    // ordinary short presentations need no additional scan or allocation.
    private static bool ExceedsPresentationByteLimit(string presentation)
    {
        if (presentation.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            return true;
        }

        return presentation.Length > Constants.MAX_JWT_SIZE_BYTES / 3 &&
            System.Text.Encoding.UTF8.GetByteCount(presentation) > Constants.MAX_JWT_SIZE_BYTES;
    }

    private static bool HasDuplicateDisclosures(string[] parts)
    {
        HashSet<string>? seen = null;
        string? first = null;
        for (int i = 1; i < parts.Length - 1; i++)
        {
            var part = parts[i];
            if (string.IsNullOrWhiteSpace(part))
            {
                continue;
            }

            if (first is null)
            {
                first = part;
                continue;
            }

            seen ??= new HashSet<string>([first], StringComparer.Ordinal);
            if (!seen.Add(part))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasMalformedPresentationComponents(string[] parts)
    {
        // The final empty string denotes an SD-JWT without Key Binding.
        // Extra empty slots or whitespace-only strings are not Disclosures.
        for (int i = 1; i < parts.Length - 1; i++)
        {
            if (string.IsNullOrWhiteSpace(parts[i]))
            {
                return true;
            }
        }

        return parts[^1].Length > 0 && string.IsNullOrWhiteSpace(parts[^1]);
    }

    /// <summary>
    /// Internal verification logic shared by both throwing and non-throwing methods.
    /// </summary>
    private async ValueTask<VerificationResult> VerifyPresentationInternalAsync(
        string presentation,
        byte[]? publicKey,
        SdJwtVerificationKey? verificationKeyHandle,
        HashAlgorithm? expectedHashAlgorithm,
        CancellationToken cancellationToken)
    {
        var startTimestamp = SdJwtTelemetry.StartTimestamp();
#if !NETSTANDARD
        using var activity = SdJwtTelemetry.StartActivity("herosdjwt.verify");
#endif
        try
        {
            var result = await VerifyPresentationInternalCoreAsync(
                presentation,
                publicKey,
                verificationKeyHandle,
                expectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
            SdJwtTelemetry.RecordVerification(
                "sd-jwt",
                startTimestamp,
                result.IsValid,
                result.Errors.Count > 0 ? result.Errors[0] : null);
            return result;
        }
        catch (SdJwtException ex)
        {
            SdJwtTelemetry.RecordVerification("sd-jwt", startTimestamp, isValid: false, ex.ErrorCode);
            throw;
        }
    }

    private async ValueTask<VerificationResult> VerifyPresentationInternalCoreAsync(
        string presentation,
        byte[]? publicKey,
        SdJwtVerificationKey? verificationKeyHandle,
        HashAlgorithm? expectedHashAlgorithm,
        CancellationToken cancellationToken)
    {
        var errors = new List<ErrorCode>();
        var errorDetails = new List<string>();
        var expectedAudiences = _expectedAudiences;
        // Retain payload document and its pooled UTF-8 lease while the verifier borrows
        // JsonElements; release both on every success, rejection, cancellation, or exception.
        Base64UrlEncoder.PooledUtf8Lease payloadLease = default;
        JsonDocument? payloadDocument = null;

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Validate presentation size to prevent DoS attacks
            if (ExceedsPresentationByteLimit(presentation))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add($"Presentation exceeds maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Parse presentation into parts: JWT~disclosure1~disclosure2~...~keyBinding
            var parts = SplitPresentationComponents(presentation);
            if (parts is null)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add($"Presentation exceeds maximum of {Constants.MAX_DISCLOSURES} disclosure slots");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            if (parts.Length < 2)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Invalid presentation format: expected at least JWT and empty slots");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Reject excess separators before allocating any component strings.
            // RFC 9901: each intermediate component must be an actual Disclosure.
            // A whitespace-only final component is not an absent Key Binding JWT.
            // Reject malformed shapes before key resolution or signature work.
            if (HasMalformedPresentationComponents(parts))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Invalid presentation format: empty Disclosure or whitespace-only component");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            var jwt = parts[0];

            var disclosures = new List<string>(Math.Max(0, parts.Length - 2));
            HashSet<string>? seenDisclosures = null;
            var keyBindingJwt = parts.Length > 1 ? parts[^1] : null;

            // Extract disclosures (all parts between JWT and key binding, excluding empty strings)
            // Limit to prevent DoS attacks via excessive disclosures
            for (int i = 1; i < parts.Length - 1; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (!string.IsNullOrWhiteSpace(parts[i]))
                {
                    if (disclosures.Count >= Constants.MAX_DISCLOSURES)
                    {
                        errors.Add(ErrorCode.InvalidInput);
                        errorDetails.Add($"Too many disclosures: exceeds maximum of {Constants.MAX_DISCLOSURES}");
                        return new VerificationResult(errors, string.Join("; ", errorDetails));
                    }

                    // RFC 9901 Section 4 prohibits sending the same Disclosure twice.
                    // Avoid an additional allocation for zero or one Disclosure.
                    if (disclosures.Count > 0)
                    {
                        seenDisclosures ??= new HashSet<string>([disclosures[0]], StringComparer.Ordinal);
                        if (!seenDisclosures.Add(parts[i]))
                        {
                            errors.Add(ErrorCode.InvalidInput);
                            errorDetails.Add("The same Disclosure must not appear more than once");
                            return new VerificationResult(errors, string.Join("; ", errorDetails));
                        }
                    }

                    disclosures.Add(parts[i]);
                }
            }

            // Parse JWT structure up front without allocating segment strings.
            if (!CompactJwtSplitter.TryFindSeparators(jwt.AsSpan(), out var firstDot, out var secondDot))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Invalid JWT format");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Match resolver preflight: reject non-canonical compact payloads before
            // invoking cryptographic verification so they report InvalidInput rather
            // than being misclassified as InvalidSignature.
            if (!SignatureValidator.HasCanonicalBase64UrlEncoding(jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1)))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT payload has invalid base64url encoding");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Parse JWT header once via zero-allocation Utf8JsonReader.
            JoseHeaderReader.ParsedJoseHeader header;
            try
            {
                const int StackHeaderLimit = 512;
                Span<byte> coreHeaderScratch = stackalloc byte[StackHeaderLimit];
                bool coreHeaderParsed;
                if (Base64UrlEncoder.TryDecodeUtf8Bytes(jwt.AsSpan(0, firstDot), coreHeaderScratch, out var coreHeaderLen))
                {
                    coreHeaderParsed = JoseHeaderReader.TryParse(coreHeaderScratch[..coreHeaderLen], extractKeyId: true, out header);
                }
                else
                {
                    using var headerLease = Base64UrlEncoder.DecodeUtf8Pooled(jwt.AsSpan(0, firstDot));
                    coreHeaderParsed = JoseHeaderReader.TryParse(headerLease.Span, extractKeyId: true, out header);
                }

                if (!coreHeaderParsed)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Failed to parse JWT header: Invalid JWT header JSON");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
            }
            catch (Exception ex)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add($"Failed to parse JWT header: {ex.Message}");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            if (header.HasInvalidOrUnsupportedParameters)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT protected header has invalid or unsupported parameters");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // RFC 9901 §4.3 / §9.10: prevent cross-JWT substitution of a holder
            // KB-JWT into the issuer-signed SD-JWT verification path.
            if (header.IsKeyBindingJwtType)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Key binding JWT cannot be verified as an issuer-signed SD-JWT");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Validate algorithm vs expected key type before signature verification to prevent confusion attacks
            if (!header.HasAlgorithm || header.Algorithm is null)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT header missing required 'alg' claim");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            var alg = header.Algorithm;
            try
            {
                ValidateAlgorithmAgainstKeyType(alg, _options.ExpectedKeyType);
            }
            catch (AlgorithmConfusionException)
            {
                throw;
            }
            catch (SdJwtException ex)
            {
                errors.Add(ex.ErrorCode);
                errorDetails.Add(ex.Message);
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            if (verificationKeyHandle is not null)
            {
                verificationKeyHandle.ThrowIfDisposed();
                if (verificationKeyHandle.KeyType != _options.ExpectedKeyType)
                {
                    errors.Add(ErrorCode.AlgorithmConfusion);
                    errorDetails.Add("Verification key type does not match expected key type policy");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
            }

            // The built-in decoder already rejects noncanonical signatures,
            // but the generic provider-error catch below would misclassify
            // malformed JOSE text as an ordinary signature mismatch. Match
            // the resolver preflight before invoking cryptographic verification.
            // A missing signature for "none" must reach algorithm validation,
            // preserving AlgorithmConfusion; valid algorithms still fail closed.
            if (_signatureValidator.GetType() == typeof(SignatureValidator) &&
                jwt.Length - secondDot - 1 > 0 &&
                !SignatureValidator.HasCanonicalBase64UrlEncoding(jwt.AsSpan(secondDot + 1)))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT signature has invalid base64url encoding");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Step 1: Verify JWT signature (reuse already-parsed header for built-in validator).
            bool signatureValid = false;
            try
            {
                signatureValid = verificationKeyHandle is not null
                    ? SignatureValidator.VerifyPreValidatedJwtSignatureWithHandle(jwt, secondDot, jwt.AsSpan(secondDot + 1), alg, verificationKeyHandle)
                    : _signatureValidator.GetType() == typeof(SignatureValidator)
                        ? SignatureValidator.VerifyPreValidatedJwtSignature(jwt, secondDot, jwt.AsSpan(secondDot + 1), alg, publicKey!)
                        : _signatureValidator.VerifyJwtSignature(jwt, publicKey!);
            }
            catch (AlgorithmConfusionException) when (_signatureValidator.GetType() != typeof(SignatureValidator))
            {
                // Custom providers may include KMS diagnostics in an algorithm exception.
                // Preserve the domain error code without exposing its message.
                errors.Add(ErrorCode.AlgorithmConfusion);
                errorDetails.Add("Signature validator reported algorithm confusion");
            }
            catch (AlgorithmConfusionException)
            {
                throw; // Preserve the built-in validator's existing exception contract.
            }
            catch (AlgorithmNotSupportedException) when (_signatureValidator.GetType() != typeof(SignatureValidator))
            {
                errors.Add(ErrorCode.UnsupportedAlgorithm);
                errorDetails.Add("Signature validator reported an unsupported algorithm");
            }
            catch (AlgorithmNotSupportedException)
            {
                throw; // Preserve the built-in validator's existing exception contract.
            }
            catch (ObjectDisposedException)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                // Cancellation from an external signature provider is not an invalid signature.
                // Preserve it for the throwing API; Try APIs still fail closed.
                throw;
            }
            catch (Exception)
            {
                // Application-supplied signature validators may wrap KMS or database errors.
                // Do not expose backend diagnostics in public verification results.
                errors.Add(ErrorCode.InvalidSignature);
                errorDetails.Add("Signature validation failed");
            }

            if (!signatureValid)
            {
                if (errors.Count == 0)
                {
                    errors.Add(ErrorCode.InvalidSignature);
                    errorDetails.Add("JWT signature is invalid");
                }

                // Do not process untrusted claims, Disclosures, or revocation state when
                // the issuer's JWS signature has not been authenticated.
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Step 2: Parse JWT payload
            JsonElement payload;
            try
            {
                payloadLease = Base64UrlEncoder.DecodeUtf8Pooled(jwt.AsSpan(firstDot + 1, secondDot - firstDot - 1));
                payloadDocument = JsonDocument.Parse(payloadLease.Memory);
                payload = payloadDocument.RootElement;
            }
            catch (Exception ex)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add($"Failed to parse JWT payload: {ex.Message}");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // A JWS payload for SD-JWT must be a JSON claims object. Do not let
            // malformed, correctly signed payloads escape as InvalidOperationException.
            if (payload.ValueKind != JsonValueKind.Object)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT payload must be a JSON object");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // RFC 7519 requires unique top-level claim names. The JSON DOM's
            // last-wins lookup is ambiguous even when the JWS signature is valid.
            if (JsonObjectMemberGuard.HasInvalidOrDuplicateNames(payload))
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT payload contains duplicate or invalid claim names");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // RFC 7519 Sections 4.1.2 and 4.1.7 require decodable
            // strings for sub and jti even without revocation/replay policy.
            // ValueKind alone does not reject malformed escaped surrogates.
            bool malformedRegisteredIdentifier;
            try
            {
                malformedRegisteredIdentifier =
                    (payload.TryGetProperty("sub", out var subject) &&
                     (subject.ValueKind != JsonValueKind.String || subject.GetString() is null)) ||
                    (payload.TryGetProperty("jti", out var jwtId) &&
                     (jwtId.ValueKind != JsonValueKind.String || jwtId.GetString() is null));
            }
            catch (InvalidOperationException)
            {
                malformedRegisteredIdentifier = true;
            }

            if (malformedRegisteredIdentifier)
            {
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("JWT subject (sub) and ID (jti) must be valid strings when present");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Step 3: Validate temporal claims (exp, nbf, iat), issuer and audience.
            // Injected claim validators may call remote policy services. Treat
            // failures as invalid credentials without exposing backend diagnostics.
            try
            {
                bool claimsValid = _claimValidator.ValidateTemporalClaims(payload, _options);
                if (!claimsValid)
                {
                    errors.Add(ErrorCode.TokenExpired);
                    errorDetails.Add("Temporal claims validation failed");
                }

                // Validate issuer if configured
                if (!_claimValidator.ValidateIssuer(payload, _options.ExpectedIssuer))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Issuer validation failed");
                }

                // Validate audience if configured
                if (!_claimValidator.ValidateAudience(payload, expectedAudiences))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Audience validation failed");
                }
            }
            catch (OperationCanceledException)
            {
                // Preserve cancellation for throwing verification APIs.
                throw;
            }
            catch (Exception)
            {
                errors.Add(ErrorCode.InvalidInput);
                return new VerificationResult(errors, "Claim validation failed");
            }

            // Step 4: Validate disclosure digests
            HashAlgorithm algorithm;
            try
            {
                algorithm = GetHashAlgorithm(payload, expectedHashAlgorithm);
            }
            catch (SdJwtException ex) when (ex.ErrorCode == ErrorCode.AlgorithmConfusion)
            {
                errors.Add(ErrorCode.HashAlgorithmMismatch);
                errorDetails.Add(ex.Message);
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Collect all _sd array digests from both the JWT payload AND disclosure values
            // This supports nested selective disclosure per SD-JWT spec
            var expectedDigests = new List<Digest>();
            var objectDigests = new List<Digest>();
            var arrayDigests = new List<Digest>();
            var seenDigests = new HashSet<string>(StringComparer.Ordinal);
            var nonArrayDisclosures = new List<string>();
            var arrayDisclosures = new List<string>();
            // The signed JWT payload follows the same nesting ceiling as
            // Disclosure values. Its traversal must return a domain failure,
            // not leak ArgumentException from the throwing verification APIs.
            bool payloadDigestsValid;
            try
            {
                payloadDigestsValid = CollectAllSdDigests(
                    payload, expectedDigests, objectDigests, arrayDigests, algorithm, seenDigests, allowTopLevelSdAlg: true);
            }
            catch (ArgumentException)
            {
                payloadDigestsValid = false;
            }

            if (!payloadDigestsValid)
            {
                errors.Add(ErrorCode.InvalidInput);
                return new VerificationResult(errors, "Invalid or repeated SD-JWT disclosure digest reference");
            }

            // Also collect _sd digests from disclosure values (for nested structures)
            foreach (var disclosure in disclosures)
            {
                nonArrayDisclosures.Add(disclosure);
                try
                {
                    using var disclosureLease = Base64UrlEncoder.DecodeUtf8Pooled(disclosure.AsSpan());
                    using var document = JsonDocument.Parse(disclosureLease.Memory);
                    var array = document.RootElement;

                    if (array.ValueKind == JsonValueKind.Array && array.GetArrayLength() >= 2)
                    {
                        // For 3-element disclosures, check if the value contains _sd arrays
                        var valueIndex = array.GetArrayLength() == 3 ? 2 : 1;
                        var value = array[valueIndex];
                        if (array.GetArrayLength() == 2)
                        {
                            nonArrayDisclosures.Remove(disclosure);
                            arrayDisclosures.Add(disclosure);
                        }
                        if (!CollectAllSdDigests(value, expectedDigests, objectDigests, arrayDigests, algorithm, seenDigests))
                        {
                            errors.Add(ErrorCode.InvalidInput);
                            return new VerificationResult(errors, "Invalid or repeated SD-JWT disclosure digest reference");
                        }
                    }
                }
                catch (ArgumentException)
                {
                    // Exceeding the nested digest traversal limit is a
                    // validation failure, even for a correctly authenticated
                    // Disclosure. Never admit a structure we did not inspect.
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Disclosure nested digest depth limit exceeded");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
                catch (Exception ex) when (ex is SdJwtException or JsonException or FormatException)
                {
                    // An invalidly encoded or malformed Disclosure still has
                    // to match a signed digest. Defer to ValidateAllDigests so
                    // tampered disclosures retain the DigestMismatch contract.
                }
            }

            // Custom digest validators may use remote services. Never surface
            // backend exception text, including domain exception messages, to
            // callers. A failed validator must always reject the presentation.
            try
            {
                var arrayPlaceholderMismatch = _digestValidator is DigestValidator builtInForArray
                    && _digestValidator.GetType() == typeof(DigestValidator)
                    ? builtInForArray.ContainsAnyMatchingDigest(nonArrayDisclosures, arrayDigests, algorithm)
                    : nonArrayDisclosures.Any(disclosure => arrayDigests.Any(digest =>
                        _digestValidator.ValidateDigest(disclosure, digest, algorithm)));
                if (arrayPlaceholderMismatch)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    return new VerificationResult(errors, "Array placeholders require two-element disclosures");
                }

                // A two-element Disclosure is valid only for an array placeholder.
                // A matching object _sd digest cannot turn it into a claim value.
                var objectDigestMismatch = _digestValidator is DigestValidator builtInForObject
                    && _digestValidator.GetType() == typeof(DigestValidator)
                    ? builtInForObject.ContainsAnyMatchingDigest(arrayDisclosures, objectDigests, algorithm)
                    : arrayDisclosures.Any(disclosure => objectDigests.Any(digest =>
                        _digestValidator.ValidateDigest(disclosure, digest, algorithm)));
                if (objectDigestMismatch)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    return new VerificationResult(errors, "Object disclosure digests require three-element disclosures");
                }

                if (disclosures.Count > 0)
                {
                    bool digestsValid = _digestValidator.ValidateAllDigests(disclosures, expectedDigests, algorithm);
                    if (!digestsValid)
                    {
                        errors.Add(ErrorCode.DigestMismatch);
                        errorDetails.Add("Disclosure digest validation failed");
                    }
                }

            }
            catch (OperationCanceledException)
            {
                // Preserve cancellation for throwing async verification APIs.
                throw;
            }
            catch (Exception)
            {
                errors.Add(ErrorCode.DigestMismatch);
                errorDetails.Add("Disclosure digest validation failed");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Step 5: Validate key binding if present or required
            if (keyBindingJwt is not null && !string.IsNullOrWhiteSpace(keyBindingJwt))
            {
                // Extract holder's public key from cnf claim
                if (!payload.TryGetProperty("cnf", out var cnfElement) ||
                    cnfElement.ValueKind != JsonValueKind.Object ||
                    !cnfElement.TryGetProperty("jwk", out var jwkElement))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Key binding JWT present but cnf claim missing from SD-JWT");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                // RFC 7800 Section 3.1 / RFC 8705 / RFC 9449: cnf may identify only one holder
                // proof-of-possession key. Do not silently prefer jwk over conflicting confirmation methods.
                if (cnfElement.TryGetProperty("jwe", out _) ||
                    cnfElement.TryGetProperty("jku", out _) ||
                    cnfElement.TryGetProperty("kid", out _) ||
                    cnfElement.TryGetProperty("jkt", out _) ||
                    cnfElement.TryGetProperty("x5t#S256", out _))
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("cnf must contain only one holder key confirmation method");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                byte[] holderPublicKey;
                try
                {
                    // RFC 7800: cnf.jwk must be a JSON object (no legacy Base64 string format).
                    if (jwkElement.ValueKind != JsonValueKind.Object)
                    {
                        errors.Add(ErrorCode.InvalidInput);
                        errorDetails.Add("Invalid cnf claim: jwk must be a JSON object per RFC 7800");
                        return new VerificationResult(errors, string.Join("; ", errorDetails));
                    }

                    holderPublicKey = _ecPublicKeyConverter.FromJwk(jwkElement);

                    // Validate the public key format, trailing bytes, curve OID, and affine P-256 membership
                    // in a single zero-allocation pass across all target frameworks via HeroCrypt 1.6.0.
                    Span<byte> holderX = stackalloc byte[32];
                    Span<byte> holderY = stackalloc byte[32];
                    CryptoBackend.ExtractEcdsaP256Coordinates(holderPublicKey, holderX, holderY);
                }
                catch (FormatException)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Invalid cnf claim: jwk encoding error");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
                catch (CryptographicException ex) when (CryptoBackend.IsEcCurveMismatch(ex))
                {
                    errors.Add(ErrorCode.UnsupportedAlgorithm);
                    errorDetails.Add("Unsupported elliptic curve: ES256 requires the named NIST P-256 curve.");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
                catch (CryptographicException)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Invalid cnf claim: jwk is not a valid ECDSA public key");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
                catch (PlatformNotSupportedException)
                {
                    // Reject unsupported holder curves on platforms that cannot import them.
                    errors.Add(ErrorCode.UnsupportedAlgorithm);
                    errorDetails.Add("Invalid cnf claim: holder key curve is unsupported on this platform");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
                catch (ArgumentException)
                {
                    // Custom JWK converters may query KMS or policy services.
                    // Their exception messages can contain secrets; return only
                    // a fixed public diagnostic while retaining InvalidInput.
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Invalid cnf claim JWK");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                // Compute SD-JWT hash for key binding validation
                // The hash is computed over: JWT~disclosure1~disclosure2~...~
                // (everything before the key binding JWT, including the trailing tilde)
                string sdJwtHash;
                try
                {
                    // The last component is the KB-JWT. Its preceding '~' is
                    // part of the signed SD-JWT hash input. Hash that exact
                    // prefix without reconstructing and copying every part
                    // into an additional large UTF-16 string.
                    var prefixLength = presentation.Length - keyBindingJwt.Length;
                    var prefixSpan = presentation.AsSpan(0, prefixLength);
                    var maxByteCount = System.Text.Encoding.UTF8.GetByteCount(prefixSpan);
                    var bytesWritten = 0;
                    var rented = ArrayPool<byte>.Shared.Rent(maxByteCount);
                    try
                    {
                        bytesWritten = System.Text.Encoding.UTF8.GetBytes(prefixSpan, rented);
                        var sdJwtBytes = rented.AsSpan(0, bytesWritten);
                        Span<byte> hashBytes = stackalloc byte[64];
                        var hashLength = algorithm switch
                        {
                            HashAlgorithm.Sha256 => SHA256.HashData(sdJwtBytes, hashBytes),
                            HashAlgorithm.Sha384 => SHA384.HashData(sdJwtBytes, hashBytes),
                            HashAlgorithm.Sha512 => SHA512.HashData(sdJwtBytes, hashBytes),
                            _ => throw new SdJwtException("Unsupported SD-JWT hash algorithm", ErrorCode.UnsupportedAlgorithm)
                        };
                        sdJwtHash = Base64Url.EncodeToString(hashBytes[..hashLength]);
                    }
                    finally
                    {
                        if (bytesWritten > 0)
                        {
                            CryptographicOperations.ZeroMemory(rented.AsSpan(0, bytesWritten));
                        }

                        ArrayPool<byte>.Shared.Return(rented);
                    }
                }
                catch (Exception ex)
                {
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add($"Failed to compute SD-JWT hash: {ex.Message}");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }

                // Application-provided holder-proof validators may consult KMS
                // or policy services. Fail closed without exposing diagnostics.
                bool keyBindingValid;
                if (_options.ExpectedKeyBindingAudience is not { } kbAudience ||
                    string.IsNullOrWhiteSpace(kbAudience))
                {
                    keyBindingValid = false;
                }
                else
                {
                    try
                    {
                        keyBindingValid = _keyBindingValidator is KeyBindingValidator builtInKbValidator &&
                            _keyBindingValidator.GetType() == typeof(KeyBindingValidator)
                            ? builtInKbValidator.ValidateKeyBinding(
                                keyBindingJwt,
                                holderPublicKey,
                                sdJwtHash,
                                [kbAudience],
                                _options.ExpectedNonce,
                                _options.ClockSkew)
                            : _keyBindingValidator.ValidateKeyBinding(
                                keyBindingJwt,
                                holderPublicKey,
                                sdJwtHash,
                                [kbAudience],
                                _options.ExpectedNonce);
                    }
                    catch (OperationCanceledException)
                    {
                        // Preserve caller and provider cancellation in throwing APIs.
                        throw;
                    }
                    catch (Exception)
                    {
                        keyBindingValid = false;
                    }
                }

                if (!keyBindingValid)
                {
                    errors.Add(ErrorCode.InvalidSignature);
                    errorDetails.Add("Key binding JWT validation failed");
                }
            }
            else if (_options.RequireKeyBinding)
            {
                // Key binding is required but not present
                errors.Add(ErrorCode.InvalidInput);
                errorDetails.Add("Key binding is required but not present");
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Reject all read-only validation failures before admitting a replay identifier.
            if (errors.Count > 0)
            {
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Reconstruction must also succeed before the stateful replay admission.
            var (disclosedClaims, structuralNestedPaths, structuralArrayElementPaths) =
                ExtractDisclosedClaimsWithProvenance(jwt, disclosures, algorithm);
            cancellationToken.ThrowIfCancellationRequested();

            // Revocation can be a remote read. Do not contact the store for
            // invalid temporal/issuer/audience/digest/key-binding/reconstruction
            // results. Fully verified revoked tokens still fail before replay
            // admission and before returning disclosed claims to the caller.
            await CheckRevocationAsync(payload, header.KeyId, errors, errorDetails, cancellationToken).ConfigureAwait(false);
            if (errors.Count > 0)
            {
                return new VerificationResult(errors, string.Join("; ", errorDetails));
            }

            // Step 6: Admit the verified presentation's replay identifier, if configured.
            if (_jtiValidator != null)
            {
                try
                {
                    // Extract claims from payload for JtiValidator
                    var claimsDict = new Dictionary<string, JsonElement>();
                    foreach (var property in payload.EnumerateObject())
                    {
                        claimsDict[property.Name] = property.Value;
                    }

                    await _jtiValidator.ValidateAsync(claimsDict, _options.ClockSkew, cancellationToken).ConfigureAwait(false);
                }
                catch (ReplayAttackException)
                {
                    // Re-throw replay attack exceptions directly
                    throw;
                }
                catch (SdJwtException)
                {
                    // Re-throw other SD-JWT exceptions (missing jti, missing iss, etc.)
                    throw;
                }
                catch (OperationCanceledException)
                {
                    // A canceled replay-cache admission must propagate to throwing
                    // async callers, not be mistaken for a malformed presentation.
                    throw;
                }
                catch (Exception)
                {
                    // The cache may wrap external storage whose exception text
                    // includes credentials. Reject without exposing backend details.
                    errors.Add(ErrorCode.InvalidInput);
                    errorDetails.Add("Replay protection validation failed");
                    return new VerificationResult(errors, string.Join("; ", errorDetails));
                }
            }

            return new VerificationResult(disclosedClaims, structuralNestedPaths, structuralArrayElementPaths);
        }
        finally
        {
            payloadDocument?.Dispose();
            payloadLease.Dispose();
        }
    }

    /// <summary>
    /// Extracts the hash algorithm from the JWT payload.
    /// Rejects unknown algorithms instead of silently defaulting to prevent downgrade attacks.
    /// </summary>
    private HashAlgorithm GetHashAlgorithm(JsonElement payload, HashAlgorithm? expectedHashAlgorithm)
    {
        // Default to SHA-256 per SD-JWT spec if _sd_alg claim is not present
        HashAlgorithm algorithm = HashAlgorithm.Sha256;

        if (payload.TryGetProperty("_sd_alg", out var sdAlgElement))
        {
            if (sdAlgElement.ValueKind != JsonValueKind.String)
            {
                throw new SdJwtException("SD-JWT _sd_alg must be a string", ErrorCode.InvalidInput);
            }

            string? algString;
            try
            {
                algString = sdAlgElement.GetString();
            }
            catch (InvalidOperationException)
            {
                // System.Text.Json can parse an escaped lone surrogate, but
                // GetString rejects it. A signed malformed _sd_alg must fail
                // through the verifier's domain error contract, not leak a
                // raw JSON DOM exception from throwing verification APIs.
                throw new SdJwtException(
                    "SD-JWT _sd_alg contains invalid Unicode",
                    ErrorCode.InvalidInput);
            }
            algorithm = algString switch
            {
                "sha-256" => HashAlgorithm.Sha256,
                "sha-384" => HashAlgorithm.Sha384,
                "sha-512" => HashAlgorithm.Sha512,
                _ => throw new SdJwtException(
                    "Unsupported _sd_alg hash algorithm. Supported: sha-256, sha-384, sha-512",
                    ErrorCode.UnsupportedAlgorithm)
            };
        }

        // Configured policy cannot be overridden by a per-call constraint.
        if (expectedHashAlgorithm.HasValue &&
            expectedHashAlgorithm.Value is not (HashAlgorithm.Sha256 or HashAlgorithm.Sha384 or HashAlgorithm.Sha512))
        {
            throw new SdJwtException(
                $"Unsupported expected hash algorithm: {expectedHashAlgorithm.Value}",
                ErrorCode.UnsupportedAlgorithm);
        }

        if (_options.ExpectedHashAlgorithm.HasValue && algorithm != _options.ExpectedHashAlgorithm.Value)
        {
            throw new SdJwtException(
                $"Hash algorithm mismatch: configured policy requires {_options.ExpectedHashAlgorithm.Value}, got {algorithm}",
                ErrorCode.AlgorithmConfusion);
        }

        // Validate against an additional expected algorithm if specified.
        if (expectedHashAlgorithm.HasValue && algorithm != expectedHashAlgorithm.Value)
        {
            throw new SdJwtException(
                $"Hash algorithm mismatch: expected {expectedHashAlgorithm.Value}, got {algorithm}",
                ErrorCode.AlgorithmConfusion); // This will be caught and converted to HashAlgorithmMismatch
        }

        return algorithm;
    }

    /// <summary>
    /// Extracts disclosed claims from disclosures using full paths.
    /// Uses DisclosureClaimPathMapper to determine full paths by analyzing JWT structure.
    /// Supports both object property disclosures (3-element) and array element disclosures (2-element).
    /// </summary>
    private (Dictionary<string, JsonElement> Claims, HashSet<string> StructuralNestedPaths, HashSet<string> StructuralArrayElementPaths)
        ExtractDisclosedClaimsWithProvenance(
            string jwt,
            List<string> disclosures,
            HashAlgorithm algorithm)
    {
        var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var structuralNestedPaths = new HashSet<string>(StringComparer.Ordinal);
        var structuralArrayElementPaths = new HashSet<string>(StringComparer.Ordinal);

        if (disclosures.Count == 0)
        {
            return (claims, structuralNestedPaths, structuralArrayElementPaths);
        }

        try
        {
            // Build claim path mapping with structural provenance
            var sdJwt = new SdJwt(jwt, disclosures, algorithm);
            var (claimPathToIndex, mappedNestedPaths, mappedArrayPaths) =
                DisclosureClaimPathMapper.Shared.BuildClaimPathMappingWithProvenance(sdJwt);

            structuralNestedPaths = mappedNestedPaths;
            structuralArrayElementPaths = mappedArrayPaths;

            // Extract claim values using full paths, stripping SD-JWT protocol controls
            // (_sd, _sd_alg, and unmatched {"...": ...} array placeholders) per RFC 9901 §7.3.
            foreach (var (fullPath, disclosureIndex) in claimPathToIndex)
            {
                var disclosure = disclosures[disclosureIndex];
                using var disclosureLease = Base64UrlEncoder.DecodeUtf8Pooled(disclosure.AsSpan());
                using var document = JsonDocument.Parse(disclosureLease.Memory);
                var array = document.RootElement;

                if (array.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                var arrayLength = array.GetArrayLength();

                if (arrayLength == 3)
                {
                    // Object property disclosure: [salt, claim_name, claim_value]
                    var claimValue = array[2];
                    bool isIntermediateObject = claimValue.ValueKind == JsonValueKind.Object &&
                                               claimValue.TryGetProperty("_sd", out _);

                    if (isIntermediateObject)
                    {
                        var childPrefix = fullPath + ".";
                        var hasDisclosedChild = false;
                        foreach (var mappedKey in claimPathToIndex.Keys)
                        {
                            if (mappedKey.StartsWith(childPrefix, StringComparison.Ordinal))
                            {
                                hasDisclosedChild = true;
                                break;
                            }
                        }

                        if (hasDisclosedChild)
                        {
                            // Emit plaintext sibling properties at nested paths so they are
                            // preserved without causing an ancestor/descendant collision.
                            foreach (var prop in claimValue.EnumerateObject())
                            {
                                if (prop.Name is "_sd" or "_sd_alg")
                                {
                                    continue;
                                }

                                var siblingPath = $"{childPrefix}{prop.Name}";
                                claims[siblingPath] = StripSdControls(prop.Value);
                                _ = structuralNestedPaths.Add(siblingPath);
                            }
                        }
                        else
                        {
                            // No child disclosures were presented; keep object and plaintext siblings with _sd stripped.
                            claims[fullPath] = StripSdControls(claimValue);
                        }
                    }
                    else
                    {
                        claims[fullPath] = StripSdControls(claimValue);
                    }
                }
                else if (arrayLength == 2)
                {
                    // Array element disclosure: [salt, claim_value]
                    claims[fullPath] = StripSdControls(array[1]);
                }
            }
        }
        catch (MalformedDisclosureException)
        {
            throw new SdJwtException("Disclosure reconstruction failed", ErrorCode.MalformedDisclosure);
        }
        catch (SdJwtException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new SdJwtException("Disclosure reconstruction failed", ErrorCode.MalformedDisclosure);
        }

        return (claims, structuralNestedPaths, structuralArrayElementPaths);
    }

    private static JsonElement StripSdControls(JsonElement value)
    {
        if (!ContainsAnySdControl(value, depth: 0))
        {
            return value.Clone();
        }

        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            WriteWithoutSdControls(writer, value, depth: 0);
        }

        using var doc = JsonDocument.Parse(buffer.WrittenMemory);
        return doc.RootElement.Clone();
    }

    private static bool ContainsAnySdControl(JsonElement value, int depth)
    {
        if (depth > 64)
        {
            throw new SdJwtException("Disclosure value exceeds maximum nesting depth", ErrorCode.MalformedDisclosure);
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in value.EnumerateObject())
            {
                if (prop.Name is "_sd" or "_sd_alg" || ContainsAnySdControl(prop.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in value.EnumerateArray())
            {
                if (IsArrayPlaceholderElement(item) || ContainsAnySdControl(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsArrayPlaceholderElement(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("...", out _))
        {
            return false;
        }

        var count = 0;
        foreach (var _ in item.EnumerateObject())
        {
            count++;
            if (count > 1)
            {
                return false;
            }
        }

        return count == 1;
    }

    private static void WriteWithoutSdControls(Utf8JsonWriter writer, JsonElement value, int depth)
    {
        if (depth > 64)
        {
            throw new SdJwtException("Disclosure value exceeds maximum nesting depth", ErrorCode.MalformedDisclosure);
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            writer.WriteStartObject();
            foreach (var prop in value.EnumerateObject())
            {
                if (prop.Name is "_sd" or "_sd_alg")
                {
                    continue;
                }

                writer.WritePropertyName(prop.Name);
                WriteWithoutSdControls(writer, prop.Value, depth + 1);
            }

            writer.WriteEndObject();
            return;
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            writer.WriteStartArray();
            foreach (var item in value.EnumerateArray())
            {
                if (IsArrayPlaceholderElement(item))
                {
                    continue;
                }

                WriteWithoutSdControls(writer, item, depth + 1);
            }

            writer.WriteEndArray();
            return;
        }

        value.WriteTo(writer);
    }

    /// <summary>
    /// Checks the unpadded, canonical base64url representation of a digest.
    /// Unpresented digest references (including decoys) must have the same
    /// encoded width and alphabet as a real digest for the selected hash.
    /// </summary>
    internal static bool HasCanonicalDigestEncoding(string? digest, HashAlgorithm algorithm)
    {
        var expectedLength = algorithm switch
        {
            HashAlgorithm.Sha256 => 43,
            HashAlgorithm.Sha384 => 64,
            HashAlgorithm.Sha512 => 86,
            _ => 0
        };

        if (digest == null || digest.Length != expectedLength)
        {
            return false;
        }

        var lastSextet = 0;
        foreach (var character in digest)
        {
            lastSextet = character switch
            {
                >= 'A' and <= 'Z' => character - 'A',
                >= 'a' and <= 'z' => character - 'a' + 26,
                >= '0' and <= '9' => character - '0' + 52,
                '-' => 62,
                '_' => 63,
                _ => -1
            };

            if (lastSextet < 0)
            {
                return false;
            }
        }

        // SHA-256 (32 bytes) ends with 2 unused bits; SHA-512 (64 bytes)
        // ends with 4 unused bits. SHA-384 (48 bytes) fills all sextets.
        // Reject nonzero padding bits without decoding or allocating buffers.
        return algorithm switch
        {
            HashAlgorithm.Sha256 => (lastSextet & 0x03) == 0,
            HashAlgorithm.Sha384 => true,
            HashAlgorithm.Sha512 => (lastSextet & 0x0F) == 0,
            _ => false
        };
    }

    private static bool TryGetString(JsonElement element, out string? value)
    {
        try
        {
            value = element.GetString();
            return true;
        }
        catch (InvalidOperationException)
        {
            value = null;
            return false;
        }
    }

    /// <summary>
    /// Recursively collects all _sd array digests from a JSON element.
    /// This supports nested selective disclosure structures per SD-JWT spec.
    /// </summary>
    private static bool CollectAllSdDigests(
        JsonElement element,
        List<Digest> digests,
        List<Digest> objectDigests,
        List<Digest> arrayDigests,
        HashAlgorithm algorithm,
        HashSet<string> seenDigests,
        int depth = 0,
        bool allowTopLevelSdAlg = false)
    {
        // Security: Prevent stack overflow with deeply nested structures
        const int MAX_NESTING_DEPTH = 10;
        if (depth > MAX_NESTING_DEPTH)
        {
            throw new ArgumentException($"Maximum nesting depth of {MAX_NESTING_DEPTH} exceeded during digest collection");
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            // The issuer's root claim names have already been checked. Nested
            // objects, including values inside Disclosures, must also be
            // unambiguous: duplicate JSON member names can be interpreted
            // differently by downstream claim consumers.
            if ((!allowTopLevelSdAlg || depth > 0) &&
                JsonObjectMemberGuard.HasInvalidOrDuplicateNames(element))
            {
                return false;
            }

            foreach (var property in element.EnumerateObject())
            {
                if (property.Name == "_sd")
                {
                    // RFC 9901: _sd must contain only string digests, each seen
                    // at most once across the signed payload and its Disclosures.
                    if (property.Value.ValueKind != JsonValueKind.Array)
                    {
                        return false;
                    }

                    foreach (var digestValue in property.Value.EnumerateArray())
                    {
                        if (digestValue.ValueKind != JsonValueKind.String)
                        {
                            return false;
                        }

                        if (!TryGetString(digestValue, out var digest) ||
                            digest == null ||
                            !HasCanonicalDigestEncoding(digest, algorithm) ||
                            !seenDigests.Add(digest))
                        {
                            return false;
                        }

                        var parsedDigest = new Digest(digest, algorithm);
                        digests.Add(parsedDigest);
                        objectDigests.Add(parsedDigest);
                    }
                }
                else if (property.Name == "_sd_alg")
                {
                    // RFC 9901 allows _sd_alg only at the issuer JWT root.
                    // A Disclosure value is nested, even when parsed as an
                    // independent JSON subtree with depth zero.
                    if (!allowTopLevelSdAlg)
                    {
                        return false;
                    }
                }
                else if (property.Name == "...")
                {
                    // RFC 9901 reserves "..." solely for array-element
                    // digest placeholders, never ordinary object members.
                    return false;
                }
                else
                {
                    // Recursively search nested objects and arrays (increment depth)
                    if (!CollectAllSdDigests(property.Value, digests, objectDigests, arrayDigests, algorithm, seenDigests, depth + 1))
                    {
                        return false;
                    }
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            // Recursively search array elements (increment depth)
            foreach (var item in element.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object &&
                    item.TryGetProperty("...", out var arrayDigest))
                {
                    if (item.EnumerateObject().Count() != 1 ||
                        arrayDigest.ValueKind != JsonValueKind.String ||
                        !TryGetString(arrayDigest, out var digestValue) ||
                        digestValue == null ||
                        !HasCanonicalDigestEncoding(digestValue, algorithm))
                    {
                        return false;
                    }

                    if (!seenDigests.Add(digestValue))
                    {
                        return false;
                    }

                    var digest = new Digest(digestValue, algorithm);
                    digests.Add(digest);
                    arrayDigests.Add(digest);
                    // A valid array placeholder is already fully processed;
                    // revisiting it as an ordinary object would reject its
                    // reserved member name.
                    continue;
                }

                if (!CollectAllSdDigests(item, digests, objectDigests, arrayDigests, algorithm, seenDigests, depth + 1))
                {
                    return false;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.String)
        {
            try
            {
                // The digest traversal also covers ordinary signed JWT claims.
                // Validate their values so malformed escaped surrogates cannot
                // be accepted just because the application never reads them.
                _ = element.GetString();
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        return true;
    }
    /// <summary>
    /// Checks if the token has been revoked via JTI, Key ID, or User ID.
    /// Called after all read-only validation and reconstruction, before replay admission.
    /// Only runs if a revocation store was provided.
    /// </summary>
    private async Task CheckRevocationAsync(
        JsonElement payload,
        string? headerKeyId,
        List<ErrorCode> errors,
        List<string> errorDetails,
        CancellationToken cancellationToken)
    {
        if (_revocationStore == null)
        {
            return;
        }

        // Validate local key policy independently of any remote store failure.
        if (headerKeyId is not null)
        {
            KeyIdGuard.EnsureValid(headerKeyId);
        }

        cancellationToken.ThrowIfCancellationRequested();

        // A fail-open lookup is unavailable, not evidence that a separate
        // key or user revocation is absent. Check every remaining dimension.
        if (payload.TryGetProperty("jti", out var jtiElement) &&
            jtiElement.ValueKind == JsonValueKind.String)
        {
            var jti = jtiElement.GetString()!;
            var isRevoked = await ReadRevocationAsync(
                jti, static (store, id, ct) => store.IsJtiRevokedAsync(id, ct),
                errors, errorDetails, cancellationToken).ConfigureAwait(false);
            if (isRevoked)
            {
                errors.Add(ErrorCode.TokenRevoked);
                errorDetails.Add($"Token with JTI '{jti}' has been revoked");
                throw new TokenRevokedException(jti);
            }
        }

        if (headerKeyId is not null)
        {
            var isRevoked = await ReadRevocationAsync(
                headerKeyId, static (store, id, ct) => store.IsKeyRevokedAsync(id, ct),
                errors, errorDetails, cancellationToken).ConfigureAwait(false);
            if (isRevoked)
            {
                errors.Add(ErrorCode.TokenRevokedByKey);
                errorDetails.Add($"Signing key '{headerKeyId}' has been revoked");
                throw new TokenRevokedException(headerKeyId, RevocationReason.KeyRevoked);
            }
        }

        if (payload.TryGetProperty("sub", out var subElement) &&
            subElement.ValueKind == JsonValueKind.String)
        {
            var userId = subElement.GetString()!;
            var isRevoked = await ReadRevocationAsync(
                userId, static (store, id, ct) => store.IsUserRevokedAsync(id, ct),
                errors, errorDetails, cancellationToken).ConfigureAwait(false);
            if (isRevoked)
            {
                errors.Add(ErrorCode.TokenRevokedByUser);
                var jti = payload.TryGetProperty("jti", out var j) && j.ValueKind == JsonValueKind.String
                    ? j.GetString()
                    : null;
                errorDetails.Add($"User '{userId}' tokens have been revoked");
                throw new TokenRevokedException(userId, RevocationReason.UserRevoked, jti);
            }
        }
    }

    private async Task<bool> ReadRevocationAsync(
        string identifier,
        Func<IRevocationStore, string, CancellationToken, Task<bool>> lookup,
        List<ErrorCode> errors,
        List<string> errorDetails,
        CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var isRevoked = await lookup(_revocationStore!, identifier, cancellationToken).ConfigureAwait(false);
            // An adapter may return despite request cancellation.
            cancellationToken.ThrowIfCancellationRequested();
            return isRevoked;
        }
        catch (TokenRevokedException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            // Cancellation is not a store outage that fail-open may admit.
            throw;
        }
        catch (Exception error) when (
            _options.Revocation.FailureMode == RevocationFailureMode.FailOpen &&
            StorageFailureClassifier.IsTransient(error))
        {
            // Only known transport failures and timeouts may bypass this lookup.
            // Malformed records or unknown provider failures must fail closed.
            cancellationToken.ThrowIfCancellationRequested();
            // Never expose secrets from backend exception messages.
            errorDetails.Add("Revocation check failed but allowing token (fail-open mode)");
            return false;
        }
        catch (Exception)
        {
            errors.Add(ErrorCode.InvalidInput);
            errorDetails.Add("Revocation check failed");
            throw new SdJwtException("Revocation check failed (fail-closed mode)", ErrorCode.InvalidInput);
        }
    }

    /// <summary>
    /// Scan at most the permitted number of presentation separators before
    /// allocating any component strings. Count-limited string.Split still
    /// collects every separator offset on .NET 8, even for malformed floods.
    /// </summary>
    private static string[]? SplitPresentationComponents(string presentation)
    {
        Span<int> positions = stackalloc int[Constants.MAX_DISCLOSURES + 1];
        var separatorCount = 0;
        var cursor = 0;

        while (true)
        {
            var separator = presentation.IndexOf('~', cursor);
            if (separator < 0)
            {
                break;
            }

            if (separatorCount == positions.Length)
            {
                return null;
            }

            positions[separatorCount++] = separator;
            cursor = separator + 1;
        }

        var parts = new string[separatorCount + 1];
        var start = 0;
        for (var i = 0; i < separatorCount; i++)
        {
            parts[i] = presentation[start..positions[i]];
            start = positions[i] + 1;
        }

        parts[separatorCount] = presentation[start..];
        return parts;
    }

    /// <summary>
    /// Ensures the JWT 'alg' header value aligns with the expected verification key type to prevent alg/key confusion.
    /// </summary>
    private static void ValidateAlgorithmAgainstKeyType(string alg, VerificationKeyType expectedKeyType)
        => SignatureValidator.ValidateAlgorithmMatchesKeyType(alg, expectedKeyType);
}
