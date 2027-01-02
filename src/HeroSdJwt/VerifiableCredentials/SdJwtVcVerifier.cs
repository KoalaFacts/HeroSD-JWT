using HeroSdJwt.Cryptography;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;
using System.Security.Cryptography;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Verifies SD-JWT Verifiable Credentials (<c>draft-ietf-oauth-sd-jwt-vc</c>) and optional
/// Token Status List revocation references (<c>draft-ietf-oauth-status-list</c>) on top of
/// the RFC 9901 <see cref="SdJwtVerifier"/> pipeline.
/// </summary>
public sealed class SdJwtVcVerifier
{
    private const int MAX_JSON_DEPTH = 64;

    private readonly SdJwtVcVerificationOptions _options;
    private readonly HashSet<string>? _allowedVcts;
    private readonly ISdJwtVerifierAsync _coreVerifier;
    private readonly IStatusListProvider? _statusListProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="SdJwtVcVerifier"/>.
    /// </summary>
    /// <param name="options">SD-JWT VC verification policy options.</param>
    /// <param name="statusListProvider">Optional provider used to fetch Token Status List JWTs.</param>
    /// <param name="coreVerifier">Optional preconfigured RFC 9901 verifier instance.</param>
    public SdJwtVcVerifier(
        SdJwtVcVerificationOptions options,
        IStatusListProvider? statusListProvider = null,
        ISdJwtVerifierAsync? coreVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        _options = new SdJwtVcVerificationOptions
        {
            ExpectedMediaType = options.ExpectedMediaType,
            AllowLegacyMediaType = options.AllowLegacyMediaType,
            ExpectedVct = options.ExpectedVct,
            AllowedVcts = options.AllowedVcts?.ToArray(),
            ExpectedVctIntegrity = options.ExpectedVctIntegrity,
            RequireStatusCheck = options.RequireStatusCheck,
            RequireStatusListIssuerMatch = options.RequireStatusListIssuerMatch,
            ExpectedStatusListIssuer = options.ExpectedStatusListIssuer,
            RequireStatusListExpiration = options.RequireStatusListExpiration,
            StatusListFailureMode = options.StatusListFailureMode,
            MaxStatusListCompressedBytes = options.MaxStatusListCompressedBytes,
            MaxStatusListDecompressedBytes = options.MaxStatusListDecompressedBytes,
            StatusListReferenceTimeUtc = options.StatusListReferenceTimeUtc,
            X5cValidation = options.X5cValidation,
            CoreOptions = options.CoreOptions
        };

        if (_options.AllowedVcts is { Count: > 0 })
        {
            _allowedVcts = new HashSet<string>(_options.AllowedVcts, StringComparer.Ordinal);
        }

        _statusListProvider = statusListProvider;
        _coreVerifier = coreVerifier ?? new SdJwtVerifier(
            _options.CoreOptions,
            new EcPublicKeyConverter(),
            new SignatureValidator(),
            new DigestValidator(),
            new KeyBindingValidator(),
            new ClaimValidator());
    }

    /// <summary>
    /// Verifies an SD-JWT VC presentation using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public async ValueTask<SdJwtVcVerificationResult> VerifyAsync(
        string presentation,
        SdJwtVerificationKey verificationKey,
        SdJwtVerificationKey? statusListVerificationKey = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(presentation, verificationKey, statusListVerificationKey, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT VC presentation using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// </summary>
    public ValueTask<SdJwtVcVerificationResult> TryVerifyAsync(
        string presentation,
        SdJwtVerificationKey verificationKey,
        SdJwtVerificationKey? statusListVerificationKey = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();
        statusListVerificationKey?.ThrowIfDisposed();

        return VerifyCoreAsync(
            presentation,
            () => _coreVerifier is SdJwtVerifier concrete
                ? concrete.TryVerifyPresentationAsync(presentation, verificationKey, _options.CoreOptions.ExpectedHashAlgorithm, cancellationToken)
                : throw new NotSupportedException("The configured core verifier does not support SdJwtVerificationKey handles."),
            (statusJwt, validationOptions) => StatusListTokenParser.ParseAndVerify(
                statusJwt,
                statusListVerificationKey ?? verificationKey,
                validationOptions),
            cancellationToken);
    }

    /// <summary>
    /// Verifies an SD-JWT VC presentation using raw key bytes.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public async ValueTask<SdJwtVcVerificationResult> VerifyAsync(
        string presentation,
        byte[] publicKey,
        byte[]? statusListPublicKey = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(presentation, publicKey, statusListPublicKey, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT VC presentation using raw key bytes.
    /// </summary>
    public ValueTask<SdJwtVcVerificationResult> TryVerifyAsync(
        string presentation,
        byte[] publicKey,
        byte[]? statusListPublicKey = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(publicKey);

        return VerifyCoreAsync(
            presentation,
            () => _coreVerifier.TryVerifyPresentationAsync(presentation, publicKey, _options.CoreOptions.ExpectedHashAlgorithm, cancellationToken),
            (statusJwt, validationOptions) => StatusListTokenParser.ParseAndVerify(
                statusJwt,
                statusListPublicKey ?? publicKey,
                validationOptions),
            cancellationToken);
    }

    /// <summary>
    /// Verifies an SD-JWT VC presentation using a zero-allocation <see cref="VerificationKeyResolver"/>.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public async ValueTask<SdJwtVcVerificationResult> VerifyAsync(
        string presentation,
        VerificationKeyResolver keyResolver,
        VerificationKeyResolver? statusListKeyResolver = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(presentation, keyResolver, statusListKeyResolver, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT VC presentation using a zero-allocation <see cref="VerificationKeyResolver"/>.
    /// </summary>
    public ValueTask<SdJwtVcVerificationResult> TryVerifyAsync(
        string presentation,
        VerificationKeyResolver keyResolver,
        VerificationKeyResolver? statusListKeyResolver = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(keyResolver);

        return VerifyCoreAsync(
            presentation,
            () =>
            {
                if (_coreVerifier is not SdJwtVerifier concrete)
                {
                    throw new NotSupportedException("The configured core verifier does not support SdJwtVerificationKey handles.");
                }

                var resolvedKey = ResolveIssuerKey(presentation, keyResolver, out var resolveError, out var errorCode);
                if (resolvedKey is null)
                {
                    return new ValueTask<VerificationResult>(new VerificationResult(errorCode, resolveError));
                }

                return concrete.TryVerifyPresentationAsync(presentation, resolvedKey, _options.CoreOptions.ExpectedHashAlgorithm, cancellationToken);
            },
            (statusJwt, validationOptions) => StatusListTokenParser.ParseAndVerify(
                statusJwt,
                statusListKeyResolver ?? keyResolver,
                validationOptions),
            cancellationToken);
    }

    /// <summary>
    /// Verifies an SD-JWT VC presentation using the JOSE <c>x5c</c> certificate chain configured
    /// in <see cref="SdJwtVcVerificationOptions.X5cValidation"/>.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public async ValueTask<SdJwtVcVerificationResult> VerifyWithX5cAsync(
        string presentation,
        SdJwtVerificationKey? statusListVerificationKey = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyWithX5cAsync(presentation, statusListVerificationKey, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to verify an SD-JWT VC presentation using the JOSE <c>x5c</c> certificate chain
    /// configured in <see cref="SdJwtVcVerificationOptions.X5cValidation"/> without throwing.
    /// </summary>
    public async ValueTask<SdJwtVcVerificationResult> TryVerifyWithX5cAsync(
        string presentation,
        SdJwtVerificationKey? statusListVerificationKey = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        statusListVerificationKey?.ThrowIfDisposed();

        if (_options.X5cValidation is null)
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "X5cValidation options must be configured on SdJwtVcVerificationOptions.");
        }

        if (presentation.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Presentation exceeds the maximum allowed size.");
        }

        var issuerJwt = ExtractIssuerJwt(presentation);
        if (issuerJwt is null || !CompactJwtSplitter.TryFindSeparators(issuerJwt.AsSpan(), out var firstDot, out var secondDot))
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Presentation does not contain a valid compact issuer JWT.");
        }

        JoseHeaderReader.ParsedJoseHeader header;
        try
        {
            var headerBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[..firstDot]);
            if (!JoseHeaderReader.TryParse(headerBytes, extractKeyId: false, extractMediaType: true, extractX5c: true, out header) ||
                header.HasInvalidOrUnsupportedParameters)
            {
                return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT has an invalid or unsupported JOSE header.");
            }
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT header is not valid base64url.");
        }

        if (!header.HasX509CertificateChain || header.X509CertificateChain is not { Count: > 0 })
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT header is missing a valid 'x5c' certificate chain.");
        }

        if (!header.HasAlgorithm || !TryParseSignatureAlgorithm(header.Algorithm, out var signatureAlgorithm))
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.UnsupportedAlgorithm, "Issuer JWT header specifies an unsupported 'alg' value.");
        }

        string? issuerClaim = null;
        try
        {
            var payloadBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[(firstDot + 1)..secondDot]);
            using var payloadDoc = ParsePayloadSafely(payloadBytes);
            if (payloadDoc is not null &&
                payloadDoc.RootElement.ValueKind == JsonValueKind.Object &&
                payloadDoc.RootElement.TryGetProperty("iss", out var issElement) &&
                issElement.ValueKind == JsonValueKind.String)
            {
                issuerClaim = issElement.GetString();
            }
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT payload is not valid base64url.");
        }

        var expectedIssuerForSan = _options.CoreOptions.ExpectedIssuer ?? issuerClaim;

        X5cValidationResult x5cResult;
        try
        {
            x5cResult = X5cCertificateValidator.ValidateChain(
                header.X509CertificateChain,
                signatureAlgorithm,
                expectedIssuerForSan,
                _options.X5cValidation);
        }
        catch (SdJwtException ex)
        {
            return SdJwtVcVerificationResult.Failure(ex.ErrorCode, ex.Message);
        }

        using (x5cResult)
        {
            return await TryVerifyAsync(
                presentation,
                x5cResult.VerificationKey,
                statusListVerificationKey,
                cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool TryParseSignatureAlgorithm(string? algName, out SignatureAlgorithm algorithm)
    {
        switch (algName)
        {
            case "HS256": algorithm = SignatureAlgorithm.HS256; return true;
            case "HS384": algorithm = SignatureAlgorithm.HS384; return true;
            case "HS512": algorithm = SignatureAlgorithm.HS512; return true;
            case "RS256": algorithm = SignatureAlgorithm.RS256; return true;
            case "PS256": algorithm = SignatureAlgorithm.PS256; return true;
            case "ES256": algorithm = SignatureAlgorithm.ES256; return true;
            case "ES384": algorithm = SignatureAlgorithm.ES384; return true;
            case "ES512": algorithm = SignatureAlgorithm.ES512; return true;
            case "EdDSA": algorithm = SignatureAlgorithm.EdDSA; return true;
#if NET10_0_OR_GREATER
            case "MLDSA65": algorithm = SignatureAlgorithm.MLDSA65; return true;
            case "MLDSA87": algorithm = SignatureAlgorithm.MLDSA87; return true;
#endif
            default:
                algorithm = default;
                return false;
        }
    }

    private async ValueTask<SdJwtVcVerificationResult> VerifyCoreAsync(
        string presentation,
        Func<ValueTask<VerificationResult>> runCoreVerification,
        Func<string, StatusListValidationOptions, StatusListToken> verifyStatusListToken,
        CancellationToken cancellationToken)
    {
        var startTimestamp = SdJwtTelemetry.StartTimestamp();
#if !NETSTANDARD
        using var activity = SdJwtTelemetry.StartActivity("herosdjwt.verify_vc");
#endif
        var result = await VerifyCoreInnerAsync(
            presentation,
            runCoreVerification,
            verifyStatusListToken,
            cancellationToken).ConfigureAwait(false);
        SdJwtTelemetry.RecordVerification(
            "sd-jwt-vc",
            startTimestamp,
            result.IsValid,
            result.Errors.Count > 0 ? result.Errors[0] : null);
        return result;
    }

    private async ValueTask<SdJwtVcVerificationResult> VerifyCoreInnerAsync(
        string presentation,
        Func<ValueTask<VerificationResult>> runCoreVerification,
        Func<string, StatusListValidationOptions, StatusListToken> verifyStatusListToken,
        CancellationToken cancellationToken)
    {
        if (presentation.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Presentation exceeds the maximum allowed size.");
        }

        // Step 1: Extract issuer JWT and enforce JOSE 'typ' before core verification or network I/O.
        var issuerJwt = ExtractIssuerJwt(presentation);
        if (issuerJwt is null || !CompactJwtSplitter.TryFindSeparators(issuerJwt.AsSpan(), out var firstDot, out var secondDot))
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Presentation does not contain a valid compact issuer JWT.");
        }

        string? mediaType;
        try
        {
            var headerBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[..firstDot]);
            if (!JoseHeaderReader.TryParse(headerBytes, extractKeyId: false, extractMediaType: true, out var header) ||
                header.HasInvalidOrUnsupportedParameters)
            {
                return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT has an invalid or unsupported JOSE header.");
            }

            mediaType = header.HasMediaType ? header.MediaType : null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return SdJwtVcVerificationResult.Failure(ErrorCode.InvalidInput, "Issuer JWT header is not valid base64url.");
        }

        if (!IsAllowedVcMediaType(mediaType))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                $"Issuer JWT JOSE 'typ' must be '{_options.ExpectedMediaType}'.",
                mediaType: mediaType);
        }

        // Step 2: Run full RFC 9901 core verification.
        var coreResult = await runCoreVerification().ConfigureAwait(false);
        if (!coreResult.IsValid)
        {
            return SdJwtVcVerificationResult.Failure(
                coreResult.Errors.Count > 0 ? coreResult.Errors[0] : ErrorCode.InvalidInput,
                coreResult.ErrorDetails ?? "Core SD-JWT verification failed.",
                coreResult,
                mediaType: mediaType);
        }

        // Step 3: Inspect the raw issuer JWT payload to enforce non-selective VC claims.
        byte[] payloadBytes;
        try
        {
            payloadBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[(firstDot + 1)..secondDot]);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "Issuer JWT payload is not valid base64url.",
                coreResult,
                mediaType: mediaType);
        }

        using var payloadDoc = ParsePayloadSafely(payloadBytes);
        if (payloadDoc is null || payloadDoc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "Issuer JWT payload must be a valid JSON object.",
                coreResult,
                mediaType: mediaType);
        }

        var root = payloadDoc.RootElement;

        // vct MUST be a non-selective root string claim (never selectively disclosed).
        if (!root.TryGetProperty(SdJwtVcConstants.VCT_CLAIM_NAME, out var vctElement))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.MissingRequiredClaim,
                "SD-JWT VC is missing required non-selective 'vct' claim.",
                coreResult,
                mediaType: mediaType);
        }

        if (vctElement.ValueKind != JsonValueKind.String)
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "SD-JWT VC 'vct' claim must be a string.",
                coreResult,
                mediaType: mediaType);
        }

        var vct = vctElement.GetString();
        if (vct is null || string.IsNullOrWhiteSpace(vct))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "SD-JWT VC 'vct' claim cannot be empty.",
                coreResult,
                mediaType: mediaType);
        }

        // Guard against selectively disclosing vct#integrity or status.
        var hasRawIntegrity = root.TryGetProperty(SdJwtVcConstants.VCT_INTEGRITY_CLAIM_NAME, out var integrityElement);
        if (!hasRawIntegrity && coreResult.DisclosedClaims.ContainsKey(SdJwtVcConstants.VCT_INTEGRITY_CLAIM_NAME))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "SD-JWT VC 'vct#integrity' claim must not be selectively disclosed.",
                coreResult,
                mediaType: mediaType,
                vct: vct);
        }

        var hasRawStatus = root.TryGetProperty(SdJwtVcConstants.STATUS_CLAIM_NAME, out var statusElement);
        if (!hasRawStatus && coreResult.DisclosedClaims.ContainsKey(SdJwtVcConstants.STATUS_CLAIM_NAME))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                "SD-JWT VC 'status' claim must not be selectively disclosed.",
                coreResult,
                mediaType: mediaType,
                vct: vct);
        }

        // Validate ExpectedVct / AllowedVcts.
        if (_options.ExpectedVct is not null && !string.Equals(vct, _options.ExpectedVct, StringComparison.Ordinal))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                $"SD-JWT VC 'vct' claim '{vct}' does not match expected value.",
                coreResult,
                mediaType: mediaType,
                vct: vct);
        }

        if (_allowedVcts is not null && !_allowedVcts.Contains(vct))
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.InvalidInput,
                $"SD-JWT VC 'vct' claim '{vct}' is not in AllowedVcts.",
                coreResult,
                mediaType: mediaType,
                vct: vct);
        }

        // Validate optional vct#integrity SRI metadata.
        string? vctIntegrity = null;
        if (hasRawIntegrity)
        {
            if (integrityElement.ValueKind != JsonValueKind.String)
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.InvalidInput,
                    "SD-JWT VC 'vct#integrity' claim must be a string.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct);
            }

            vctIntegrity = integrityElement.GetString();
            if (vctIntegrity is null || !SdJwtVcIntegrity.IsValidFormat(vctIntegrity))
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.InvalidInput,
                    "SD-JWT VC 'vct#integrity' claim is not a valid canonical SRI digest.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct);
            }
        }

        if (_options.ExpectedVctIntegrity is not null)
        {
            if (vctIntegrity is null)
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.MissingRequiredClaim,
                    "SD-JWT VC is missing required 'vct#integrity' claim.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct);
            }

            var actualBytes = System.Text.Encoding.UTF8.GetBytes(vctIntegrity);
            var expectedBytes = System.Text.Encoding.UTF8.GetBytes(_options.ExpectedVctIntegrity);
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.DigestMismatch,
                    "SD-JWT VC 'vct#integrity' digest does not match expected integrity.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity);
            }
        }

        // Extract optional issuer for status list issuer binding.
        string? vcIssuer = null;
        if (root.TryGetProperty("iss", out var issElement) && issElement.ValueKind == JsonValueKind.String)
        {
            vcIssuer = issElement.GetString();
        }

        // Step 4: Parse and optionally verify status.status_list reference.
        StatusListReference? statusReference = null;
        if (hasRawStatus)
        {
            if (!StatusListReference.TryParse(statusElement, out statusReference, out var statusParseError))
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.InvalidInput,
                    statusParseError ?? "Invalid 'status' claim.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity);
            }
        }

        if (_options.RequireStatusCheck && statusReference is null)
        {
            return SdJwtVcVerificationResult.Failure(
                ErrorCode.MissingRequiredClaim,
                "SD-JWT VC is missing required 'status.status_list' reference.",
                coreResult,
                mediaType: mediaType,
                vct: vct,
                vctIntegrity: vctIntegrity);
        }

        TokenStatus? resolvedStatus = null;
        if (statusReference is not null && (_options.RequireStatusCheck || _statusListProvider is not null))
        {
            if (_statusListProvider is null)
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.InvalidInput,
                    "An IStatusListProvider must be configured to verify status list references.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity,
                    statusReference: statusReference);
            }

            string statusListJwt;
            try
            {
                statusListJwt = await _statusListProvider
                    .GetStatusListTokenAsync(statusReference.Uri, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                SdJwtTelemetry.RecordStatusListCheck("error");
                if (_options.StatusListFailureMode == RevocationFailureMode.FailOpen)
                {
                    return new SdJwtVcVerificationResult(
                        coreResult,
                        mediaType,
                        vct,
                        vctIntegrity,
                        statusReference,
                        tokenStatus: null);
                }

                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.TokenRevoked,
                    $"Status list retrieval failed (fail-closed): {ex.Message}",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity,
                    statusReference: statusReference);
            }

            var expectedStatusListIssuer = _options.ExpectedStatusListIssuer
                ?? (_options.RequireStatusListIssuerMatch ? vcIssuer : null);

            StatusListToken statusListToken;
            try
            {
                var statusValidationOptions = new StatusListValidationOptions
                {
                    ExpectedSubjectUri = statusReference.Uri,
                    ExpectedIssuer = expectedStatusListIssuer,
                    ClockSkew = _options.CoreOptions.ClockSkew,
                    RequireExpiration = _options.RequireStatusListExpiration,
                    ExpectedKeyType = _options.CoreOptions.ExpectedKeyType,
                    MaxCompressedBytes = _options.MaxStatusListCompressedBytes,
                    MaxDecompressedBytes = _options.MaxStatusListDecompressedBytes,
                    ReferenceTimeUtc = _options.StatusListReferenceTimeUtc
                };

                statusListToken = verifyStatusListToken(statusListJwt, statusValidationOptions);
            }
            catch (SdJwtException ex)
            {
                SdJwtTelemetry.RecordStatusListCheck("error");
                return SdJwtVcVerificationResult.Failure(
                    ex.ErrorCode,
                    $"Status list token verification failed: {ex.Message}",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity,
                    statusReference: statusReference);
            }

            if (!statusListToken.Bitstring.TryGetStatus(statusReference.Index, out var tokenStatus))
            {
                SdJwtTelemetry.RecordStatusListCheck("error");
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.InvalidInput,
                    $"Status list index {statusReference.Index} is out of bounds.",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity,
                    statusReference: statusReference);
            }

            resolvedStatus = tokenStatus;
            SdJwtTelemetry.RecordStatusListCheck(tokenStatus.Kind switch
            {
                TokenStatusKind.Valid => "valid",
                TokenStatusKind.Invalid => "invalid",
                TokenStatusKind.Suspended => "suspended",
                _ => "application_specific"
            });
            if (!tokenStatus.IsValid)
            {
                return SdJwtVcVerificationResult.Failure(
                    ErrorCode.TokenRevoked,
                    $"Credential status is '{tokenStatus}' (raw value {tokenStatus.RawValue}).",
                    coreResult,
                    mediaType: mediaType,
                    vct: vct,
                    vctIntegrity: vctIntegrity,
                    statusReference: statusReference,
                    tokenStatus: tokenStatus);
            }
        }

        return new SdJwtVcVerificationResult(
            coreResult,
            mediaType,
            vct,
            vctIntegrity,
            statusReference,
            resolvedStatus);
    }

    private bool IsAllowedVcMediaType(string? mediaType)
    {
        if (mediaType is null || string.IsNullOrEmpty(mediaType))
        {
            return false;
        }

        if (SdJwtVcConstants.MediaTypeMatches(mediaType, _options.ExpectedMediaType))
        {
            return true;
        }

        return _options.AllowLegacyMediaType &&
               SdJwtVcConstants.MediaTypeMatches(mediaType, SdJwtVcConstants.LEGACY_MEDIA_TYPE);
    }

    private static string? ExtractIssuerJwt(string presentation)
    {
        var tildeIndex = presentation.IndexOf(Constants.COMBINED_FORMAT_SEPARATOR);
        return tildeIndex < 0 ? presentation : presentation[..tildeIndex];
    }

    private static JsonDocument? ParsePayloadSafely(byte[] utf8Bytes)
    {
        try
        {
            return JsonDocument.Parse(utf8Bytes, new JsonDocumentOptions { MaxDepth = MAX_JSON_DEPTH });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static SdJwtVerificationKey? ResolveIssuerKey(
        string presentation,
        VerificationKeyResolver keyResolver,
        out string error,
        out ErrorCode errorCode)
    {
        error = string.Empty;
        errorCode = ErrorCode.InvalidInput;

        var issuerJwt = ExtractIssuerJwt(presentation);
        if (issuerJwt is null || !CompactJwtSplitter.TryFindSeparators(issuerJwt.AsSpan(), out var firstDot, out _))
        {
            error = "Issuer JWT format is invalid.";
            return null;
        }

        byte[] headerBytes;
        try
        {
            headerBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[..firstDot]);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            error = "Issuer JWT header is not valid base64url.";
            return null;
        }

        Span<char> kidBuffer = stackalloc char[256];
        if (!JoseHeaderReader.TryParse(headerBytes, kidBuffer, out var kidLength, out var header) ||
            header.HasInvalidOrUnsupportedParameters)
        {
            error = "Issuer JWT header is invalid.";
            return null;
        }

        if (!header.HasKeyId)
        {
            error = "Issuer JWT does not contain a 'kid' header parameter.";
            errorCode = ErrorCode.KeyResolverMissing;
            return null;
        }

        if (header.KeyIdTooLong)
        {
            error = "Issuer JWT 'kid' exceeds maximum allowed length of 256 characters.";
            errorCode = ErrorCode.KeyIdTooLong;
            return null;
        }

        var kidSpan = kidBuffer[..kidLength];
        try
        {
            KeyIdGuard.EnsureValid(kidSpan);
            var resolved = keyResolver(kidSpan);
            if (resolved is null)
            {
#if NETSTANDARD
                error = $"Key resolver could not find key for kid '{kidSpan.ToString()}'.";
#else
                error = $"Key resolver could not find key for kid '{kidSpan}'.";
#endif
                errorCode = ErrorCode.KeyIdNotFound;
                return null;
            }

            return resolved;
        }
        catch (SdJwtException ex)
        {
            error = ex.Message;
            errorCode = ex.ErrorCode;
            return null;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            error = "Key resolver failed while resolving the issuer key.";
            errorCode = ErrorCode.KeyResolverFailed;
            return null;
        }
    }

    private static SdJwtVcVerificationResult ThrowIfInvalid(SdJwtVcVerificationResult result)
    {
        if (!result.IsValid)
        {
            var primaryError = result.Errors.Count > 0 ? result.Errors[0] : ErrorCode.InvalidInput;
            throw new SdJwtException(result.ErrorDetails ?? "SD-JWT VC verification failed.", primaryError);
        }

        return result;
    }
}
