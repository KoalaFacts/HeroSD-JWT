using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Validation options for parsing and verifying a Token Status List JWT (<c>statuslist+jwt</c>).
/// </summary>
public sealed class StatusListValidationOptions
{
    /// <summary>
    /// Gets or sets the expected <c>sub</c> URI matching <c>status.status_list.uri</c>.
    /// </summary>
    public Uri? ExpectedSubjectUri { get; init; }

    /// <summary>
    /// Gets or sets the expected <c>iss</c> claim on the Status List Token.
    /// </summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>
    /// Gets or sets the allowed clock skew when validating <c>exp</c>. Defaults to 5 minutes.
    /// </summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets whether an <c>exp</c> claim is strictly required. Defaults to <see langword="false"/>.
    /// </summary>
    public bool RequireExpiration { get; init; } = false;

    /// <summary>
    /// Gets or sets the expected verification key type when using raw byte array keys.
    /// Defaults to <see cref="VerificationKeyType.Asymmetric"/>.
    /// </summary>
    public VerificationKeyType ExpectedKeyType { get; init; } = VerificationKeyType.Asymmetric;

    /// <summary>
    /// Gets or sets the maximum allowed compressed bitstring size in bytes.
    /// </summary>
    public int MaxCompressedBytes { get; init; } = StatusListBitstring.DEFAULT_MAX_COMPRESSED_BYTES;

    /// <summary>
    /// Gets or sets the maximum allowed decompressed bitstring size in bytes.
    /// </summary>
    public int MaxDecompressedBytes { get; init; } = StatusListBitstring.DEFAULT_MAX_DECOMPRESSED_BYTES;

    /// <summary>
    /// Gets or sets an optional timestamp override for deterministic testing.
    /// Defaults to <see cref="DateTimeOffset.UtcNow"/> when <see langword="null"/>.
    /// </summary>
    public DateTimeOffset? ReferenceTimeUtc { get; init; }

    /// <summary>
    /// Validates option invariants.
    /// </summary>
    public void Validate()
    {
        if (ClockSkew < TimeSpan.Zero || ClockSkew > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(ClockSkew), ClockSkew, "Clock skew must be between 0 and 5 minutes.");
        }

        if (ExpectedKeyType is not (VerificationKeyType.Symmetric or VerificationKeyType.Asymmetric))
        {
            throw new ArgumentOutOfRangeException(nameof(ExpectedKeyType), ExpectedKeyType, "Expected key type must be Symmetric or Asymmetric.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxCompressedBytes, nameof(MaxCompressedBytes));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxDecompressedBytes, nameof(MaxDecompressedBytes));

        if (ExpectedIssuer is not null && string.IsNullOrWhiteSpace(ExpectedIssuer))
        {
            throw new ArgumentException("ExpectedIssuer cannot be empty or whitespace.", nameof(ExpectedIssuer));
        }
    }
}

/// <summary>
/// Strictly parses, verifies, and decodes <c>statuslist+jwt</c> tokens per <c>draft-ietf-oauth-status-list</c>.
/// </summary>
public static class StatusListTokenParser
{
    private const int MAX_JSON_DEPTH = 32;

    /// <summary>
    /// Parses and cryptographically verifies a Status List Token using a reusable <see cref="SdJwtVerificationKey"/> handle.
    /// </summary>
    public static StatusListToken ParseAndVerify(
        string statusListJwt,
        SdJwtVerificationKey verificationKey,
        StatusListValidationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(statusListJwt);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        var effectiveOptions = options ?? new StatusListValidationOptions();
        effectiveOptions.Validate();

        var (firstDot, secondDot) = ValidateEnvelopeAndHeader(statusListJwt);

        var signatureValidator = new SignatureValidator();
        if (!signatureValidator.VerifyJwtSignature(statusListJwt.AsSpan(), verificationKey))
        {
            throw new SdJwtException("Status list token signature verification failed.", ErrorCode.InvalidSignature);
        }

        return ParseVerifiedPayload(statusListJwt, firstDot, secondDot, effectiveOptions);
    }

    /// <summary>
    /// Parses and cryptographically verifies a Status List Token using raw key bytes.
    /// </summary>
    public static StatusListToken ParseAndVerify(
        string statusListJwt,
        byte[] publicKey,
        StatusListValidationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(statusListJwt);
        ArgumentNullException.ThrowIfNull(publicKey);

        var effectiveOptions = options ?? new StatusListValidationOptions();
        effectiveOptions.Validate();

        var (firstDot, secondDot) = ValidateEnvelopeAndHeader(statusListJwt);

        var signatureValidator = new SignatureValidator();
        if (!signatureValidator.VerifyJwtSignature(statusListJwt, publicKey, effectiveOptions.ExpectedKeyType))
        {
            throw new SdJwtException("Status list token signature verification failed.", ErrorCode.InvalidSignature);
        }

        return ParseVerifiedPayload(statusListJwt, firstDot, secondDot, effectiveOptions);
    }

    /// <summary>
    /// Parses and cryptographically verifies a Status List Token using a zero-allocation <see cref="VerificationKeyResolver"/>.
    /// </summary>
    public static StatusListToken ParseAndVerify(
        string statusListJwt,
        VerificationKeyResolver keyResolver,
        StatusListValidationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(statusListJwt);
        ArgumentNullException.ThrowIfNull(keyResolver);

        var effectiveOptions = options ?? new StatusListValidationOptions();
        effectiveOptions.Validate();

        var (firstDot, secondDot) = ValidateEnvelopeAndHeader(statusListJwt);

        var signatureValidator = new SignatureValidator();
        if (!signatureValidator.VerifyJwtSignature(statusListJwt.AsSpan(), keyResolver))
        {
            throw new SdJwtException("Status list token signature verification failed.", ErrorCode.InvalidSignature);
        }

        return ParseVerifiedPayload(statusListJwt, firstDot, secondDot, effectiveOptions);
    }

    private static (int FirstDot, int SecondDot) ValidateEnvelopeAndHeader(string statusListJwt)
    {
        if (statusListJwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            throw new SdJwtException("Status list token exceeds the maximum allowed size.", ErrorCode.InvalidInput);
        }

        if (!CompactJwtSplitter.TryFindSeparators(statusListJwt.AsSpan(), out var firstDot, out var secondDot))
        {
            throw new SdJwtException("Status list token must be a 3-part compact JWT.", ErrorCode.InvalidInput);
        }

        byte[] headerBytes;
        try
        {
            headerBytes = Base64UrlEncoder.DecodeBytes(statusListJwt[..firstDot]);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new SdJwtException("Status list token header is not valid base64url.", ErrorCode.InvalidInput, ex);
        }

        if (!JoseHeaderReader.TryParse(headerBytes, extractKeyId: false, extractMediaType: true, out var header) ||
            header.HasInvalidOrUnsupportedParameters)
        {
            throw new SdJwtException("Status list token has an invalid or unsupported JOSE header.", ErrorCode.InvalidInput);
        }

        if (!header.HasMediaType ||
            header.MediaType is null ||
            !SdJwtVcConstants.MediaTypeMatches(header.MediaType, SdJwtVcConstants.STATUS_LIST_MEDIA_TYPE))
        {
            throw new SdJwtException(
                $"Status list token JOSE 'typ' must be '{SdJwtVcConstants.STATUS_LIST_MEDIA_TYPE}'.",
                ErrorCode.InvalidInput);
        }

        return (firstDot, secondDot);
    }

    private static StatusListToken ParseVerifiedPayload(
        string statusListJwt,
        int firstDot,
        int secondDot,
        StatusListValidationOptions options)
    {
        byte[] payloadBytes;
        try
        {
            payloadBytes = Base64UrlEncoder.DecodeBytes(statusListJwt[(firstDot + 1)..secondDot]);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new SdJwtException("Status list token payload is not valid base64url.", ErrorCode.InvalidInput, ex);
        }

        using var document = ParseStrictJsonDocument(payloadBytes);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new SdJwtException("Status list token payload must be a JSON object.", ErrorCode.InvalidInput);
        }

        if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(root))
        {
            throw new SdJwtException("Status list token payload contains duplicate or invalid JSON member names.", ErrorCode.InvalidInput);
        }

        // sub (required)
        if (!root.TryGetProperty("sub", out var subElement) || subElement.ValueKind != JsonValueKind.String)
        {
            throw new SdJwtException("Status list token is missing a valid string 'sub' claim.", ErrorCode.MissingRequiredClaim);
        }

        var subject = subElement.GetString()!;
        if (string.IsNullOrWhiteSpace(subject))
        {
            throw new SdJwtException("Status list token 'sub' claim cannot be empty.", ErrorCode.InvalidInput);
        }

        if (options.ExpectedSubjectUri is not null &&
            !string.Equals(subject, options.ExpectedSubjectUri.AbsoluteUri, StringComparison.Ordinal))
        {
            throw new SdJwtException(
                "Status list token 'sub' claim does not match the referenced status list URI.",
                ErrorCode.InvalidInput);
        }

        // iss (optional unless ExpectedIssuer is set)
        string? issuer = null;
        if (root.TryGetProperty("iss", out var issElement))
        {
            if (issElement.ValueKind != JsonValueKind.String)
            {
                throw new SdJwtException("Status list token 'iss' claim must be a string.", ErrorCode.InvalidInput);
            }

            issuer = issElement.GetString();
        }

        if (options.ExpectedIssuer is not null &&
            !string.Equals(issuer, options.ExpectedIssuer, StringComparison.Ordinal))
        {
            throw new SdJwtException(
                "Status list token 'iss' claim does not match the expected issuer.",
                ErrorCode.InvalidInput);
        }

        // iat (required)
        if (!root.TryGetProperty("iat", out var iatElement) || !TryReadUnixTimestamp(iatElement, out var issuedAt))
        {
            throw new SdJwtException("Status list token is missing a valid numeric 'iat' claim.", ErrorCode.MissingRequiredClaim);
        }

        // exp (optional unless RequireExpiration is true)
        var now = options.ReferenceTimeUtc ?? DateTimeOffset.UtcNow;
        DateTimeOffset? expiresAt = null;
        if (root.TryGetProperty("exp", out var expElement))
        {
            if (!TryReadUnixTimestamp(expElement, out var parsedExp))
            {
                throw new SdJwtException("Status list token 'exp' claim must be a valid numeric Unix timestamp.", ErrorCode.InvalidInput);
            }

            if (now > parsedExp.Add(options.ClockSkew))
            {
                throw new SdJwtException("Status list token has expired.", ErrorCode.TokenExpired);
            }

            expiresAt = parsedExp;
        }
        else if (options.RequireExpiration)
        {
            throw new SdJwtException("Status list token is missing required 'exp' claim.", ErrorCode.MissingRequiredClaim);
        }

        // ttl (optional positive integer seconds)
        TimeSpan? ttl = null;
        if (root.TryGetProperty(SdJwtVcConstants.STATUS_LIST_TTL_PROPERTY, out var ttlElement))
        {
            if (ttlElement.ValueKind != JsonValueKind.Number || !ttlElement.TryGetInt64(out var ttlSeconds) || ttlSeconds <= 0)
            {
                throw new SdJwtException("Status list token 'ttl' claim must be a positive integer.", ErrorCode.InvalidInput);
            }

            ttl = TimeSpan.FromSeconds(ttlSeconds);
        }

        // status_list (required)
        if (!root.TryGetProperty(SdJwtVcConstants.STATUS_LIST_CLAIM_NAME, out var statusListElement) ||
            statusListElement.ValueKind != JsonValueKind.Object)
        {
            throw new SdJwtException("Status list token is missing the required 'status_list' object.", ErrorCode.MissingRequiredClaim);
        }

        if (!statusListElement.TryGetProperty(SdJwtVcConstants.STATUS_LIST_BITS_PROPERTY, out var bitsElement) ||
            bitsElement.ValueKind != JsonValueKind.Number ||
            !bitsElement.TryGetInt32(out var bits))
        {
            throw new SdJwtException("Status list token 'status_list.bits' must be an integer (1, 2, 4, or 8).", ErrorCode.InvalidInput);
        }

        if (!statusListElement.TryGetProperty(SdJwtVcConstants.STATUS_LIST_LIST_PROPERTY, out var lstElement) ||
            lstElement.ValueKind != JsonValueKind.String)
        {
            throw new SdJwtException("Status list token 'status_list.lst' must be a base64url string.", ErrorCode.InvalidInput);
        }

        var bitstring = StatusListBitstring.Decode(
            lstElement.GetString()!,
            bits,
            options.MaxCompressedBytes,
            options.MaxDecompressedBytes);

        return new StatusListToken(issuer, subject, issuedAt, expiresAt, ttl, bitstring);
    }

    private static JsonDocument ParseStrictJsonDocument(byte[] utf8Bytes)
    {
        try
        {
            return JsonDocument.Parse(utf8Bytes, new JsonDocumentOptions { MaxDepth = MAX_JSON_DEPTH });
        }
        catch (JsonException ex)
        {
            throw new SdJwtException("Status list token payload is not valid JSON.", ErrorCode.InvalidInput, ex);
        }
    }

    private static bool TryReadUnixTimestamp(JsonElement element, out DateTimeOffset timestamp)
    {
        timestamp = default;
        if (element.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        if (element.TryGetInt64(out var seconds))
        {
            try
            {
                timestamp = DateTimeOffset.FromUnixTimeSeconds(seconds);
                return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }
        }

        if (element.TryGetDouble(out var doubleSeconds) && !double.IsNaN(doubleSeconds) && !double.IsInfinity(doubleSeconds))
        {
            try
            {
                var truncated = (long)Math.Truncate(doubleSeconds);
                timestamp = DateTimeOffset.FromUnixTimeSeconds(truncated);
                return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }
            catch (OverflowException)
            {
                return false;
            }
        }

        return false;
    }
}
