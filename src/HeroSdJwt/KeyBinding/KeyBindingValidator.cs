using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;

namespace HeroSdJwt.KeyBinding;

/// <summary>
/// Validates key binding JWTs to prove holder possession of private key.
/// </summary>
/// <remarks>
/// Initializes a new instance of the <see cref="KeyBindingValidator"/> class with dependencies.
/// </remarks>
/// <param name="timeProvider">The time provider for temporal validation.</param>
public class KeyBindingValidator(TimeProvider timeProvider) : IKeyBindingValidator
{
    private readonly TimeProvider _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyBindingValidator"/> class.
    /// </summary>
    public KeyBindingValidator()
        : this(TimeProvider.System)
    {
    }

    /// <summary>
    /// Validates a key binding JWT against the holder's public key.
    /// </summary>
    /// <param name="keyBindingJwt">The key binding JWT to validate.</param>
    /// <param name="holderPublicKey">The holder's public key from the cnf claim.</param>
    /// <param name="expectedSdJwtHash">The expected SD-JWT hash.</param>
    /// <param name="expectedAudience">The expected audience.</param>
    /// <param name="expectedNonce">The expected nonce.</param>
    /// <returns>True if valid; otherwise, false.</returns>
    public bool ValidateKeyBinding(
        string keyBindingJwt,
        byte[] holderPublicKey,
        string expectedSdJwtHash,
        string? expectedAudience = null,
        string? expectedNonce = null)
    {
        return ValidateKeyBindingCore(
            keyBindingJwt,
            holderPublicKey,
            expectedSdJwtHash,
            expectedAudience,
            expectedAudiences: null,
            expectedNonce);
    }

    /// <summary>
    /// Validates a key binding JWT against the holder's public key using multiple expected audiences.
    /// </summary>
    /// <param name="keyBindingJwt">The key binding JWT to validate.</param>
    /// <param name="holderPublicKey">The holder's public key from the cnf claim.</param>
    /// <param name="expectedSdJwtHash">The expected SD-JWT hash.</param>
    /// <param name="expectedAudiences">The acceptable audiences.</param>
    /// <param name="expectedNonce">The expected nonce.</param>
    /// <returns>True if valid; otherwise, false.</returns>
    public bool ValidateKeyBinding(
        string keyBindingJwt,
        byte[] holderPublicKey,
        string expectedSdJwtHash,
        IReadOnlyCollection<string> expectedAudiences,
        string? expectedNonce = null)
    {
        ArgumentNullException.ThrowIfNull(expectedAudiences);

        return ValidateKeyBindingCore(
            keyBindingJwt,
            holderPublicKey,
            expectedSdJwtHash,
            singleExpectedAudience: null,
            expectedAudiences,
            expectedNonce);
    }

    private bool ValidateKeyBindingCore(
        string keyBindingJwt,
        byte[] holderPublicKey,
        string expectedSdJwtHash,
        string? singleExpectedAudience,
        IReadOnlyCollection<string>? expectedAudiences,
        string? expectedNonce)
    {
        ArgumentNullException.ThrowIfNull(keyBindingJwt);
        ArgumentNullException.ThrowIfNull(holderPublicKey);
        ArgumentNullException.ThrowIfNull(expectedSdJwtHash);

        // A caller-supplied blank expected hash provides no binding to the
        // presented SD-JWT, even if a correctly signed KB-JWT repeats it.
        if (string.IsNullOrWhiteSpace(expectedSdJwtHash))
        {
            return false;
        }

        // Direct callers bypass the SD-JWT presentation size gate. Bound a
        // compact KB-JWT before splitting or decoding untrusted input.
        if (keyBindingJwt.Length > Constants.MAX_JWT_SIZE_BYTES)
        {
            return false;
        }

        if (expectedAudiences is null ? singleExpectedAudience is null : expectedAudiences.Count == 0)
        {
            return false; // Spec requires audience binding
        }

        if (string.IsNullOrWhiteSpace(expectedNonce))
        {
            return false; // Spec requires nonce binding
        }

        try
        {
            // Discover exactly two JWT separators without Split. On .NET 8
            // even a count-limited Split first collects every delimiter index,
            // allowing a 64-KiB separator flood to allocate a large buffer.
            var firstSeparator = keyBindingJwt.IndexOf('.');
            if (firstSeparator <= 0)
            {
                return false;
            }

            var secondSeparator = keyBindingJwt.IndexOf('.', firstSeparator + 1);
            if (secondSeparator <= firstSeparator + 1 ||
                secondSeparator == keyBindingJwt.Length - 1 ||
                keyBindingJwt.IndexOf('.', secondSeparator + 1) >= 0)
            {
                return false;
            }

            var headerSpan = keyBindingJwt.AsSpan(0, firstSeparator);
            var payloadSpan = keyBindingJwt.AsSpan(firstSeparator + 1, secondSeparator - firstSeparator - 1);
            var signatureSpan = keyBindingJwt.AsSpan(secondSeparator + 1);

            // RFC 4648 unused pad bits must be zero. Otherwise, different
            // compact KB-JWT strings can decode to the same signed header,
            // payload or ES256 signature. Match issuer JWT validation and
            // reject aliases before importing the holder key.
            if (!SignatureValidator.HasCanonicalBase64UrlEncoding(headerSpan) ||
                !SignatureValidator.HasCanonicalBase64UrlEncoding(payloadSpan) ||
                !SignatureValidator.HasCanonicalBase64UrlEncoding(signatureSpan))
            {
                return false;
            }

            // Decode and validate header directly via zero-allocation Utf8JsonReader.
            const int StackHeaderLimit = 512;
            Span<byte> headerScratch = stackalloc byte[StackHeaderLimit];
            JoseHeaderReader.ParsedJoseHeader header;
            bool headerParsed;
            if (Base64UrlEncoder.TryDecodeUtf8Bytes(headerSpan, headerScratch, out var headerLen))
            {
                headerParsed = JoseHeaderReader.TryParse(headerScratch[..headerLen], extractKeyId: false, out header);
            }
            else
            {
                using var headerLease = Base64UrlEncoder.DecodeUtf8Pooled(headerSpan);
                headerParsed = JoseHeaderReader.TryParse(headerLease.Span, extractKeyId: false, out header);
            }

            // Validate protected JOSE string types and Unicode before reading
            // alg/typ. Only ES256 key-binding JWTs with typ=kb+jwt are supported.
            if (!headerParsed ||
                header.HasInvalidOrUnsupportedParameters ||
                header.Algorithm != "ES256" ||
                !header.IsExactKeyBindingJwtType)
            {
                return false;
            }

            // Authenticate the holder proof before parsing claims or consulting
            // the clock. An invalid signature must not consume application
            // services or cause errors from untrusted payload data.
            // ES256 uses exactly 64 bytes of JOSE R||S. Decode into stack storage
            // and reject malformed signatures before the more expensive key import.
            Span<byte> signatureBuffer = stackalloc byte[64];
            if (!Base64UrlEncoder.TryDecodeBytes(signatureSpan, signatureBuffer, out var signatureLength) ||
                signatureLength != 64)
            {
                return false;
            }

            // The compact protected header and payload are canonical
            // base64url (ASCII), validated above. Signatures authenticate
            // the exact header.payload bytes, including the dot.
            const int StackSigningInputLimit = 1024;
            byte[]? rentedSigningInput = null;
            try
            {
                Span<byte> signingInputBytes = secondSeparator <= StackSigningInputLimit
                    ? stackalloc byte[secondSeparator]
                    : (rentedSigningInput = ArrayPool<byte>.Shared.Rent(secondSeparator)).AsSpan(0, secondSeparator);
                var byteCount = System.Text.Encoding.ASCII.GetBytes(
                    keyBindingJwt.AsSpan(0, secondSeparator), signingInputBytes);

                if (!CryptoBackend.VerifyEcdsaP256Holder(
                    signingInputBytes[..byteCount],
                    signatureBuffer,
                    holderPublicKey))
                {
                    return false;
                }
            }
            finally
            {
                if (rentedSigningInput is not null)
                {
                    ArrayPool<byte>.Shared.Return(rentedSigningInput);
                }
            }

            // Decode and validate payload directly from pooled, validated UTF-8 bytes
            using var payloadLease = Base64UrlEncoder.DecodeUtf8Pooled(payloadSpan);
            using var payloadDocument = JsonDocument.Parse(payloadLease.Memory);
            var payload = payloadDocument.RootElement;
            // A signed KB-JWT may carry supplemental claims. Reject malformed
            // Unicode and duplicate member names at every depth so downstream
            // consumers cannot interpret the same holder proof differently.
            if (payload.ValueKind != JsonValueKind.Object ||
                JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(payload))
            {
                // RFC 7519 requires unique claim names. A valid ES256 signature
                // cannot make ambiguous holder claims safe to consume.
                return false;
            }

            // RFC 9901 defines a KB-JWT as a JWT. RFC 7519 requires
            // registered iss, sub and jti claims to be strings when present.
            // Their shape is mandatory even without a separate matching policy.
            if ((payload.TryGetProperty("iss", out var issuer) &&
                 !HasValidRegisteredString(issuer)) ||
                (payload.TryGetProperty("sub", out var subject) &&
                 !HasValidRegisteredString(subject)) ||
                (payload.TryGetProperty("jti", out var jwtId) &&
                 !HasValidRegisteredString(jwtId)))
            {
                return false;
            }

            // Validate sd_hash claim exists and matches expected value
            if (!payload.TryGetProperty("sd_hash", out var sdHashElement) ||
                !TryGetValidatedString(sdHashElement, out var sdHashClaim))
            {
                return false;
            }
            if (sdHashClaim != expectedSdJwtHash)
            {
                return false; // SD-JWT hash mismatch
            }

            // RFC 9901 Section 4.3 requires exactly one string audience in a KB-JWT.
            // The verifier may be configured with multiple acceptable audiences,
            // but the holder proof itself must not contain an audience array.
            if (!payload.TryGetProperty("aud", out var audElement) ||
                !TryGetValidatedString(audElement, out var audience))
            {
                return false;
            }
            if (string.IsNullOrEmpty(audience))
            {
                return false; // Audience mismatch
            }

            // A forged proof must not force enumeration/allocation of the
            // application's expected-audience policy. The signed KB-JWT
            // contains one audience, so compare directly after signature
            // verification instead of building a temporary HashSet per call.
            var audienceMatches = false;
            if (expectedAudiences is null)
            {
                audienceMatches = !string.IsNullOrWhiteSpace(singleExpectedAudience) &&
                    string.Equals(audience, singleExpectedAudience, StringComparison.Ordinal);
            }
            else
            {
                foreach (var expectedAudience in expectedAudiences)
                {
                    if (!string.IsNullOrWhiteSpace(expectedAudience) &&
                        string.Equals(audience, expectedAudience, StringComparison.Ordinal))
                    {
                        audienceMatches = true;
                        break;
                    }
                }
            }

            if (!audienceMatches)
            {
                return false; // Audience mismatch
            }

            // Validate nonce (required)
            if (!payload.TryGetProperty("nonce", out var nonceElement) ||
                !TryGetValidatedString(nonceElement, out var nonceClaim))
            {
                return false;
            }
            if (string.IsNullOrWhiteSpace(nonceClaim) ||
                !string.Equals(nonceClaim, expectedNonce, StringComparison.Ordinal))
            {
                return false;
            }

            // Validate iat (issued at) claim for freshness - REQUIRED by spec section 4.3.3
            // "The Verifier MUST check that the creation time of the Key Binding JWT,
            // as determined by the iat claim, is within an acceptable window."
            if (!payload.TryGetProperty("iat", out var iatElement) ||
                !NumericDateParser.TryParseUnixTicks(iatElement, out var iatTicks))
            {
                return false; // Invalid or out-of-range NumericDate.
            }

            var nowTicks = NumericDateParser.GetCurrentUnixTicks(_timeProvider.GetUtcNow());

            // Compare at the original precision, including sub-100ns fractions.
            // Rounding iat first would widen either the age or future-skew limit.
            var maxAgeTicks = Constants.MAX_KEY_BINDING_JWT_AGE_SECONDS * TimeSpan.TicksPerSecond;
            if (nowTicks - iatTicks > maxAgeTicks)
            {
                return false; // KB-JWT is too old
            }

            var clockSkewToleranceTicks = TimeSpan.FromSeconds(60).Ticks;
            if (iatTicks - nowTicks > clockSkewToleranceTicks)
            {
                return false; // KB-JWT issued in the future
            }

            // RFC 9901 defines KB-JWT as a JWT. Although exp and nbf are
            // optional here, RFC 7519 requires enforcing their validity
            // whenever the holder includes them. A fresh iat cannot override
            // an already expired or not-yet-valid signed holder proof.
            if (payload.TryGetProperty("exp", out var expElement) &&
                (!NumericDateParser.TryParseUnixTicks(expElement, out var expTicks) ||
                 nowTicks >= expTicks))
            {
                return false;
            }

            if (payload.TryGetProperty("nbf", out var nbfElement) &&
                (!NumericDateParser.TryParseUnixTicks(nbfElement, out var nbfTicks) ||
                 nowTicks < nbfTicks))
            {
                return false;
            }

            return true;
        }
        catch (CryptographicException)
        {
            // Cryptographic operation failed
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            // Some platforms reject an unsupported curve while importing its SPKI.
            return false;
        }
        catch (FormatException)
        {
            // Base64 decoding failed
            return false;
        }
        catch (JsonException)
        {
            // JSON parsing failed
            return false;
        }
        catch (SdJwtException)
        {
            // Base64UrlEncoder.DecodeBytes/DecodeString throws SdJwtException on invalid input
            return false;
        }
    }
    // A JSON String token can still contain an invalid escaped surrogate.
    // Reject malformed signed registered claims, even when no matching policy uses them.
    private static bool HasValidRegisteredString(JsonElement claim) =>
        TryGetValidatedString(claim, out _);

    private static bool TryGetValidatedString(JsonElement claim, out string? value)
    {
        value = null;
        if (claim.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        try
        {
            value = claim.GetString();
            return value is not null;
        }
        catch (InvalidOperationException)
        {
            // JSON parsing accepts an escaped lone surrogate, but a signed
            // string must decode cleanly before its contents can be trusted.
            return false;
        }
    }
}
