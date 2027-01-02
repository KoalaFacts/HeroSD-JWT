using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HeroSdJwt.KeyBinding;

/// <summary>
/// Validates key binding JWTs to prove holder possession of private key.
/// </summary>
/// <remarks>
/// Initializes a new instance of the <see cref="KeyBindingValidator"/> class with dependencies.
/// </remarks>
/// <param name="timeProvider">The time provider for temporal validation.</param>
public sealed class KeyBindingValidator(TimeProvider timeProvider) : IKeyBindingValidator
{
    private static readonly UTF8Encoding _strictUtf8 = new(false, true);
    private readonly TimeProvider _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyBindingValidator"/> class.
    /// </summary>
    public KeyBindingValidator()
        : this(TimeProvider.System)
    {
    }

    /// <summary>
    /// Validates a key binding JWT against a reusable ES256 <see cref="SdJwtVerificationKey"/> handle
    /// using zero-allocation <see cref="Utf8JsonReader"/> header and payload parsing.
    /// </summary>
    /// <param name="keyBindingJwt">The key binding JWT to validate.</param>
    /// <param name="holderVerificationKey">The holder's reusable ES256 verification key handle from the cnf claim.</param>
    /// <param name="expectedSdJwtHash">The expected SD-JWT hash.</param>
    /// <param name="expectedAudience">The expected audience.</param>
    /// <param name="expectedNonce">The expected nonce.</param>
    /// <returns>True if valid; otherwise, false.</returns>
    public bool ValidateKeyBinding(
        ReadOnlySpan<char> keyBindingJwt,
        SdJwtVerificationKey holderVerificationKey,
        ReadOnlySpan<char> expectedSdJwtHash,
        ReadOnlySpan<char> expectedAudience,
        ReadOnlySpan<char> expectedNonce)
    {
        ArgumentNullException.ThrowIfNull(holderVerificationKey);
        holderVerificationKey.ThrowIfDisposed();

        if (holderVerificationKey.Algorithm != SignatureAlgorithm.ES256 ||
            expectedSdJwtHash.IsEmpty || expectedSdJwtHash.IsWhiteSpace() ||
            keyBindingJwt.Length > Constants.MAX_JWT_SIZE_BYTES ||
            expectedAudience.IsEmpty || expectedAudience.IsWhiteSpace() ||
            expectedNonce.IsEmpty || expectedNonce.IsWhiteSpace())
        {
            return false;
        }

        return ValidateKeyBindingCoreSpan(
            keyBindingJwt,
            holderPublicKey: null,
            holderVerificationKey,
            expectedSdJwtHash,
            expectedAudience,
            expectedAudiences: null,
            expectedNonce,
            iatClockSkew: TimeSpan.FromSeconds(60),
            expNbfClockSkew: TimeSpan.Zero);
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
        ArgumentNullException.ThrowIfNull(keyBindingJwt);
        ArgumentNullException.ThrowIfNull(holderPublicKey);
        ArgumentNullException.ThrowIfNull(expectedSdJwtHash);

        if (string.IsNullOrWhiteSpace(expectedSdJwtHash) ||
            keyBindingJwt.Length > Constants.MAX_JWT_SIZE_BYTES ||
            string.IsNullOrWhiteSpace(expectedAudience) ||
            string.IsNullOrWhiteSpace(expectedNonce))
        {
            return false;
        }

        return ValidateKeyBindingCoreSpan(
            keyBindingJwt.AsSpan(),
            holderPublicKey,
            holderVerificationKey: null,
            expectedSdJwtHash.AsSpan(),
            expectedAudience.AsSpan(),
            expectedAudiences: null,
            expectedNonce.AsSpan(),
            iatClockSkew: TimeSpan.FromSeconds(60),
            expNbfClockSkew: TimeSpan.Zero);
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
        => ValidateKeyBinding(
            keyBindingJwt,
            holderPublicKey,
            expectedSdJwtHash,
            expectedAudiences,
            expectedNonce,
            TimeSpan.FromSeconds(60));

    /// <summary>
    /// Validates a key binding JWT using an explicit temporal clock skew tolerance.
    /// </summary>
    public bool ValidateKeyBinding(
        string keyBindingJwt,
        byte[] holderPublicKey,
        string expectedSdJwtHash,
        IReadOnlyCollection<string> expectedAudiences,
        string? expectedNonce,
        TimeSpan clockSkew)
    {
        ArgumentNullException.ThrowIfNull(keyBindingJwt);
        ArgumentNullException.ThrowIfNull(holderPublicKey);
        ArgumentNullException.ThrowIfNull(expectedSdJwtHash);
        ArgumentNullException.ThrowIfNull(expectedAudiences);

        if (clockSkew < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(clockSkew), clockSkew, "Clock skew cannot be negative.");
        }

        if (string.IsNullOrWhiteSpace(expectedSdJwtHash) ||
            keyBindingJwt.Length > Constants.MAX_JWT_SIZE_BYTES ||
            expectedAudiences.Count == 0 ||
            string.IsNullOrWhiteSpace(expectedNonce))
        {
            return false;
        }

        return ValidateKeyBindingCoreSpan(
            keyBindingJwt.AsSpan(),
            holderPublicKey,
            holderVerificationKey: null,
            expectedSdJwtHash.AsSpan(),
            singleExpectedAudience: default,
            expectedAudiences,
            expectedNonce.AsSpan(),
            iatClockSkew: clockSkew,
            expNbfClockSkew: clockSkew);
    }

    internal bool ValidateKeyBinding(
        ReadOnlySpan<char> keyBindingJwt,
        byte[] holderPublicKey,
        ReadOnlySpan<char> expectedSdJwtHash,
        ReadOnlySpan<char> expectedAudience,
        ReadOnlySpan<char> expectedNonce,
        TimeSpan clockSkew)
    {
        ArgumentNullException.ThrowIfNull(holderPublicKey);

        if (clockSkew < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(clockSkew), clockSkew, "Clock skew cannot be negative.");
        }

        if (expectedSdJwtHash.IsEmpty || expectedSdJwtHash.IsWhiteSpace() ||
            keyBindingJwt.Length > Constants.MAX_JWT_SIZE_BYTES ||
            expectedAudience.IsEmpty || expectedAudience.IsWhiteSpace() ||
            expectedNonce.IsEmpty || expectedNonce.IsWhiteSpace())
        {
            return false;
        }

        return ValidateKeyBindingCoreSpan(
            keyBindingJwt,
            holderPublicKey,
            holderVerificationKey: null,
            expectedSdJwtHash,
            expectedAudience,
            expectedAudiences: null,
            expectedNonce,
            iatClockSkew: clockSkew,
            expNbfClockSkew: clockSkew);
    }

    private bool ValidateKeyBindingCoreSpan(
        ReadOnlySpan<char> keyBindingJwt,
        byte[]? holderPublicKey,
        SdJwtVerificationKey? holderVerificationKey,
        ReadOnlySpan<char> expectedSdJwtHash,
        ReadOnlySpan<char> singleExpectedAudience,
        IReadOnlyCollection<string>? expectedAudiences,
        ReadOnlySpan<char> expectedNonce,
        TimeSpan iatClockSkew,
        TimeSpan expNbfClockSkew)
    {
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

            var restAfterFirst = keyBindingJwt[(firstSeparator + 1)..];
            var secondOffset = restAfterFirst.IndexOf('.');
            if (secondOffset <= 0)
            {
                return false;
            }

            var secondSeparator = firstSeparator + 1 + secondOffset;
            if (secondSeparator == keyBindingJwt.Length - 1 ||
                keyBindingJwt[(secondSeparator + 1)..].IndexOf('.') >= 0)
            {
                return false;
            }

            var headerSpan = keyBindingJwt[..firstSeparator];
            var payloadSpan = keyBindingJwt.Slice(firstSeparator + 1, secondSeparator - firstSeparator - 1);
            var signatureSpan = keyBindingJwt[(secondSeparator + 1)..];

            // RFC 4648 unused pad bits must be zero.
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

            // Only ES256 key-binding JWTs with typ=kb+jwt are supported.
            if (!headerParsed ||
                header.HasInvalidOrUnsupportedParameters ||
                header.Algorithm != "ES256" ||
                !header.IsExactKeyBindingJwtType)
            {
                return false;
            }

            // ES256 uses exactly 64 bytes of JOSE R||S.
            Span<byte> signatureBuffer = stackalloc byte[64];
            if (!Base64UrlEncoder.TryDecodeBytes(signatureSpan, signatureBuffer, out var signatureLength) ||
                signatureLength != 64)
            {
                return false;
            }

            // Authenticate header.payload bytes using reusable handle or raw SPKI.
            const int StackSigningInputLimit = 1024;
            byte[]? rentedSigningInput = null;
            try
            {
                Span<byte> signingInputBytes = secondSeparator <= StackSigningInputLimit
                    ? stackalloc byte[secondSeparator]
                    : (rentedSigningInput = ArrayPool<byte>.Shared.Rent(secondSeparator)).AsSpan(0, secondSeparator);
                var byteCount = System.Text.Encoding.ASCII.GetBytes(
                    keyBindingJwt[..secondSeparator], signingInputBytes);

                var signatureValid = holderVerificationKey is not null
                    ? holderVerificationKey.Verify(signingInputBytes[..byteCount], signatureBuffer)
                    : CryptoBackend.VerifyEcdsaP256Holder(signingInputBytes[..byteCount], signatureBuffer, holderPublicKey!);
                if (!signatureValid)
                {
                    return false;
                }
            }
            finally
            {
                if (rentedSigningInput is not null)
                {
                    CryptographicOperations.ZeroMemory(rentedSigningInput.AsSpan(0, secondSeparator));
                    ArrayPool<byte>.Shared.Return(rentedSigningInput);
                }
            }

            // Decode and validate payload directly via zero-allocation Utf8JsonReader (no JsonDocument).
            var nowTicks = NumericDateParser.GetCurrentUnixTicks(_timeProvider.GetUtcNow());
            const int StackPayloadLimit = 512;
            Span<byte> payloadScratch = stackalloc byte[StackPayloadLimit];
            if (Base64UrlEncoder.TryDecodeUtf8Bytes(payloadSpan, payloadScratch, out var payloadLen))
            {
                return TryValidatePayloadUtf8(
                    payloadScratch[..payloadLen],
                    expectedSdJwtHash,
                    singleExpectedAudience,
                    expectedAudiences,
                    expectedNonce,
                    nowTicks,
                    iatClockSkew,
                    expNbfClockSkew);
            }

            using var payloadLease = Base64UrlEncoder.DecodeUtf8Pooled(payloadSpan);
            return TryValidatePayloadUtf8(
                payloadLease.Span,
                expectedSdJwtHash,
                singleExpectedAudience,
                expectedAudiences,
                expectedNonce,
                nowTicks,
                iatClockSkew,
                expNbfClockSkew);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (SdJwtException)
        {
            return false;
        }
    }

    private static bool TryValidatePayloadUtf8(
        ReadOnlySpan<byte> payloadUtf8,
        ReadOnlySpan<char> expectedSdJwtHash,
        ReadOnlySpan<char> singleExpectedAudience,
        IReadOnlyCollection<string>? expectedAudiences,
        ReadOnlySpan<char> expectedNonce,
        long nowTicks,
        TimeSpan iatClockSkew,
        TimeSpan expNbfClockSkew)
    {
        const int MaxDepth = 64;
        const int MaxSmallMembers = 8;

        var reader = new Utf8JsonReader(payloadUtf8, new JsonReaderOptions { MaxDepth = MaxDepth });
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            return false;
        }

        Span<int> propStarts = stackalloc int[MaxSmallMembers];
        Span<int> propLens = stackalloc int[MaxSmallMembers];
        var propCount = 0;
        HashSet<string>? seenNames = null;

        var hasSdHash = false;
        var sdHashMatches = false;
        var hasAud = false;
        var audMatches = false;
        var hasNonce = false;
        var nonceMatches = false;
        var hasIat = false;
        decimal iatTicks = 0;
        var hasExp = false;
        decimal expTicks = 0;
        var hasNbf = false;
        decimal nbfTicks = 0;

        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                return false;
            }

            // Detect duplicate member names (including escaped aliases) with 0 B for <= 8 unescaped keys.
            if (!TryTrackMemberName(ref reader, payloadUtf8, propStarts, propLens, ref propCount, ref seenNames))
            {
                return false;
            }

            var isIss = ValueTextEqualsSafe(ref reader, "iss", out var nameValid);
            if (!nameValid)
            {
                return false;
            }

            var isSub = !isIss && reader.ValueTextEquals("sub"u8);
            var isJti = !isIss && !isSub && reader.ValueTextEquals("jti"u8);
            var isSdHash = !isIss && !isSub && !isJti && reader.ValueTextEquals("sd_hash"u8);
            var isAud = !isIss && !isSub && !isJti && !isSdHash && reader.ValueTextEquals("aud"u8);
            var isNonce = !isIss && !isSub && !isJti && !isSdHash && !isAud && reader.ValueTextEquals("nonce"u8);
            var isIat = !isIss && !isSub && !isJti && !isSdHash && !isAud && !isNonce && reader.ValueTextEquals("iat"u8);
            var isExp = !isIss && !isSub && !isJti && !isSdHash && !isAud && !isNonce && !isIat && reader.ValueTextEquals("exp"u8);
            var isNbf = !isIss && !isSub && !isJti && !isSdHash && !isAud && !isNonce && !isIat && !isExp && reader.ValueTextEquals("nbf"u8);

            if (!reader.Read())
            {
                return false;
            }

            if (isIss || isSub || isJti)
            {
                if (!IsValidJsonStringToken(ref reader))
                {
                    return false;
                }
            }
            else if (isSdHash)
            {
                hasSdHash = true;
                if (!TryFixedTimeEqualsJsonString(ref reader, expectedSdJwtHash, out sdHashMatches))
                {
                    return false;
                }
            }
            else if (isAud)
            {
                hasAud = true;
                if (reader.TokenType != JsonTokenType.String)
                {
                    return false;
                }

                if (expectedAudiences is null)
                {
                    if (!TryEqualsJsonString(ref reader, singleExpectedAudience, out audMatches))
                    {
                        return false;
                    }
                }
                else
                {
                    if (!IsValidJsonStringToken(ref reader) || IsEmptyJsonString(ref reader))
                    {
                        return false;
                    }

                    foreach (var candidate in expectedAudiences)
                    {
                        if (!string.IsNullOrWhiteSpace(candidate) &&
                            ValueTextEqualsSafe(ref reader, candidate.AsSpan(), out var ok) && ok)
                        {
                            audMatches = true;
                            break;
                        }
                    }
                }
            }
            else if (isNonce)
            {
                hasNonce = true;
                if (!TryFixedTimeEqualsJsonString(ref reader, expectedNonce, out nonceMatches))
                {
                    return false;
                }
            }
            else if (isIat)
            {
                hasIat = true;
                if (!NumericDateParser.TryParseUnixTicks(ref reader, out iatTicks))
                {
                    return false;
                }
            }
            else if (isExp)
            {
                hasExp = true;
                if (!NumericDateParser.TryParseUnixTicks(ref reader, out expTicks))
                {
                    return false;
                }
            }
            else if (isNbf)
            {
                hasNbf = true;
                if (!NumericDateParser.TryParseUnixTicks(ref reader, out nbfTicks))
                {
                    return false;
                }
            }
            else
            {
                if (!TryValidateNestedValue(ref reader, payloadUtf8, depth: 1))
                {
                    return false;
                }
            }
        }

        if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
        {
            return false;
        }

        if (!hasSdHash || !sdHashMatches || !hasAud || !audMatches || !hasNonce || !nonceMatches || !hasIat)
        {
            return false;
        }

        var maxAgeTicks = Constants.MAX_KEY_BINDING_JWT_AGE_SECONDS * TimeSpan.TicksPerSecond;
        if (nowTicks - iatTicks > maxAgeTicks)
        {
            return false;
        }

        var iatClockSkewTicks = iatClockSkew.Ticks;
        if (iatTicks - nowTicks > iatClockSkewTicks)
        {
            return false;
        }

        var expNbfClockSkewTicks = expNbfClockSkew.Ticks;
        if (hasExp && nowTicks - expTicks >= expNbfClockSkewTicks)
        {
            return false;
        }

        if (hasNbf && nbfTicks - nowTicks > expNbfClockSkewTicks)
        {
            return false;
        }

        return true;
    }

    private static bool TryTrackMemberName(
        ref Utf8JsonReader reader,
        ReadOnlySpan<byte> jsonUtf8,
        scoped Span<int> propStarts,
        scoped Span<int> propLens,
        ref int propCount,
        ref HashSet<string>? seenNames)
    {
        if (seenNames is null &&
            !reader.ValueIsEscaped &&
            propCount < propStarts.Length &&
            reader.TokenStartIndex < jsonUtf8.Length &&
            jsonUtf8[(int)reader.TokenStartIndex] == (byte)'"')
        {
            var rawStart = (int)reader.TokenStartIndex + 1;
            var rawLen = reader.ValueSpan.Length;
            if (rawStart + rawLen <= jsonUtf8.Length)
            {
                var rawName = jsonUtf8.Slice(rawStart, rawLen);
                for (var i = 0; i < propCount; i++)
                {
                    if (jsonUtf8.Slice(propStarts[i], propLens[i]).SequenceEqual(rawName))
                    {
                        return false;
                    }
                }

                propStarts[propCount] = rawStart;
                propLens[propCount] = rawLen;
                propCount++;
                return true;
            }
        }

        if (seenNames is null)
        {
            seenNames = [];
            for (var i = 0; i < propCount; i++)
            {
                seenNames.Add(System.Text.Encoding.UTF8.GetString(jsonUtf8.Slice(propStarts[i], propLens[i])));
            }
        }

        try
        {
            var name = reader.GetString();
            return name is not null && seenNames.Add(name);
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool TryValidateNestedValue(ref Utf8JsonReader reader, ReadOnlySpan<byte> jsonUtf8, int depth)
    {
        const int MaxDepth = 64;
        if (depth > MaxDepth)
        {
            return false;
        }

        if (reader.TokenType == JsonTokenType.String)
        {
            return IsValidJsonStringToken(ref reader);
        }

        if (reader.TokenType == JsonTokenType.StartObject)
        {
            HashSet<string>? seenNames = null;
            Span<int> propStarts = stackalloc int[8];
            Span<int> propLens = stackalloc int[8];
            var propCount = 0;

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName ||
                    !TryTrackMemberName(ref reader, jsonUtf8, propStarts, propLens, ref propCount, ref seenNames) ||
                    !reader.Read() ||
                    !TryValidateNestedValue(ref reader, jsonUtf8, depth + 1))
                {
                    return false;
                }
            }

            return reader.TokenType == JsonTokenType.EndObject;
        }

        if (reader.TokenType == JsonTokenType.StartArray)
        {
            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
                if (!TryValidateNestedValue(ref reader, jsonUtf8, depth + 1))
                {
                    return false;
                }
            }

            return reader.TokenType == JsonTokenType.EndArray;
        }

        return true;
    }

    private static bool IsValidJsonStringToken(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            return false;
        }

        if (!reader.ValueIsEscaped)
        {
            return true;
        }

        try
        {
            return reader.GetString() is not null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsEmptyJsonString(ref Utf8JsonReader reader) =>
        !reader.ValueIsEscaped && reader.ValueSpan.IsEmpty;

    private static bool TryFixedTimeEqualsJsonString(ref Utf8JsonReader reader, ReadOnlySpan<char> expected, out bool matches)
    {
        matches = false;
        if (reader.TokenType != JsonTokenType.String)
        {
            return false;
        }

        if (!reader.ValueIsEscaped)
        {
            matches = FixedTimeEqualsUtf8(reader.ValueSpan, expected);
            return true;
        }

        string? actual;
        try
        {
            actual = reader.GetString();
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        if (actual is null)
        {
            return false;
        }

        const int StackCharLimit = 85;
        if (actual.Length <= StackCharLimit)
        {
            Span<byte> actualScratch = stackalloc byte[256];
            var actualLen = System.Text.Encoding.UTF8.GetBytes(actual.AsSpan(), actualScratch);
            matches = FixedTimeEqualsUtf8(actualScratch[..actualLen], expected);
            return true;
        }

        var actualByteCount = System.Text.Encoding.UTF8.GetByteCount(actual.AsSpan());
        var actualWritten = 0;
        var rentedActual = ArrayPool<byte>.Shared.Rent(actualByteCount);
        try
        {
            actualWritten = System.Text.Encoding.UTF8.GetBytes(actual.AsSpan(), rentedActual);
            matches = FixedTimeEqualsUtf8(rentedActual.AsSpan(0, actualWritten), expected);
            return true;
        }
        finally
        {
            if (actualWritten > 0)
            {
                CryptographicOperations.ZeroMemory(rentedActual.AsSpan(0, actualWritten));
            }

            ArrayPool<byte>.Shared.Return(rentedActual);
        }
    }

    private static bool FixedTimeEqualsUtf8(ReadOnlySpan<byte> actualUtf8, ReadOnlySpan<char> expected)
    {
        try
        {
            const int StackCharLimit = 85;
            if (expected.Length <= StackCharLimit)
            {
                Span<byte> expectedScratch = stackalloc byte[256];
                var expectedLen = _strictUtf8.GetBytes(expected, expectedScratch);
                return CryptographicOperations.FixedTimeEquals(actualUtf8, expectedScratch[..expectedLen]);
            }

            var expectedByteCount = _strictUtf8.GetByteCount(expected);
            var expectedWritten = 0;
            var rentedExpected = ArrayPool<byte>.Shared.Rent(expectedByteCount);
            try
            {
                expectedWritten = _strictUtf8.GetBytes(expected, rentedExpected);
                return CryptographicOperations.FixedTimeEquals(actualUtf8, rentedExpected.AsSpan(0, expectedWritten));
            }
            finally
            {
                if (expectedWritten > 0)
                {
                    CryptographicOperations.ZeroMemory(rentedExpected.AsSpan(0, expectedWritten));
                }

                ArrayPool<byte>.Shared.Return(rentedExpected);
            }
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    private static bool TryEqualsJsonString(ref Utf8JsonReader reader, ReadOnlySpan<char> expected, out bool matches)
    {
        matches = false;
        if (reader.TokenType != JsonTokenType.String)
        {
            return false;
        }

        matches = ValueTextEqualsSafe(ref reader, expected, out var valid);
        return valid;
    }

    private static bool ValueTextEqualsSafe(ref Utf8JsonReader reader, ReadOnlySpan<char> expected, out bool valid)
    {
        try
        {
            valid = true;
            return reader.ValueTextEquals(expected);
        }
        catch (InvalidOperationException)
        {
            valid = false;
            return false;
        }
    }
}
