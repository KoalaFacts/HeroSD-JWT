using System.Text.Json;

namespace HeroSdJwt.Verification;

/// <summary>
/// Zero-allocation JOSE header reader built directly on <see cref="Utf8JsonReader"/>.
/// Enforces strict RFC 7515/7797 parameter validation (rejecting <c>crit</c>, <c>b64</c>,
/// malformed registered strings, lone surrogates, and duplicate member names) without
/// allocating a <see cref="JsonDocument"/>.
/// </summary>
internal static class JoseHeaderReader
{
    private const int MAX_DEPTH = 64;
    private const int MAX_SMALL_OBJECT_MEMBERS = 8;

    internal readonly struct ParsedJoseHeader
    {
        internal ParsedJoseHeader(
            string? algorithm,
            bool hasAlgorithm,
            bool isExactKeyBindingJwtType,
            bool isKeyBindingJwtType,
            string? keyId,
            bool hasKeyId,
            bool hasInvalidOrUnsupportedParameters,
            bool keyIdTooLong = false,
            string? mediaType = null,
            bool hasMediaType = false,
            IReadOnlyList<string>? x509CertificateChain = null,
            bool hasX509CertificateChain = false)
        {
            Algorithm = algorithm;
            HasAlgorithm = hasAlgorithm;
            IsExactKeyBindingJwtType = isExactKeyBindingJwtType;
            IsKeyBindingJwtType = isKeyBindingJwtType;
            KeyId = keyId;
            HasKeyId = hasKeyId;
            HasInvalidOrUnsupportedParameters = hasInvalidOrUnsupportedParameters;
            KeyIdTooLong = keyIdTooLong;
            MediaType = mediaType;
            HasMediaType = hasMediaType;
            X509CertificateChain = x509CertificateChain;
            HasX509CertificateChain = hasX509CertificateChain;
        }

        internal string? Algorithm { get; }

        internal bool HasAlgorithm { get; }

        internal bool IsExactKeyBindingJwtType { get; }

        internal bool IsKeyBindingJwtType { get; }

        internal string? KeyId { get; }

        internal bool HasKeyId { get; }

        internal bool HasInvalidOrUnsupportedParameters { get; }

        internal bool KeyIdTooLong { get; }

        internal string? MediaType { get; }

        internal bool HasMediaType { get; }

        internal IReadOnlyList<string>? X509CertificateChain { get; }

        internal bool HasX509CertificateChain { get; }
    }

    internal static bool TryParse(
        ReadOnlySpan<byte> headerUtf8,
        bool extractKeyId,
        out ParsedJoseHeader result) =>
        TryParseCore(headerUtf8, extractKeyId, extractMediaType: false, extractX5c: false, [], out _, out result);

    internal static bool TryParse(
        ReadOnlySpan<byte> headerUtf8,
        bool extractKeyId,
        bool extractMediaType,
        out ParsedJoseHeader result) =>
        TryParseCore(headerUtf8, extractKeyId, extractMediaType, extractX5c: false, [], out _, out result);

    internal static bool TryParse(
        ReadOnlySpan<byte> headerUtf8,
        bool extractKeyId,
        bool extractMediaType,
        bool extractX5c,
        out ParsedJoseHeader result) =>
        TryParseCore(headerUtf8, extractKeyId, extractMediaType, extractX5c, [], out _, out result);

    internal static bool TryParse(
        ReadOnlySpan<byte> headerUtf8,
        Span<char> keyIdDestination,
        out int keyIdLength,
        out ParsedJoseHeader result) =>
        TryParseCore(headerUtf8, extractKeyId: true, extractMediaType: false, extractX5c: false, keyIdDestination, out keyIdLength, out result);

    private static bool TryParseCore(
        ReadOnlySpan<byte> headerUtf8,
        bool extractKeyId,
        bool extractMediaType,
        bool extractX5c,
        Span<char> keyIdDestination,
        out int keyIdLength,
        out ParsedJoseHeader result)
    {
        keyIdLength = 0;
        result = default;

        try
        {
            var reader = new Utf8JsonReader(headerUtf8, new JsonReaderOptions { MaxDepth = MAX_DEPTH });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                result = new ParsedJoseHeader(null, false, false, false, null, false, hasInvalidOrUnsupportedParameters: true);
                return true;
            }

            string? algorithm = null;
            var hasAlgorithm = false;
            var isExactKeyBindingJwtType = false;
            var isKeyBindingJwtType = false;
            string? keyId = null;
            var hasKeyId = false;
            string? mediaType = null;
            var hasMediaType = false;
            List<string>? x5cChain = null;
            var hasX5cChain = false;
            var invalidOrUnsupported = false;
            var keyIdTooLong = false;

            // Track up to 8 unescaped top-level property names via raw byte slices (0 B allocated).
            Span<int> propStarts = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
            Span<int> propLens = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
            var propCount = 0;
            HashSet<string>? seenNames = null;

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    result = default;
                    return false;
                }

                // Detect duplicate member names (including escaped aliases like "\u0061lg").
                var canTrackRaw = seenNames is null &&
                    !reader.ValueIsEscaped &&
                    propCount < MAX_SMALL_OBJECT_MEMBERS &&
                    reader.TokenStartIndex < headerUtf8.Length &&
                    headerUtf8[(int)reader.TokenStartIndex] == (byte)'"';

                if (canTrackRaw)
                {
                    var rawStart = (int)reader.TokenStartIndex + 1;
                    var rawLen = reader.ValueSpan.Length;
                    if (rawStart + rawLen <= headerUtf8.Length)
                    {
                        var rawName = headerUtf8.Slice(rawStart, rawLen);
                        for (var i = 0; i < propCount; i++)
                        {
                            if (headerUtf8.Slice(propStarts[i], propLens[i]).SequenceEqual(rawName))
                            {
                                invalidOrUnsupported = true;
                                break;
                            }
                        }

                        propStarts[propCount] = rawStart;
                        propLens[propCount] = rawLen;
                        propCount++;
                    }
                    else
                    {
                        seenNames = PromoteToHashSet(headerUtf8, propStarts, propLens, propCount);
                    }
                }
                else
                {
                    seenNames ??= PromoteToHashSet(headerUtf8, propStarts, propLens, propCount);
                }

                if (seenNames is not null)
                {
                    try
                    {
                        var propName = reader.GetString()!;
                        if (!seenNames.Add(propName))
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        invalidOrUnsupported = true;
                    }
                }

                var isCrit = false;
                var isB64 = false;
                var isAlg = false;
                var isKid = false;
                var isTyp = false;
                var isCty = false;
                var isX5c = false;

                try
                {
                    isCrit = reader.ValueTextEquals("crit"u8);
                    isB64 = !isCrit && reader.ValueTextEquals("b64"u8);
                    isAlg = !isCrit && !isB64 && reader.ValueTextEquals("alg"u8);
                    isKid = !isCrit && !isB64 && !isAlg && reader.ValueTextEquals("kid"u8);
                    isTyp = !isCrit && !isB64 && !isAlg && !isKid && reader.ValueTextEquals("typ"u8);
                    isCty = !isCrit && !isB64 && !isAlg && !isKid && !isTyp && reader.ValueTextEquals("cty"u8);
                    isX5c = !isCrit && !isB64 && !isAlg && !isKid && !isTyp && !isCty && reader.ValueTextEquals("x5c"u8);
                }
                catch (InvalidOperationException)
                {
                    // Escaped unpaired surrogate in property name.
                    invalidOrUnsupported = true;
                }

                if (isCrit || isB64)
                {
                    invalidOrUnsupported = true;
                }

                if (!reader.Read())
                {
                    result = default;
                    return false;
                }

                if (isAlg)
                {
                    hasAlgorithm = true;
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        invalidOrUnsupported = true;
                    }
                    else
                    {
                        try
                        {
                            if (reader.ValueIsEscaped)
                            {
                                _ = reader.GetString();
                            }

                            var matched = MatchSupportedAlgorithm(ref reader);
                            algorithm = matched ?? reader.GetString();
                        }
                        catch (InvalidOperationException)
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                }
                else if (isKid)
                {
                    hasKeyId = true;
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        invalidOrUnsupported = true;
                    }
                    else
                    {
                        try
                        {
                            if (extractKeyId)
                            {
                                if (!keyIdDestination.IsEmpty)
                                {
                                    if (!reader.ValueIsEscaped && reader.ValueSpan.Length <= keyIdDestination.Length)
                                    {
                                        keyIdLength = System.Text.Encoding.UTF8.GetChars(reader.ValueSpan, keyIdDestination);
                                    }
                                    else if (!reader.ValueIsEscaped)
                                    {
#if NETSTANDARD2_0
                                        var unescaped = reader.GetString();
                                        if (unescaped is null)
                                        {
                                            invalidOrUnsupported = true;
                                        }
                                        else if (unescaped.Length > keyIdDestination.Length)
                                        {
                                            keyIdTooLong = true;
                                        }
                                        else
                                        {
                                            unescaped.AsSpan().CopyTo(keyIdDestination);
                                            keyIdLength = unescaped.Length;
                                        }
#else
                                        var charCount = System.Text.Encoding.UTF8.GetCharCount(reader.ValueSpan);
                                        if (charCount > keyIdDestination.Length)
                                        {
                                            keyIdTooLong = true;
                                        }
                                        else
                                        {
                                            keyIdLength = System.Text.Encoding.UTF8.GetChars(reader.ValueSpan, keyIdDestination);
                                        }
#endif
                                    }
                                    else
                                    {
                                        var unescaped = reader.GetString();
                                        if (unescaped is null)
                                        {
                                            invalidOrUnsupported = true;
                                        }
                                        else if (unescaped.Length > keyIdDestination.Length)
                                        {
                                            keyIdTooLong = true;
                                        }
                                        else
                                        {
                                            unescaped.AsSpan().CopyTo(keyIdDestination);
                                            keyIdLength = unescaped.Length;
                                        }
                                    }
                                }
                                else
                                {
                                    keyId = reader.GetString();
                                }
                            }
                            else if (reader.ValueIsEscaped)
                            {
                                _ = reader.GetString();
                            }
                        }
                        catch (InvalidOperationException)
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                }
                else if (isTyp)
                {
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        invalidOrUnsupported = true;
                    }
                    else
                    {
                        hasMediaType = true;
                        try
                        {
                            if (reader.ValueIsEscaped)
                            {
                                var typ = reader.GetString();
                                isExactKeyBindingJwtType = typ == "kb+jwt";
                                isKeyBindingJwtType = typ is not null &&
                                    (typ.Equals("kb+jwt", StringComparison.OrdinalIgnoreCase) ||
                                     typ.Equals("application/kb+jwt", StringComparison.OrdinalIgnoreCase));
                                if (extractMediaType)
                                {
                                    mediaType = typ;
                                }
                            }
                            else
                            {
                                var typBytes = reader.ValueSpan;
                                isExactKeyBindingJwtType = typBytes.SequenceEqual("kb+jwt"u8);
                                isKeyBindingJwtType = isExactKeyBindingJwtType ||
                                    EqualsAsciiIgnoreCase(typBytes, "kb+jwt"u8) ||
                                    EqualsAsciiIgnoreCase(typBytes, "application/kb+jwt"u8);
                                if (extractMediaType)
                                {
                                    mediaType = MatchCommonMediaType(typBytes) ?? reader.GetString();
                                }
                            }
                        }
                        catch (InvalidOperationException)
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                }
                else if (isCty)
                {
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        invalidOrUnsupported = true;
                    }
                    else
                    {
                        try
                        {
                            if (reader.ValueIsEscaped)
                            {
                                _ = reader.GetString();
                            }
                        }
                        catch (InvalidOperationException)
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                }
                else if (isX5c)
                {
                    hasX5cChain = true;
                    if (reader.TokenType != JsonTokenType.StartArray)
                    {
                        invalidOrUnsupported = true;
                    }
                    else
                    {
                        var certCount = 0;
                        if (extractX5c)
                        {
                            x5cChain = [];
                        }

                        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                        {
                            if (reader.TokenType != JsonTokenType.String || certCount >= 10)
                            {
                                invalidOrUnsupported = true;
                                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray &&
                                    !TryValidateNestedValue(ref reader, headerUtf8, depth: 2))
                                {
                                    result = new ParsedJoseHeader(null, false, false, false, null, false, hasInvalidOrUnsupportedParameters: true);
                                    return true;
                                }

                                continue;
                            }

                            try
                            {
                                if (extractX5c)
                                {
                                    var cert = reader.GetString();
                                    if (cert is null || string.IsNullOrEmpty(cert))
                                    {
                                        invalidOrUnsupported = true;
                                    }
                                    else
                                    {
                                        x5cChain!.Add(cert);
                                    }
                                }
                                else if (reader.ValueIsEscaped)
                                {
                                    _ = reader.GetString();
                                }
                            }
                            catch (InvalidOperationException)
                            {
                                invalidOrUnsupported = true;
                            }

                            certCount++;
                        }

                        if (reader.TokenType != JsonTokenType.EndArray || certCount == 0)
                        {
                            invalidOrUnsupported = true;
                        }
                    }
                }

                else if (reader.TokenType == JsonTokenType.String && !TryValidateNestedValue(ref reader, headerUtf8, depth: 1))
                {
                    result = new ParsedJoseHeader(null, false, false, false, null, false, hasInvalidOrUnsupportedParameters: true);
                    return true;
                }

                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray &&
                    !TryValidateNestedValue(ref reader, headerUtf8, depth: 1))
                {
                    result = new ParsedJoseHeader(null, false, false, false, null, false, hasInvalidOrUnsupportedParameters: true);
                    return true;
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                result = default;
                return false;
            }

            result = new ParsedJoseHeader(
                algorithm,
                hasAlgorithm,
                isExactKeyBindingJwtType,
                isKeyBindingJwtType,
                keyId,
                hasKeyId,
                invalidOrUnsupported,
                keyIdTooLong,
                mediaType,
                hasMediaType,
                x5cChain,
                hasX5cChain);
            return true;
        }
        catch (JsonException)
        {
            result = default;
            return false;
        }
    }

    private static bool EqualsAsciiIgnoreCase(ReadOnlySpan<byte> value, ReadOnlySpan<byte> expectedLowerAscii)
    {
        if (value.Length != expectedLowerAscii.Length)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            var b = value[i];
            if (b is >= (byte)'A' and <= (byte)'Z')
            {
                b = (byte)(b + 32);
            }

            if (b != expectedLowerAscii[i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryValidateNestedValue(ref Utf8JsonReader reader, ReadOnlySpan<byte> jsonUtf8, int depth)
    {
        if (depth > MAX_DEPTH)
        {
            return false;
        }

        if (reader.TokenType == JsonTokenType.String)
        {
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

        if (reader.TokenType == JsonTokenType.StartObject)
        {
            HashSet<string>? seenNames = null;
            Span<int> propStarts = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
            Span<int> propLens = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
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

        seenNames ??= PromoteToHashSet(jsonUtf8, propStarts, propLens, propCount);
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

    private static HashSet<string> PromoteToHashSet(
        ReadOnlySpan<byte> headerUtf8,
        ReadOnlySpan<int> propStarts,
        ReadOnlySpan<int> propLens,
        int propCount)
    {
#if NETSTANDARD2_0
        var set = new HashSet<string>(StringComparer.Ordinal);
#else
        var set = new HashSet<string>(propCount + 1, StringComparer.Ordinal);
#endif
        for (var i = 0; i < propCount; i++)
        {
            _ = set.Add(System.Text.Encoding.UTF8.GetString(headerUtf8.Slice(propStarts[i], propLens[i])));
        }

        return set;
    }

    private static string? MatchCommonMediaType(ReadOnlySpan<byte> typBytes)
    {
        if (typBytes.SequenceEqual("dc+sd-jwt"u8))
        {
            return "dc+sd-jwt";
        }

        if (typBytes.SequenceEqual("vc+sd-jwt"u8))
        {
            return "vc+sd-jwt";
        }

        if (typBytes.SequenceEqual("statuslist+jwt"u8))
        {
            return "statuslist+jwt";
        }

        if (typBytes.SequenceEqual("JWT"u8))
        {
            return "JWT";
        }

        if (typBytes.SequenceEqual("kb+jwt"u8))
        {
            return "kb+jwt";
        }

        return null;
    }

    private static string? MatchSupportedAlgorithm(ref Utf8JsonReader reader)
    {
        if (reader.ValueTextEquals("HS256"u8))
        {
            return "HS256";
        }

        if (reader.ValueTextEquals("ES256"u8))
        {
            return "ES256";
        }

        if (reader.ValueTextEquals("RS256"u8))
        {
            return "RS256";
        }

        if (reader.ValueTextEquals("PS256"u8))
        {
            return "PS256";
        }

        if (reader.ValueTextEquals("EdDSA"u8))
        {
            return "EdDSA";
        }

        if (reader.ValueTextEquals("HS384"u8))
        {
            return "HS384";
        }

        if (reader.ValueTextEquals("HS512"u8))
        {
            return "HS512";
        }

        if (reader.ValueTextEquals("ES384"u8))
        {
            return "ES384";
        }

        if (reader.ValueTextEquals("ES512"u8))
        {
            return "ES512";
        }

#if NET10_0_OR_GREATER
        if (reader.ValueTextEquals("MLDSA65"u8))
        {
            return "MLDSA65";
        }

        if (reader.ValueTextEquals("MLDSA87"u8))
        {
            return "MLDSA87";
        }
#endif

        return null;
    }
}
