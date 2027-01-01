namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Strict validator for Subresource Integrity (SRI) metadata strings used in <c>vct#integrity</c>
/// (<c>sha256-&lt;base64&gt;</c>, <c>sha384-&lt;base64&gt;</c>, or <c>sha512-&lt;base64&gt;</c>).
/// </summary>
internal static class SdJwtVcIntegrity
{
    public static bool IsValidFormat(string integrity)
    {
        if (string.IsNullOrEmpty(integrity))
        {
            return false;
        }

        int expectedByteLength;
        ReadOnlySpan<char> encoded;
        if (integrity.StartsWith("sha256-", StringComparison.Ordinal))
        {
            expectedByteLength = 32;
            encoded = integrity.AsSpan(7);
        }
        else if (integrity.StartsWith("sha384-", StringComparison.Ordinal))
        {
            expectedByteLength = 48;
            encoded = integrity.AsSpan(7);
        }
        else if (integrity.StartsWith("sha512-", StringComparison.Ordinal))
        {
            expectedByteLength = 64;
            encoded = integrity.AsSpan(7);
        }
        else
        {
            return false;
        }

        // Standard padded base64 only, no whitespace or trailing garbage.
        var expectedEncodedLength = ((expectedByteLength + 2) / 3) * 4;
        if (encoded.Length != expectedEncodedLength)
        {
            return false;
        }

        foreach (var ch in encoded)
        {
            var isValid = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/' or '=';
            if (!isValid)
            {
                return false;
            }
        }

        try
        {
#if NETSTANDARD2_0
            var decoded = Convert.FromBase64String(encoded.ToString());
            return decoded.Length == expectedByteLength &&
                   string.Equals(Convert.ToBase64String(decoded), encoded.ToString(), StringComparison.Ordinal);
#else
            Span<byte> decoded = stackalloc byte[expectedByteLength];
            if (!Convert.TryFromBase64Chars(encoded, decoded, out var bytesWritten) || bytesWritten != expectedByteLength)
            {
                return false;
            }

            // Ensure canonical base64 (reject non-zero unused padding bits).
            return string.Equals(Convert.ToBase64String(decoded), encoded.ToString(), StringComparison.Ordinal);
#endif
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static void ValidateFormat(string integrity, string paramName)
    {
        if (!IsValidFormat(integrity))
        {
            throw new ArgumentException(
                "Integrity value must be a valid canonical SRI digest ('sha256-', 'sha384-', or 'sha512-' followed by exact-length standard Base64).",
                paramName);
        }
    }
}
