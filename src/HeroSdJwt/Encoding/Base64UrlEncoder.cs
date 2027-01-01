using HeroSdJwt.Exceptions;
using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Encoding;

/// <summary>
/// Provides Base64url encoding and decoding utilities using the BCL Base64Url class.
/// Base64url is defined in RFC 4648 Section 5.
/// This wrapper adds security features like DoS protection and domain-specific exceptions.
/// </summary>
public static class Base64UrlEncoder
{
    /// <summary>
    /// Maximum input length to prevent DoS attacks through memory exhaustion.
    /// 10MB limit is reasonable for SD-JWT use cases.
    /// </summary>
    private const int MAX_INPUT_LENGTH = 10 * 1024 * 1024; // 10MB

    // Base64url expands binary input by up to 4/3. The decode limit is
    // measured in resulting bytes, not encoded characters.
    private const int MAX_ENCODED_INPUT_LENGTH = ((MAX_INPUT_LENGTH + 2) / 3) * 4;

    // Reject non-UTF-8 JSON rather than silently replacing invalid bytes with U+FFFD.
    private static readonly UTF8Encoding _strictUtf8 = new(false, true);

    // 128-entry ASCII lookup table embedded in read-only data (zero heap allocation).
    // Maps A-Z => 0..25, a-z => 26..51, 0-9 => 52..61, '-' => 62, '_' => 63, others => -1.
    private static ReadOnlySpan<sbyte> Base64UrlDecodeMap =>
    [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, // 0..15
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, // 16..31
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, // 32..47 ('-' = 45)
        52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, // 48..63 ('0'..'9')
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, // 64..79 ('A'..'O')
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63, // 80..95 ('P'..'Z', '_' = 95)
        -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, // 96..111 ('a'..'o')
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1  // 112..127 ('p'..'z')
    ];

    /// <summary>
    /// Returns the exact Base64url character count for <paramref name="byteCount"/> input bytes (without padding).
    /// </summary>
    /// <param name="byteCount">Number of raw bytes.</param>
    /// <returns>Exact encoded Base64url character length.</returns>
    public static int GetEncodedLength(int byteCount)
    {
        const int MaxSupportedByteCount = (int.MaxValue / 4) * 3;
        ArgumentOutOfRangeException.ThrowIfNegative(byteCount);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(byteCount, MaxSupportedByteCount);
        return ((byteCount / 3) * 4) + (byteCount % 3) switch
        {
            1 => 2,
            2 => 3,
            _ => 0
        };
    }

    /// <summary>
    /// Returns the exact decoded byte count for a canonical unpadded Base64url input of length <paramref name="charCount"/>.
    /// </summary>
    /// <param name="charCount">Number of Base64url characters.</param>
    /// <returns>Decoded byte count.</returns>
    public static int GetMaxDecodedLength(int charCount)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(charCount);
        var remainder = charCount % 4;
        return ((charCount / 4) * 3) + (remainder == 2 ? 1 : remainder == 3 ? 2 : 0);
    }

    /// <summary>
    /// Encodes <paramref name="data"/> as canonical unpadded Base64url directly into <paramref name="destination"/>
    /// without allocating.
    /// </summary>
    /// <param name="data">Raw bytes to encode.</param>
    /// <param name="destination">Destination character buffer.</param>
    /// <param name="charsWritten">Number of Base64url characters written on success.</param>
    /// <returns><see langword="true"/> if encoded; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    public static bool TryEncode(ReadOnlySpan<byte> data, Span<char> destination, out int charsWritten)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(data.Length, MAX_INPUT_LENGTH, nameof(data));

        var requiredLength = GetEncodedLength(data.Length);
        if (destination.Length < requiredLength)
        {
            charsWritten = 0;
            return false;
        }

#if NET9_0_OR_GREATER
        return Base64Url.TryEncodeToChars(data, destination, out charsWritten);
#else
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var src = 0;
        var dst = 0;
        var fullGroups = data.Length / 3;
        for (var i = 0; i < fullGroups; i++)
        {
            var b0 = data[src++];
            var b1 = data[src++];
            var b2 = data[src++];
            destination[dst++] = alphabet[b0 >> 2];
            destination[dst++] = alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
            destination[dst++] = alphabet[((b1 & 0x0F) << 2) | (b2 >> 6)];
            destination[dst++] = alphabet[b2 & 0x3F];
        }

        var rem = data.Length - src;
        if (rem == 1)
        {
            var b0 = data[src];
            destination[dst++] = alphabet[b0 >> 2];
            destination[dst++] = alphabet[(b0 & 0x03) << 4];
        }
        else if (rem == 2)
        {
            var b0 = data[src++];
            var b1 = data[src];
            destination[dst++] = alphabet[b0 >> 2];
            destination[dst++] = alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
            destination[dst++] = alphabet[(b1 & 0x0F) << 2];
        }

        charsWritten = dst;
        return true;
#endif
    }

    /// <summary>
    /// Converts a byte array to a base64url-encoded string.
    /// Base64url encoding uses URL-safe characters: no +, /, or = padding.
    /// Uses System.Buffers.Text.Base64Url from .NET BCL.
    /// </summary>
    /// <param name="bytes">The bytes to encode.</param>
    /// <returns>Base64url-encoded string.</returns>
    /// <exception cref="ArgumentNullException">Thrown when bytes is null.</exception>
    /// <exception cref="ArgumentException">Thrown when input exceeds maximum length.</exception>
    public static string Encode(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);

        ArgumentOutOfRangeException.ThrowIfGreaterThan(bytes.Length, MAX_INPUT_LENGTH, nameof(bytes));

        return Base64Url.EncodeToString(bytes);
    }

    // Encode existing UTF-8 bytes without copying them to a byte[].
    // Preserve the public encoder's 10-MiB admission limit for all callers.
    internal static string Encode(ReadOnlySpan<byte> bytes)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bytes.Length, MAX_INPUT_LENGTH, nameof(bytes));
        return Base64Url.EncodeToString(bytes);
    }

    /// <summary>
    /// Converts a UTF-8 string to a base64url-encoded string.
    /// </summary>
    /// <param name="text">The text to encode.</param>
    /// <returns>Base64url-encoded string.</returns>
    public static string Encode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        // Do not allocate a large UTF-8 buffer only to reject its size.
        ArgumentOutOfRangeException.ThrowIfGreaterThan(text.Length, MAX_INPUT_LENGTH, nameof(text));

        // Each UTF-16 code unit can produce at most three UTF-8 bytes.
        // Common small inputs need no extra scan; large inputs must be
        // checked for multi-byte expansion before allocating the buffer.
        try
        {
            // Header, payload and Disclosure JSON is usually short. Encode
            // directly from strict UTF-16 into bounded stack storage, avoiding
            // a temporary UTF-8 byte[] on every signing operation.
            const int StackTextLimit = 256;
            if (text.Length <= StackTextLimit)
            {
                // Each UTF-16 code unit requires at most three UTF-8 bytes.
                // A surrogate pair occupies two units but encodes to four bytes.
                Span<byte> utf8Bytes = stackalloc byte[text.Length * 3];
                var bytesWritten = 0;
                try
                {
                    bytesWritten = _strictUtf8.GetBytes(text.AsSpan(), utf8Bytes);
                    return Base64Url.EncodeToString(utf8Bytes[..bytesWritten]);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(utf8Bytes);
                }
            }

            var byteCount = _strictUtf8.GetByteCount(text);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(byteCount, MAX_INPUT_LENGTH, nameof(text));

            var rented = ArrayPool<byte>.Shared.Rent(byteCount);
            try
            {
                var written = _strictUtf8.GetBytes(text, 0, text.Length, rented, 0);
                return Base64Url.EncodeToString(rented.AsSpan(0, written));
            }
            finally
            {
                if (byteCount > 0)
                {
                    CryptographicOperations.ZeroMemory(rented.AsSpan(0, byteCount));
                }

                ArrayPool<byte>.Shared.Return(rented);
            }
        }
        catch (EncoderFallbackException ex)
        {
            throw new SdJwtException(
                "Invalid UTF-16 text in base64url input",
                ErrorCode.InvalidInput,
                ex);
        }
    }

    /// <summary>
    /// Decodes a base64url-encoded string to a byte array.
    /// Uses System.Buffers.Text.Base64Url from .NET BCL.
    /// </summary>
    /// <param name="base64Url">The base64url-encoded string.</param>
    /// <returns>Decoded byte array.</returns>
    /// <exception cref="ArgumentNullException">Thrown when base64Url is null.</exception>
    /// <exception cref="ArgumentException">Thrown when input exceeds maximum length.</exception>
    /// <exception cref="SdJwtException">Thrown when input is not valid base64url.</exception>
    public static byte[] DecodeBytes(string base64Url)
    {
        ArgumentNullException.ThrowIfNull(base64Url);
        return DecodeBytesCore(base64Url.AsSpan());
    }

    internal static byte[] DecodeBytes(ReadOnlySpan<char> base64Url) =>
        DecodeBytesCore(base64Url);

    /// <summary>
    /// Decodes a canonical unpadded Base64url character span directly into <paramref name="destination"/>
    /// without allocating.
    /// </summary>
    /// <param name="base64Url">Canonical Base64url input characters.</param>
    /// <param name="destination">Destination byte buffer.</param>
    /// <param name="bytesWritten">Number of decoded bytes written on success.</param>
    /// <returns><see langword="true"/> if decoded; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    public static bool TryDecodeBytes(
        ReadOnlySpan<char> base64Url,
        Span<byte> destination,
        out int bytesWritten)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            base64Url.Length, MAX_ENCODED_INPUT_LENGTH, nameof(base64Url));

        if (base64Url.IndexOfAny("= \t\r\n") >= 0)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        return TryDecodeCharsToSpan(base64Url, destination, out bytesWritten);
    }

    private static bool TryDecodeCharsToSpan(
        ReadOnlySpan<char> source,
        Span<byte> destination,
        out int bytesWritten)
    {
        var remainder = source.Length % 4;
        if (remainder == 1)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        var completeGroups = source.Length / 4;
        var decodedLength = completeGroups * 3 + (remainder == 2 ? 1 : remainder == 3 ? 2 : 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(decodedLength, MAX_INPUT_LENGTH, nameof(source));

        if (decodedLength > destination.Length)
        {
            bytesWritten = 0;
            return false;
        }

        var map = Base64UrlDecodeMap;
        var srcIndex = 0;
        var dstIndex = 0;

        for (var group = 0; group < completeGroups; group++)
        {
            var v0 = DecodeSextet(source[srcIndex++], map);
            var v1 = DecodeSextet(source[srcIndex++], map);
            var v2 = DecodeSextet(source[srcIndex++], map);
            var v3 = DecodeSextet(source[srcIndex++], map);

            destination[dstIndex++] = (byte)((v0 << 2) | (v1 >> 4));
            destination[dstIndex++] = (byte)(((v1 & 0x0F) << 4) | (v2 >> 2));
            destination[dstIndex++] = (byte)(((v2 & 0x03) << 6) | v3);
        }

        if (remainder == 2)
        {
            var v0 = DecodeSextet(source[srcIndex++], map);
            var v1 = DecodeSextet(source[srcIndex], map);
            if ((v1 & 0x0F) != 0)
            {
                throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
            }

            destination[dstIndex++] = (byte)((v0 << 2) | (v1 >> 4));
        }
        else if (remainder == 3)
        {
            var v0 = DecodeSextet(source[srcIndex++], map);
            var v1 = DecodeSextet(source[srcIndex++], map);
            var v2 = DecodeSextet(source[srcIndex], map);
            if ((v2 & 0x03) != 0)
            {
                throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
            }

            destination[dstIndex++] = (byte)((v0 << 2) | (v1 >> 4));
            destination[dstIndex++] = (byte)(((v1 & 0x0F) << 4) | (v2 >> 2));
        }

        bytesWritten = dstIndex;
        return true;
    }

    private static int DecodeSextet(char character, ReadOnlySpan<sbyte> map)
    {
        if (character >= 128)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        var value = map[character];
        if (value < 0)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        return value;
    }

    private static byte[] DecodeBytesCore(ReadOnlySpan<char> base64Url)
    {
        // Encode accepts up to 10 MiB of bytes, which may require almost
        // 14 MiB of base64url characters. Bound the decoded size before
        // allowing the decoder to allocate its output buffer.
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            base64Url.Length, MAX_ENCODED_INPUT_LENGTH, nameof(base64Url));

        var remainder = base64Url.Length % 4;
        if (remainder == 1)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        var completeGroups = base64Url.Length / 4;
        var decodedLength = completeGroups * 3 + (remainder == 2 ? 1 : remainder == 3 ? 2 : 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            decodedLength, MAX_INPUT_LENGTH, nameof(base64Url));

        // RFC 7515 / RFC 4648 canonical base64url omits padding, forbids whitespace,
        // and requires unused trailing bits to be zero.
        if (base64Url.IndexOfAny("= \t\r\n") >= 0)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        var output = new byte[decodedLength];
        _ = TryDecodeCharsToSpan(base64Url, output, out _);
        return output;
    }

    /// <summary>
    /// Decodes a base64url-encoded string to a UTF-8 string.
    /// </summary>
    /// <param name="base64Url">The base64url-encoded string.</param>
    /// <returns>Decoded UTF-8 string.</returns>
    public static string DecodeString(string base64Url)
    {
        ArgumentNullException.ThrowIfNull(base64Url);

        byte[] bytes = DecodeBytes(base64Url);
        try
        {
            return _strictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new SdJwtException(
                "Invalid UTF-8 text in base64url input",
                ErrorCode.InvalidInput,
                ex);
        }
    }

    // Validates strict UTF-8 and returns raw bytes for JsonDocument.Parse(ReadOnlyMemory<byte>),
    // avoiding a temporary UTF-16 JSON string and second UTF-8 encode on every parse.
    internal static byte[] DecodeUtf8Bytes(string base64Url)
    {
        ArgumentNullException.ThrowIfNull(base64Url);
        return DecodeUtf8Bytes(base64Url.AsSpan());
    }

    internal static byte[] DecodeUtf8Bytes(ReadOnlySpan<char> base64Url)
    {
        byte[] bytes = DecodeBytes(base64Url);
        try
        {
            _ = _strictUtf8.GetCharCount(bytes);
            return bytes;
        }
        catch (DecoderFallbackException ex)
        {
            throw new SdJwtException(
                "Invalid UTF-8 text in base64url input",
                ErrorCode.InvalidInput,
                ex);
        }
    }

    // Zero-allocation value-type lease over an ArrayPool<byte>.Shared buffer containing
    // canonically decoded, strict-UTF-8-validated bytes. Callers must dispose any
    // JsonDocument parsed over Memory before disposing this lease.
    internal struct PooledUtf8Lease : IDisposable
    {
        private byte[]? _rented;
        private readonly int _length;

        internal PooledUtf8Lease(byte[] rented, int length)
        {
            _rented = rented;
            _length = length;
        }

        internal readonly ReadOnlyMemory<byte> Memory =>
            _rented is null ? ReadOnlyMemory<byte>.Empty : _rented.AsMemory(0, _length);

        internal readonly ReadOnlySpan<byte> Span =>
            _rented is null ? ReadOnlySpan<byte>.Empty : _rented.AsSpan(0, _length);

        public void Dispose()
        {
            var rented = _rented;
            _rented = null;
            if (rented is not null)
            {
                if (_length > 0)
                {
                    CryptographicOperations.ZeroMemory(rented.AsSpan(0, _length));
                }

                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    // Zero-allocation canonical JOSE decode with strict UTF-8 validation into caller-supplied
    // stack storage (net8.0+). Returns false on netstandard or when decoded bytes exceed destination.
    internal static bool TryDecodeUtf8Bytes(
        ReadOnlySpan<char> base64Url,
        Span<byte> destination,
        out int bytesWritten)
    {
#if NET8_0_OR_GREATER
        if (!TryDecodeBytes(base64Url, destination, out bytesWritten))
        {
            return false;
        }

        if (!System.Text.Unicode.Utf8.IsValid(destination[..bytesWritten]))
        {
            throw new SdJwtException("Invalid UTF-8 text in base64url input", ErrorCode.InvalidInput);
        }

        return true;
#else
        bytesWritten = 0;
        return false;
#endif
    }

    internal static PooledUtf8Lease DecodeUtf8Pooled(ReadOnlySpan<char> base64Url)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            base64Url.Length, MAX_ENCODED_INPUT_LENGTH, nameof(base64Url));

        if (base64Url.IndexOfAny("= \t\r\n") >= 0)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        if (base64Url.IsEmpty)
        {
            return default;
        }

        var remainder = base64Url.Length % 4;
        if (remainder == 1)
        {
            throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
        }

        var decodedLength = (base64Url.Length / 4) * 3 + (remainder == 2 ? 1 : remainder == 3 ? 2 : 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(decodedLength, MAX_INPUT_LENGTH, nameof(base64Url));

        var rented = ArrayPool<byte>.Shared.Rent(decodedLength);
        try
        {
            if (!TryDecodeCharsToSpan(base64Url, rented.AsSpan(0, decodedLength), out var written))
            {
                throw new SdJwtException("Invalid base64url encoding", ErrorCode.InvalidInput);
            }

            try
            {
                _ = _strictUtf8.GetCharCount(rented, 0, written);
            }
            catch (DecoderFallbackException ex)
            {
                throw new SdJwtException(
                    "Invalid UTF-8 text in base64url input",
                    ErrorCode.InvalidInput,
                    ex);
            }

            return new PooledUtf8Lease(rented, written);
        }
        catch
        {
            if (decodedLength > 0)
            {
                CryptographicOperations.ZeroMemory(rented.AsSpan(0, decodedLength));
            }

            ArrayPool<byte>.Shared.Return(rented);
            throw;
        }
    }
}
