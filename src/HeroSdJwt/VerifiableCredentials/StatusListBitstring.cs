using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using System.Buffers.Binary;
using System.IO.Compression;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Represents a decoded Token Status List bitstring per <c>draft-ietf-oauth-status-list</c> §4.
/// Supports bit widths of 1, 2, 4, and 8 bits per status entry with LSB-first bit ordering,
/// zero-allocation status lookup, and bounded RFC 1950 ZLib decompression across all TFMs.
/// </summary>
public sealed class StatusListBitstring
{
    /// <summary>
    /// Default maximum allowed compressed bitstring size in bytes (64 KiB).
    /// </summary>
    public const int DEFAULT_MAX_COMPRESSED_BYTES = 65_536;

    /// <summary>
    /// Default maximum allowed decompressed bitstring size in bytes (1 MiB).
    /// Protects against zip-bomb denial-of-service attacks.
    /// </summary>
    public const int DEFAULT_MAX_DECOMPRESSED_BYTES = 1_048_576;

    private const int ADLER_MOD = 65_521;
    private const int MIN_ZLIB_LENGTH = 6; // 2-byte header + 4-byte Adler-32 trailer.

    private readonly byte[] _bytes;

    private StatusListBitstring(byte[] bytes, int bits)
    {
        _bytes = bytes;
        Bits = bits;
    }

    /// <summary>
    /// Gets the number of bits per status entry (1, 2, 4, or 8).
    /// </summary>
    public int Bits { get; }

    /// <summary>
    /// Gets the byte length of the decompressed status list bitstring.
    /// </summary>
    public int ByteLength => _bytes.Length;

    /// <summary>
    /// Gets the total number of status entries addressed by this bitstring.
    /// </summary>
    public long Capacity => (long)_bytes.Length * (8 / Bits);

    /// <summary>
    /// Looks up the status entry at <paramref name="index"/> without allocating.
    /// </summary>
    /// <param name="index">The zero-based status list index.</param>
    /// <param name="status">The status value if <paramref name="index"/> is within range.</param>
    /// <returns><see langword="true"/> if within bounds; otherwise <see langword="false"/>.</returns>
    public bool TryGetStatus(int index, out TokenStatus status)
    {
        if (index < 0 || index >= Capacity)
        {
            status = default;
            return false;
        }

        var entriesPerByte = 8 / Bits;
        var byteIndex = index / entriesPerByte;
        var bitOffset = (index % entriesPerByte) * Bits;
        var mask = (1 << Bits) - 1;
        status = new TokenStatus((byte)((_bytes[byteIndex] >> bitOffset) & mask));
        return true;
    }

    /// <summary>
    /// Gets the status entry at <paramref name="index"/>.
    /// </summary>
    /// <param name="index">The zero-based status list index.</param>
    /// <returns>The <see cref="TokenStatus"/> at <paramref name="index"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="index"/> is negative or out of bounds.</exception>
    public TokenStatus GetStatus(int index)
    {
        if (!TryGetStatus(index, out var status))
        {
            throw new ArgumentOutOfRangeException(
                nameof(index),
                index,
                $"Status list index must be between 0 and {Math.Max(0, Capacity - 1)}.");
        }

        return status;
    }

    /// <summary>
    /// Decodes a Base64url-encoded, RFC 1950 ZLib-compressed status list bitstring with strict size caps.
    /// </summary>
    /// <param name="base64UrlList">The <c>lst</c> claim value.</param>
    /// <param name="bits">Bit width per entry (must be 1, 2, 4, or 8).</param>
    /// <param name="maxCompressedBytes">Maximum permitted compressed byte length.</param>
    /// <param name="maxDecompressedBytes">Maximum permitted decompressed byte length.</param>
    /// <returns>A decoded <see cref="StatusListBitstring"/>.</returns>
    public static StatusListBitstring Decode(
        string base64UrlList,
        int bits,
        int maxCompressedBytes = DEFAULT_MAX_COMPRESSED_BYTES,
        int maxDecompressedBytes = DEFAULT_MAX_DECOMPRESSED_BYTES)
    {
        ValidateBits(bits);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCompressedBytes, nameof(maxCompressedBytes));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecompressedBytes, nameof(maxDecompressedBytes));

        if (string.IsNullOrEmpty(base64UrlList))
        {
            throw new SdJwtException("Status list 'lst' value cannot be empty.", ErrorCode.InvalidInput);
        }

        // Reject oversized Base64url strings before allocating decoded bytes.
        var estimatedBytes = ((long)base64UrlList.Length * 3) / 4;
        if (estimatedBytes > maxCompressedBytes)
        {
            throw new SdJwtException(
                $"Compressed status list exceeds maximum allowed size of {maxCompressedBytes} bytes.",
                ErrorCode.InvalidInput);
        }

        byte[] compressed;
        try
        {
            compressed = Base64UrlEncoder.DecodeBytes(base64UrlList);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new SdJwtException("Status list 'lst' is not valid base64url.", ErrorCode.InvalidInput, ex);
        }

        if (compressed.Length > maxCompressedBytes)
        {
            throw new SdJwtException(
                $"Compressed status list exceeds maximum allowed size of {maxCompressedBytes} bytes.",
                ErrorCode.InvalidInput);
        }

        var decompressed =
#if NETSTANDARD
            DecompressRfc1950NetStandard(compressed, maxDecompressedBytes);
#else
            DecompressRfc1950Modern(compressed, maxDecompressedBytes);
#endif
        return new StatusListBitstring(decompressed, bits);
    }

    /// <summary>
    /// Encodes a sequence of <see cref="TokenStatus"/> entries into a Base64url-encoded,
    /// RFC 1950 ZLib-compressed status list bitstring.
    /// </summary>
    /// <param name="statuses">The status entries to pack (LSB-first).</param>
    /// <param name="bits">Bit width per entry (must be 1, 2, 4, or 8).</param>
    /// <returns>The Base64url-encoded compressed <c>lst</c> string.</returns>
    public static string Encode(ReadOnlySpan<TokenStatus> statuses, int bits)
    {
        ValidateBits(bits);
        var values = new byte[statuses.Length];
        for (var i = 0; i < statuses.Length; i++)
        {
            values[i] = statuses[i].RawValue;
        }

        return Encode(values.AsSpan(), bits);
    }

    /// <summary>
    /// Encodes a sequence of raw unsigned status values into a Base64url-encoded,
    /// RFC 1950 ZLib-compressed status list bitstring.
    /// </summary>
    /// <param name="statusValues">The raw status values to pack (LSB-first).</param>
    /// <param name="bits">Bit width per entry (must be 1, 2, 4, or 8).</param>
    /// <returns>The Base64url-encoded compressed <c>lst</c> string.</returns>
    public static string Encode(ReadOnlySpan<byte> statusValues, int bits)
    {
        ValidateBits(bits);

        var maxValue = (1 << bits) - 1;
        var entriesPerByte = 8 / bits;
        var byteLength = statusValues.Length == 0
            ? 0
            : (statusValues.Length + entriesPerByte - 1) / entriesPerByte;
        var raw = new byte[byteLength];

        for (var i = 0; i < statusValues.Length; i++)
        {
            var value = statusValues[i];
            if (value > maxValue)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(statusValues),
                    value,
                    $"Status value {value} does not fit in {bits} bit(s) (maximum {maxValue}).");
            }

            var byteIndex = i / entriesPerByte;
            var bitOffset = (i % entriesPerByte) * bits;
            raw[byteIndex] |= (byte)(value << bitOffset);
        }

        var compressed =
#if NETSTANDARD
            CompressRfc1950NetStandard(raw);
#else
            CompressRfc1950Modern(raw);
#endif
        return Base64UrlEncoder.Encode(compressed);
    }

    internal static void ValidateBits(int bits)
    {
        if (bits is not (1 or 2 or 4 or 8))
        {
            throw new SdJwtException(
                $"Invalid status list bit width '{bits}'. Supported values are 1, 2, 4, and 8.",
                ErrorCode.InvalidInput);
        }
    }

    internal static void ValidateRfc1950Header(byte[] compressed)
    {
        if (compressed.Length < MIN_ZLIB_LENGTH)
        {
            throw new SdJwtException("Compressed status list is shorter than the minimum RFC 1950 ZLib frame.", ErrorCode.InvalidInput);
        }

        var cmf = compressed[0];
        var flg = compressed[1];
        var compressionMethod = cmf & 0x0F;
        var compressionInfo = cmf >> 4;

        // RFC 1950 §2.2: CM must be 8 (DEFLATE), CINFO <= 7 (32 KiB window), FCHECK divisible by 31.
        if (compressionMethod != 8 || compressionInfo > 7 || (((cmf << 8) | flg) % 31) != 0)
        {
            throw new SdJwtException("Status list contains an invalid RFC 1950 ZLib header.", ErrorCode.InvalidInput);
        }

        // Reject FDICT (preset dictionary) because status lists use standard RFC 1950 streams only.
        if ((flg & 0x20) != 0)
        {
            throw new SdJwtException("Status list ZLib preset dictionary (FDICT) is not supported.", ErrorCode.InvalidInput);
        }
    }

    internal static byte[] DecompressRfc1950NetStandard(byte[] compressed, int maxDecompressedBytes)
    {
        ValidateRfc1950Header(compressed);

        var deflateLength = compressed.Length - MIN_ZLIB_LENGTH;
        using var input = new MemoryStream(compressed, index: 2, count: deflateLength, writable: false);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        var data = ReadBoundedStream(deflate, maxDecompressedBytes);

        var expectedAdler = BinaryPrimitives.ReadUInt32BigEndian(compressed.AsSpan(compressed.Length - 4, 4));
        var actualAdler = ComputeAdler32(data);
        if (actualAdler != expectedAdler)
        {
            throw new SdJwtException("Status list ZLib Adler-32 checksum mismatch.", ErrorCode.InvalidInput);
        }

        return data;
    }

#if NETSTANDARD
    private static byte[] CompressRfc1950NetStandard(byte[] raw)
    {
        using var output = new MemoryStream();
        // Default compression ZLib header: CMF=0x78 (deflate, 32K window), FLG=0x9C (FCHECK valid, no FDICT).
        output.WriteByte(0x78);
        output.WriteByte(0x9C);

        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(raw, 0, raw.Length);
        }

        var adler = ComputeAdler32(raw);
        Span<byte> trailer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(trailer, adler);
        output.Write(trailer.ToArray(), 0, 4);
        return output.ToArray();
    }
#else
    private static byte[] DecompressRfc1950Modern(byte[] compressed, int maxDecompressedBytes)
    {
        ValidateRfc1950Header(compressed);

        // Explicitly verify the 4-byte Adler-32 trailer so truncated or corrupted trailers
        // are rejected consistently across all runtime zlib implementations.
        using var input = new MemoryStream(compressed, writable: false);
        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        var data = ReadBoundedStream(zlib, maxDecompressedBytes);

        var expectedAdler = BinaryPrimitives.ReadUInt32BigEndian(compressed.AsSpan(compressed.Length - 4, 4));
        var actualAdler = ComputeAdler32(data);
        if (actualAdler != expectedAdler)
        {
            throw new SdJwtException("Status list ZLib Adler-32 checksum mismatch.", ErrorCode.InvalidInput);
        }

        return data;
    }

    private static byte[] CompressRfc1950Modern(byte[] raw)
    {
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(raw, 0, raw.Length);
        }

        return output.ToArray();
    }
#endif

    private static byte[] ReadBoundedStream(Stream stream, int maxDecompressedBytes)
    {
        try
        {
            using var output = new MemoryStream();
            var buffer = new byte[Math.Min(4096, Math.Max(256, maxDecompressedBytes))];
            var total = 0;

            while (true)
            {
                var read = stream.Read(buffer, 0, buffer.Length);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxDecompressedBytes)
                {
                    throw new SdJwtException(
                        $"Decompressed status list exceeds maximum allowed size of {maxDecompressedBytes} bytes.",
                        ErrorCode.InvalidInput);
                }

                output.Write(buffer, 0, read);
            }

            return output.ToArray();
        }
        catch (InvalidDataException ex)
        {
            throw new SdJwtException("Status list contains malformed ZLib/DEFLATE data.", ErrorCode.InvalidInput, ex);
        }
    }

    internal static uint ComputeAdler32(ReadOnlySpan<byte> data)
    {
        uint a = 1;
        uint b = 0;

        foreach (var value in data)
        {
            a = (a + value) % ADLER_MOD;
            b = (b + a) % ADLER_MOD;
        }

        return (b << 16) | a;
    }
}
