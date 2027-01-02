using HeroSdJwt.Encoding;
using System.Buffers.Binary;
#if NET9_0_OR_GREATER || NETSTANDARD
using System.Runtime.InteropServices;
#endif
using System.Security.Cryptography;
using System.Text.Json;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Verification;

/// <summary>
/// Fixed-size inline representation of a decoded SHA-256 (32-byte), SHA-384 (48-byte),
/// or SHA-512 (64-byte) disclosure digest with constant-time equality comparison and zero heap allocations.
/// </summary>
internal readonly struct RawDigest : IEquatable<RawDigest>
{
    private readonly ulong _b0;
    private readonly ulong _b1;
    private readonly ulong _b2;
    private readonly ulong _b3;
    private readonly ulong _b4;
    private readonly ulong _b5;
    private readonly ulong _b6;
    private readonly ulong _b7;
    private readonly byte _length;

    private RawDigest(
        ulong b0, ulong b1, ulong b2, ulong b3,
        ulong b4, ulong b5, ulong b6, ulong b7,
        byte length)
    {
        _b0 = b0;
        _b1 = b1;
        _b2 = b2;
        _b3 = b3;
        _b4 = b4;
        _b5 = b5;
        _b6 = b6;
        _b7 = b7;
        _length = length;
    }

    internal int Length => _length;

    internal static int ExpectedByteLength(HashAlgorithm algorithm) => algorithm switch
    {
        HashAlgorithm.Sha256 => 32,
        HashAlgorithm.Sha384 => 48,
        HashAlgorithm.Sha512 => 64,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported hash algorithm.")
    };

    internal static int ExpectedBase64UrlLength(HashAlgorithm algorithm) => algorithm switch
    {
        HashAlgorithm.Sha256 => 43,
        HashAlgorithm.Sha384 => 64,
        HashAlgorithm.Sha512 => 86,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported hash algorithm.")
    };

    internal static RawDigest FromSpan(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is not (32 or 48 or 64))
        {
            throw new ArgumentException($"Digest byte length must be 32, 48, or 64, got {bytes.Length}.", nameof(bytes));
        }

        var b0 = BinaryPrimitives.ReadUInt64LittleEndian(bytes[..8]);
        var b1 = BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(8, 8));
        var b2 = BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(16, 8));
        var b3 = BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(24, 8));
        var b4 = bytes.Length >= 48 ? BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(32, 8)) : 0UL;
        var b5 = bytes.Length >= 48 ? BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(40, 8)) : 0UL;
        var b6 = bytes.Length == 64 ? BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(48, 8)) : 0UL;
        var b7 = bytes.Length == 64 ? BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(56, 8)) : 0UL;

        return new RawDigest(b0, b1, b2, b3, b4, b5, b6, b7, (byte)bytes.Length);
    }

    internal static bool TryDecodeCanonical(JsonElement element, HashAlgorithm algorithm, out RawDigest digest)
    {
        digest = default;
        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var expectedBytes = ExpectedByteLength(algorithm);
        var expectedChars = ExpectedBase64UrlLength(algorithm);
        Span<byte> decoded = stackalloc byte[64];

#if NET9_0_OR_GREATER || NETSTANDARD
        var rawUtf8 = JsonMarshal.GetRawUtf8Value(element);
        // Raw JSON string token includes opening and closing quotes.
        if (rawUtf8.Length >= 2 && rawUtf8[0] == (byte)'"' && rawUtf8[^1] == (byte)'"')
        {
            var inner = rawUtf8[1..^1];
            if (inner.IndexOf((byte)'\\') < 0)
            {
                if (inner.Length != expectedChars)
                {
                    return false;
                }

                Span<char> chars = stackalloc char[86];
                var lastSextet = 0;
                for (var i = 0; i < expectedChars; i++)
                {
                    var b = inner[i];
                    lastSextet = b switch
                    {
                        >= (byte)'A' and <= (byte)'Z' => b - 'A',
                        >= (byte)'a' and <= (byte)'z' => b - 'a' + 26,
                        >= (byte)'0' and <= (byte)'9' => b - '0' + 52,
                        (byte)'-' => 62,
                        (byte)'_' => 63,
                        _ => -1
                    };
                    if (lastSextet < 0)
                    {
                        return false;
                    }

                    chars[i] = (char)b;
                }

                if (!HasCanonicalTrailingBits(lastSextet, algorithm))
                {
                    return false;
                }

                var target = decoded[..expectedBytes];
                try
                {
                    if (!Base64UrlEncoder.TryDecodeBytes(chars[..expectedChars], target, out var written) ||
                        written != expectedBytes)
                    {
                        return false;
                    }
                }
                catch (Exception)
                {
                    return false;
                }

                digest = FromSpan(target);
                return true;
            }
        }
#endif
        string? text;
        try
        {
            text = element.GetString();
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        if (text is null || !SdJwtVerifier.HasCanonicalDigestEncoding(text, algorithm))
        {
            return false;
        }

        var dest = decoded[..expectedBytes];
        try
        {
            if (!Base64UrlEncoder.TryDecodeBytes(text.AsSpan(), dest, out var decodedLength) ||
                decodedLength != expectedBytes)
            {
                return false;
            }
        }
        catch (Exception)
        {
            return false;
        }

        digest = FromSpan(dest);
        return true;
    }

    private static bool HasCanonicalTrailingBits(int lastSextet, HashAlgorithm algorithm) => algorithm switch
    {
        HashAlgorithm.Sha256 => (lastSextet & 0x03) == 0,
        HashAlgorithm.Sha384 => true,
        HashAlgorithm.Sha512 => (lastSextet & 0x0F) == 0,
        _ => false
    };

    internal bool FixedTimeEquals(in RawDigest other)
    {
        if (_length != other._length)
        {
            return false;
        }

        Span<byte> a = stackalloc byte[64];
        Span<byte> b = stackalloc byte[64];
        WriteTo(a);
        other.WriteTo(b);
        return CryptographicOperations.FixedTimeEquals(a[.._length], b[.._length]);
    }

    private void WriteTo(Span<byte> dest)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(dest[..8], _b0);
        BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(8, 8), _b1);
        BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(16, 8), _b2);
        BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(24, 8), _b3);
        if (_length >= 48)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(32, 8), _b4);
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(40, 8), _b5);
        }

        if (_length == 64)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(48, 8), _b6);
            BinaryPrimitives.WriteUInt64LittleEndian(dest.Slice(56, 8), _b7);
        }
    }

    public bool Equals(RawDigest other) => FixedTimeEquals(in other);

    public override bool Equals(object? obj) => obj is RawDigest other && FixedTimeEquals(in other);

    public override int GetHashCode()
    {
        var h = new HashCode();
        h.Add(_length);
        h.Add(_b0);
        h.Add(_b1);
        h.Add(_b2);
        h.Add(_b3);
        return h.ToHashCode();
    }
}
