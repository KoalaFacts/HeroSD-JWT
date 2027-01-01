#if NETSTANDARD
#pragma warning disable IDE0130 // Namespace does not match folder structure
#pragma warning disable CS1591 // Internal polyfills do not require XML docs
#pragma warning disable IDE0032 // _index is mutated in multiple buffer methods

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
#if NETSTANDARD2_0
using System.Security.Cryptography;
using System.Text;
#endif

namespace System.Runtime.CompilerServices
{
    [EditorBrowsable(EditorBrowsableState.Never)]
    internal static class IsExternalInit
    {
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct | AttributeTargets.Field | AttributeTargets.Property, AllowMultiple = false, Inherited = false)]
    internal sealed class RequiredMemberAttribute : Attribute
    {
    }

    [AttributeUsage(AttributeTargets.All, AllowMultiple = true, Inherited = false)]
    internal sealed class CompilerFeatureRequiredAttribute(string featureName) : Attribute
    {
        public string FeatureName { get; } = featureName;
        public bool IsOptional { get; init; }
    }

    [AttributeUsage(AttributeTargets.Parameter, AllowMultiple = false, Inherited = false)]
    internal sealed class CallerArgumentExpressionAttribute(string parameterName) : Attribute
    {
        public string ParameterName { get; } = parameterName;
    }
}

namespace System.Diagnostics.CodeAnalysis
{
    [AttributeUsage(AttributeTargets.Constructor, AllowMultiple = false, Inherited = false)]
    internal sealed class SetsRequiredMembersAttribute : Attribute
    {
    }

#if NETSTANDARD2_0
    [AttributeUsage(AttributeTargets.Field | AttributeTargets.Parameter | AttributeTargets.Property | AttributeTargets.ReturnValue, Inherited = false)]
    internal sealed class NotNullAttribute : Attribute
    {
    }

    [AttributeUsage(AttributeTargets.Parameter, Inherited = false)]
    internal sealed class NotNullWhenAttribute(bool returnValue) : Attribute
    {
        public bool ReturnValue { get; } = returnValue;
    }

    [AttributeUsage(AttributeTargets.Parameter, Inherited = false)]
    internal sealed class MaybeNullWhenAttribute(bool returnValue) : Attribute
    {
        public bool ReturnValue { get; } = returnValue;
    }

    [AttributeUsage(AttributeTargets.Parameter, Inherited = false)]
    internal sealed class DoesNotReturnIfAttribute(bool parameterValue) : Attribute
    {
        public bool ParameterValue { get; } = parameterValue;
    }
#endif

    [AttributeUsage(AttributeTargets.Method | AttributeTargets.Property, Inherited = true, AllowMultiple = true)]
    internal sealed class MemberNotNullWhenAttribute : Attribute
    {
        public MemberNotNullWhenAttribute(bool returnValue, string member)
        {
            ReturnValue = returnValue;
            Members = [member];
        }

        public MemberNotNullWhenAttribute(bool returnValue, params string[] members)
        {
            ReturnValue = returnValue;
            Members = members;
        }

        public bool ReturnValue { get; }
        public string[] Members { get; }
    }
}

namespace System
{
#if NETSTANDARD2_0
    internal struct HashCode
    {
        private static readonly int _seed = CreateProcessSeed();
        private int _value;
        private bool _initialized;

        private static int CreateProcessSeed()
        {
            var bytes = new byte[4];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(bytes);
            return BitConverter.ToInt32(bytes, 0);
        }

        public void Add<T>(T value)
        {
            var h = value is null ? 0 : value.GetHashCode();
            if (!_initialized)
            {
                _value = _seed;
                _initialized = true;
            }

            unchecked
            {
                _value = ((_value * 1566083941) ^ h) + 1;
            }
        }

        public readonly int ToHashCode()
        {
            if (!_initialized)
            {
                return 0;
            }

            unchecked
            {
                var hash = (uint)_value;
                hash ^= hash >> 16;
                hash *= 0x85ebca6bu;
                hash ^= hash >> 13;
                hash *= 0xc2b2ae35u;
                hash ^= hash >> 16;
                return (int)hash;
            }
        }

        public static int Combine<T1, T2>(T1 value1, T2 value2)
        {
            var hc = new HashCode();
            hc.Add(value1);
            hc.Add(value2);
            return hc.ToHashCode();
        }

        public static int Combine<T1, T2, T3>(T1 value1, T2 value2, T3 value3)
        {
            var hc = new HashCode();
            hc.Add(value1);
            hc.Add(value2);
            hc.Add(value3);
            return hc.ToHashCode();
        }

        public static int Combine<T1, T2, T3, T4>(T1 value1, T2 value2, T3 value3, T4 value4)
        {
            var hc = new HashCode();
            hc.Add(value1);
            hc.Add(value2);
            hc.Add(value3);
            hc.Add(value4);
            return hc.ToHashCode();
        }
    }
#endif

    internal static class NetStandard20SystemExtensions
    {
        extension(ArgumentNullException)
        {
            internal static void ThrowIfNull(
                [Diagnostics.CodeAnalysis.NotNull] object? argument,
                [CallerArgumentExpression(nameof(argument))] string? paramName = null)
            {
                if (argument is null)
                {
                    throw new ArgumentNullException(paramName);
                }
            }
        }

        extension(ArgumentException)
        {
            internal static void ThrowIfNullOrWhiteSpace(
                [Diagnostics.CodeAnalysis.NotNull] string? argument,
                [CallerArgumentExpression(nameof(argument))] string? paramName = null)
            {
                if (argument is null)
                {
                    throw new ArgumentNullException(paramName);
                }

                if (string.IsNullOrWhiteSpace(argument))
                {
                    throw new ArgumentException("The value cannot be an empty string or composed entirely of whitespace.", paramName);
                }
            }
        }

        extension(ArgumentOutOfRangeException)
        {
            internal static void ThrowIfNegative(
                int value,
                [CallerArgumentExpression(nameof(value))] string? paramName = null)
            {
                if (value < 0)
                {
                    throw new ArgumentOutOfRangeException(paramName, value, $"{paramName} ('{value}') must be a non-negative value.");
                }
            }

            internal static void ThrowIfNegativeOrZero(
                int value,
                [CallerArgumentExpression(nameof(value))] string? paramName = null)
            {
                if (value <= 0)
                {
                    throw new ArgumentOutOfRangeException(paramName, value, $"{paramName} ('{value}') must be a non-negative and non-zero value.");
                }
            }

            internal static void ThrowIfGreaterThan(
                int value,
                int other,
                [CallerArgumentExpression(nameof(value))] string? paramName = null)
            {
                if (value > other)
                {
                    throw new ArgumentOutOfRangeException(paramName, value, $"{paramName} ('{value}') must be less than or equal to '{other}'.");
                }
            }

            internal static void ThrowIfLessThan(
                int value,
                int other,
                [CallerArgumentExpression(nameof(value))] string? paramName = null)
            {
                if (value < other)
                {
                    throw new ArgumentOutOfRangeException(paramName, value, $"{paramName} ('{value}') must be greater than or equal to '{other}'.");
                }
            }
        }

#if NETSTANDARD2_0
        extension(DateTimeOffset)
        {
            internal static DateTimeOffset UnixEpoch => new(1970, 1, 1, 0, 0, 0, TimeSpan.Zero);
        }

        extension(string source)
        {
            internal bool Contains(char value) => source.IndexOf(value) >= 0;

            internal bool Contains(char value, StringComparison comparisonType) =>
                source.IndexOf(value.ToString(), comparisonType) >= 0;

            internal bool Contains(string value, StringComparison comparisonType) =>
                source.IndexOf(value, comparisonType) >= 0;

            internal bool StartsWith(char value) =>
                source.Length > 0 && source[0] == value;

            internal bool EndsWith(char value) =>
                source.Length > 0 && source[^1] == value;

            internal string Replace(string oldValue, string? newValue, StringComparison comparisonType)
            {
                ArgumentNullException.ThrowIfNull(oldValue);
                if (oldValue.Length == 0)
                {
                    throw new ArgumentException("String cannot be of zero length.", nameof(oldValue));
                }

                if (comparisonType == StringComparison.Ordinal)
                {
                    return source.Replace(oldValue, newValue ?? string.Empty);
                }

                var sb = new StringBuilder(source.Length);
                var index = 0;
                var replacement = newValue ?? string.Empty;
                while (index < source.Length)
                {
                    var matchIndex = source.IndexOf(oldValue, index, comparisonType);
                    if (matchIndex < 0)
                    {
                        _ = sb.Append(source, index, source.Length - index);
                        break;
                    }

                    _ = sb.Append(source, index, matchIndex - index);
                    _ = sb.Append(replacement);
                    index = matchIndex + oldValue.Length;
                }

                return sb.ToString();
            }

            internal string[] Split(char separator, StringSplitOptions options) =>
                source.Split([separator], options);

            internal string[] Split(char separator, int count, StringSplitOptions options) =>
                source.Split([separator], count, options);
        }

        extension(string)
        {
            internal static string Create<TState>(int length, TState state, Buffers.SpanAction<char, TState> action)
            {
                ArgumentNullException.ThrowIfNull(action);
                if (length < 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(length));
                }

                if (length == 0)
                {
                    return string.Empty;
                }

                var chars = new char[length];
                action(chars.AsSpan(), state);
                return new string(chars);
            }
        }
#endif
    }
}

namespace System.Buffers
{
#if NETSTANDARD2_0
    internal delegate void SpanAction<T, in TArg>(Span<T> span, TArg arg);

    internal sealed class ArrayBufferWriter<T> : IBufferWriter<T>
    {
        private T[] _buffer;
        private int _index;

        public ArrayBufferWriter()
        {
            _buffer = [];
            _index = 0;
        }

        public ArrayBufferWriter(int initialCapacity)
        {
            if (initialCapacity <= 0)
            {
                throw new ArgumentException("Initial capacity must be positive.", nameof(initialCapacity));
            }

            _buffer = new T[initialCapacity];
            _index = 0;
        }

        public ReadOnlyMemory<T> WrittenMemory => _buffer.AsMemory(0, _index);
        public ReadOnlySpan<T> WrittenSpan => _buffer.AsSpan(0, _index);
        public int WrittenCount => _index;

        public void Advance(int count)
        {
            if (count < 0 || _index > _buffer.Length - count)
            {
                throw new InvalidOperationException("Cannot advance past the end of the buffer.");
            }

            _index += count;
        }

        public Memory<T> GetMemory(int sizeHint = 0)
        {
            CheckAndResizeBuffer(sizeHint);
            return _buffer.AsMemory(_index);
        }

        public Span<T> GetSpan(int sizeHint = 0)
        {
            CheckAndResizeBuffer(sizeHint);
            return _buffer.AsSpan(_index);
        }

        private void CheckAndResizeBuffer(int sizeHint)
        {
            if (sizeHint < 0)
            {
                throw new ArgumentException("Size hint cannot be negative.", nameof(sizeHint));
            }

            if (sizeHint == 0)
            {
                sizeHint = 1;
            }

            if (sizeHint > _buffer.Length - _index)
            {
                var currentLength = _buffer.Length;
                var growBy = Math.Max(sizeHint, currentLength);
                if (currentLength == 0)
                {
                    growBy = Math.Max(growBy, 256);
                }

                var newSize = currentLength + growBy;
                if ((uint)newSize > int.MaxValue)
                {
                    var needed = (long)_index + sizeHint;
                    if (needed > int.MaxValue)
                    {
                        throw new OutOfMemoryException("Buffer size limit exceeded.");
                    }

                    newSize = (int)needed;
                }

                Array.Resize(ref _buffer, newSize);
            }
        }
    }
#endif
}

#if NETSTANDARD2_0
namespace System.Text
{
    internal static class NetStandard20EncodingExtensions
    {
        extension(Encoding encoding)
        {
            internal int GetByteCount(ReadOnlySpan<char> chars)
            {
                if (chars.IsEmpty)
                {
                    return 0;
                }

                var array = chars.ToArray();
                try
                {
                    return encoding.GetByteCount(array);
                }
                finally
                {
                    Array.Clear(array, 0, array.Length);
                }
            }

            internal int GetBytes(ReadOnlySpan<char> chars, Span<byte> bytes)
            {
                if (chars.IsEmpty)
                {
                    return 0;
                }

                var array = chars.ToArray();
                byte[]? encoded = null;
                try
                {
                    encoded = encoding.GetBytes(array);
                    encoded.CopyTo(bytes);
                    return encoded.Length;
                }
                finally
                {
                    Array.Clear(array, 0, array.Length);
                    if (encoded is not null)
                    {
                        Array.Clear(encoded, 0, encoded.Length);
                    }
                }
            }

            internal string GetString(ReadOnlySpan<byte> bytes)
            {
                if (bytes.IsEmpty)
                {
                    return string.Empty;
                }

                var array = bytes.ToArray();
                try
                {
                    return encoding.GetString(array);
                }
                finally
                {
                    Array.Clear(array, 0, array.Length);
                }
            }

            internal int GetChars(ReadOnlySpan<byte> bytes, Span<char> chars)
            {
                if (bytes.IsEmpty)
                {
                    return 0;
                }

                var array = bytes.ToArray();
                char[]? decoded = null;
                try
                {
                    decoded = encoding.GetChars(array);
                    decoded.CopyTo(chars);
                    return decoded.Length;
                }
                finally
                {
                    Array.Clear(array, 0, array.Length);
                    if (decoded is not null)
                    {
                        Array.Clear(decoded, 0, decoded.Length);
                    }
                }
            }
        }
    }
}

namespace System.Collections.Generic
{
    internal static class NetStandard20CollectionExtensions
    {
        extension<TKey, TValue>(Dictionary<TKey, TValue> dictionary)
            where TKey : notnull
        {
            internal bool TryAdd(TKey key, TValue value)
            {
                if (dictionary.ContainsKey(key))
                {
                    return false;
                }

                dictionary.Add(key, value);
                return true;
            }
        }

        extension<TKey, TValue>(IReadOnlyDictionary<TKey, TValue> dictionary)
        {
            internal TValue? GetValueOrDefault(TKey key) =>
                dictionary.TryGetValue(key, out var value) ? value : default;
        }

        extension<TKey, TValue>(KeyValuePair<TKey, TValue> pair)
        {
            internal void Deconstruct(out TKey key, out TValue value)
            {
                key = pair.Key;
                value = pair.Value;
            }
        }

        extension<TSource>(IEnumerable<TSource> source)
        {
            internal HashSet<TSource> ToHashSet() => [.. source];

            internal HashSet<TSource> ToHashSet(IEqualityComparer<TSource>? comparer) =>
                new(source, comparer);
        }
    }
}
#endif

namespace System.Threading
{
    internal sealed class PeriodicTimer(TimeSpan period) : IDisposable
    {
        private readonly TimeSpan _period = period <= TimeSpan.Zero
            ? throw new ArgumentOutOfRangeException(nameof(period))
            : period;
        private readonly object _sync = new();
        private CancellationTokenSource? _disposeCts = new();
        private bool _disposed;

        public async ValueTask<bool> WaitForNextTickAsync(CancellationToken cancellationToken = default)
        {
            CancellationTokenSource linkedCts;
            CancellationToken disposeToken;
            lock (_sync)
            {
                if (_disposed || _disposeCts is null)
                {
                    return false;
                }

                disposeToken = _disposeCts.Token;
                linkedCts = CancellationTokenSource.CreateLinkedTokenSource(disposeToken, cancellationToken);
            }

            using (linkedCts)
            {
                try
                {
                    await Task.Delay(_period, linkedCts.Token).ConfigureAwait(false);
                    return !Volatile.Read(ref _disposed);
                }
                catch (OperationCanceledException) when (disposeToken.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                {
                    return false;
                }
            }
        }

        public void Dispose()
        {
            CancellationTokenSource? cts;
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                cts = _disposeCts;
                _disposeCts = null;
            }

            cts?.Cancel();
            cts?.Dispose();
        }
    }
}

namespace System.Security.Cryptography
{
#if NETSTANDARD2_0
    internal static class CryptographicOperations
    {
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal static bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            if (left.Length != right.Length)
            {
                return false;
            }

            var length = left.Length;
            var accum = 0;
            for (var i = 0; i < length; i++)
            {
                accum |= left[i] ^ right[i];
            }

            return accum == 0;
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal static void ZeroMemory(Span<byte> buffer)
        {
            buffer.Clear();
        }
    }

    internal static class NetStandard20CryptoExtensions
    {
        extension(RandomNumberGenerator)
        {
            internal static void Fill(Span<byte> data)
            {
                if (data.IsEmpty)
                {
                    return;
                }

                var buffer = new byte[data.Length];
                try
                {
                    using var rng = RandomNumberGenerator.Create();
                    rng.GetBytes(buffer);
                    buffer.CopyTo(data);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buffer);
                }
            }

            internal static int GetInt32(int toExclusive)
            {
                if (toExclusive <= 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(toExclusive), "Upper bound must be positive.");
                }

                if (toExclusive == 1)
                {
                    return 0;
                }

                var range = (uint)toExclusive;
                var mask = range - 1;
                mask |= mask >> 1;
                mask |= mask >> 2;
                mask |= mask >> 4;
                mask |= mask >> 8;
                mask |= mask >> 16;

                Span<byte> buf = stackalloc byte[4];
                while (true)
                {
                    RandomNumberGenerator.Fill(buf);
                    var candidate = (uint)(buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)) & mask;
                    if (candidate < range)
                    {
                        return (int)candidate;
                    }
                }
            }
        }

        extension(HashAlgorithm algorithm)
        {
            internal bool TryComputeHash(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
            {
                var input = source.ToArray();
                byte[]? hash = null;
                try
                {
                    hash = algorithm.ComputeHash(input);
                    if (destination.Length < hash.Length)
                    {
                        bytesWritten = 0;
                        return false;
                    }

                    hash.CopyTo(destination);
                    bytesWritten = hash.Length;
                    return true;
                }
                finally
                {
                    Array.Clear(input, 0, input.Length);
                    if (hash is not null)
                    {
                        Array.Clear(hash, 0, hash.Length);
                    }
                }
            }
        }
    }
#endif

    internal static class NetStandard20Sha256Extensions
    {
        extension(SHA256)
        {
            internal static byte[] HashData(ReadOnlySpan<byte> source)
            {
                var input = source.ToArray();
                try
                {
                    using var sha = SHA256.Create();
                    return sha.ComputeHash(input);
                }
                finally
                {
                    Array.Clear(input, 0, input.Length);
                }
            }

            internal static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
            {
                if (destination.Length < 32)
                {
                    throw new ArgumentException("Destination is too short.", nameof(destination));
                }

                var hash = SHA256.HashData(source);
                hash.CopyTo(destination);
                return hash.Length;
            }

            internal static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
            {
                if (destination.Length < 32)
                {
                    bytesWritten = 0;
                    return false;
                }

                var hash = SHA256.HashData(source);
                hash.CopyTo(destination);
                bytesWritten = hash.Length;
                return true;
            }
        }
    }

    internal static class NetStandard20Sha384Extensions
    {
        extension(SHA384)
        {
            internal static byte[] HashData(ReadOnlySpan<byte> source)
            {
                var input = source.ToArray();
                try
                {
                    using var sha = SHA384.Create();
                    return sha.ComputeHash(input);
                }
                finally
                {
                    Array.Clear(input, 0, input.Length);
                }
            }

            internal static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
            {
                if (destination.Length < 48)
                {
                    throw new ArgumentException("Destination is too short.", nameof(destination));
                }

                var hash = SHA384.HashData(source);
                hash.CopyTo(destination);
                return hash.Length;
            }

            internal static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
            {
                if (destination.Length < 48)
                {
                    bytesWritten = 0;
                    return false;
                }

                var hash = SHA384.HashData(source);
                hash.CopyTo(destination);
                bytesWritten = hash.Length;
                return true;
            }
        }
    }

    internal static class NetStandard20Sha512Extensions
    {
        extension(SHA512)
        {
            internal static byte[] HashData(ReadOnlySpan<byte> source)
            {
                var input = source.ToArray();
                try
                {
                    using var sha = SHA512.Create();
                    return sha.ComputeHash(input);
                }
                finally
                {
                    Array.Clear(input, 0, input.Length);
                }
            }

            internal static int HashData(ReadOnlySpan<byte> source, Span<byte> destination)
            {
                if (destination.Length < 64)
                {
                    throw new ArgumentException("Destination is too short.", nameof(destination));
                }

                var hash = SHA512.HashData(source);
                hash.CopyTo(destination);
                return hash.Length;
            }

            internal static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
            {
                if (destination.Length < 64)
                {
                    bytesWritten = 0;
                    return false;
                }

                var hash = SHA512.HashData(source);
                hash.CopyTo(destination);
                bytesWritten = hash.Length;
                return true;
            }
        }
    }

}
#endif
