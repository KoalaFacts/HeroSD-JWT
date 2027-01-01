using System.Buffers;
using System.Security.Cryptography;

namespace HeroSdJwt.Internal;

/// <summary>
/// Allocation-minimal <see cref="IBufferWriter{T}"/> backed by <see cref="ArrayPool{T}.Shared"/>
/// with single-slot per-thread shell reuse for zero steady-state heap allocations.
/// Always disposes its rented array before caching the shell, so idle threads never retain buffers.
/// </summary>
internal sealed class PooledByteBufferWriter : IBufferWriter<byte>, IDisposable
{
    private const int DEFAULT_INITIAL_CAPACITY = 256;

    [ThreadStatic]
    private static PooledByteBufferWriter? _cached;

    private byte[]? _buffer;
    private int _dirtyLength;

    private PooledByteBufferWriter()
    {
    }

    internal static PooledByteBufferWriter Rent(int initialCapacity = DEFAULT_INITIAL_CAPACITY)
    {
        var writer = _cached;
        if (writer is not null)
        {
            _cached = null;
        }
        else
        {
            writer = new PooledByteBufferWriter();
        }

        var capacity = initialCapacity < DEFAULT_INITIAL_CAPACITY ? DEFAULT_INITIAL_CAPACITY : initialCapacity;
        writer._buffer = ArrayPool<byte>.Shared.Rent(capacity);
        writer.WrittenCount = 0;
        writer._dirtyLength = 0;
        return writer;
    }

    internal int WrittenCount { get; private set; }

    internal ReadOnlySpan<byte> WrittenSpan =>
        _buffer is null ? ReadOnlySpan<byte>.Empty : _buffer.AsSpan(0, WrittenCount);

    internal ReadOnlyMemory<byte> WrittenMemory =>
        _buffer is null ? ReadOnlyMemory<byte>.Empty : _buffer.AsMemory(0, WrittenCount);

    public void Advance(int count)
    {
        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        var buffer = _buffer ?? throw new ObjectDisposedException(nameof(PooledByteBufferWriter));
        if (WrittenCount > buffer.Length - count)
        {
            throw new InvalidOperationException("Cannot advance past the end of the buffer.");
        }

        WrittenCount += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        var buffer = CheckAndResizeBuffer(sizeHint);
        _dirtyLength = buffer.Length;
        return buffer.AsMemory(WrittenCount);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        var buffer = CheckAndResizeBuffer(sizeHint);
        _dirtyLength = buffer.Length;
        return buffer.AsSpan(WrittenCount);
    }

    private byte[] CheckAndResizeBuffer(int sizeHint)
    {
        if (sizeHint < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sizeHint));
        }

        var buffer = _buffer ?? throw new ObjectDisposedException(nameof(PooledByteBufferWriter));
        if (sizeHint == 0)
        {
            sizeHint = 1;
        }

        if (sizeHint <= buffer.Length - WrittenCount)
        {
            return buffer;
        }

        var currentLength = buffer.Length;
        var growBy = Math.Max(sizeHint, currentLength);
        var newSize = currentLength + growBy;
        if ((uint)newSize > int.MaxValue)
        {
            var needed = (long)WrittenCount + sizeHint;
            if (needed > int.MaxValue)
            {
                throw new OutOfMemoryException("Buffer size limit exceeded.");
            }

            newSize = (int)needed;
        }

        var newBuffer = ArrayPool<byte>.Shared.Rent(newSize);
        buffer.AsSpan(0, WrittenCount).CopyTo(newBuffer);
        _buffer = newBuffer;
        var clearLength = Math.Min(buffer.Length, Math.Max(WrittenCount, _dirtyLength));
        if (clearLength > 0)
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, clearLength));
        }

        _dirtyLength = 0;
        ArrayPool<byte>.Shared.Return(buffer);
        return newBuffer;
    }

    public void Dispose()
    {
        var buffer = _buffer;
        var written = WrittenCount;
        var dirty = _dirtyLength;
        _buffer = null;
        WrittenCount = 0;
        _dirtyLength = 0;

        if (buffer is not null)
        {
            var clearLength = Math.Min(buffer.Length, Math.Max(written, dirty));
            if (clearLength > 0)
            {
                CryptographicOperations.ZeroMemory(buffer.AsSpan(0, clearLength));
            }

            ArrayPool<byte>.Shared.Return(buffer);
            _cached ??= this;
        }
    }
}
