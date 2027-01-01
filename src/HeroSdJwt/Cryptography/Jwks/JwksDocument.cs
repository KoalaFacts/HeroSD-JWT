using System.Collections.ObjectModel;

namespace HeroSdJwt.Cryptography.Jwks;

/// <summary>
/// Immutable, disposable snapshot of validated verification keys parsed from an RFC 7517 JWKS.
/// Owns and disposes all contained <see cref="SdJwtVerificationKey"/> handles.
/// </summary>
public sealed class JwksDocument : IDisposable
{
    private readonly JwkKeyEntry[] _entries;
    private readonly Dictionary<string, JwkKeyEntry> _byKeyId;
#if NET9_0_OR_GREATER
    private readonly Dictionary<string, JwkKeyEntry>.AlternateLookup<ReadOnlySpan<char>> _byKeyIdSpan;
#endif
    private int _disposed;

    internal JwksDocument(List<JwkKeyEntry> entries)
    {
        _entries = [.. entries];
        Keys = new ReadOnlyCollection<JwkKeyEntry>(_entries);
        _byKeyId = new Dictionary<string, JwkKeyEntry>(entries.Count, StringComparer.Ordinal);
        foreach (var entry in _entries)
        {
            if (entry.KeyId is not null)
            {
                _byKeyId.Add(entry.KeyId, entry);
            }
        }
#if NET9_0_OR_GREATER
        _byKeyIdSpan = _byKeyId.GetAlternateLookup<ReadOnlySpan<char>>();
#endif
    }

    /// <summary>
    /// Gets the validated key entries in document order.
    /// </summary>
    public IReadOnlyList<JwkKeyEntry> Keys { get; }

    /// <summary>
    /// Looks up a key entry by its exact ordinal <paramref name="keyId"/>.
    /// </summary>
    public bool TryGetKey(string keyId, out JwkKeyEntry? entry)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(keyId);
        return _byKeyId.TryGetValue(keyId, out entry);
    }

    /// <summary>
    /// Looks up a reusable <see cref="SdJwtVerificationKey"/> handle by <paramref name="keyId"/> span
    /// without allocating a string on .NET 9+.
    /// </summary>
    public bool TryGetVerificationKey(ReadOnlySpan<char> keyId, out SdJwtVerificationKey? key)
    {
        ThrowIfDisposed();
#if NET9_0_OR_GREATER
        if (_byKeyIdSpan.TryGetValue(keyId, out var entry))
        {
            key = entry.VerificationKey;
            return true;
        }
#else
        if (_byKeyId.TryGetValue(keyId.ToString(), out var entry))
        {
            key = entry.VerificationKey;
            return true;
        }
#endif
        key = null;
        return false;
    }

    /// <summary>
    /// Resolves a defensive copy of the public key bytes for <paramref name="keyId"/>,
    /// or <see langword="null"/> if not found. Matches the <see cref="Primitives.KeyResolver"/> signature.
    /// </summary>
    public byte[]? ResolvePublicKeyBytes(string keyId)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(keyId);
        return _byKeyId.TryGetValue(keyId, out var entry)
            ? entry.GetPublicKeyBytes()
            : null;
    }

    /// <summary>
    /// Disposes all owned <see cref="SdJwtVerificationKey"/> handles and zeros cached key copies.
    /// Safe to call multiple times.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (var entry in _entries)
        {
            entry.VerificationKey.Dispose();
            entry.ClearOwnedKeyBytes();
        }
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(JwksDocument));
        }
    }
}
