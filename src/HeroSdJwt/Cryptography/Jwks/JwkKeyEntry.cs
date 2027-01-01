using HeroSdJwt.Primitives;

namespace HeroSdJwt.Cryptography.Jwks;

/// <summary>
/// Represents a single validated verification key entry parsed from an RFC 7517 JWKS document.
/// Its <see cref="VerificationKey"/> handle is owned by the parent <see cref="JwksDocument"/>.
/// </summary>
public sealed class JwkKeyEntry
{
    private readonly byte[] _publicKeyBytes;

    internal JwkKeyEntry(
        string? keyId,
        string keyType,
        SignatureAlgorithm algorithm,
        SdJwtVerificationKey verificationKey,
        byte[] publicKeyBytes)
    {
        KeyId = keyId;
        KeyType = keyType;
        Algorithm = algorithm;
        VerificationKey = verificationKey;
        _publicKeyBytes = publicKeyBytes;
    }

    /// <summary>
    /// Gets the validated <c>kid</c> parameter, or <see langword="null"/> if omitted in the JWK.
    /// </summary>
    public string? KeyId { get; }

    /// <summary>
    /// Gets the JWK <c>kty</c> value (<c>"EC"</c>, <c>"RSA"</c>, <c>"OKP"</c>, or <c>"oct"</c>).
    /// </summary>
    public string KeyType { get; }

    /// <summary>
    /// Gets the resolved <see cref="SignatureAlgorithm"/> pinned to <see cref="VerificationKey"/>.
    /// </summary>
    public SignatureAlgorithm Algorithm { get; }

    /// <summary>
    /// Gets the reusable, validated verification key handle owned by the parent <see cref="JwksDocument"/>.
    /// </summary>
    public SdJwtVerificationKey VerificationKey { get; }

    /// <summary>
    /// Returns a defensive copy of the encoded public key bytes (SPKI DER for EC/RSA,
    /// raw 32-byte key for Ed25519, or raw secret bytes for opted-in symmetric keys).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the owning handle has been disposed.</exception>
    public byte[] GetPublicKeyBytes()
    {
        VerificationKey.ThrowIfDisposed();
        return (byte[])_publicKeyBytes.Clone();
    }

    internal void ClearOwnedKeyBytes() =>
        Array.Clear(_publicKeyBytes, 0, _publicKeyBytes.Length);
}
