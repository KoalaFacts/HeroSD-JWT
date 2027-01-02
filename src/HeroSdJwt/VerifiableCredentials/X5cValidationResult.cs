using HeroSdJwt.Cryptography;
using System.Collections.ObjectModel;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Holds the validated leaf certificate metadata and algorithm-pinned verification key handle
/// produced by <see cref="X5cCertificateValidator.ValidateChain"/>.
/// Dispose after verifying the credential to release native key resources promptly.
/// </summary>
public sealed class X5cValidationResult : IDisposable
{
    internal X5cValidationResult(
        SdJwtVerificationKey verificationKey,
        string leafSubject,
        string leafThumbprint,
        IReadOnlyList<string> dnsNames,
        IReadOnlyList<string> uriNames)
    {
        VerificationKey = verificationKey;
        LeafSubject = leafSubject;
        LeafThumbprint = leafThumbprint;
        DnsNames = new ReadOnlyCollection<string>([.. dnsNames]);
        UriNames = new ReadOnlyCollection<string>([.. uriNames]);
    }

    /// <summary>
    /// Gets the validated, algorithm-pinned leaf public key handle.
    /// </summary>
    public SdJwtVerificationKey VerificationKey { get; }

    /// <summary>
    /// Gets the leaf certificate's distinguished subject name.
    /// </summary>
    public string LeafSubject { get; }

    /// <summary>
    /// Gets the leaf certificate's SHA-1 thumbprint (for diagnostics/logging).
    /// </summary>
    public string LeafThumbprint { get; }

    /// <summary>
    /// Gets the DNS Subject Alternative Names extracted from the leaf certificate.
    /// </summary>
    public IReadOnlyList<string> DnsNames { get; }

    /// <summary>
    /// Gets the URI Subject Alternative Names extracted from the leaf certificate.
    /// </summary>
    public IReadOnlyList<string> UriNames { get; }

    /// <inheritdoc />
    public void Dispose() => VerificationKey.Dispose();
}
