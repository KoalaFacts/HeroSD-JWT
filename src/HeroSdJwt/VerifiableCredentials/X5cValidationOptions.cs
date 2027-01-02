using System.Security.Cryptography.X509Certificates;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Configuration options for <see cref="X5cCertificateValidator"/> and
/// <see cref="SdJwtVcVerifier.VerifyWithX5cAsync"/>.
/// </summary>
public sealed class X5cValidationOptions
{
    /// <summary>
    /// Gets or sets the explicit set of trusted root CA certificates.
    /// Required unless <see cref="AllowSystemTrustStore"/> is <see langword="true"/>.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? TrustedRootCertificates { get; init; }

    /// <summary>
    /// Gets or sets whether the OS/system certificate trust store is permitted when validating
    /// <c>x5c</c> chains. Defaults to <see langword="false"/> (explicit root pinning recommended).
    /// </summary>
    public bool AllowSystemTrustStore { get; init; } = false;

    /// <summary>
    /// Gets or sets the X.509 revocation checking mode. Defaults to <see cref="X509RevocationMode.NoCheck"/>
    /// to avoid implicit network calls during offline verification; opt into <c>Online</c> or <c>Offline</c> as needed.
    /// </summary>
    public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;

    /// <summary>
    /// Gets or sets whether the credential <c>iss</c> claim must match a URI or DNS Subject Alternative Name
    /// on the leaf certificate per <c>draft-ietf-oauth-sd-jwt-vc</c> §3.5. Defaults to <see langword="true"/>.
    /// </summary>
    public bool RequireIssuerSanMatch { get; init; } = true;

    /// <summary>
    /// Gets or sets whether single-label wildcard DNS SAN entries (e.g., <c>*.example.com</c>)
    /// are permitted when matching the issuer host. Defaults to <see langword="false"/>.
    /// </summary>
    public bool AllowWildcardDnsSan { get; init; } = false;

    /// <summary>
    /// Gets or sets whether self-signed leaf certificates are rejected. Defaults to <see langword="true"/>.
    /// </summary>
    public bool RejectSelfSignedLeaf { get; init; } = true;

    /// <summary>
    /// Gets or sets the maximum permitted number of certificates in the <c>x5c</c> array.
    /// Defaults to 10. Valid range: 1 to 10.
    /// </summary>
    public int MaxChainLength { get; init; } = 10;

    /// <summary>
    /// Gets or sets the maximum permitted DER byte length per certificate.
    /// Defaults to 16 KiB (16,384 bytes).
    /// </summary>
    public int MaxCertificateBytes { get; init; } = 16_384;

    /// <summary>
    /// Gets or sets an optional verification timestamp override for deterministic testing.
    /// Defaults to <see cref="DateTimeOffset.UtcNow"/> when <see langword="null"/>.
    /// </summary>
    public DateTimeOffset? ReferenceTimeUtc { get; init; }

    /// <summary>
    /// Validates all options and fails fast if trust anchors or bounds are unsafe.
    /// </summary>
    public void Validate()
    {
        if (!AllowSystemTrustStore && (TrustedRootCertificates is null || TrustedRootCertificates.Count == 0))
        {
            throw new InvalidOperationException(
                "TrustedRootCertificates must contain at least one root certificate when AllowSystemTrustStore is false.");
        }

        if (TrustedRootCertificates is not null)
        {
            foreach (var root in TrustedRootCertificates)
            {
                if (root is null)
                {
                    throw new ArgumentException("TrustedRootCertificates cannot contain null entries.", nameof(TrustedRootCertificates));
                }
            }
        }

        if (MaxChainLength is < 1 or > 10)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxChainLength), MaxChainLength, "MaxChainLength must be between 1 and 10.");
        }

        if (MaxCertificateBytes is < 128 or > 65_536)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxCertificateBytes), MaxCertificateBytes, "MaxCertificateBytes must be between 128 and 65,536 bytes.");
        }

        if (RevocationMode is not (X509RevocationMode.NoCheck or X509RevocationMode.Offline or X509RevocationMode.Online))
        {
            throw new ArgumentOutOfRangeException(nameof(RevocationMode), RevocationMode, "Invalid X509RevocationMode.");
        }
    }
}
