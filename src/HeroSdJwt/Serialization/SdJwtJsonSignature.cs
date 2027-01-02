using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Collections.ObjectModel;

namespace HeroSdJwt.Serialization;

/// <summary>
/// Represents a single JWS signature entry within an RFC 9901 §8 SD-JWT JSON document.
/// </summary>
public sealed class SdJwtJsonSignature
{
    /// <summary>
    /// Initializes a new instance of <see cref="SdJwtJsonSignature"/>.
    /// </summary>
    /// <param name="protectedHeader">Canonical Base64url-encoded JWS Protected Header.</param>
    /// <param name="signature">Canonical Base64url-encoded JWS Signature.</param>
    /// <param name="disclosures">Optional disclosure list carried in this entry's unprotected <c>header</c>.</param>
    /// <param name="keyBindingJwt">Optional compact Key Binding JWT carried in this entry's unprotected <c>header</c>.</param>
    public SdJwtJsonSignature(
        string protectedHeader,
        string signature,
        IEnumerable<string>? disclosures = null,
        string? keyBindingJwt = null)
    {
        if (string.IsNullOrEmpty(protectedHeader) ||
            protectedHeader.Contains('.') ||
            protectedHeader.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
            !SignatureValidator.HasCanonicalBase64UrlEncoding(protectedHeader.AsSpan()))
        {
            throw new ArgumentException("Protected header must be a non-empty canonical base64url segment.", nameof(protectedHeader));
        }

        if (string.IsNullOrEmpty(signature) ||
            signature.Contains('.') ||
            signature.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
            !SignatureValidator.HasCanonicalBase64UrlEncoding(signature.AsSpan()))
        {
            throw new ArgumentException("Signature must be a non-empty canonical base64url segment.", nameof(signature));
        }

        if (keyBindingJwt is not null &&
            (string.IsNullOrEmpty(keyBindingJwt) ||
             keyBindingJwt.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
             !CompactJwtSplitter.TryFindSeparators(keyBindingJwt.AsSpan(), out _, out _)))
        {
            throw new ArgumentException("Key binding JWT must be a valid 3-part compact JWS.", nameof(keyBindingJwt));
        }

        Protected = protectedHeader;
        Signature = signature;

        if (disclosures is not null)
        {
            var owned = new List<string>();
            foreach (var disclosure in disclosures)
            {
                if (string.IsNullOrEmpty(disclosure) ||
                    disclosure.Contains('.') ||
                    disclosure.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
                    !SignatureValidator.HasCanonicalBase64UrlEncoding(disclosure.AsSpan()))
                {
                    throw new ArgumentException("Each disclosure must be a non-empty canonical base64url segment.", nameof(disclosures));
                }

                owned.Add(disclosure);
            }

            Disclosures = new ReadOnlyCollection<string>(owned);
        }

        KeyBindingJwt = keyBindingJwt;
    }

    /// <summary>
    /// Gets the Base64url-encoded JWS Protected Header segment (<c>protected</c>).
    /// </summary>
    public string Protected { get; }

    /// <summary>
    /// Gets the Base64url-encoded JWS Signature segment (<c>signature</c>).
    /// </summary>
    public string Signature { get; }

    /// <summary>
    /// Gets the optional list of disclosures stored in this signature entry's unprotected <c>header.disclosures</c>.
    /// </summary>
    public IReadOnlyList<string>? Disclosures { get; }

    /// <summary>
    /// Gets the optional compact Key Binding JWT stored in this signature entry's unprotected <c>header.kb_jwt</c>.
    /// </summary>
    public string? KeyBindingJwt { get; }

    /// <summary>
    /// Reconstructs the compact 3-part JWS (<c>protected.payload.signature</c>) for the shared <paramref name="payload"/>.
    /// </summary>
    /// <param name="payload">The shared Base64url-encoded JWS Payload segment.</param>
    /// <returns>The compact JWS string.</returns>
    public string ToCompactJwt(string payload)
    {
        if (string.IsNullOrEmpty(payload))
        {
            throw new ArgumentException("Payload cannot be null or empty.", nameof(payload));
        }

        return $"{Protected}.{payload}.{Signature}";
    }
}
