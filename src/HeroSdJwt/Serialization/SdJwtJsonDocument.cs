using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Collections.ObjectModel;
using System.Text;

namespace HeroSdJwt.Serialization;

/// <summary>
/// Represents a parsed or constructed RFC 9901 §8 SD-JWT JSON Serialization document
/// (either Flattened or General multi-signature format).
/// </summary>
public sealed class SdJwtJsonDocument
{
    /// <summary>
    /// Initializes a new instance of <see cref="SdJwtJsonDocument"/>.
    /// </summary>
    public SdJwtJsonDocument(
        SdJwtJsonFormat format,
        string payload,
        IReadOnlyList<SdJwtJsonSignature> signatures,
        IReadOnlyList<string> disclosures,
        string? keyBindingJwt = null)
    {
        if (string.IsNullOrEmpty(payload) ||
            payload.Contains('.') ||
            payload.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
            !SignatureValidator.HasCanonicalBase64UrlEncoding(payload.AsSpan()))
        {
            throw new ArgumentException("Payload must be a non-empty canonical base64url segment.", nameof(payload));
        }

        ArgumentNullException.ThrowIfNull(signatures);
        if (signatures.Count == 0)
        {
            throw new ArgumentException("At least one signature entry is required.", nameof(signatures));
        }

        if (format == SdJwtJsonFormat.Flattened && signatures.Count != 1)
        {
            throw new ArgumentException("Flattened SD-JWT JSON documents must contain exactly one signature.", nameof(signatures));
        }

        ArgumentNullException.ThrowIfNull(disclosures);

        Format = format;
        Payload = payload;
        Signatures = new ReadOnlyCollection<SdJwtJsonSignature>([.. signatures]);
        Disclosures = new ReadOnlyCollection<string>([.. disclosures]);
        KeyBindingJwt = keyBindingJwt;
    }

    /// <summary>
    /// Gets the serialization format (<see cref="SdJwtJsonFormat.Flattened"/> or <see cref="SdJwtJsonFormat.General"/>).
    /// </summary>
    public SdJwtJsonFormat Format { get; }

    /// <summary>
    /// Gets the shared Base64url-encoded JWS Payload segment (<c>payload</c>).
    /// </summary>
    public string Payload { get; }

    /// <summary>
    /// Gets the JWS signature entries (exactly 1 for Flattened; 1 or more for General).
    /// </summary>
    public IReadOnlyList<SdJwtJsonSignature> Signatures { get; }

    /// <summary>
    /// Gets the document's disclosed claims list (extracted from the unprotected header).
    /// </summary>
    public IReadOnlyList<string> Disclosures { get; }

    /// <summary>
    /// Gets the optional compact Key Binding JWT (extracted from the unprotected header).
    /// </summary>
    public string? KeyBindingJwt { get; }

    /// <summary>
    /// Converts the selected signature entry together with the document's disclosures and optional
    /// Key Binding JWT into an <see cref="SdJwtPresentation"/>.
    /// </summary>
    /// <param name="signatureIndex">Zero-based index into <see cref="Signatures"/>.</param>
    public SdJwtPresentation ToPresentation(int signatureIndex = 0)
    {
        if ((uint)signatureIndex >= (uint)Signatures.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(signatureIndex));
        }

        var jwt = Signatures[signatureIndex].ToCompactJwt(Payload);
        return new SdJwtPresentation(jwt, Disclosures, KeyBindingJwt);
    }

    /// <summary>
    /// Formats the selected signature entry together with the document's disclosures and optional
    /// Key Binding JWT in RFC 9901 compact serialization (<c>JWT~d1~...~[kb_jwt]</c>).
    /// </summary>
    /// <param name="signatureIndex">Zero-based index into <see cref="Signatures"/>.</param>
    public string ToCompactPresentation(int signatureIndex = 0)
    {
        if ((uint)signatureIndex >= (uint)Signatures.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(signatureIndex));
        }

        var jwt = Signatures[signatureIndex].ToCompactJwt(Payload);
        var estimatedLength = jwt.Length + 1 + (KeyBindingJwt?.Length ?? 0);
        foreach (var disclosure in Disclosures)
        {
            estimatedLength += disclosure.Length + 1;
        }

        var sb = new StringBuilder(estimatedLength);
        _ = sb.Append(jwt);
        _ = sb.Append(Constants.COMBINED_FORMAT_SEPARATOR);
        foreach (var disclosure in Disclosures)
        {
            _ = sb.Append(disclosure);
            _ = sb.Append(Constants.COMBINED_FORMAT_SEPARATOR);
        }

        if (KeyBindingJwt is not null)
        {
            _ = sb.Append(KeyBindingJwt);
        }

        return sb.ToString();
    }
}
