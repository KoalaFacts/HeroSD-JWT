using HeroSdJwt.Cryptography;
using HeroSdJwt.Primitives;
using System.Security.Cryptography.X509Certificates;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Zero-dependency pure ASN.1 DER TLV parser for extracting X.509 <c>subjectPublicKeyInfo</c>
/// and Subject Alternative Name (<c>2.5.29.17</c>) DNS/URI entries across all 6 core TFMs.
/// </summary>
internal static class X509DerHelper
{
    private const string SAN_EXTENSION_OID = "2.5.29.17";

    internal static X509Certificate2 LoadCertificate(byte[] derBytes)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(derBytes);
#else
        return new X509Certificate2(derBytes);
#endif
    }

    internal static ReadOnlySpan<byte> ExtractSubjectPublicKeyInfo(ReadOnlySpan<byte> certificateDer)
    {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        if (!TryReadTlv(certificateDer, out var certTag, out var certContent, out var certEnd) ||
            certTag != 0x30 || certEnd != certificateDer.Length)
        {
            throw new ArgumentException("Certificate is not a valid ASN.1 DER SEQUENCE.", nameof(certificateDer));
        }

        // tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
        if (!TryReadTlv(certContent, out var tbsTag, out var tbs, out _) || tbsTag != 0x30)
        {
            throw new ArgumentException("Certificate is missing a valid tbsCertificate SEQUENCE.", nameof(certificateDer));
        }

        var cursor = tbs;

        // Optional explicit [0] version (context-specific constructed tag 0xA0)
        if (!cursor.IsEmpty && cursor[0] == 0xA0)
        {
            if (!TrySkipTlv(ref cursor, 0xA0))
            {
                throw new ArgumentException("Certificate version field is malformed.", nameof(certificateDer));
            }
        }

        // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE)
        if (!TrySkipTlv(ref cursor, 0x02) ||
            !TrySkipTlv(ref cursor, 0x30) ||
            !TrySkipTlv(ref cursor, 0x30) ||
            !TrySkipTlv(ref cursor, 0x30) ||
            !TrySkipTlv(ref cursor, 0x30))
        {
            throw new ArgumentException("Certificate tbsCertificate structure is malformed.", nameof(certificateDer));
        }

        // subjectPublicKeyInfo (SEQUENCE) — return the complete TLV slice including tag and length.
        if (!TryReadTlv(cursor, out var spkiTag, out _, out var spkiTotalLength) || spkiTag != 0x30)
        {
            throw new ArgumentException("Certificate is missing a valid subjectPublicKeyInfo SEQUENCE.", nameof(certificateDer));
        }

        return cursor[..spkiTotalLength];
    }

    internal static (IReadOnlyList<string> DnsNames, IReadOnlyList<string> UriNames) ExtractSubjectAlternativeNames(
        X509Certificate2 certificate)
    {
        var dnsNames = new List<string>();
        var uriNames = new List<string>();

        foreach (var extension in certificate.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, SAN_EXTENSION_OID, StringComparison.Ordinal))
            {
                continue;
            }

            var raw = extension.RawData.AsSpan();
            if (!TryReadTlv(raw, out var seqTag, out var content, out var seqEnd) ||
                seqTag != 0x30 || seqEnd != raw.Length)
            {
                throw new ArgumentException("Subject Alternative Name extension is not a valid ASN.1 DER SEQUENCE.");
            }

            while (!content.IsEmpty)
            {
                if (!TryReadTlv(content, out var itemTag, out var itemValue, out var itemTotalLength))
                {
                    throw new ArgumentException("Subject Alternative Name entry is malformed.");
                }

                // [2] IMPLICIT IA5String dNSName (0x82)
                if (itemTag == 0x82)
                {
                    dnsNames.Add(ReadAsciiSan(itemValue, "dNSName"));
                }
                // [6] IMPLICIT IA5String uniformResourceIdentifier (0x86)
                else if (itemTag == 0x86)
                {
                    uriNames.Add(ReadAsciiSan(itemValue, "uniformResourceIdentifier"));
                }

                content = content[itemTotalLength..];
            }
        }

        return (dnsNames, uriNames);
    }

    internal static SdJwtVerificationKey CreateVerificationKey(
        ReadOnlySpan<byte> spkiDer,
        SignatureAlgorithm joseAlgorithm) => joseAlgorithm switch
        {
            SignatureAlgorithm.RS256 or SignatureAlgorithm.PS256 => SdJwtVerificationKey.FromRsa(spkiDer, joseAlgorithm),
            SignatureAlgorithm.ES256 or SignatureAlgorithm.ES384 or SignatureAlgorithm.ES512 => SdJwtVerificationKey.FromEcdsa(spkiDer, joseAlgorithm),
            SignatureAlgorithm.EdDSA => SdJwtVerificationKey.FromEd25519(spkiDer),
#if NET10_0_OR_GREATER
            SignatureAlgorithm.MLDSA65 or SignatureAlgorithm.MLDSA87 => SdJwtVerificationKey.FromMlDsa(spkiDer, joseAlgorithm),
#endif
            _ => throw new ArgumentException($"Unsupported JOSE signature algorithm for x5c verification: '{joseAlgorithm}'.", nameof(joseAlgorithm))
        };

    private static string ReadAsciiSan(ReadOnlySpan<byte> bytes, string kind)
    {
        if (bytes.IsEmpty)
        {
            throw new ArgumentException($"SAN {kind} entry cannot be empty.");
        }

        foreach (var b in bytes)
        {
            // Strict printable non-control IA5String ASCII (0x21..0x7E) — blocks NUL, whitespace, and non-ASCII homographs.
            if (b is < 0x21 or > 0x7E)
            {
                throw new ArgumentException($"SAN {kind} entry contains invalid characters.");
            }
        }

        return System.Text.Encoding.ASCII.GetString(bytes);
    }

    private static bool TrySkipTlv(ref ReadOnlySpan<byte> cursor, byte expectedTag)
    {
        if (!TryReadTlv(cursor, out var tag, out _, out var totalLength) || tag != expectedTag)
        {
            return false;
        }

        cursor = cursor[totalLength..];
        return true;
    }

    private static bool TryReadTlv(
        ReadOnlySpan<byte> data,
        out byte tag,
        out ReadOnlySpan<byte> value,
        out int totalLength)
    {
        tag = 0;
        value = default;
        totalLength = 0;

        if (data.Length < 2)
        {
            return false;
        }

        tag = data[0];
        var lenByte = data[1];
        int length;
        int headerLength;

        if ((lenByte & 0x80) == 0)
        {
            length = lenByte;
            headerLength = 2;
        }
        else
        {
            var numLenBytes = lenByte & 0x7F;
            // Reject indefinite length (0x80) and non-minimal / oversized length encodings.
            if (numLenBytes is 0 or > 4 || data.Length < 2 + numLenBytes)
            {
                return false;
            }

            // DER requires minimal length encoding (no leading zero byte; value >= 128).
            if (data[2] == 0)
            {
                return false;
            }

            length = 0;
            for (var i = 0; i < numLenBytes; i++)
            {
                length = (length << 8) | data[2 + i];
            }

            if (length < 128)
            {
                return false;
            }

            headerLength = 2 + numLenBytes;
        }

        if ((long)headerLength + length > data.Length)
        {
            return false;
        }

        totalLength = headerLength + length;
        value = data.Slice(headerLength, length);
        return true;
    }
}
