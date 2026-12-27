#if NETSTANDARD
#pragma warning disable IDE0130 // Namespace does not match folder structure
using System.Formats.Asn1;

namespace System.Security.Cryptography;

/// <summary>
/// Minimal pure managed DER ASN.1 SubjectPublicKeyInfo (RFC 5280) codec for
/// NIST P-256/P-384/P-521 ECDSA keys used by <c>EcPublicKeyConverter</c> and
/// <c>SdJwtVerifier</c> on .NET Standard 2.0/2.1.
/// </summary>
internal static class Asn1KeyExtensions
{
    private const string EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";
    private const string P256_OID = "1.2.840.10045.3.1.7";
    private const string P384_OID = "1.3.132.0.34";
    private const string P521_OID = "1.3.132.0.35";

    extension(ECDsa ecdsa)
    {
        internal void ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source, out int bytesRead)
        {
            try
            {
                var topReader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                bytesRead = topReader.ReadEncodedValue().Length;

                var reader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                var spki = reader.ReadSequence();

                var algorithm = spki.ReadSequence();
                if (algorithm.ReadObjectIdentifier() != EC_PUBLIC_KEY_OID)
                {
                    throw new CryptographicException("SubjectPublicKeyInfo does not use id-ecPublicKey.");
                }

                var curveOid = algorithm.ReadObjectIdentifier();
                algorithm.ThrowIfNotEmpty();

                var (curve, coordLen) = GetNamedCurveAndCoordinateLength(curveOid);

                var point = spki.ReadBitString(out var unusedBitCount);
                if (unusedBitCount != 0 || point.Length != 1 + (2 * coordLen) || point[0] != 0x04)
                {
                    throw new CryptographicException("EC public key must use uncompressed point encoding.");
                }

                spki.ThrowIfNotEmpty();

                var x = new byte[coordLen];
                var y = new byte[coordLen];
                Buffer.BlockCopy(point, 1, x, 0, coordLen);
                Buffer.BlockCopy(point, 1 + coordLen, y, 0, coordLen);

                ecdsa.ImportParameters(new ECParameters
                {
                    Curve = curve,
                    Q = new ECPoint { X = x, Y = y }
                });
            }
            catch (AsnContentException ex)
            {
                throw new CryptographicException("Invalid DER-encoded EC SubjectPublicKeyInfo.", ex);
            }
        }

        internal byte[] ExportSubjectPublicKeyInfo()
        {
            var parameters = ecdsa.ExportParameters(false);
            var curveOid = parameters.Curve.Oid?.Value
                ?? throw new CryptographicException("EC key must use a named curve.");
            var (_, coordLen) = GetNamedCurveAndCoordinateLength(curveOid);

            var x = parameters.Q.X ?? throw new CryptographicException("Missing EC public key X coordinate.");
            var y = parameters.Q.Y ?? throw new CryptographicException("Missing EC public key Y coordinate.");
            if (x.Length != coordLen || y.Length != coordLen)
            {
                throw new CryptographicException("Invalid EC public key coordinate length.");
            }

            var point = new byte[1 + (2 * coordLen)];
            point[0] = 0x04;
            Buffer.BlockCopy(x, 0, point, 1, coordLen);
            Buffer.BlockCopy(y, 0, point, 1 + coordLen, coordLen);

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(EC_PUBLIC_KEY_OID);
                    writer.WriteObjectIdentifier(curveOid);
                }

                writer.WriteBitString(point);
            }

            return writer.Encode();
        }
    }

    private static (ECCurve curve, int coordLen) GetNamedCurveAndCoordinateLength(string oid) =>
        oid switch
        {
            P256_OID => (ECCurve.NamedCurves.nistP256, 32),
            P384_OID => (ECCurve.NamedCurves.nistP384, 48),
            P521_OID => (ECCurve.NamedCurves.nistP521, 66),
            _ => throw new CryptographicException($"Unsupported EC curve OID '{oid}'.")
        };
}
#endif
