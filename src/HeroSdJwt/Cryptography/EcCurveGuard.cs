using System.Security.Cryptography;

namespace HeroSdJwt.Cryptography;

// ES256 is defined on the named NIST P-256 curve, not on every 256-bit curve.
// Comparing OIDs also prevents secp256k1 keys from being relabelled as P-256 JWKs.
internal static class EcCurveGuard
{
    internal static bool IsP256(ECDsa key)
    {
        try
        {
            var curve = key.ExportParameters(false).Curve;
            return key.KeySize == 256 &&
                curve.IsNamed &&
                string.Equals(
                    curve.Oid?.Value,
                    ECCurve.NamedCurves.nistP256.Oid?.Value ?? "1.2.840.10045.3.1.7",
                    StringComparison.Ordinal);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }
}
