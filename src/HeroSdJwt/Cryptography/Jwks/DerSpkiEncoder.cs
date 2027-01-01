namespace HeroSdJwt.Cryptography.Jwks;

/// <summary>
/// Minimal, AOT-safe ASN.1 DER SubjectPublicKeyInfo (SPKI) encoder with zero external
/// dependencies across all target frameworks (<c>netstandard2.0</c> through <c>net11.0</c>).
/// </summary>
internal static class DerSpkiEncoder
{
    // Pre-encoded DER OID TLVs (tag 0x06, length, value):
    // id-ecPublicKey: 1.2.840.10045.2.1
    private static readonly byte[] _ecPublicKeyOid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    // secp256r1 (P-256): 1.2.840.10045.3.1.7
    private static readonly byte[] _p256Oid = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    // secp384r1 (P-384): 1.3.132.0.34
    private static readonly byte[] _p384Oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
    // secp521r1 (P-521): 1.3.132.0.35
    private static readonly byte[] _p521Oid = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];
    // rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    private static readonly byte[] _rsaAlgorithmId =
    [
        0x30, 0x0D,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
        0x05, 0x00
    ];

    public static byte[] EncodeEcPublicKeySpki(string curveName, ReadOnlySpan<byte> x, ReadOnlySpan<byte> y)
    {
        var curveOid = curveName switch
        {
            "P-256" => _p256Oid,
            "P-384" => _p384Oid,
            "P-521" => _p521Oid,
            _ => throw new ArgumentException($"Unsupported EC curve '{curveName}'.", nameof(curveName))
        };

        var algContentLength = _ecPublicKeyOid.Length + curveOid.Length;
        var pointLength = 1 + x.Length + y.Length; // 0x04 || x || y
        var bitStringContentLength = 1 + pointLength; // 0x00 unused bits || point
        var spkiContentLength =
            1 + GetLengthFieldSize(algContentLength) + algContentLength +
            1 + GetLengthFieldSize(bitStringContentLength) + bitStringContentLength;

        var totalLength = 1 + GetLengthFieldSize(spkiContentLength) + spkiContentLength;
        var der = new byte[totalLength];
        var pos = 0;

        // Outer SEQUENCE (SubjectPublicKeyInfo)
        der[pos++] = 0x30;
        WriteLength(der, ref pos, spkiContentLength);

        // AlgorithmIdentifier SEQUENCE { id-ecPublicKey, curveOid }
        der[pos++] = 0x30;
        WriteLength(der, ref pos, algContentLength);
        _ecPublicKeyOid.CopyTo(der, pos);
        pos += _ecPublicKeyOid.Length;
        curveOid.CopyTo(der, pos);
        pos += curveOid.Length;

        // subjectPublicKey BIT STRING (0 unused bits, uncompressed EC point)
        der[pos++] = 0x03;
        WriteLength(der, ref pos, bitStringContentLength);
        der[pos++] = 0x00;
        der[pos++] = 0x04;
        x.CopyTo(der.AsSpan(pos));
        pos += x.Length;
        y.CopyTo(der.AsSpan(pos));

        return der;
    }

    public static byte[] EncodeRsaPublicKeySpki(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent)
    {
        var modPad = (modulus[0] & 0x80) != 0 ? 1 : 0;
        var expPad = (exponent[0] & 0x80) != 0 ? 1 : 0;

        var modContentLength = modPad + modulus.Length;
        var expContentLength = expPad + exponent.Length;
        var rsaPubKeyContentLength =
            1 + GetLengthFieldSize(modContentLength) + modContentLength +
            1 + GetLengthFieldSize(expContentLength) + expContentLength;
        var rsaPubKeyTotalLength = 1 + GetLengthFieldSize(rsaPubKeyContentLength) + rsaPubKeyContentLength;
        var bitStringContentLength = 1 + rsaPubKeyTotalLength;
        var spkiContentLength =
            _rsaAlgorithmId.Length +
            1 + GetLengthFieldSize(bitStringContentLength) + bitStringContentLength;

        var totalLength = 1 + GetLengthFieldSize(spkiContentLength) + spkiContentLength;
        var der = new byte[totalLength];
        var pos = 0;

        // Outer SEQUENCE (SubjectPublicKeyInfo)
        der[pos++] = 0x30;
        WriteLength(der, ref pos, spkiContentLength);

        // AlgorithmIdentifier (rsaEncryption + NULL)
        _rsaAlgorithmId.CopyTo(der, pos);
        pos += _rsaAlgorithmId.Length;

        // subjectPublicKey BIT STRING
        der[pos++] = 0x03;
        WriteLength(der, ref pos, bitStringContentLength);
        der[pos++] = 0x00;

        // RSAPublicKey SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        der[pos++] = 0x30;
        WriteLength(der, ref pos, rsaPubKeyContentLength);

        der[pos++] = 0x02;
        WriteLength(der, ref pos, modContentLength);
        if (modPad == 1)
        {
            der[pos++] = 0x00;
        }
        modulus.CopyTo(der.AsSpan(pos));
        pos += modulus.Length;

        der[pos++] = 0x02;
        WriteLength(der, ref pos, expContentLength);
        if (expPad == 1)
        {
            der[pos++] = 0x00;
        }
        exponent.CopyTo(der.AsSpan(pos));

        return der;
    }

    private static int GetLengthFieldSize(int length)
    {
        if (length < 0x80)
        {
            return 1;
        }
        if (length <= 0xFF)
        {
            return 2;
        }
        if (length <= 0xFFFF)
        {
            return 3;
        }
        return 4;
    }

    private static void WriteLength(byte[] buffer, ref int pos, int length)
    {
        if (length < 0x80)
        {
            buffer[pos++] = (byte)length;
        }
        else if (length <= 0xFF)
        {
            buffer[pos++] = 0x81;
            buffer[pos++] = (byte)length;
        }
        else if (length <= 0xFFFF)
        {
            buffer[pos++] = 0x82;
            buffer[pos++] = (byte)(length >> 8);
            buffer[pos++] = (byte)length;
        }
        else
        {
            buffer[pos++] = 0x83;
            buffer[pos++] = (byte)(length >> 16);
            buffer[pos++] = (byte)(length >> 8);
            buffer[pos++] = (byte)length;
        }
    }
}
