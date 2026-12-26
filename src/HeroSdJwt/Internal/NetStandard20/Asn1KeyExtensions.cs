#if NETSTANDARD2_0
#pragma warning disable IDE0130 // Namespace does not match folder structure
using System.Formats.Asn1;
using System.Numerics;

namespace System.Security.Cryptography;

/// <summary>
/// Pure managed DER ASN.1 SubjectPublicKeyInfo (RFC 5280) and PKCS#8 PrivateKeyInfo (RFC 5208)
/// codecs for RSA and NIST P-256/P-384/P-521 ECDSA keys on .NET Standard 2.0.
/// </summary>
internal static class Asn1KeyExtensions
{
    private const string RSA_OID = "1.2.840.113549.1.1.1";
    private const string EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";
    private const string P256_OID = "1.2.840.10045.3.1.7";
    private const string P384_OID = "1.3.132.0.34";
    private const string P521_OID = "1.3.132.0.35";

    extension(RSA rsa)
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
                if (algorithm.ReadObjectIdentifier() != RSA_OID)
                {
                    throw new CryptographicException("SubjectPublicKeyInfo does not use the RSA OID.");
                }

                algorithm.ReadNull();
                algorithm.ThrowIfNotEmpty();

                var keyBits = spki.ReadBitString(out var unusedBitCount);
                if (unusedBitCount != 0)
                {
                    throw new CryptographicException("Invalid RSA public key BIT STRING padding.");
                }

                spki.ThrowIfNotEmpty();

                var keyReader = new AsnReader(keyBits, AsnEncodingRules.DER);
                var rsaPublicKey = keyReader.ReadSequence();
                var modulus = ReadPositiveUnsignedInteger(rsaPublicKey);
                var exponent = ReadPositiveUnsignedInteger(rsaPublicKey);
                rsaPublicKey.ThrowIfNotEmpty();
                keyReader.ThrowIfNotEmpty();

                rsa.ImportParameters(new RSAParameters
                {
                    Modulus = modulus,
                    Exponent = exponent
                });
            }
            catch (AsnContentException ex)
            {
                throw new CryptographicException("Invalid DER-encoded RSA SubjectPublicKeyInfo.", ex);
            }
        }

        internal byte[] ExportSubjectPublicKeyInfo()
        {
            var parameters = rsa.ExportParameters(false);
            var keyWriter = new AsnWriter(AsnEncodingRules.DER);
            using (keyWriter.PushSequence())
            {
                WriteUnsignedInteger(keyWriter, parameters.Modulus);
                WriteUnsignedInteger(keyWriter, parameters.Exponent);
            }

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(RSA_OID);
                    writer.WriteNull();
                }

                writer.WriteBitString(keyWriter.Encode());
            }

            return writer.Encode();
        }

        internal void ImportPkcs8PrivateKey(ReadOnlySpan<byte> source, out int bytesRead)
        {
            byte[]? keyOctets = null;
            byte[]? d = null;
            byte[]? p = null;
            byte[]? q = null;
            byte[]? dp = null;
            byte[]? dq = null;
            byte[]? inverseQ = null;
            try
            {
                var topReader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                bytesRead = topReader.ReadEncodedValue().Length;

                var reader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                var privateKeyInfo = reader.ReadSequence();
                if (!privateKeyInfo.TryReadInt32(out var version) || version != 0)
                {
                    throw new CryptographicException("Unsupported PKCS#8 PrivateKeyInfo version.");
                }

                var algorithm = privateKeyInfo.ReadSequence();
                if (algorithm.ReadObjectIdentifier() != RSA_OID)
                {
                    throw new CryptographicException("PKCS#8 key does not use the RSA OID.");
                }

                algorithm.ReadNull();
                algorithm.ThrowIfNotEmpty();

                keyOctets = privateKeyInfo.ReadOctetString();
                if (privateKeyInfo.HasData && privateKeyInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    _ = privateKeyInfo.ReadEncodedValue();
                }

                privateKeyInfo.ThrowIfNotEmpty();

                var keyReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
                var rsaPrivateKey = keyReader.ReadSequence();
                if (!rsaPrivateKey.TryReadInt32(out var pkcs1Version) || pkcs1Version != 0)
                {
                    throw new CryptographicException("Unsupported PKCS#1 RSAPrivateKey version.");
                }

                var modulus = ReadPositiveUnsignedInteger(rsaPrivateKey);
                var modulusLength = modulus.Length;
                var halfModulusLength = (modulusLength + 1) / 2;

                var exponent = ReadPositiveUnsignedInteger(rsaPrivateKey);
                d = ReadFixedUnsignedInteger(rsaPrivateKey, modulusLength);
                p = ReadFixedUnsignedInteger(rsaPrivateKey, halfModulusLength);
                q = ReadFixedUnsignedInteger(rsaPrivateKey, halfModulusLength);
                dp = ReadFixedUnsignedInteger(rsaPrivateKey, halfModulusLength);
                dq = ReadFixedUnsignedInteger(rsaPrivateKey, halfModulusLength);
                inverseQ = ReadFixedUnsignedInteger(rsaPrivateKey, halfModulusLength);
                rsaPrivateKey.ThrowIfNotEmpty();
                keyReader.ThrowIfNotEmpty();

                rsa.ImportParameters(new RSAParameters
                {
                    Modulus = modulus,
                    Exponent = exponent,
                    D = d,
                    P = p,
                    Q = q,
                    DP = dp,
                    DQ = dq,
                    InverseQ = inverseQ
                });
            }
            catch (AsnContentException ex)
            {
                throw new CryptographicException("Invalid DER-encoded RSA PKCS#8 PrivateKeyInfo.", ex);
            }
            finally
            {
                Zero(keyOctets);
                Zero(d);
                Zero(p);
                Zero(q);
                Zero(dp);
                Zero(dq);
                Zero(inverseQ);
            }
        }

        internal byte[] ExportPkcs8PrivateKey()
        {
            var parameters = rsa.ExportParameters(true);
            byte[]? keyBytes = null;
            try
            {
                var keyWriter = new AsnWriter(AsnEncodingRules.DER);
                using (keyWriter.PushSequence())
                {
                    keyWriter.WriteInteger(0);
                    WriteUnsignedInteger(keyWriter, parameters.Modulus);
                    WriteUnsignedInteger(keyWriter, parameters.Exponent);
                    WriteUnsignedInteger(keyWriter, parameters.D);
                    WriteUnsignedInteger(keyWriter, parameters.P);
                    WriteUnsignedInteger(keyWriter, parameters.Q);
                    WriteUnsignedInteger(keyWriter, parameters.DP);
                    WriteUnsignedInteger(keyWriter, parameters.DQ);
                    WriteUnsignedInteger(keyWriter, parameters.InverseQ);
                }

                keyBytes = keyWriter.Encode();

                var writer = new AsnWriter(AsnEncodingRules.DER);
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(RSA_OID);
                        writer.WriteNull();
                    }

                    writer.WriteOctetString(keyBytes);
                }

                return writer.Encode();
            }
            finally
            {
                Zero(keyBytes);
                Zero(parameters.D);
                Zero(parameters.P);
                Zero(parameters.Q);
                Zero(parameters.DP);
                Zero(parameters.DQ);
                Zero(parameters.InverseQ);
            }
        }
    }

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

        internal void ImportPkcs8PrivateKey(ReadOnlySpan<byte> source, out int bytesRead)
        {
            byte[]? keyOctets = null;
            byte[]? d = null;
            try
            {
                var topReader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                bytesRead = topReader.ReadEncodedValue().Length;

                var reader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
                var privateKeyInfo = reader.ReadSequence();
                if (!privateKeyInfo.TryReadInt32(out var version) || version != 0)
                {
                    throw new CryptographicException("Unsupported PKCS#8 PrivateKeyInfo version.");
                }

                var algorithm = privateKeyInfo.ReadSequence();
                if (algorithm.ReadObjectIdentifier() != EC_PUBLIC_KEY_OID)
                {
                    throw new CryptographicException("PKCS#8 key does not use id-ecPublicKey.");
                }

                var curveOid = algorithm.ReadObjectIdentifier();
                algorithm.ThrowIfNotEmpty();

                keyOctets = privateKeyInfo.ReadOctetString();
                if (privateKeyInfo.HasData && privateKeyInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    _ = privateKeyInfo.ReadEncodedValue();
                }

                privateKeyInfo.ThrowIfNotEmpty();

                var (curve, coordLen) = GetNamedCurveAndCoordinateLength(curveOid);

                var parameters = ImportRfc5915EcPrivateKey(keyOctets, curve, coordLen, curveOid, out _);
                ecdsa.ImportParameters(parameters);
            }
            catch (AsnContentException ex)
            {
                throw new CryptographicException("Invalid DER-encoded EC PKCS#8 PrivateKeyInfo.", ex);
            }
            finally
            {
                Zero(keyOctets);
                Zero(d);
            }
        }

        internal void ImportECPrivateKey(ReadOnlySpan<byte> source, out int bytesRead)
        {
            try
            {
                var raw = source.ToArray();
                var topReader = new AsnReader(raw, AsnEncodingRules.DER);
                bytesRead = topReader.ReadEncodedValue().Length;

                // Peek optional [0] named curve OID inside RFC 5915 ECPrivateKey.
                var ecReader = new AsnReader(raw, AsnEncodingRules.DER);
                var ecPrivateKey = ecReader.ReadSequence();
                if (!ecPrivateKey.TryReadInt32(out var ecVersion) || ecVersion != 1)
                {
                    throw new CryptographicException("Unsupported RFC 5915 ECPrivateKey version.");
                }

                var rawD = ecPrivateKey.ReadOctetString();
                Zero(rawD);
                if (!ecPrivateKey.HasData || !ecPrivateKey.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    throw new CryptographicException("SEC 1 ECPrivateKey must specify a named curve OID.");
                }

                var optParams = ecPrivateKey.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                var curveOid = optParams.ReadObjectIdentifier();
                optParams.ThrowIfNotEmpty();
                var (curve, coordLen) = GetNamedCurveAndCoordinateLength(curveOid);

                var parameters = ImportRfc5915EcPrivateKey(raw, curve, coordLen, curveOid, out _);
                try
                {
                    ecdsa.ImportParameters(parameters);
                }
                finally
                {
                    Zero(parameters.D);
                }
            }
            catch (AsnContentException ex)
            {
                throw new CryptographicException("Invalid DER-encoded SEC 1 ECPrivateKey.", ex);
            }
        }

        internal byte[] ExportPkcs8PrivateKey()
        {
            var parameters = ecdsa.ExportParameters(true);
            byte[]? ecPrivateKeyBytes = null;
            try
            {
                var curveOid = parameters.Curve.Oid?.Value
                    ?? throw new CryptographicException("EC key must use a named curve.");
                var (_, coordLen) = GetNamedCurveAndCoordinateLength(curveOid);

                var x = parameters.Q.X ?? throw new CryptographicException("Missing EC public key X coordinate.");
                var y = parameters.Q.Y ?? throw new CryptographicException("Missing EC public key Y coordinate.");
                var d = parameters.D ?? throw new CryptographicException("Missing EC private key scalar D.");
                if (x.Length != coordLen || y.Length != coordLen || d.Length != coordLen)
                {
                    throw new CryptographicException("Invalid EC key parameter length.");
                }

                var point = new byte[1 + (2 * coordLen)];
                point[0] = 0x04;
                Buffer.BlockCopy(x, 0, point, 1, coordLen);
                Buffer.BlockCopy(y, 0, point, 1 + coordLen, coordLen);

                var ecWriter = new AsnWriter(AsnEncodingRules.DER);
                using (ecWriter.PushSequence())
                {
                    ecWriter.WriteInteger(1);
                    ecWriter.WriteOctetString(d);
                    using (ecWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                    {
                        ecWriter.WriteBitString(point);
                    }
                }

                ecPrivateKeyBytes = ecWriter.Encode();

                var writer = new AsnWriter(AsnEncodingRules.DER);
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(EC_PUBLIC_KEY_OID);
                        writer.WriteObjectIdentifier(curveOid);
                    }

                    writer.WriteOctetString(ecPrivateKeyBytes);
                }

                return writer.Encode();
            }
            finally
            {
                Zero(ecPrivateKeyBytes);
                Zero(parameters.D);
            }
        }

        internal byte[] SignData(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm) =>
            ecdsa.SignData(data.ToArray(), hashAlgorithm);

        internal bool VerifyData(
            byte[] data,
            byte[] signature,
            HashAlgorithmName hashAlgorithm,
            DSASignatureFormat signatureFormat)
        {
            if (signatureFormat != DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            {
                throw new NotSupportedException("Only IEEE P1363 signature format is supported on .NET Standard 2.0.");
            }

            // ECDsa.VerifyData on .NET Standard 2.0 / .NET Core / .NET Framework CNG uses IEEE P1363 raw R||S.
            return ecdsa.VerifyData(data, signature, hashAlgorithm);
        }

        internal bool VerifyData(
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature,
            HashAlgorithmName hashAlgorithm,
            DSASignatureFormat signatureFormat)
        {
            if (signatureFormat != DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
            {
                throw new NotSupportedException("Only IEEE P1363 signature format is supported on .NET Standard 2.0.");
            }

            return ecdsa.VerifyData(data.ToArray(), signature.ToArray(), hashAlgorithm);
        }
    }

    private static ECParameters ImportRfc5915EcPrivateKey(
        byte[] keyOctets, ECCurve curve, int coordLen, string expectedCurveOid, out int bytesRead)
    {
        var topReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
        bytesRead = topReader.ReadEncodedValue().Length;

        var ecReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
        var ecPrivateKey = ecReader.ReadSequence();
        if (!ecPrivateKey.TryReadInt32(out var ecVersion) || ecVersion != 1)
        {
            throw new CryptographicException("Unsupported RFC 5915 ECPrivateKey version.");
        }

        var rawD = ecPrivateKey.ReadOctetString();
        if (rawD.Length == 0 || rawD.Length > coordLen)
        {
            Zero(rawD);
            throw new CryptographicException("Invalid EC private scalar length.");
        }

        var d = new byte[coordLen];
        Buffer.BlockCopy(rawD, 0, d, coordLen - rawD.Length, rawD.Length);
        Zero(rawD);

        if (ecPrivateKey.HasData && ecPrivateKey.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
        {
            var optParams = ecPrivateKey.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
            var innerCurveOid = optParams.ReadObjectIdentifier();
            optParams.ThrowIfNotEmpty();
            if (innerCurveOid != expectedCurveOid)
            {
                Zero(d);
                throw new CryptographicException("ECPrivateKey curve OID does not match expected curve OID.");
            }
        }

        ECPoint q = default;
        if (ecPrivateKey.HasData && ecPrivateKey.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
        {
            var pubKeySeq = ecPrivateKey.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
            var point = pubKeySeq.ReadBitString(out var unusedBitCount);
            pubKeySeq.ThrowIfNotEmpty();
            if (unusedBitCount != 0 || point.Length != 1 + (2 * coordLen) || point[0] != 0x04)
            {
                Zero(d);
                throw new CryptographicException("Invalid EC public key point inside ECPrivateKey.");
            }

            var x = new byte[coordLen];
            var y = new byte[coordLen];
            Buffer.BlockCopy(point, 1, x, 0, coordLen);
            Buffer.BlockCopy(point, 1 + coordLen, y, 0, coordLen);
            q = new ECPoint { X = x, Y = y };
        }

        ecPrivateKey.ThrowIfNotEmpty();
        ecReader.ThrowIfNotEmpty();

        var parameters = new ECParameters { Curve = curve, D = d };
        if (q.X is not null)
        {
            parameters.Q = q;
        }

        return parameters;
    }

    private static (ECCurve curve, int coordLen) GetNamedCurveAndCoordinateLength(string oid) =>
        oid switch
        {
            P256_OID => (ECCurve.NamedCurves.nistP256, 32),
            P384_OID => (ECCurve.NamedCurves.nistP384, 48),
            P521_OID => (ECCurve.NamedCurves.nistP521, 66),
            _ => throw new CryptographicException($"Unsupported EC curve OID '{oid}'.")
        };

    private static byte[] ReadPositiveUnsignedInteger(AsnReader reader)
    {
        var value = reader.ReadInteger();
        if (value <= BigInteger.Zero)
        {
            throw new CryptographicException("ASN.1 integer must be positive.");
        }

        var raw = value.ToByteArray();
        Array.Reverse(raw); // Convert little-endian two's complement to big-endian.
        if (raw.Length > 1 && raw[0] == 0x00)
        {
            var trimmed = new byte[raw.Length - 1];
            Buffer.BlockCopy(raw, 1, trimmed, 0, trimmed.Length);
            return trimmed;
        }

        return raw;
    }

    private static byte[] ReadFixedUnsignedInteger(AsnReader reader, int fixedLength)
    {
        var value = ReadPositiveUnsignedInteger(reader);
        if (value.Length == fixedLength)
        {
            return value;
        }

        if (value.Length > fixedLength)
        {
            Zero(value);
            throw new CryptographicException("ASN.1 integer exceeds expected fixed width.");
        }

        var padded = new byte[fixedLength];
        Buffer.BlockCopy(value, 0, padded, fixedLength - value.Length, value.Length);
        Zero(value);
        return padded;
    }

    private static void WriteUnsignedInteger(AsnWriter writer, byte[] bigEndianUnsigned)
    {
        // Strip redundant leading zeros while keeping a single 0x00 sign byte if high bit is set.
        var start = 0;
        while (start < bigEndianUnsigned.Length - 1 && bigEndianUnsigned[start] == 0)
        {
            start++;
        }

        var length = bigEndianUnsigned.Length - start;
        var needsSignByte = (bigEndianUnsigned[start] & 0x80) != 0;
        var encoded = new byte[length + (needsSignByte ? 1 : 0)];
        try
        {
            Buffer.BlockCopy(bigEndianUnsigned, start, encoded, needsSignByte ? 1 : 0, length);
            writer.WriteInteger(encoded);
        }
        finally
        {
            Zero(encoded);
        }
    }

    private static void Zero(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}
#endif
