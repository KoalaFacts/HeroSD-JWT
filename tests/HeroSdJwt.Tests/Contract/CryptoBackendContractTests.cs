using HeroSdJwt.Cryptography;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace HeroSdJwt.Tests.Contract;

/// <summary>
/// Contract tests pinning <see cref="CryptoBackend"/> behavior across algorithms,
/// DER containers, curve guards, and error-vs-false semantics so a future swap to
/// the HeroCrypt NuGet package cannot silently weaken any security invariant.
/// </summary>
public class CryptoBackendContractTests
{
    private static readonly byte[] _sampleData = System.Text.Encoding.UTF8.GetBytes("header.payload");

    [Fact]
    public void Should_RoundTripHmacAlgorithms_AndRejectShortKeysOrBadSignatures()
    {
        var k256 = CryptoBackend.GenerateHmacKey(256);
        var s256 = CryptoBackend.SignHmacSha256(_sampleData, k256);
        Assert.True(CryptoBackend.VerifyHmacSha256(_sampleData, s256, k256));
        Assert.False(CryptoBackend.VerifyHmacSha256(_sampleData, s256, k256[..31]));
        Assert.False(CryptoBackend.VerifyHmacSha256(_sampleData, [.. s256[..31], (byte)(s256[31] ^ 0xFF)], k256));

        var k384 = CryptoBackend.GenerateHmacKey(384);
        var s384 = CryptoBackend.SignHmacSha384(_sampleData, k384);
        Assert.True(CryptoBackend.VerifyHmacSha384(_sampleData, s384, k384));
        Assert.False(CryptoBackend.VerifyHmacSha384(_sampleData, s384, k384[..47]));

        var k512 = CryptoBackend.GenerateHmacKey(512);
        var s512 = CryptoBackend.SignHmacSha512(_sampleData, k512);
        Assert.True(CryptoBackend.VerifyHmacSha512(_sampleData, s512, k512));
        Assert.False(CryptoBackend.VerifyHmacSha512(_sampleData, s512, k512[..63]));
    }

    [Fact]
    public void Should_RoundTripRsaPkcs1AndPss_AndEnforceMinimumKeySizeAndNoTrailingBytes()
    {
        var kp = CryptoBackend.GenerateRsaKeyPair(2048);

        var pkcs1Sig = CryptoBackend.SignRsa256(_sampleData, kp.PrivateKey, RSASignaturePadding.Pkcs1, "key");
        Assert.True(CryptoBackend.VerifyRsa256(_sampleData, pkcs1Sig, kp.PublicKey, RSASignaturePadding.Pkcs1));
        Assert.False(CryptoBackend.VerifyRsa256(_sampleData, [.. pkcs1Sig[..^1], (byte)(pkcs1Sig[^1] ^ 1)], kp.PublicKey, RSASignaturePadding.Pkcs1));

        var pssSig = CryptoBackend.SignRsa256(_sampleData, kp.PrivateKey, RSASignaturePadding.Pss, "key");
        Assert.True(CryptoBackend.VerifyRsa256(_sampleData, pssSig, kp.PublicKey, RSASignaturePadding.Pss));

        // Trailing bytes rejected on sign and verify.
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignRsa256(_sampleData, [.. kp.PrivateKey, 0x00], RSASignaturePadding.Pkcs1, "key"));
        Assert.False(CryptoBackend.VerifyRsa256(_sampleData, pkcs1Sig, [.. kp.PublicKey, 0x00], RSASignaturePadding.Pkcs1));

        // Weak 1024-bit RSA key throws ArgumentOutOfRangeException on sign and SdJwtException on verify.
        using var weak = RSA.Create(1024);
        var weakPriv = weak.ExportPkcs8PrivateKey();
        var weakPub = weak.ExportSubjectPublicKeyInfo();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CryptoBackend.SignRsa256(_sampleData, weakPriv, RSASignaturePadding.Pkcs1, "key"));
        var ex = Assert.Throws<SdJwtException>(() =>
            CryptoBackend.VerifyRsa256(_sampleData, pkcs1Sig, weakPub, RSASignaturePadding.Pkcs1));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
    }

    [Fact]
    public void Should_RoundTripEcdsaCurves_AndEnforceCurveOidNoTrailingBytesAndIeeeP1363()
    {
        var specs = new (ECCurve Curve, HashAlgorithmName Hash, string Oid, int SigLen, string Alg, string Name)[]
        {
            (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, CryptoBackend.P256_OID, 64, "ES256", "P-256 (secp256r1)"),
            (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, CryptoBackend.P384_OID, 96, "ES384", "P-384 (secp384r1)"),
            (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, CryptoBackend.P521_OID, 132, "ES512", "P-521 (secp521r1)"),
        };

        using var p256ForMismatch = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var p384ForMismatch = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        foreach (var s in specs)
        {
            using var ec = ECDsa.Create(s.Curve);
            var priv = ec.ExportPkcs8PrivateKey();
            var pub = ec.ExportSubjectPublicKeyInfo();

            var sig = CryptoBackend.SignEcdsa(_sampleData, priv, s.Hash, s.Oid, s.Alg, s.Name, "key");
            Assert.Equal(s.SigLen, sig.Length);
            Assert.True(CryptoBackend.VerifyEcdsa(_sampleData, sig, pub, s.Hash, s.Oid, s.SigLen, s.Alg, s.Name));

            // Tampered signature returns false.
            var tampered = (byte[])sig.Clone();
            tampered[^1] ^= 0xFF;
            Assert.False(CryptoBackend.VerifyEcdsa(_sampleData, tampered, pub, s.Hash, s.Oid, s.SigLen, s.Alg, s.Name));

            // DER signature rejected.
            var derSig = ec.SignData(_sampleData, s.Hash, DSASignatureFormat.Rfc3279DerSequence);
            Assert.False(CryptoBackend.VerifyEcdsa(_sampleData, derSig, pub, s.Hash, s.Oid, s.SigLen, s.Alg, s.Name));

            // Trailing bytes rejected.
            Assert.Throws<ArgumentException>(() =>
                CryptoBackend.SignEcdsa(_sampleData, [.. priv, 0x00], s.Hash, s.Oid, s.Alg, s.Name, "key"));
            Assert.False(CryptoBackend.VerifyEcdsa(_sampleData, sig, [.. pub, 0x00], s.Hash, s.Oid, s.SigLen, s.Alg, s.Name));

            // Curve mismatch throws ArgumentException on sign and SdJwtException on verify.
            var wrongEc = s.Oid == CryptoBackend.P256_OID ? p384ForMismatch : p256ForMismatch;
            Assert.Throws<ArgumentException>(() =>
                CryptoBackend.SignEcdsa(_sampleData, wrongEc.ExportPkcs8PrivateKey(), s.Hash, s.Oid, s.Alg, s.Name, "key"));
            var ex = Assert.Throws<SdJwtException>(() =>
                CryptoBackend.VerifyEcdsa(_sampleData, sig, wrongEc.ExportSubjectPublicKeyInfo(), s.Hash, s.Oid, s.SigLen, s.Alg, s.Name));
            Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
        }
    }

    [Fact]
    public void Should_SupportHolderEcdsaP256_WithBothSec1AndPkcs8()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sec1 = ec.ExportECPrivateKey();
        var pkcs8 = ec.ExportPkcs8PrivateKey();
        var pub = ec.ExportSubjectPublicKeyInfo();

        var sigFromSec1 = CryptoBackend.SignEcdsaP256Holder(_sampleData, sec1, "holderPrivateKey");
        var sigFromPkcs8 = CryptoBackend.SignEcdsaP256Holder(_sampleData, pkcs8, "holderPrivateKey");

        Assert.True(CryptoBackend.VerifyEcdsaP256Holder(_sampleData, sigFromSec1, pub));
        Assert.True(CryptoBackend.VerifyEcdsaP256Holder(_sampleData, sigFromPkcs8, pub));
        Assert.False(CryptoBackend.VerifyEcdsaP256Holder(_sampleData, sigFromSec1, [.. pub, 0x00]));
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignEcdsaP256Holder(_sampleData, [.. sec1, 0x00], "holderPrivateKey"));
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignEcdsaP256Holder(_sampleData, [.. pkcs8, 0x00], "holderPrivateKey"));
    }

    [Fact]
    public void Should_RoundTripEd25519_DeriveNonceFromSeed_AndRejectBadKeys()
    {
        var kp = CryptoBackend.GenerateEd25519KeyPair();
        var pub = kp.PublicKey;
        var expanded = kp.PrivateKey;
        Assert.Equal(64, expanded.Length);
        Assert.Equal(32, pub.Length);
        var seed = expanded[..32];
        var spki = BuildEd25519Spki(pub);
        var pkcs8 = BuildEd25519Pkcs8(seed);

        var sigFromSeed = CryptoBackend.SignEd25519(_sampleData, seed, "key");
        var sigFromExpanded = CryptoBackend.SignEd25519(_sampleData, expanded, "key");
        var sigFromPkcs8 = CryptoBackend.SignEd25519(_sampleData, pkcs8, "key");

        // Nonce prefix must always be derived from the 32-byte seed: mutating trailing 32 bytes must not alter signature.
        var mutatedExpanded = (byte[])expanded.Clone();
        mutatedExpanded[32] ^= 0xFF;
        mutatedExpanded[63] ^= 0xAA;
        var sigFromMutated = CryptoBackend.SignEd25519(_sampleData, mutatedExpanded, "key");

        Assert.Equal(sigFromSeed, sigFromExpanded);
        Assert.Equal(sigFromExpanded, sigFromPkcs8);
        Assert.Equal(sigFromExpanded, sigFromMutated);

        Assert.True(CryptoBackend.VerifyEd25519(_sampleData, sigFromExpanded, pub));
        Assert.True(CryptoBackend.VerifyEd25519(_sampleData, sigFromExpanded, spki));
        Assert.False(CryptoBackend.VerifyEd25519(_sampleData, [.. sigFromExpanded[..^1], (byte)(sigFromExpanded[^1] ^ 1)], pub));

        // Wrong public key length throws SdJwtException(InvalidInput).
        var ex = Assert.Throws<SdJwtException>(() =>
            CryptoBackend.VerifyEd25519(_sampleData, sigFromExpanded, pub[..31]));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);

        // Trailing bytes on RFC 8410 PKCS#8 private key or SPKI public key rejected.
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignEd25519(_sampleData, [.. pkcs8, 0x00], "key"));
        var spkiEx = Assert.Throws<SdJwtException>(() =>
            CryptoBackend.VerifyEd25519(_sampleData, sigFromExpanded, [.. spki, 0x00]));
        Assert.Equal(ErrorCode.InvalidInput, spkiEx.ErrorCode);
    }

#if NET10_0_OR_GREATER
    [Fact]
    public void Should_RoundTripMlDsa65And87_OrThrowPlatformNotSupported()
    {
        if (!HeroCrypt.Operations.MLDsaOperations.IsSupported())
        {
            Assert.Throws<PlatformNotSupportedException>(() => CryptoBackend.GenerateMlDsa65KeyPair());
            Assert.Throws<PlatformNotSupportedException>(() => CryptoBackend.GenerateMlDsa87KeyPair());
            return;
        }

        var kp65 = CryptoBackend.GenerateMlDsa65KeyPair();
        var sig65 = CryptoBackend.SignMlDsa65(_sampleData, kp65.PrivateKey, "key");
        Assert.Equal(3309, sig65.Length);
        Assert.True(CryptoBackend.VerifyMlDsa65(_sampleData, sig65, kp65.PublicKey));
        var tampered65 = (byte[])sig65.Clone();
        tampered65[^1] ^= 0xFF;
        Assert.False(CryptoBackend.VerifyMlDsa65(_sampleData, tampered65, kp65.PublicKey));
        Assert.False(CryptoBackend.VerifyMlDsa87(_sampleData, sig65, kp65.PublicKey));
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignMlDsa65(_sampleData, [.. kp65.PrivateKey, 0x00], "key"));
        Assert.False(CryptoBackend.VerifyMlDsa65(_sampleData, sig65, [.. kp65.PublicKey, 0x00]));

        var kp87 = CryptoBackend.GenerateMlDsa87KeyPair();
        var sig87 = CryptoBackend.SignMlDsa87(_sampleData, kp87.PrivateKey, "key");
        Assert.Equal(4627, sig87.Length);
        Assert.True(CryptoBackend.VerifyMlDsa87(_sampleData, sig87, kp87.PublicKey));
        var tampered87 = (byte[])sig87.Clone();
        tampered87[^1] ^= 0xFF;
        Assert.False(CryptoBackend.VerifyMlDsa87(_sampleData, tampered87, kp87.PublicKey));
        Assert.False(CryptoBackend.VerifyMlDsa65(_sampleData, sig87, kp87.PublicKey));
        Assert.Throws<ArgumentException>(() =>
            CryptoBackend.SignMlDsa87(_sampleData, [.. kp87.PrivateKey, 0x00], "key"));
        Assert.False(CryptoBackend.VerifyMlDsa87(_sampleData, sig87, [.. kp87.PublicKey, 0x00]));

        // Full SD-JWT issue + verify round-trip for MLDSA65 and MLDSA87.
        var issuer = TestHelpers.CreateIssuer();
        var verifier = TestHelpers.CreateVerifier();
        var claims = new Dictionary<string, object> { ["sub"] = "pqc-user", ["email"] = "pqc@example.test" };

        var sdJwt65 = issuer.CreateSdJwt(claims, ["email"], kp65.PrivateKey, Primitives.HashAlgorithm.Sha256, SignatureAlgorithm.MLDSA65);
        var result65 = verifier.VerifyPresentation(sdJwt65.ToCombinedFormat(), kp65.PublicKey);
        Assert.True(result65.IsValid);
        Assert.Equal("pqc@example.test", result65.DisclosedClaims["email"].GetString());

        var sdJwt87 = issuer.CreateSdJwt(claims, ["email"], kp87.PrivateKey, Primitives.HashAlgorithm.Sha256, SignatureAlgorithm.MLDSA87);
        var result87 = verifier.VerifyPresentation(sdJwt87.ToCombinedFormat(), kp87.PublicKey);
        Assert.True(result87.IsValid);
        Assert.Equal("pqc@example.test", result87.DisclosedClaims["email"].GetString());
    }
#endif

    private static byte[] BuildEd25519Pkcs8(byte[] seed)
    {
        var seedWriter = new AsnWriter(AsnEncodingRules.DER);
        seedWriter.WriteOctetString(seed);
        var wrappedSeed = seedWriter.Encode();

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(CryptoBackend.ED25519_OID);
            }

            writer.WriteOctetString(wrappedSeed);
        }

        return writer.Encode();
    }

    private static byte[] BuildEd25519Spki(byte[] rawPublicKey)
    {
        byte[] prefix = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00];
        return [.. prefix, .. rawPublicKey];
    }
}
