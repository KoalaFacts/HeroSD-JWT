using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Formats.Asn1;
using System.Reflection;
using System.Runtime.Loader;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HeroSdJwt.Tests.Integration;

/// <summary>
/// Loads the compiled <c>netstandard2.0</c> and <c>netstandard2.1</c> HeroSdJwt assemblies
/// in isolated collectible <see cref="AssemblyLoadContext"/> instances and verifies
/// bidirectional runtime interoperability with the current host target framework.
/// </summary>
public class NetStandardInteropTests
{
    public static TheoryData<string> NetStandardTargetFrameworks =>
    [
        "netstandard2.0",
        "netstandard2.1"
    ];

    [Theory]
    [MemberData(nameof(NetStandardTargetFrameworks))]
    public void Should_LoadExpectedTargetFrameworkAssembly(string tfm)
    {
        var (asm, ctx) = LoadCoreAssembly(tfm);
        try
        {
            var expectedPrefix = tfm == "netstandard2.0"
                ? ".NETStandard,Version=v2.0"
                : ".NETStandard,Version=v2.1";
            var actualFramework = asm.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName;
            Assert.Equal(expectedPrefix, actualFramework);
        }
        finally
        {
            ctx.Unload();
        }
    }

    [Theory]
    [MemberData(nameof(NetStandardTargetFrameworks))]
    public void Should_InteroperateBidirectionally_AcrossAllAlgorithms(string tfm)
    {
        var (nsAsm, nsCtx) = LoadCoreAssembly(tfm);
        try
        {
            var hostAsm = typeof(SdJwtIssuer).Assembly;

            var hmac256 = RandomNumberGenerator.GetBytes(32);
            var hmac384 = RandomNumberGenerator.GetBytes(48);
            var hmac512 = RandomNumberGenerator.GetBytes(64);

            using var rsa = RSA.Create(2048);
            var rsaPriv = rsa.ExportPkcs8PrivateKey();
            var rsaPub = rsa.ExportSubjectPublicKeyInfo();

            using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var p256Priv = p256.ExportPkcs8PrivateKey();
            var p256Pub = p256.ExportSubjectPublicKeyInfo();

            using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var p384Priv = p384.ExportPkcs8PrivateKey();
            var p384Pub = p384.ExportSubjectPublicKeyInfo();

            using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
            var p521Priv = p521.ExportPkcs8PrivateKey();
            var p521Pub = p521.ExportSubjectPublicKeyInfo();

            // Also verify keys generated inside the netstandard assembly itself.
            var (nsRsaPriv, nsRsaPub) = GenerateKeyPair(nsAsm, "GenerateRsaKeyPair", 2048);
            var (nsEcPriv, nsEcPub) = GenerateKeyPair(nsAsm, "GenerateEcdsaKeyPair");
            var (nsEdPriv, nsEdPub) = GenerateKeyPair(nsAsm, "GenerateEd25519KeyPair");

            // RFC 8410 DER PKCS#8 private key + 44-byte SPKI public key for Ed25519.
            var edPkcs8 = BuildEd25519Pkcs8(nsEdPriv[..32]);
            var edSpki = BuildEd25519Spki(nsEdPub);

            var cases = new (string Alg, byte[] SignKey, byte[] VerifyKey, bool Symmetric, bool KeyBinding)[]
            {
                ("HS256", hmac256, hmac256, true, false),
                ("HS384", hmac384, hmac384, true, false),
                ("HS512", hmac512, hmac512, true, false),
                ("RS256", rsaPriv, rsaPub, false, false),
                ("PS256", nsRsaPriv, nsRsaPub, false, false),
                ("ES256", p256Priv, p256Pub, false, false),
                ("ES256", nsEcPriv, nsEcPub, false, true),
                ("ES384", p384Priv, p384Pub, false, false),
                ("ES512", p521Priv, p521Pub, false, false),
                ("EdDSA", nsEdPriv, nsEdPub, false, false),
                ("EdDSA", edPkcs8, edSpki, false, false),
            };

            foreach (var c in cases)
            {
                var nsToken = IssueAndVerify(nsAsm, c.Alg, c.SignKey, c.VerifyKey, c.Symmetric, c.KeyBinding);
                VerifyWithAssembly(hostAsm, nsToken, c.VerifyKey, c.Symmetric, c.KeyBinding);

                var hostToken = IssueAndVerify(hostAsm, c.Alg, c.SignKey, c.VerifyKey, c.Symmetric, c.KeyBinding);
                VerifyWithAssembly(nsAsm, hostToken, c.VerifyKey, c.Symmetric, c.KeyBinding);
            }
        }
        finally
        {
            nsCtx.Unload();
        }
    }

    [Theory]
    [MemberData(nameof(NetStandardTargetFrameworks))]
    public void Should_InteroperateKeyBinding_WithSec1PrivateKey(string tfm)
    {
        var (nsAsm, nsCtx) = LoadCoreAssembly(tfm);
        try
        {
            var hostAsm = typeof(SdJwtIssuer).Assembly;

            using var issuerEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var issuerPriv = issuerEc.ExportPkcs8PrivateKey();
            var issuerPub = issuerEc.ExportSubjectPublicKeyInfo();

            using var holderEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var holderSec1Priv = holderEc.ExportECPrivateKey();
            var holderSpkiPub = holderEc.ExportSubjectPublicKeyInfo();

            var nsToken = IssueWithHolderKey(nsAsm, "ES256", issuerPriv, holderSec1Priv, holderSpkiPub);
            VerifyWithAssembly(hostAsm, nsToken, issuerPub, symmetric: false, withKeyBinding: true);

            var hostToken = IssueWithHolderKey(hostAsm, "ES256", issuerPriv, holderSec1Priv, holderSpkiPub);
            VerifyWithAssembly(nsAsm, hostToken, issuerPub, symmetric: false, withKeyBinding: true);
        }
        finally
        {
            nsCtx.Unload();
        }
    }

    [Theory]
    [MemberData(nameof(NetStandardTargetFrameworks))]
    public void Should_EnforceAsn1AndCryptoNegativeChecks(string tfm)
    {
        var (nsAsm, nsCtx) = LoadCoreAssembly(tfm);
        try
        {
            using var rsa = RSA.Create(2048);
            var rsaPriv = rsa.ExportPkcs8PrivateKey();
            var rsaPub = rsa.ExportSubjectPublicKeyInfo();

            using var weakRsa = RSA.Create(1024);
            var weakRsaPriv = weakRsa.ExportPkcs8PrivateKey();
            var weakRsaPub = weakRsa.ExportSubjectPublicKeyInfo();

            using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var p256Priv = p256.ExportPkcs8PrivateKey();
            var p256Sec1 = p256.ExportECPrivateKey();
            var p256Pub = p256.ExportSubjectPublicKeyInfo();

            using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var p384Priv = p384.ExportPkcs8PrivateKey();
            var p384Pub = p384.ExportSubjectPublicKeyInfo();

            var rsaToken = IssueAndVerify(nsAsm, "RS256", rsaPriv, rsaPub, symmetric: false, withKeyBinding: false);
            var es256Token = IssueAndVerify(nsAsm, "ES256", p256Priv, p256Pub, symmetric: false, withKeyBinding: false);

            // Trailing bytes on PKCS#8 / SEC1 / SPKI must be rejected.
            Assert.Throws<TargetInvocationException>(() =>
                IssueAndVerify(nsAsm, "RS256", [.. rsaPriv, 0x00], rsaPub, symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                VerifyWithAssembly(nsAsm, rsaToken, [.. rsaPub, 0x00], symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                IssueAndVerify(nsAsm, "ES256", [.. p256Priv, 0x00], p256Pub, symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                VerifyWithAssembly(nsAsm, es256Token, [.. p256Pub, 0x00], symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                IssueWithHolderKey(nsAsm, "ES256", p256Priv, [.. p256Sec1, 0x00], p256Pub));

            // Cross-curve confusion must be rejected.
            Assert.Throws<TargetInvocationException>(() =>
                IssueAndVerify(nsAsm, "ES256", p384Priv, p384Pub, symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                VerifyWithAssembly(nsAsm, es256Token, p384Pub, symmetric: false, withKeyBinding: false));
            Assert.Throws<TargetInvocationException>(() =>
                IssueAndVerify(nsAsm, "ES384", p256Priv, p256Pub, symmetric: false, withKeyBinding: false));

            // Weak 1024-bit RSA keys must be rejected for signing and verification.
            Assert.Throws<TargetInvocationException>(() =>
                IssueAndVerify(nsAsm, "RS256", weakRsaPriv, weakRsaPub, symmetric: false, withKeyBinding: false));
            var forgedWeakToken = CreateJwtWithRawRsa(weakRsa, "RS256");
            Assert.Throws<TargetInvocationException>(() =>
                VerifyWithAssembly(nsAsm, forgedWeakToken, weakRsaPub, symmetric: false, withKeyBinding: false));

            // DER-encoded ECDSA signature must be rejected (only IEEE P1363 raw R||S is accepted).
            var derEs256Token = CreateEs256JwtWithDerSignature(p256);
            Assert.Throws<TargetInvocationException>(() =>
                VerifyWithAssembly(nsAsm, derEs256Token, p256Pub, symmetric: false, withKeyBinding: false));
        }
        finally
        {
            nsCtx.Unload();
        }
    }

    [Theory]
    [MemberData(nameof(NetStandardTargetFrameworks))]
    public async Task Should_RunStatefulPolyfills_JtiCacheAndRevocationStore(string tfm)
    {
        var (nsAsm, nsCtx) = LoadCoreAssembly(tfm);
        try
        {
            // InMemoryJtiCache exercises #if NETSTANDARD RemoveExpiredEntries.
            var replayOptsType = nsAsm.GetType("HeroSdJwt.Verification.ReplayProtection.ReplayProtectionOptions")!;
            var replayOpts = Activator.CreateInstance(replayOptsType)!;
            replayOptsType.GetProperty("Enabled")!.SetValue(replayOpts, true);

            using var jtiCache = (IDisposable)Activator.CreateInstance(
                nsAsm.GetType("HeroSdJwt.Verification.ReplayProtection.InMemoryJtiCache")!, replayOpts)!;
            var tryAddMethod = jtiCache.GetType().GetMethod("TryAddAsync")!;

            var first = await (Task<bool>)tryAddMethod.Invoke(
                jtiCache, ["https://issuer.example", "jti-dup", TimeSpan.FromSeconds(30), CancellationToken.None])!;
            var duplicate = await (Task<bool>)tryAddMethod.Invoke(
                jtiCache, ["https://issuer.example", "jti-dup", TimeSpan.FromSeconds(30), CancellationToken.None])!;
            Assert.True(first);
            Assert.False(duplicate);

            // Add short-lived marker, let it expire, then add again to exercise expiry sweep.
            var expiring = await (Task<bool>)tryAddMethod.Invoke(
                jtiCache, ["https://issuer.example", "jti-exp", TimeSpan.FromMilliseconds(20), CancellationToken.None])!;
            Assert.True(expiring);
            await Task.Delay(50, TestContext.Current.CancellationToken);
            var reAdded = await (Task<bool>)tryAddMethod.Invoke(
                jtiCache, ["https://issuer.example", "jti-exp", TimeSpan.FromSeconds(30), CancellationToken.None])!;
            Assert.True(reAdded);

            // InMemoryRevocationStore exercises PeriodicTimer polyfill on netstandard2.0/2.1.
            using var revStore = (IDisposable)Activator.CreateInstance(
                nsAsm.GetType("HeroSdJwt.Verification.Revocation.InMemoryRevocationStore")!)!;
            await (Task)revStore.GetType().GetMethod("RevokeJtiAsync")!.Invoke(
                revStore, ["rev-1", DateTimeOffset.UtcNow.AddMinutes(5), CancellationToken.None])!;
            var isRevoked = await (Task<bool>)revStore.GetType().GetMethod("IsJtiRevokedAsync")!.Invoke(
                revStore, ["rev-1", CancellationToken.None])!;
            var isNotRevoked = await (Task<bool>)revStore.GetType().GetMethod("IsJtiRevokedAsync")!.Invoke(
                revStore, ["rev-unknown", CancellationToken.None])!;
            Assert.True(isRevoked);
            Assert.False(isNotRevoked);
        }
        finally
        {
            nsCtx.Unload();
        }
    }

    private static (Assembly Asm, AssemblyLoadContext Ctx) LoadCoreAssembly(string tfm)
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "ns-interop", tfm);
        var dllPath = Path.Combine(dir, "HeroSdJwt.dll");
        Assert.True(File.Exists(dllPath), $"Expected compiled assembly at '{dllPath}'.");

        var ctx = new NetStandardAssemblyLoadContext($"HeroSdJwt-{tfm}-{Guid.NewGuid():N}", dir);
        var asm = ctx.LoadFromAssemblyPath(dllPath);
        var heroCryptAsm = ctx.LoadFromAssemblyName(new AssemblyName("HeroCrypt"));
        Assert.StartsWith(Path.GetFullPath(dir), Path.GetFullPath(heroCryptAsm.Location), StringComparison.OrdinalIgnoreCase);

        return (asm, ctx);
    }

    private sealed class NetStandardAssemblyLoadContext(string name, string baseDirectory)
        : AssemblyLoadContext(name, isCollectible: true)
    {
        protected override Assembly? Load(AssemblyName assemblyName)
        {
            if (assemblyName.Name is "HeroSdJwt" or "HeroCrypt")
            {
                var isolated = Path.Combine(baseDirectory, $"{assemblyName.Name}.dll");
                return File.Exists(isolated) ? LoadFromAssemblyPath(isolated) : null;
            }

            // Let the host runtime provide in-box BCL assemblies (matching real .NET 8+
            // NuGet consumption and preventing a netstandard2.0 System.Buffers.dll copy
            // from registering a duplicate ArrayPoolEventSource with the same GUID).
            try
            {
                return Default.LoadFromAssemblyName(assemblyName);
            }
            catch (Exception ex) when (ex is FileNotFoundException or FileLoadException)
            {
                var candidate = Path.Combine(baseDirectory, $"{assemblyName.Name}.dll");
                return File.Exists(candidate) ? LoadFromAssemblyPath(candidate) : null;
            }
        }
    }

    private static (byte[] PrivateKey, byte[] PublicKey) GenerateKeyPair(Assembly asm, string methodName, params object[] args)
    {
        var keyGenType = asm.GetType("HeroSdJwt.Cryptography.KeyGenerator")!;
        var keyGen = keyGenType.GetField("Instance")!.GetValue(null)!;
        var method = keyGenType.GetMethod(methodName)!;
        var kp = method.Invoke(keyGen, args.Length == 0 ? null : args)!;
        return (
            (byte[])kp.GetType().GetProperty("PrivateKey")!.GetValue(kp)!,
            (byte[])kp.GetType().GetProperty("PublicKey")!.GetValue(kp)!);
    }

    private static string IssueAndVerify(
        Assembly asm, string algName, byte[] signKey, byte[] verifyKey, bool symmetric, bool withKeyBinding)
    {
        byte[]? holderPriv = null;
        byte[]? holderPub = null;
        if (withKeyBinding)
        {
            (holderPriv, holderPub) = GenerateKeyPair(asm, "GenerateEcdsaKeyPair");
        }

        var encoded = IssueWithHolderKey(asm, algName, signKey, holderPriv, holderPub);
        VerifyWithAssembly(asm, encoded, verifyKey, symmetric, withKeyBinding);
        return encoded;
    }

    private static string IssueWithHolderKey(
        Assembly asm, string algName, byte[] signKey, byte[]? holderPriv, byte[]? holderPub)
    {
        var issuer = Activator.CreateInstance(
            asm.GetType("HeroSdJwt.Issuance.SdJwtIssuer")!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Issuance.DisclosureGenerator")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Issuance.DigestCalculator")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Cryptography.EcPublicKeyConverter")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Cryptography.JwtSigner")!)!)!;

        var hashEnum = asm.GetType("HeroSdJwt.Primitives.HashAlgorithm")!;
        var sigEnum = asm.GetType("HeroSdJwt.Primitives.SignatureAlgorithm")!;

        var claims = new Dictionary<string, object>
        {
            ["sub"] = "ns-user",
            ["email"] = "ns@example.test",
            ["degrees"] = new[] { "BS", "MS", "PhD" },
            ["address"] = new Dictionary<string, object> { ["street"] = "1 Main", ["city"] = "Sydney" }
        };

        var createMethod = issuer.GetType().GetMethods().Single(m => m.Name == "CreateSdJwt" && m.GetParameters().Length == 9);
        var sdJwt = createMethod.Invoke(issuer, [
            claims,
            new[] { "email", "degrees[2]", "address.city" },
            signKey,
            Enum.Parse(hashEnum, "Sha256"),
            Enum.Parse(sigEnum, algName),
            holderPub,
            2,
            "kid-ns",
            true
        ])!;

        var presenter = Activator.CreateInstance(asm.GetType("HeroSdJwt.Presentation.SdJwtPresenter")!)!;
        string? kbJwt = null;
        if (holderPriv is not null)
        {
            var basePresObj = presenter.GetType().GetMethod("CreatePresentation")!.Invoke(
                presenter, [sdJwt, new[] { "email", "degrees[2]", "address.city" }, null])!;
            var basePresStr = (string)presenter.GetType().GetMethod("FormatPresentation")!.Invoke(presenter, [basePresObj])!;
            var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePresStr)));

            var kbGen = Activator.CreateInstance(asm.GetType("HeroSdJwt.KeyBinding.KeyBindingGenerator")!)!;
            kbJwt = (string)kbGen.GetType().GetMethod(
                "CreateKeyBindingJwt",
                [typeof(byte[]), typeof(string), typeof(string), typeof(string)])!.Invoke(
                kbGen, [holderPriv, sdHash, "https://rp.example", "nonce-123"])!;
        }

        var presObj = presenter.GetType().GetMethod("CreatePresentation")!.Invoke(
            presenter, [sdJwt, new[] { "email", "degrees[2]", "address.city" }, kbJwt])!;
        return (string)presenter.GetType().GetMethod("FormatPresentation")!.Invoke(presenter, [presObj])!;
    }

    private static void VerifyWithAssembly(Assembly asm, string encoded, byte[] verifyKey, bool symmetric, bool withKeyBinding)
    {
        var optsType = asm.GetType("HeroSdJwt.Verification.SdJwtVerificationOptions")!;
        var opts = Activator.CreateInstance(optsType)!;
        var keyTypeEnum = asm.GetType("HeroSdJwt.Primitives.VerificationKeyType")!;
        optsType.GetProperty("ExpectedKeyType")!.SetValue(opts, Enum.Parse(keyTypeEnum, symmetric ? "Symmetric" : "Asymmetric"));
        if (withKeyBinding)
        {
            optsType.GetProperty("RequireKeyBinding")!.SetValue(opts, true);
            optsType.GetProperty("ExpectedKeyBindingAudience")!.SetValue(opts, "https://rp.example");
            optsType.GetProperty("ExpectedNonce")!.SetValue(opts, "nonce-123");
        }

        var verifier = Activator.CreateInstance(
            asm.GetType("HeroSdJwt.Verification.SdJwtVerifier")!,
            opts,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Cryptography.EcPublicKeyConverter")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Verification.SignatureValidator")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Verification.DigestValidator")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.KeyBinding.KeyBindingValidator")!)!,
            Activator.CreateInstance(asm.GetType("HeroSdJwt.Verification.ClaimValidator")!)!,
            null,
            null)!;

        var verifyMethod = verifier.GetType().GetMethods()
            .Single(m => m.Name == "VerifyPresentation" &&
                         m.GetParameters()[0].ParameterType == typeof(string) &&
                         m.GetParameters()[1].ParameterType == typeof(byte[]));
        var result = verifyMethod.Invoke(verifier, [encoded, verifyKey, null])!;
        Assert.True((bool)result.GetType().GetProperty("IsValid")!.GetValue(result)!);

        var disclosed = result.GetType().GetProperty("DisclosedClaims")!.GetValue(result)!;
        var indexer = disclosed.GetType().GetProperty("Item")!;
        var emailElem = indexer.GetValue(disclosed, ["email"])!;
        Assert.Equal("ns@example.test", emailElem.GetType().GetMethod("GetString")!.Invoke(emailElem, null));

        var extType = asm.GetType("HeroSdJwt.Extensions.ExtensionsToVerificationResult")!;
        var deg = extType.GetMethod("GetDisclosedArray")!.Invoke(null, [result, "degrees"])!;
        var degVal = deg.GetType().GetProperty("Value")?.GetValue(deg) ?? deg;
        Assert.Equal(3, (int)degVal.GetType().GetMethod("GetArrayLength")!.Invoke(degVal, null)!);
        var degIndexer = degVal.GetType().GetProperty("Item", [typeof(int)])!;
        var deg2 = degIndexer.GetValue(degVal, [2])!;
        Assert.Equal("PhD", deg2.GetType().GetMethod("GetString")!.Invoke(deg2, null));

        var addr = extType.GetMethod("GetDisclosedObject")!.Invoke(null, [result, "address"])!;
        var addrVal = addr.GetType().GetProperty("Value")?.GetValue(addr) ?? addr;
        var getProperty = addrVal.GetType().GetMethod("GetProperty", [typeof(string)])!;
        var cityElem = getProperty.Invoke(addrVal, ["city"])!;
        Assert.Equal("Sydney", cityElem.GetType().GetMethod("GetString")!.Invoke(cityElem, null));
    }

    private static string CreateJwtWithRawRsa(RSA rsa, string alg)
    {
        var header = Base64UrlEncoder.Encode($$"""{"alg":"{{alg}}","typ":"JWT"}""");
        var exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();
        var payload = Base64UrlEncoder.Encode($$"""{"sub":"weak","exp":{{exp}}}""");
        var signingInput = $"{header}.{payload}";
        var sig = rsa.SignData(System.Text.Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64UrlEncoder.Encode(sig)}~";
    }

    private static string CreateEs256JwtWithDerSignature(ECDsa ecdsa)
    {
        var header = Base64UrlEncoder.Encode(/*lang=json,strict*/ """{"alg":"ES256","typ":"JWT"}""");
        var exp = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();
        var payload = Base64UrlEncoder.Encode($$"""{"sub":"der","exp":{{exp}}}""");
        var signingInput = $"{header}.{payload}";
        var derSig = ecdsa.SignData(
            System.Text.Encoding.ASCII.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
        return $"{signingInput}.{Base64UrlEncoder.Encode(derSig)}~";
    }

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
                writer.WriteObjectIdentifier("1.3.101.112");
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
