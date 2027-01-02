// Native AOT consumer smoke verification against local HeroSD-JWT and HeroSD-JWT.AspNetCore nupkgs.
// Usage: node smoke_native_aot.ts VERSION
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+)?$/;

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function runDotnet(args: string[]): void {
  execFileSync("dotnet", args, { stdio: "inherit" });
}

const [version] = process.argv.slice(2);
if (!version || !VERSION_RE.test(version)) {
  console.error("Provide a valid semver version (X.Y.Z or X.Y.Z-prerelease)");
  process.exit(1);
}

const cwd = process.cwd();
const packageDir = path.join(cwd, "src", "HeroSdJwt", "bin", "Release");
const aspNetCorePackageDir = path.join(cwd, "src", "HeroSdJwt.AspNetCore", "bin", "Release");
const corePackage = path.join(packageDir, `HeroSD-JWT.${version}.nupkg`);
const aspNetCorePackage = path.join(aspNetCorePackageDir, `HeroSD-JWT.AspNetCore.${version}.nupkg`);

if (!existsSync(corePackage)) {
  console.error(`Missing: ${corePackage}`);
  process.exit(1);
}
if (!existsSync(aspNetCorePackage)) {
  console.error(`Missing: ${aspNetCorePackage}`);
  process.exit(1);
}

const exeSuffix = process.platform === "win32" ? ".exe" : "";
const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-aot-smoke-"));

try {
  const nugetConfig = path.join(tmp, "NuGet.Config");
  writeFileSync(
    nugetConfig,
    `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="packed-core" value="${escapeXml(packageDir)}" />
    <add key="packed-aspnetcore" value="${escapeXml(aspNetCorePackageDir)}" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="packed-core">
      <package pattern="HeroSD-JWT" />
    </packageSource>
    <packageSource key="packed-aspnetcore">
      <package pattern="HeroSD-JWT.AspNetCore" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
`,
    "utf8",
  );

  // ---------------------------------------------------------------------------
  // Consumer 1: HeroSD-JWT core (all 9 algorithms, WithClaim<T>, handles, Span kid)
  // ---------------------------------------------------------------------------
  const coreDir = path.join(tmp, "aot-consumer");
  const coreCsproj = path.join(coreDir, "aot-consumer.csproj");
  const coreOut = path.join(tmp, "out");
  runDotnet(["new", "console", "--framework", "net11.0", "--output", coreDir, "--no-restore"]);
  writeFileSync(
    coreCsproj,
    `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <PublishAot>true</PublishAot>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <TrimmerSingleWarn>false</TrimmerSingleWarn>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HeroSD-JWT" Version="${version}" />
  </ItemGroup>
</Project>
`,
    "utf8",
  );

  writeFileSync(
    path.join(coreDir, "Program.cs"),
    `using HeroSdJwt.Cryptography;
using HeroSdJwt.Cryptography.Jwks;
using HeroSdJwt.Diagnostics;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Serialization;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

var keyGen = KeyGenerator.Instance;
var hmac256 = keyGen.GenerateHmacKey(256);
var hmac384 = keyGen.GenerateHmacKey(384);
var hmac512 = keyGen.GenerateHmacKey(512);
var rsaKp = keyGen.GenerateRsaKeyPair(2048);
var ec256Kp = keyGen.GenerateEcdsaKeyPair();
using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
var ec384Priv = p384.ExportPkcs8PrivateKey();
var ec384Pub = p384.ExportSubjectPublicKeyInfo();
using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
var ec521Priv = p521.ExportPkcs8PrivateKey();
var ec521Pub = p521.ExportSubjectPublicKeyInfo();
var edKp = keyGen.GenerateEd25519KeyPair();
var holderKp = keyGen.GenerateEcdsaKeyPair();

using var metaDoc = JsonDocument.Parse("""{"tier":"gold"}""");
var issuer = new SdJwtIssuer(
    new DisclosureGenerator(),
    new DigestCalculator(),
    new EcPublicKeyConverter(),
    new JwtSigner());
var presenter = new SdJwtPresenter();

var cases = new (SignatureAlgorithm Alg, byte[] SignKey, byte[] VerifyKey, bool Sym, bool Kb)[]
{
    (SignatureAlgorithm.HS256, hmac256, hmac256, true, false),
    (SignatureAlgorithm.HS384, hmac384, hmac384, true, false),
    (SignatureAlgorithm.HS512, hmac512, hmac512, true, false),
    (SignatureAlgorithm.RS256, rsaKp.PrivateKey, rsaKp.PublicKey, false, false),
    (SignatureAlgorithm.PS256, rsaKp.PrivateKey, rsaKp.PublicKey, false, false),
    (SignatureAlgorithm.ES256, ec256Kp.PrivateKey, ec256Kp.PublicKey, false, true),
    (SignatureAlgorithm.ES384, ec384Priv, ec384Pub, false, false),
    (SignatureAlgorithm.ES512, ec521Priv, ec521Pub, false, false),
    (SignatureAlgorithm.EdDSA, edKp.PrivateKey, edKp.PublicKey, false, false),
};

foreach (var c in cases)
{
    var claims = new Dictionary<string, object>
    {
        ["sub"] = "aot-user",
        ["email"] = "aot@example.test",
        ["id"] = Guid.NewGuid(),
        ["ts"] = DateTimeOffset.UtcNow,
        ["meta"] = metaDoc.RootElement.Clone(),
        ["degrees"] = new[] { "BS", "MS", "PhD" },
        ["address"] = new Dictionary<string, object>
        {
            ["city"] = "Sydney",
            ["geo"] = new Dictionary<string, object> { ["lat"] = -33.8688, ["lng"] = 151.2093 }
        }
    };

    var issued = issuer.CreateSdJwt(
        claims,
        ["email", "id", "ts", "meta", "degrees[2]", "address.city", "address.geo.lat"],
        c.SignKey,
        HeroSdJwt.Primitives.HashAlgorithm.Sha256,
        c.Alg,
        c.Kb ? holderKp.PublicKey : null,
        decoyDigestCount: 2,
        keyId: "kid-aot");

    string? kbJwt = null;
    if (c.Kb)
    {
        var basePres = presenter.FormatPresentation(
            presenter.CreatePresentation(issued, ["email", "id", "ts", "meta", "degrees[2]", "address.city", "address.geo.lat"]));
        var sdHash = HeroSdJwt.Encoding.Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
        kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderKp.PrivateKey, sdHash, "https://rp.example", "nonce-aot");
    }

    var encoded = presenter.FormatPresentation(
        presenter.CreatePresentation(issued, ["email", "id", "ts", "meta", "degrees[2]", "address.city", "address.geo.lat"], kbJwt));

    var verifier = new SdJwtVerifier(
        new SdJwtVerificationOptions
        {
            ExpectedKeyType = c.Sym ? VerificationKeyType.Symmetric : VerificationKeyType.Asymmetric,
            RequireKeyBinding = c.Kb,
            ExpectedKeyBindingAudience = c.Kb ? "https://rp.example" : null,
            ExpectedNonce = c.Kb ? "nonce-aot" : null
        },
        new EcPublicKeyConverter(),
        new SignatureValidator(),
        new DigestValidator(),
        new KeyBindingValidator(),
        new ClaimValidator());

    var result = verifier.VerifyPresentation(encoded, c.VerifyKey);
    if (!result.IsValid || result.DisclosedClaims["email"].GetString() != "aot@example.test")
        throw new InvalidOperationException($"AOT verification failed for {c.Alg}");
    if (result.GetDisclosedArray("degrees")?[2].GetString() != "PhD")
        throw new InvalidOperationException($"AOT array reconstruction failed for {c.Alg}");
    if (result.GetDisclosedObject("address")?.GetProperty("geo").GetProperty("lat").GetDouble() != -33.8688)
        throw new InvalidOperationException($"AOT nested reconstruction failed for {c.Alg}");
    Console.WriteLine($"PASS AOT: {c.Alg} (kb={c.Kb})");
}

// Source-generated JsonTypeInfo<T> + reusable key handles + Span kid resolver + zeroization.
using var hsSign = SdJwtSigningKey.FromHmac(hmac256, SignatureAlgorithm.HS256);
using var hsVerify = SdJwtVerificationKey.FromHmac(hmac256, SignatureAlgorithm.HS256);
using var rsaSign = SdJwtSigningKey.FromRsa(rsaKp.PrivateKey, SignatureAlgorithm.RS256);
using var rsaVerify = SdJwtVerificationKey.FromRsa(rsaKp.PublicKey, SignatureAlgorithm.RS256);
using var esSign = SdJwtSigningKey.FromEcdsa(ec256Kp.PrivateKey, SignatureAlgorithm.ES256);
using var esVerify = SdJwtVerificationKey.FromEcdsa(ec256Kp.PublicKey, SignatureAlgorithm.ES256);
using var edSign = SdJwtSigningKey.FromEd25519(edKp.PrivateKey);
using var edVerify = SdJwtVerificationKey.FromEd25519(edKp.PublicKey);
using var holderSign = SdJwtSigningKey.FromEcdsa(holderKp.PrivateKey, SignatureAlgorithm.ES256);
using var holderVerify = SdJwtVerificationKey.FromEcdsa(holderKp.PublicKey, SignatureAlgorithm.ES256);

var handleBuilder = SdJwtIssuerBuilder.Create()
    .WithClaim("sub", "aot-typed-user")
    .WithClaim("profile", new AotProfile("platinum", 9), AotJsonContext.Default.AotProfile)
    .MakeSelective("profile")
    .WithKeyId("kid-handle")
    .WithKeyBinding(holderKp.PublicKey)
    .SignWith(esSign);
var typedSdJwt = handleBuilder.Build();
handleBuilder.ClearSigningKey();

var typedBase = presenter.FormatPresentation(presenter.CreatePresentation(typedSdJwt, ["profile"]));
var typedSdHash = HeroSdJwt.Encoding.Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(typedBase)));
var typedKbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderSign, typedSdHash, "https://rp.example", "nonce-handle");
if (!new KeyBindingValidator().ValidateKeyBinding(typedKbJwt.AsSpan(), holderVerify, typedSdHash.AsSpan(), "https://rp.example".AsSpan(), "nonce-handle".AsSpan()))
    throw new InvalidOperationException("AOT KeyBinding handle validation failed");

var typedPres = presenter.FormatPresentation(presenter.CreatePresentation(typedSdJwt, ["profile"], typedKbJwt));
var handleVerifier = SdJwtVerifierBuilder.Create()
    .WithExpectedKeyType(VerificationKeyType.Asymmetric)
    .RequireKeyBinding()
    .WithExpectedKeyBindingAudience("https://rp.example")
    .WithExpectedNonce("nonce-handle")
    .Build();
var typedResult = await handleVerifier.VerifyPresentationAsync(typedPres, esVerify);
if (!typedResult.IsValid || typedResult.DisclosedClaims["profile"].GetProperty("Tier").GetString() != "platinum")
    throw new InvalidOperationException("AOT WithClaim<T> / handle verification failed");

var sigValidator = new SignatureValidator();
foreach (var pair in new (SdJwtSigningKey Sign, SdJwtVerificationKey Verify, string Kid)[]
{
    (hsSign, hsVerify, "k-hs"),
    (rsaSign, rsaVerify, "k-rs"),
    (edSign, edVerify, "k-ed"),
})
{
    var jwt = new JwtSigner().CreateJwt(new Dictionary<string, object> { ["sub"] = "h" }, pair.Sign, pair.Kid);
    if (!sigValidator.VerifyJwtSignature(jwt.AsSpan(), kid => kid.SequenceEqual(pair.Kid.AsSpan()) ? pair.Verify : null))
        throw new InvalidOperationException($"AOT Span kid resolver failed for {pair.Kid}");
}

var disposableKp = keyGen.GenerateEd25519KeyPair();
disposableKp.ZeroPrivateKey();
if (disposableKp.PrivateKey.Any(static b => b != 0))
    throw new InvalidOperationException("KeyPair.ZeroPrivateKey failed");

using var jtiCache = new InMemoryJtiCache(new ReplayProtectionOptions { Enabled = true });
if (!await jtiCache.TryAddAsync("iss", "j1", TimeSpan.FromSeconds(30), CancellationToken.None) ||
    await jtiCache.TryAddAsync("iss", "j1", TimeSpan.FromSeconds(30), CancellationToken.None))
    throw new InvalidOperationException("AOT InMemoryJtiCache check failed");

using var revStore = new InMemoryRevocationStore();
await revStore.RevokeJtiAsync("rev-1", DateTimeOffset.UtcNow.AddMinutes(5), CancellationToken.None);
if (!await revStore.IsJtiRevokedAsync("rev-1", CancellationToken.None))
    throw new InvalidOperationException("AOT InMemoryRevocationStore check failed");

var edJwks = "{\\"keys\\":[{\\"kty\\":\\"OKP\\",\\"kid\\":\\"jwks-ed\\",\\"use\\":\\"sig\\",\\"alg\\":\\"EdDSA\\",\\"crv\\":\\"Ed25519\\",\\"x\\":\\"" + HeroSdJwt.Encoding.Base64UrlEncoder.Encode(edKp.PublicKey) + "\\"}]}";
using var jwksDoc = JwksParser.Parse(edJwks);
if (!jwksDoc.TryGetVerificationKey("jwks-ed".AsSpan(), out var jwksKey) || jwksKey is null)
    throw new InvalidOperationException("AOT JwksParser check failed");

var vcStatusUri = "https://status.aot.example/lists/1";
var vcStatusJwt = StatusListToken.Create(
    vcStatusUri,
    [TokenStatus.Valid, TokenStatus.Invalid],
    bits: 2,
    esSign,
    issuer: "https://issuer.aot.example",
    expiresAt: DateTimeOffset.UtcNow.AddHours(1));
var vcSdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("iss", "https://issuer.aot.example")
    .WithClaim("sub", "vc-aot-user")
    .WithClaim("given_name", "Ada")
    .WithVerifiableCredentialType("https://credentials.aot.example/identity")
    .WithStatusListReference(vcStatusUri, index: 0)
    .MakeSelective("given_name")
    .SignWith(esSign)
    .Build();
var vcPres = presenter.FormatPresentation(presenter.CreatePresentation(vcSdJwt, ["given_name"]));
var vcVerifier = new SdJwtVcVerifier(
    new SdJwtVcVerificationOptions
    {
        ExpectedVct = "https://credentials.aot.example/identity",
        RequireStatusCheck = true,
        CoreOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Asymmetric,
            ExpectedIssuer = "https://issuer.aot.example"
        }
    },
    new StaticStatusListProvider(vcStatusJwt));
var vcResult = await vcVerifier.VerifyAsync(vcPres, esVerify);
if (!vcResult.IsValid || vcResult.TokenStatus != TokenStatus.Valid || vcResult.DisclosedClaims["given_name"].GetString() != "Ada")
    throw new InvalidOperationException("AOT SD-JWT VC / StatusList verification failed");

// RFC 9901 §8 Flattened & General multi-signature JSON serialization under Native AOT.
var jsonPres = presenter.CreatePresentation(vcSdJwt, ["given_name"]);
var flattenedJson = SdJwtJsonSerializer.SerializeFlattened(jsonPres);
var generalJson = SdJwtJsonSerializer.CreateGeneral(jsonPres, [edSign]);
var jsonCoreVerifier = SdJwtVerifierBuilder.Create()
    .WithExpectedKeyType(VerificationKeyType.Asymmetric)
    .WithExpectedIssuer("https://issuer.aot.example")
    .Build();
var flatRes = await SdJwtJsonSerializer.VerifyAsync(flattenedJson, jsonCoreVerifier, esVerify);
var genRes = await SdJwtJsonSerializer.VerifyAsync(generalJson, jsonCoreVerifier, [esVerify, edVerify]);
if (!flatRes.IsValid || !genRes.IsValid)
    throw new InvalidOperationException("AOT RFC 9901 JSON serialization verification failed");

// JOSE x5c X.509 certificate chain validation under Native AOT.
var nowAot = DateTimeOffset.UtcNow;
using var rootKeyAot = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var rootReqAot = new CertificateRequest("CN=AOT Root CA", rootKeyAot, HashAlgorithmName.SHA256);
rootReqAot.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
rootReqAot.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
using var rootCertAot = rootReqAot.CreateSelfSigned(nowAot.AddDays(-1), nowAot.AddDays(30));

using var leafKeyAot = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var leafReqAot = new CertificateRequest("CN=issuer.aot.example", leafKeyAot, HashAlgorithmName.SHA256);
leafReqAot.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
leafReqAot.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
var sanAot = new SubjectAlternativeNameBuilder();
sanAot.AddUri(new Uri("https://issuer.aot.example"));
leafReqAot.CertificateExtensions.Add(sanAot.Build());
var serialAot = RandomNumberGenerator.GetBytes(16);
serialAot[0] &= 0x7F;
using var leafCertAot = leafReqAot.Create(rootCertAot, nowAot.AddHours(-1), nowAot.AddDays(7), serialAot);

using var leafSignAot = SdJwtSigningKey.FromEcdsa(leafKeyAot.ExportPkcs8PrivateKey(), SignatureAlgorithm.ES256);
var x5cSdJwt = SdJwtIssuerBuilder.Create()
    .WithClaim("iss", "https://issuer.aot.example")
    .WithVerifiableCredentialType("https://credentials.aot.example/x5c")
    .WithX509CertificateChain([leafCertAot])
    .SignWith(leafSignAot)
    .Build();
var x5cPres = presenter.FormatPresentation(presenter.CreatePresentation(x5cSdJwt, []));
var x5cVerifier = new SdJwtVcVerifier(new SdJwtVcVerificationOptions
{
    ExpectedVct = "https://credentials.aot.example/x5c",
    X5cValidation = new X5cValidationOptions
    {
        TrustedRootCertificates = [rootCertAot],
        ReferenceTimeUtc = nowAot
    }
});
var x5cRes = await x5cVerifier.VerifyWithX5cAsync(x5cPres);
if (!x5cRes.IsValid)
    throw new InvalidOperationException("AOT x5c verification failed");

// Zero-dependency BCL Meter telemetry under Native AOT.
long aotVerificationCount = 0;
using (var listener = new MeterListener())
{
    listener.InstrumentPublished = (instrument, l) =>
    {
        if (instrument.Meter.Name == SdJwtTelemetry.METER_NAME && instrument.Name == "herosdjwt.verification.total")
            l.EnableMeasurementEvents(instrument);
    };
    listener.SetMeasurementEventCallback<long>((_, measurement, _, _) => Interlocked.Add(ref aotVerificationCount, measurement));
    listener.Start();
    if (!verifierAotCheck(coreVerifier: null))
        throw new InvalidOperationException("AOT telemetry check failed");
}
if (aotVerificationCount < 1)
    throw new InvalidOperationException("Expected at least one herosdjwt.verification.total measurement under Native AOT");

bool verifierAotCheck(object? coreVerifier)
{
    _ = coreVerifier;
    var tPres = presenter.FormatPresentation(presenter.CreatePresentation(vcSdJwt, ["given_name"]));
    var tVerifier = SdJwtVerifierBuilder.Create()
        .WithExpectedKeyType(VerificationKeyType.Asymmetric)
        .WithExpectedIssuer("https://issuer.aot.example")
        .Build();
    return tVerifier.VerifyPresentation(tPres.AsSpan(), esVerify).IsValid;
}

Console.WriteLine("NATIVE AOT CORE SMOKE TEST PASSED!");

internal sealed class StaticStatusListProvider(string token) : IStatusListProvider
{
    public ValueTask<string> GetStatusListTokenAsync(Uri statusListUri, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(token);
}

internal sealed record AotProfile(string Tier, int Level);

[JsonSerializable(typeof(AotProfile))]
internal sealed partial class AotJsonContext : JsonSerializerContext;
`,
    "utf8",
  );

  runDotnet(["restore", coreCsproj, "--configfile", nugetConfig]);
  runDotnet(["publish", coreCsproj, "--configuration", "Release", "--no-restore", "--output", coreOut]);
  execFileSync(path.join(coreOut, `aot-consumer${exeSuffix}`), [], { stdio: "inherit" });

  // ---------------------------------------------------------------------------
  // Consumer 2: HeroSD-JWT.AspNetCore (DI, auth options, atomic replay & revocation)
  // ---------------------------------------------------------------------------
  const aspNetDir = path.join(tmp, "aot-aspnetcore-consumer");
  const aspNetCsproj = path.join(aspNetDir, "aot-aspnetcore-consumer.csproj");
  const aspNetOut = path.join(tmp, "out-aspnetcore");
  runDotnet(["new", "web", "--framework", "net11.0", "--output", aspNetDir, "--no-restore"]);
  writeFileSync(
    aspNetCsproj,
    `<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <PublishAot>true</PublishAot>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <TrimmerSingleWarn>false</TrimmerSingleWarn>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HeroSD-JWT" Version="${version}" />
    <PackageReference Include="HeroSD-JWT.AspNetCore" Version="${version}" />
  </ItemGroup>
</Project>
`,
    "utf8",
  );

  writeFileSync(
    path.join(aspNetDir, "Program.cs"),
    `using HeroSdJwt.AspNetCore.Authentication;
using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.AspNetCore.Verification.ReplayProtection;
using HeroSdJwt.AspNetCore.Verification.Revocation;
using HeroSdJwt.AspNetCore.Verification.StatusList;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.Revocation;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;
using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;

var keyGen = KeyGenerator.Instance;
var issuerKp = keyGen.GenerateEcdsaKeyPair();
var holderKp = keyGen.GenerateEcdsaKeyPair();

var builder = WebApplication.CreateSlimBuilder(args);
builder.Services.AddSingleton<IDistributedCache, InMemoryAtomicCache>();
builder.Services
    .AddSdJwtServices()
    .AddSdJwtDistributedReplayProtection()
    .AddSdJwtDistributedRevocation()
    .AddSdJwtJwksKeyResolver(opts =>
    {
        opts.JwksUri = new Uri("https://issuer.aot.example/.well-known/jwks.json");
        opts.AllowedHosts = ["issuer.aot.example"];
    })
    .AddSdJwtHttpStatusListProvider(opts =>
    {
        opts.AllowedHosts = ["status.aot.example"];
    });

builder.Services.AddAuthentication().AddSdJwt(options =>
{
    options.FallbackKey = issuerKp.PublicKey;
    options.VerificationOptions = new SdJwtVerificationOptions
    {
        ExpectedKeyType = VerificationKeyType.Asymmetric,
        ExpectedIssuer = "https://issuer.aot.example",
        RequireKeyBinding = true,
        ExpectedKeyBindingAudience = "https://rp.aot.example",
        ExpectedNonce = "nonce-aspnetcore-aot"
    };
}).AddSdJwt("SdJwtVc", options =>
{
    options.UseJwksKeyResolver = true;
    options.VerifiableCredential = new SdJwtVcVerificationOptions
    {
        ExpectedVct = "https://credentials.aot.example/id",
        RequireStatusCheck = true
    };
    options.VerificationOptions = new SdJwtVerificationOptions
    {
        ExpectedKeyType = VerificationKeyType.Asymmetric,
        ExpectedIssuer = "https://issuer.aot.example"
    };
});

await using var app = builder.Build();
await using var scope = app.Services.CreateAsyncScope();

var authOptions = scope.ServiceProvider.GetRequiredService<IOptionsMonitor<SdJwtAuthenticationOptions>>();
var schemeOptions = authOptions.Get(SdJwtAuthenticationDefaults.AUTHENTICATION_SCHEME);
schemeOptions.Validate();

var issuer = scope.ServiceProvider.GetRequiredService<ISdJwtIssuer>();
var presenter = scope.ServiceProvider.GetRequiredService<ISdJwtPresenter>();
var verifierAsync = scope.ServiceProvider.GetRequiredService<ISdJwtVerifierAsync>();
var revocationStore = scope.ServiceProvider.GetRequiredService<IRevocationStore>();

string CreatePresentation(string jti)
{
    var issued = issuer.CreateSdJwt(
        new Dictionary<string, object>
        {
            ["iss"] = "https://issuer.aot.example",
            ["sub"] = "asp-aot-user",
            ["jti"] = jti,
            ["email"] = "asp@example.test",
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()
        },
        ["email"],
        issuerKp.PrivateKey,
        HeroSdJwt.Primitives.HashAlgorithm.Sha256,
        SignatureAlgorithm.ES256,
        holderKp.PublicKey);
    var basePres = presenter.FormatPresentation(presenter.CreatePresentation(issued, ["email"]));
    var sdHash = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(basePres)));
    var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(holderKp.PrivateKey, sdHash, "https://rp.aot.example", "nonce-aspnetcore-aot");
    return presenter.FormatPresentation(presenter.CreatePresentation(issued, ["email"], kbJwt));
}

var schemeVerifier = (ISdJwtVerifierAsync)((ISdJwtVerifierFactory)verifierAsync).CreateVerifier(schemeOptions.VerificationOptions);
var pres1 = CreatePresentation("jti-aot-1");
var first = await schemeVerifier.VerifyPresentationAsync(pres1, issuerKp.PublicKey);
if (!first.IsValid)
    throw new InvalidOperationException("ASP.NET Core AOT first verification failed");

var replay = await schemeVerifier.TryVerifyPresentationAsync(pres1, issuerKp.PublicKey);
if (replay.IsValid || !replay.Errors.Contains(ErrorCode.ReplayAttack))
    throw new InvalidOperationException("ASP.NET Core AOT replay rejection failed");

await revocationStore.RevokeJtiAsync("jti-aot-revoked", DateTimeOffset.UtcNow.AddMinutes(5));
var presRevoked = CreatePresentation("jti-aot-revoked");
var revokedResult = await schemeVerifier.TryVerifyPresentationAsync(presRevoked, issuerKp.PublicKey);
if (revokedResult.IsValid || !revokedResult.Errors.Contains(ErrorCode.TokenRevoked))
    throw new InvalidOperationException("ASP.NET Core AOT revocation rejection failed");

await revocationStore.RevokeKeyAsync("kid-aot-revoked");
if (!await revocationStore.IsKeyRevokedAsync("kid-aot-revoked"))
    throw new InvalidOperationException("ASP.NET Core AOT permanent key revocation check failed");

_ = scope.ServiceProvider.GetRequiredService<IJwksKeyResolver>();
_ = scope.ServiceProvider.GetRequiredService<IStatusListProvider>();

Console.WriteLine("NATIVE AOT ASP.NET CORE SMOKE TEST PASSED!");

internal sealed class InMemoryAtomicCache : IAtomicDistributedCache, IAtomicRevocationCache
{
    private readonly ConcurrentDictionary<string, (byte[] Value, DateTimeOffset? ExpiresAt)> _entries = new(StringComparer.Ordinal);

    public byte[]? Get(string key) =>
        _entries.TryGetValue(key, out var e) && (e.ExpiresAt is null || e.ExpiresAt > DateTimeOffset.UtcNow) ? e.Value : null;

    public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(Get(key));

    public void Set(string key, byte[] value, DistributedCacheEntryOptions options) =>
        _entries[key] = (value, options.AbsoluteExpiration ?? (options.AbsoluteExpirationRelativeToNow is { } rel ? DateTimeOffset.UtcNow + rel : null));

    public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
    {
        Set(key, value, options);
        return Task.CompletedTask;
    }

    public void Refresh(string key) { }
    public Task RefreshAsync(string key, CancellationToken token = default) => Task.CompletedTask;
    public void Remove(string key) => _entries.TryRemove(key, out _);
    public Task RemoveAsync(string key, CancellationToken token = default) { Remove(key); return Task.CompletedTask; }

    public Task<bool> TryAddAsync(string key, byte[] value, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var added = false;
        _entries.AddOrUpdate(
            key,
            _ => { added = true; return (value, now + ttl); },
            (_, existing) =>
            {
                if (existing.ExpiresAt is { } exp && exp <= now)
                {
                    added = true;
                    return (value, now + ttl);
                }

                return existing;
            });
        return Task.FromResult(added);
    }

    public Task SetOrExtendAsync(string key, byte[] value, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        _entries.AddOrUpdate(
            key,
            _ => (value, expiresAt),
            (_, existing) => existing.ExpiresAt is { } exp && exp >= expiresAt ? existing : (value, expiresAt));
        return Task.CompletedTask;
    }

    public Task SetPermanentAsync(string key, byte[] value, CancellationToken cancellationToken = default)
    {
        _entries[key] = (value, null);
        return Task.CompletedTask;
    }
}
`,
    "utf8",
  );

  runDotnet(["restore", aspNetCsproj, "--configfile", nugetConfig]);
  runDotnet(["publish", aspNetCsproj, "--configuration", "Release", "--no-restore", "--output", aspNetOut]);
  execFileSync(path.join(aspNetOut, `aot-aspnetcore-consumer${exeSuffix}`), [], { stdio: "inherit" });
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
