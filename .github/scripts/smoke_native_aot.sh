#!/usr/bin/env bash
# Native AOT consumer smoke verification against a local nupkg.
set -euo pipefail
version="${1:?Provide a version}"
package_dir="$(pwd)/src/HeroSdJwt/bin/Release"
package="$package_dir/HeroSD-JWT.$version.nupkg"
test -f "$package" || { echo "Missing: $package" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

dotnet new console --framework net11.0 --output "$tmp/aot-consumer" --no-restore
cat > "$tmp/aot-consumer/aot-consumer.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <PublishAot>true</PublishAot>
    <TrimmerSingleWarn>false</TrimmerSingleWarn>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HeroSD-JWT" Version="$version" />
  </ItemGroup>
</Project>
EOF

cat > "$tmp/NuGet.Config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear />
<add key="packed-artifact" value="$package_dir" />
<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
</packageSources></configuration>
EOF

cat > "$tmp/aot-consumer/Program.cs" <<'EOF'
using HeroSdJwt.Cryptography;
using HeroSdJwt.Extensions;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using HeroSdJwt.Verification.ReplayProtection;
using HeroSdJwt.Verification.Revocation;
using System.Security.Cryptography;
using System.Text.Json;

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

using var jtiCache = new InMemoryJtiCache(new ReplayProtectionOptions { Enabled = true });
if (!await jtiCache.TryAddAsync("iss", "j1", TimeSpan.FromSeconds(30), CancellationToken.None) ||
    await jtiCache.TryAddAsync("iss", "j1", TimeSpan.FromSeconds(30), CancellationToken.None))
    throw new InvalidOperationException("AOT InMemoryJtiCache check failed");

using var revStore = new InMemoryRevocationStore();
await revStore.RevokeJtiAsync("rev-1", DateTimeOffset.UtcNow.AddMinutes(5), CancellationToken.None);
if (!await revStore.IsJtiRevokedAsync("rev-1", CancellationToken.None))
    throw new InvalidOperationException("AOT InMemoryRevocationStore check failed");

Console.WriteLine("NATIVE AOT SMOKE TEST PASSED!");
EOF

dotnet restore "$tmp/aot-consumer/aot-consumer.csproj" --configfile "$tmp/NuGet.Config"
dotnet publish "$tmp/aot-consumer/aot-consumer.csproj" --configuration Release --no-restore --output "$tmp/out"
"$tmp/out/aot-consumer"
