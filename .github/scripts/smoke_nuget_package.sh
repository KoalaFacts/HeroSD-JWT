#!/usr/bin/env bash
# Consumer verification against local nupkgs, never a ProjectReference.
set -euo pipefail
version="${1:?Provide a version}"
framework="${2:?Provide a target framework}"
case "$framework" in net8.0|net9.0|net10.0|net11.0) ;; *) exit 2;; esac
package_dir="$(pwd)/src/HeroSdJwt/bin/Release"
aspnetcore_package_dir="$(pwd)/src/HeroSdJwt.AspNetCore/bin/Release"
package="$package_dir/HeroSD-JWT.$version.nupkg"
aspnetcore_package="$aspnetcore_package_dir/HeroSD-JWT.AspNetCore.$version.nupkg"
test -f "$package" || { echo "Missing: $package" >&2; exit 1; }
test -f "$aspnetcore_package" || { echo "Missing: $aspnetcore_package" >&2; exit 1; }
python3 - "$package" "$aspnetcore_package" "$version" <<'PY'
import sys, xml.etree.ElementTree as ET, zipfile

pkg, aspnet_pkg, version = sys.argv[1], sys.argv[2], sys.argv[3]
expected_libs = {
    "lib/netstandard2.0/HeroSdJwt.dll",
    "lib/netstandard2.1/HeroSdJwt.dll",
    "lib/net8.0/HeroSdJwt.dll",
    "lib/net9.0/HeroSdJwt.dll",
    "lib/net10.0/HeroSdJwt.dll",
    "lib/net11.0/HeroSdJwt.dll",
}
expected_deps = {
    "net9.0": {"HeroCrypt"},
    "net10.0": {"HeroCrypt"},
    "net11.0": {"HeroCrypt"},
    "net8.0": {"HeroCrypt", "Microsoft.Bcl.Memory"},
    ".NETStandard2.0": {"HeroCrypt", "Microsoft.Bcl.Memory", "Microsoft.Bcl.TimeProvider", "System.Formats.Asn1", "System.Text.Json"},
    ".NETStandard2.1": {"HeroCrypt", "Microsoft.Bcl.Memory", "Microsoft.Bcl.TimeProvider", "System.Formats.Asn1", "System.Text.Json"},
}

with zipfile.ZipFile(pkg) as zf:
    names = set(zf.namelist())
    missing = sorted(expected_libs - names)
    if missing:
        raise SystemExit(f"Missing target assemblies in nupkg: {missing}")
    nuspec_raw = zf.read("HeroSD-JWT.nuspec")

root = ET.fromstring(nuspec_raw)
ns = {"n": "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"}
actual_deps = {}
for group in root.findall(".//n:dependencies/n:group", ns):
    tfm = group.attrib["targetFramework"]
    actual_deps[tfm] = {d.attrib["id"] for d in group.findall("n:dependency", ns)}
for tfm, deps in expected_deps.items():
    if actual_deps.get(tfm) != deps:
        raise SystemExit(f"Unexpected deps for {tfm}: expected {sorted(deps)}, got {sorted(actual_deps.get(tfm, set()))}")
print("Verified 6 TFMs and nuspec dependency groups in HeroSD-JWT nupkg.")

expected_aspnet_libs = {
    "lib/net8.0/HeroSdJwt.AspNetCore.dll",
    "lib/net9.0/HeroSdJwt.AspNetCore.dll",
    "lib/net10.0/HeroSdJwt.AspNetCore.dll",
    "lib/net11.0/HeroSdJwt.AspNetCore.dll",
}
with zipfile.ZipFile(aspnet_pkg) as zf:
    names = set(zf.namelist())
    missing = sorted(expected_aspnet_libs - names)
    if missing:
        raise SystemExit(f"Missing target assemblies in HeroSD-JWT.AspNetCore nupkg: {missing}")
    aspnet_nuspec_raw = zf.read("HeroSD-JWT.AspNetCore.nuspec")

aspnet_root = ET.fromstring(aspnet_nuspec_raw)
actual_aspnet_deps = {}
for group in aspnet_root.findall(".//n:dependencies/n:group", ns):
    tfm = group.attrib["targetFramework"]
    actual_aspnet_deps[tfm] = {d.attrib["id"]: d.attrib["version"] for d in group.findall("n:dependency", ns)}
expected_aspnet_dep_ids = {
    "net8.0": {"HeroSD-JWT", "HeroCrypt", "Microsoft.Bcl.Memory"},
    "net9.0": {"HeroSD-JWT", "HeroCrypt"},
    "net10.0": {"HeroSD-JWT", "HeroCrypt"},
    "net11.0": {"HeroSD-JWT", "HeroCrypt"},
}
for tfm, expected_ids in expected_aspnet_dep_ids.items():
    deps = actual_aspnet_deps.get(tfm, {})
    if set(deps.keys()) != expected_ids or deps.get("HeroSD-JWT") != version:
        raise SystemExit(f"Unexpected dependencies in AspNetCore nupkg for {tfm}: expected {sorted(expected_ids)} (HeroSD-JWT={version}), got {deps}")
print("Verified 4 TFMs and lockstep HeroSD-JWT dependency in HeroSD-JWT.AspNetCore nupkg.")
PY
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dotnet new console --framework "$framework" --output "$tmp/consumer" --no-restore
dotnet add "$tmp/consumer/consumer.csproj" package HeroSD-JWT --version "$version" --no-restore

cat > "$tmp/NuGet.Config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear />
<add key="packed-core" value="$package_dir" />
<add key="packed-aspnetcore" value="$aspnetcore_package_dir" />
<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
</packageSources></configuration>
EOF
cat > "$tmp/consumer/Program.cs" <<'EOF'
using HeroSdJwt.Cryptography;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;

var key = KeyGenerator.Instance.GenerateHmacKey();
var issued = SdJwtIssuerBuilder.Create()
    .WithClaim("sub", "external-consumer")
    .WithClaim("email", "hello@example.test")
    .MakeSelective("email")
    .SignWithHmac(key)
    .Build();
var presenter = new SdJwtPresenter();
var encoded = presenter.FormatPresentation(
    presenter.CreatePresentation(issued, new[] { "email" }));
var verifier = new SdJwtVerifier(
    new SdJwtVerificationOptions { ExpectedKeyType = VerificationKeyType.Symmetric },
    new EcPublicKeyConverter(), new SignatureValidator(), new DigestValidator(),
    new KeyBindingValidator(), new ClaimValidator());
var valid = verifier.TryVerifyPresentation(encoded, key);
if (!valid.IsValid ||
    !valid.DisclosedClaims.TryGetValue("email", out var email) ||
    email.GetString() != "hello@example.test")
    throw new InvalidOperationException("Packaged issue/present/verify roundtrip failed");
if (verifier.TryVerifyPresentation(encoded, KeyGenerator.Instance.GenerateHmacKey()).IsValid)
    throw new InvalidOperationException("Packaged verifier accepted a wrong key");
Console.WriteLine("Packed HeroSD-JWT package: valid disclosure and wrong-key rejection confirmed.");
EOF
dotnet restore "$tmp/consumer/consumer.csproj" --configfile "$tmp/NuGet.Config"
dotnet run --project "$tmp/consumer/consumer.csproj" --configuration Release --no-restore

dotnet new web --framework "$framework" --output "$tmp/aspnet-consumer" --no-restore
dotnet add "$tmp/aspnet-consumer/aspnet-consumer.csproj" package HeroSD-JWT.AspNetCore --version "$version" --no-restore
cat > "$tmp/aspnet-consumer/Program.cs" <<'EOF'
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSdJwtServices();
builder.Services.AddAuthentication().AddSdJwt(options =>
{
    options.FallbackKey = new byte[32];
    options.VerificationOptions = new SdJwtVerificationOptions
    {
        ExpectedKeyType = VerificationKeyType.Symmetric
    };
});
using var app = builder.Build();
Console.WriteLine("Packed HeroSD-JWT.AspNetCore consumer built cleanly.");
EOF
dotnet restore "$tmp/aspnet-consumer/aspnet-consumer.csproj" --configfile "$tmp/NuGet.Config"
dotnet build "$tmp/aspnet-consumer/aspnet-consumer.csproj" --configuration Release --no-restore
