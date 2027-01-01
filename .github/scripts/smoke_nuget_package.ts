// Consumer verification against local nupkgs, never a ProjectReference.
// Usage: node smoke_nuget_package.ts VERSION FRAMEWORK
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { inflateRawSync } from "node:zlib";

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+)?$/;
const MAX_INFLATED_ENTRY_BYTES = 16 * 1024 * 1024;

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function readZipEntries(zipPath: string): Map<string, () => Buffer> {
  const data = readFileSync(zipPath);
  const minEocdSize = 22;
  const maxCommentLen = 65535;
  const searchStart = Math.max(0, data.length - minEocdSize - maxCommentLen);

  let eocdOffset = -1;
  for (let i = data.length - minEocdSize; i >= searchStart; i--) {
    if (data.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error(`Invalid ZIP archive (missing EOCD): ${zipPath}`);
  }

  const entryCount = data.readUInt16LE(eocdOffset + 10);
  let cursor = data.readUInt32LE(eocdOffset + 16);
  const entries = new Map<string, () => Buffer>();

  for (let i = 0; i < entryCount; i++) {
    if (data.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid ZIP central directory header in ${zipPath}`);
    }
    const compressionMethod = data.readUInt16LE(cursor + 10);
    const compressedSize = data.readUInt32LE(cursor + 20);
    const nameLen = data.readUInt16LE(cursor + 28);
    const extraLen = data.readUInt16LE(cursor + 30);
    const commentLen = data.readUInt16LE(cursor + 32);
    const localHeaderOffset = data.readUInt32LE(cursor + 42);
    const name = data.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;
    if (entries.has(name)) {
      throw new Error(`Duplicate ZIP entry '${name}' in ${zipPath}`);
    }

    entries.set(name, () => {
      if (data.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
        throw new Error(`Invalid ZIP local header for ${name} in ${zipPath}`);
      }
      const localNameLen = data.readUInt16LE(localHeaderOffset + 26);
      const localExtraLen = data.readUInt16LE(localHeaderOffset + 28);
      const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      const compressed = data.subarray(dataStart, dataStart + compressedSize);
      if (compressionMethod === 0) {
        if (compressed.length > MAX_INFLATED_ENTRY_BYTES) {
          throw new Error(`ZIP entry '${name}' exceeds maximum allowed size of ${MAX_INFLATED_ENTRY_BYTES} bytes`);
        }
        return Buffer.from(compressed);
      }
      if (compressionMethod === 8) {
        return inflateRawSync(compressed, { maxOutputLength: MAX_INFLATED_ENTRY_BYTES });
      }
      throw new Error(`Unsupported ZIP compression method ${compressionMethod} for ${name}`);
    });
  }

  return entries;
}

function parseNuspecDependencies(nuspecXml: string): Map<string, Map<string, string>> {
  const depsSection = /<dependencies\b[^>]*>([\s\S]*?)<\/dependencies>/.exec(nuspecXml)?.[1] ?? "";
  const groups = new Map<string, Map<string, string>>();
  const groupRe = /<group\s+targetFramework="([^"]+)"(?:\s*\/>|>([\s\S]*?)<\/group>)/g;
  const depRe = /<dependency\s+([^>]*?)\/>/g;
  const idRe = /\bid="([^"]+)"/;
  const versionRe = /\bversion="([^"]+)"/;

  let groupMatch: RegExpExecArray | null;
  while ((groupMatch = groupRe.exec(depsSection)) !== null) {
    const tfm = groupMatch[1];
    const body = groupMatch[2] ?? "";
    const deps = new Map<string, string>();
    let depMatch: RegExpExecArray | null;
    while ((depMatch = depRe.exec(body)) !== null) {
      const attrs = depMatch[1];
      const id = idRe.exec(attrs)?.[1];
      const ver = versionRe.exec(attrs)?.[1] ?? "";
      if (id) {
        deps.set(id, ver);
      }
    }
    groups.set(tfm, deps);
  }
  return groups;
}

function sameSet(actual: Iterable<string>, expected: readonly string[]): boolean {
  const actualSet = new Set(actual);
  if (actualSet.size !== expected.length) {
    return false;
  }
  return expected.every((item) => actualSet.has(item));
}

function runDotnet(args: string[]): void {
  execFileSync("dotnet", args, { stdio: "inherit" });
}

const [version, framework] = process.argv.slice(2);
if (!version || !VERSION_RE.test(version)) {
  console.error("Provide a valid semver version (X.Y.Z or X.Y.Z-prerelease)");
  process.exit(1);
}
if (!framework || !["net8.0", "net9.0", "net10.0", "net11.0"].includes(framework)) {
  console.error("Provide a supported framework (net8.0|net9.0|net10.0|net11.0)");
  process.exit(2);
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

const expectedCoreLibs = [
  "lib/netstandard2.0/HeroSdJwt.dll",
  "lib/netstandard2.1/HeroSdJwt.dll",
  "lib/net8.0/HeroSdJwt.dll",
  "lib/net9.0/HeroSdJwt.dll",
  "lib/net10.0/HeroSdJwt.dll",
  "lib/net11.0/HeroSdJwt.dll",
];
const expectedCoreDeps: Record<string, string[]> = {
  "net9.0": ["HeroCrypt"],
  "net10.0": ["HeroCrypt"],
  "net11.0": ["HeroCrypt"],
  "net8.0": ["HeroCrypt", "Microsoft.Bcl.Memory"],
  ".NETStandard2.0": ["HeroCrypt", "Microsoft.Bcl.Memory", "Microsoft.Bcl.TimeProvider", "System.Formats.Asn1", "System.Text.Json"],
  ".NETStandard2.1": ["HeroCrypt", "Microsoft.Bcl.Memory", "Microsoft.Bcl.TimeProvider", "System.Formats.Asn1", "System.Text.Json"],
};

const coreEntries = readZipEntries(corePackage);
const missingCoreLibs = expectedCoreLibs.filter((name) => !coreEntries.has(name));
if (missingCoreLibs.length > 0) {
  throw new Error(`Missing target assemblies in nupkg: ${missingCoreLibs.join(", ")}`);
}
const coreNuspecEntry = coreEntries.get("HeroSD-JWT.nuspec");
if (!coreNuspecEntry) {
  throw new Error("Missing HeroSD-JWT.nuspec in nupkg");
}
const actualCoreDeps = parseNuspecDependencies(coreNuspecEntry().toString("utf8"));
for (const [tfm, expectedIds] of Object.entries(expectedCoreDeps)) {
  const actualIds = actualCoreDeps.get(tfm)?.keys() ?? [];
  if (!sameSet(actualIds, expectedIds)) {
    throw new Error(
      `Unexpected deps for ${tfm}: expected [${[...expectedIds].sort().join(", ")}], got [${[...actualIds].sort().join(", ")}]`,
    );
  }
}
console.log("Verified 6 TFMs and nuspec dependency groups in HeroSD-JWT nupkg.");

const expectedAspNetLibs = [
  "lib/net8.0/HeroSdJwt.AspNetCore.dll",
  "lib/net9.0/HeroSdJwt.AspNetCore.dll",
  "lib/net10.0/HeroSdJwt.AspNetCore.dll",
  "lib/net11.0/HeroSdJwt.AspNetCore.dll",
];
const expectedAspNetDeps: Record<string, string[]> = {
  "net8.0": ["HeroSD-JWT", "HeroCrypt", "Microsoft.Bcl.Memory"],
  "net9.0": ["HeroSD-JWT", "HeroCrypt"],
  "net10.0": ["HeroSD-JWT", "HeroCrypt"],
  "net11.0": ["HeroSD-JWT", "HeroCrypt"],
};

const aspNetEntries = readZipEntries(aspNetCorePackage);
const missingAspNetLibs = expectedAspNetLibs.filter((name) => !aspNetEntries.has(name));
if (missingAspNetLibs.length > 0) {
  throw new Error(`Missing target assemblies in HeroSD-JWT.AspNetCore nupkg: ${missingAspNetLibs.join(", ")}`);
}
const aspNetNuspecEntry = aspNetEntries.get("HeroSD-JWT.AspNetCore.nuspec");
if (!aspNetNuspecEntry) {
  throw new Error("Missing HeroSD-JWT.AspNetCore.nuspec in nupkg");
}
const actualAspNetDeps = parseNuspecDependencies(aspNetNuspecEntry().toString("utf8"));
for (const [tfm, expectedIds] of Object.entries(expectedAspNetDeps)) {
  const deps = actualAspNetDeps.get(tfm) ?? new Map<string, string>();
  if (!sameSet(deps.keys(), expectedIds) || deps.get("HeroSD-JWT") !== version) {
    throw new Error(
      `Unexpected dependencies in AspNetCore nupkg for ${tfm}: expected [${[...expectedIds].sort().join(", ")}] (HeroSD-JWT=${version}), got ${JSON.stringify(Object.fromEntries(deps))}`,
    );
  }
}
console.log("Verified 4 TFMs and lockstep HeroSD-JWT dependency in HeroSD-JWT.AspNetCore nupkg.");

const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-nuget-smoke-"));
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

  const consumerDir = path.join(tmp, "consumer");
  const consumerCsproj = path.join(consumerDir, "consumer.csproj");
  runDotnet(["new", "console", "--framework", framework, "--output", consumerDir, "--no-restore"]);
  runDotnet(["add", consumerCsproj, "package", "HeroSD-JWT", "--version", version, "--no-restore"]);

  writeFileSync(
    path.join(consumerDir, "Program.cs"),
    `using HeroSdJwt.Cryptography;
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
`,
    "utf8",
  );
  runDotnet(["restore", consumerCsproj, "--configfile", nugetConfig]);
  runDotnet(["run", "--project", consumerCsproj, "--configuration", "Release", "--no-restore"]);

  const aspNetDir = path.join(tmp, "aspnet-consumer");
  const aspNetCsproj = path.join(aspNetDir, "aspnet-consumer.csproj");
  runDotnet(["new", "web", "--framework", framework, "--output", aspNetDir, "--no-restore"]);
  runDotnet(["add", aspNetCsproj, "package", "HeroSD-JWT.AspNetCore", "--version", version, "--no-restore"]);

  writeFileSync(
    path.join(aspNetDir, "Program.cs"),
    `using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;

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
`,
    "utf8",
  );
  runDotnet(["restore", aspNetCsproj, "--configfile", nugetConfig]);
  runDotnet(["build", aspNetCsproj, "--configuration", "Release", "--no-restore"]);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
