// Verify exactly the core and AspNetCore packages (plus symbols) produced by the pinned Create Release run.
// Usage: node verify_release_asset_hashes.ts VERSION PACKAGE_DIRECTORY CORE_NUPKG_SHA256 CORE_SNUPKG_SHA256 ASPNETCORE_NUPKG_SHA256 ASPNETCORE_SNUPKG_SHA256
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

const args = process.argv.slice(2);
if (args.length !== 6) {
  console.error(
    "Usage: verify_release_asset_hashes.ts VERSION PACKAGE_DIRECTORY CORE_NUPKG_SHA256 CORE_SNUPKG_SHA256 ASPNETCORE_NUPKG_SHA256 ASPNETCORE_SNUPKG_SHA256",
  );
  process.exit(1);
}

const [
  version,
  packageDir,
  coreNupkgSha256,
  coreSnupkgSha256,
  aspNetCoreNupkgSha256,
  aspNetCoreSnupkgSha256,
] = args;

if (
  !VERSION_RE.test(version) ||
  !SHA256_RE.test(coreNupkgSha256) ||
  !SHA256_RE.test(coreSnupkgSha256) ||
  !SHA256_RE.test(aspNetCoreNupkgSha256) ||
  !SHA256_RE.test(aspNetCoreSnupkgSha256)
) {
  console.error("Invalid release version or SHA-256 digest");
  process.exit(1);
}

const expectedAssets: ReadonlyArray<readonly [string, string]> = [
  [`HeroSD-JWT.${version}.nupkg`, coreNupkgSha256],
  [`HeroSD-JWT.${version}.snupkg`, coreSnupkgSha256],
  [`HeroSD-JWT.AspNetCore.${version}.nupkg`, aspNetCoreNupkgSha256],
  [`HeroSD-JWT.AspNetCore.${version}.snupkg`, aspNetCoreSnupkgSha256],
];
const expectedNames = new Set(expectedAssets.map(([filename]) => filename));

let actualEntries: string[];
try {
  actualEntries = readdirSync(packageDir);
} catch {
  console.error(`Unable to read package directory: ${packageDir}`);
  process.exit(1);
}

const unexpectedEntries = actualEntries.filter((entry) => !expectedNames.has(entry));
if (unexpectedEntries.length > 0) {
  console.error(`Unexpected entries in package directory: ${unexpectedEntries.sort().join(", ")}`);
  process.exit(1);
}

for (const [filename, expectedDigest] of expectedAssets) {
  const fullPath = path.join(packageDir, filename);
  let stat;
  try {
    stat = lstatSync(fullPath);
  } catch {
    console.error(`Missing release artifact: ${fullPath}`);
    process.exit(1);
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    console.error(`Release artifact must be a regular file (not a symlink or directory): ${fullPath}`);
    process.exit(1);
  }

  let bytes: Buffer;
  try {
    bytes = readFileSync(fullPath);
  } catch {
    console.error(`Unable to read release artifact: ${fullPath}`);
    process.exit(1);
  }

  const actualDigest = createHash("sha256").update(bytes).digest("hex");
  if (actualDigest !== expectedDigest) {
    console.error(`SHA-256 mismatch for ${filename}: expected ${expectedDigest}, got ${actualDigest}`);
    process.exit(1);
  }
}

console.log("All four release packages match the exact Create Release artifact hashes.");
