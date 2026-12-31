import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const VERIFY_SCRIPT = path.resolve(TEST_DIR, "..", "verify_release_asset_hashes.ts");

function sha256File(filePath: string): string {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function runVerify(args: string[]) {
  return spawnSync(process.execPath, [VERIFY_SCRIPT, ...args], { encoding: "utf8" });
}

test("release artifact integrity accepts valid 4-asset set and rejects modified/missing assets", () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-release-integrity-"));
  try {
    const version = "3.0.0";
    const coreNupkg = path.join(tmp, `HeroSD-JWT.${version}.nupkg`);
    const coreSnupkg = path.join(tmp, `HeroSD-JWT.${version}.snupkg`);
    const aspNupkg = path.join(tmp, `HeroSD-JWT.AspNetCore.${version}.nupkg`);
    const aspSnupkg = path.join(tmp, `HeroSD-JWT.AspNetCore.${version}.snupkg`);

    writeFileSync(coreNupkg, "packed-core");
    writeFileSync(coreSnupkg, "packed-core-symbols");
    writeFileSync(aspNupkg, "packed-aspnetcore");
    writeFileSync(aspSnupkg, "packed-aspnetcore-symbols");

    const coreNupkgSha = sha256File(coreNupkg);
    const coreSnupkgSha = sha256File(coreSnupkg);
    const aspNupkgSha = sha256File(aspNupkg);
    const aspSnupkgSha = sha256File(aspSnupkg);
    const validArgs = [version, tmp, coreNupkgSha, coreSnupkgSha, aspNupkgSha, aspSnupkgSha];

    // Valid set passes.
    execFileSync(process.execPath, [VERIFY_SCRIPT, ...validArgs], { stdio: "pipe" });

    // Tampered core artifact fails.
    appendFileSync(coreNupkg, "tampered");
    assert.notEqual(runVerify(validArgs).status, 0, "Altered core artifact must be rejected");
    writeFileSync(coreNupkg, "packed-core");

    // Tampered core symbol artifact fails.
    appendFileSync(coreSnupkg, "tampered");
    assert.notEqual(runVerify(validArgs).status, 0, "Altered core symbol artifact must be rejected");
    writeFileSync(coreSnupkg, "packed-core-symbols");

    // Tampered AspNetCore artifact fails.
    appendFileSync(aspNupkg, "tampered");
    assert.notEqual(runVerify(validArgs).status, 0, "Altered AspNetCore artifact must be rejected");
    writeFileSync(aspNupkg, "packed-aspnetcore");

    // Tampered AspNetCore symbol artifact fails.
    appendFileSync(aspSnupkg, "tampered");
    assert.notEqual(runVerify(validArgs).status, 0, "Altered AspNetCore symbol artifact must be rejected");
    writeFileSync(aspSnupkg, "packed-aspnetcore-symbols");

    // Malformed digest fails.
    const badDigestArgs = [version, tmp, coreNupkgSha, coreSnupkgSha, `${aspNupkgSha.slice(0, -1)}x`, aspSnupkgSha];
    assert.notEqual(runVerify(badDigestArgs).status, 0, "Malformed hash must be rejected");

    // Missing artifact fails.
    unlinkSync(aspSnupkg);
    assert.notEqual(runVerify(validArgs).status, 0, "Missing AspNetCore symbol artifact must be rejected");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
