import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const ARTIFACT_ROOT = "benchmarks/HeroSdJwt.Benchmarks/BenchmarkDotNet.Artifacts";

function getUploadStep(): string {
  const workflow = readFileSync(path.join(REPO_ROOT, ".github/workflows/perform-benchmarks.yml"), "utf8");
  const match = /^    - name: Upload benchmark artifacts[\s\S]*?(?=^    - name:|$(?![\r\n]))/m.exec(workflow);
  assert.ok(match, "Benchmark artifact upload step is missing");
  return match[0];
}

test("upload runs after success or failure without action outputs", () => {
  const upload = getUploadStep();
  assert.match(upload, /^      if: always\(\)$/m);
  assert.ok(!upload.includes("steps.storebenchmark.outputs"));
});

test("upload selects raw json and logs directly", () => {
  const upload = getUploadStep();
  const match = /^        path: \|\r?\n((?:          .+\r?\n)+)/m.exec(upload);
  assert.ok(match, "Upload must declare concrete artifact paths");
  const patterns = match[1]
    .trimEnd()
    .split(/\r?\n/)
    .map((line) => line.trim());
  assert.deepEqual(patterns, [`${ARTIFACT_ROOT}/*.log`, `${ARTIFACT_ROOT}/results/*.json`]);

  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-artifacts-"));
  try {
    const expected = [
      `${ARTIFACT_ROOT}/HeroSdJwt.Benchmarks.IssuanceBenchmarks.log`,
      `${ARTIFACT_ROOT}/results/IssuanceBenchmarks-report-full.json`,
      `${ARTIFACT_ROOT}/results/PresentationBenchmarks-report-full-compressed.json`,
      `${ARTIFACT_ROOT}/results/combined-report-net10.0.json`,
    ];
    const excluded = [
      ".git/config",
      ".github/secrets.json",
      "benchmarks/HeroSdJwt.Benchmarks/bin/Release/credentials.json",
      `${ARTIFACT_ROOT}/generated/bin/build.log`,
    ];
    for (const rel of [...expected, ...excluded]) {
      const fullPath = path.join(tmp, rel);
      mkdirSync(path.dirname(fullPath), { recursive: true });
      writeFileSync(fullPath, "fixture");
    }

    const matchGlob = (relPath: string, pattern: string): boolean => {
      const normalized = relPath.replaceAll("\\", "/");
      const lastSlash = pattern.lastIndexOf("/");
      const dir = pattern.slice(0, lastSlash);
      const fileGlob = pattern.slice(lastSlash + 1);
      const dirName = path.posix.dirname(normalized);
      const baseName = path.posix.basename(normalized);
      const ext = fileGlob.slice(1); // "*.log" -> ".log"
      return dirName === dir && baseName.endsWith(ext);
    };

    const selected = [...expected, ...excluded]
      .filter((rel) => patterns.some((pattern) => matchGlob(rel, pattern)))
      .sort();
    assert.deepEqual(selected, [...expected].sort());
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("retention, hidden file exclusion, and framework isolation remain", () => {
  const upload = getUploadStep();
  assert.ok(upload.includes("retention-days: 30"));
  assert.ok(upload.includes("include-hidden-files: false"));
  assert.ok(upload.includes("name: benchmark-results-${{ matrix.framework }}"));
});

test("absent artifacts do not hide the original failure", () => {
  const upload = getUploadStep();
  assert.ok(upload.includes("if-no-files-found: warn"));
  assert.ok(!upload.includes("continue-on-error"));
});
