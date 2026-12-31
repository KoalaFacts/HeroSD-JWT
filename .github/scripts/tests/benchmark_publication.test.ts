import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { history, report } from "./benchmark_fixtures.ts";

const SCRIPTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW_PATH = path.resolve(SCRIPTS_DIR, "..", "workflows", "perform-benchmarks.yml");

test("workflow checks snapshot threshold before storage", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  const steps = workflow.match(/^    - name:[\s\S]*?(?=^    - name:|$(?![\r\n]))/gm) ?? [];
  const compIdx = steps.findIndex((s) => s.includes("id: comparison"));
  const storeIdx = steps.findIndex((s) => s.includes("id: storebenchmark"));
  assert.ok(compIdx >= 0 && storeIdx >= 0);
  assert.ok(compIdx < storeIdx);
  assert.ok(!steps[compIdx].includes("continue-on-error"));
  assert.ok(steps[storeIdx].includes("if: success() && steps.comparison.outcome == 'success'"));
  assert.ok(steps[compIdx].includes(".github/scripts/prepare_benchmark_comparison.ts"));
  assert.ok(steps[compIdx].includes('--check "$BENCHMARK_ALERT_THRESHOLD"'));

  for (const [mean, passes] of [
    [100, true],
    [105, true],
    [105.00001, false],
    [200, false],
  ] as const) {
    const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-pub-gate-"));
    try {
      const scripts = path.join(tmp, ".github", "scripts");
      mkdirSync(scripts, { recursive: true });
      for (const file of ["package.json", "prepare_benchmark_comparison.ts", "validate_benchmark_baseline.ts"]) {
        copyFileSync(path.join(SCRIPTS_DIR, file), path.join(scripts, file));
      }
      const baseline = path.join(tmp, "benchmark-baseline.js");
      writeFileSync(baseline, `window.BENCHMARK_DATA = ${JSON.stringify(history())};\n`);
      const reports = path.join(tmp, "benchmarks/HeroSdJwt.Benchmarks/BenchmarkDotNet.Artifacts/results");
      mkdirSync(reports, { recursive: true });
      const raw = report();
      raw.Benchmarks[0].Statistics.Mean = mean;
      const source = path.join(reports, "combined-report-net10.0.json");
      const output = path.join(reports, "comparison-report-net10.0.json");
      writeFileSync(source, JSON.stringify(raw));

      const before = [readFileSync(baseline), readFileSync(source)];
      const result = spawnSync(
        process.execPath,
        [path.join(scripts, "prepare_benchmark_comparison.ts"), baseline, "net10.0", source, output, "current", "--check", "105%"],
        { cwd: tmp, encoding: "utf8" },
      );
      assert.deepEqual(before, [readFileSync(baseline), readFileSync(source)]);
      if (passes) {
        assert.equal(result.status, 0, result.stderr);
      } else {
        assert.notEqual(result.status, 0, "A regression must fail before storage can run");
        assert.match(result.stderr, /Performance regression against verified snapshot/);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});
