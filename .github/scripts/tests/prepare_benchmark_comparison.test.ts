import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { history, identity, METHOD, report } from "./benchmark_fixtures.ts";

const SCRIPTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(SCRIPTS_DIR, "prepare_benchmark_comparison.ts");
const WORKFLOW_PATH = path.resolve(SCRIPTS_DIR, "..", "workflows", "perform-benchmarks.yml");

function runPreparer(raw: unknown = report(), saved: unknown = history(), threshold?: string) {
  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-compare-"));
  try {
    const baseline = path.join(tmp, "data.js");
    const source = path.join(tmp, "raw.json");
    const output = path.join(tmp, "comparison.json");
    writeFileSync(baseline, `window.BENCHMARK_DATA = ${JSON.stringify(saved)};\n`);
    writeFileSync(source, JSON.stringify(raw));
    const before = [readFileSync(baseline), readFileSync(source)];
    const args = [SCRIPT, baseline, "net10.0", source, output, "current"];
    if (threshold !== undefined) {
      args.push("--check", threshold);
    }
    const result = spawnSync(process.execPath, args, { encoding: "utf8" });
    assert.deepEqual(before, [readFileSync(baseline), readFileSync(source)]);
    const prepared = existsSync(output) ? JSON.parse(readFileSync(output, "utf8")) : null;
    return { result, prepared };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

test("preserves both jobs and raw observations with stable names", () => {
  const raw = report();
  const { result, prepared } = runPreparer(raw);
  assert.equal(result.status, 0, result.stderr);
  const expected = structuredClone(raw);
  expected.Benchmarks[0].FullName = identity(10);
  expected.Benchmarks[1].FullName = identity(3);
  assert.deepEqual(prepared, expected);
});

test("random job id does not change identity", () => {
  const raw = report();
  raw.Benchmarks[0].DisplayInfo = raw.Benchmarks[0].DisplayInfo.replace("ABCDEF", "XYZABC");
  const { result, prepared } = runPreparer(raw);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(prepared.Benchmarks[0].FullName, identity(10));
});

test("rejects duplicate current job identity", () => {
  const raw = report();
  raw.Benchmarks.push(structuredClone(raw.Benchmarks[0]));
  const { result, prepared } = runPreparer(raw);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Duplicate current job identity/);
  assert.equal(prepared, null);
});

test("rejects unknown job configuration", () => {
  const raw = report();
  raw.Benchmarks[0].DisplayInfo = "Benchmarks.Method: NewJob(IterationCount=10, Runtime=Other)";
  const { result, prepared } = runPreparer(raw);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Unsupported benchmark job configuration/);
  assert.equal(prepared, null);
});

test("rejects missing or added job instead of silent skip", () => {
  for (const current of [
    report().Benchmarks.slice(0, 1),
    [...report().Benchmarks, { ...report().Benchmarks[0], FullName: "Another.Method" }],
  ]) {
    const { result, prepared } = runPreparer({ Benchmarks: current });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /identity mismatch/);
    assert.equal(prepared, null);
  }
});

test("uses same previous distinct commit as action", () => {
  const saved = history();
  const sameCommit = structuredClone(saved.entries["Benchmark net10.0"][0]);
  sameCommit.commit.id = "current";
  sameCommit.benches = [{ name: "SameCommitMustBeSkipped", value: 1, unit: "ns" }];
  saved.entries["Benchmark net10.0"].push(sameCommit);
  const { result, prepared } = runPreparer(report(), saved);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(prepared);
});

test("rejects no previous distinct commit", () => {
  const saved = history();
  saved.entries["Benchmark net10.0"][0].commit.id = "current";
  const { result, prepared } = runPreparer(report(), saved);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /No previous distinct-commit baseline/);
  assert.equal(prepared, null);
});

test("rejects ambiguous old rows without guessing order", () => {
  const saved = history();
  for (const b of saved.entries["Benchmark net10.0"][0].benches) {
    b.name = METHOD;
  }
  const { result, prepared } = runPreparer(report(), saved);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Ambiguous baseline job identity/);
  assert.equal(prepared, null);
});

test("snapshot gate fails a regression without refetching history", () => {
  const raw = report();
  raw.Benchmarks[0].Statistics.Mean = 200;
  const { result } = runPreparer(raw, history(), "105%");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Performance regression against verified snapshot/);
  assert.ok(result.stderr.includes(identity(10)));
});

test("threshold boundary is strictly greater than 105 percent", () => {
  const raw = report();
  raw.Benchmarks[0].Statistics.Mean = 105;
  assert.equal(runPreparer(raw, history(), "105%").result.status, 0);
  raw.Benchmarks[0].Statistics.Mean = 105.00001;
  const regressed = runPreparer(raw, history(), "105%").result;
  assert.notEqual(regressed.status, 0);
  assert.match(regressed.stderr, /Performance regression/);
});

test("zero baseline matches upstream ratio semantics", () => {
  const raw = report();
  const saved = history();
  saved.entries["Benchmark net10.0"][0].benches[0].value = 0;
  raw.Benchmarks[0].Statistics.Mean = 0;
  assert.equal(runPreparer(raw, saved, "105%").result.status, 0);
  raw.Benchmarks[0].Statistics.Mean = 1;
  const regressed = runPreparer(raw, saved, "105%").result;
  assert.notEqual(regressed.status, 0);
  assert.match(regressed.stderr, /Performance regression/);
});

test("invalid current or previous numbers fail closed", () => {
  for (const value of [-1, true, null, "100"]) {
    for (const target of ["current", "baseline"]) {
      const raw = report() as { Benchmarks: Array<{ Statistics: { Mean: unknown } }> };
      const saved = history() as { entries: { "Benchmark net10.0": Array<{ benches: Array<{ value: unknown }> }> } };
      if (target === "current") {
        raw.Benchmarks[0].Statistics.Mean = value;
      } else {
        saved.entries["Benchmark net10.0"][0].benches[0].value = value;
      }
      const { result } = runPreparer(raw, saved, "105%");
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /finite nonnegative number/);
    }
  }
});

test("unknown baseline unit fails closed", () => {
  const saved = history();
  saved.entries["Benchmark net10.0"][0].benches[0].unit = "us";
  const { result } = runPreparer(report(), saved, "105%");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Unsupported baseline unit/);
});

test("workflow enforces snapshot gate after store even if store fails", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  assert.ok(workflow.includes("id: comparison"));
  assert.ok(workflow.includes("if: always() && steps.comparison.outcome == 'success'"));
  assert.ok(workflow.includes("ref: ${{ github.event.pull_request.head.sha || github.sha }}"));
  assert.ok(workflow.includes("BENCHMARK_ALERT_THRESHOLD: '105%'"));
  assert.ok(workflow.includes("alert-threshold: ${{ env.BENCHMARK_ALERT_THRESHOLD }}"));
  assert.ok(workflow.includes('--check "$BENCHMARK_ALERT_THRESHOLD"'));
});
