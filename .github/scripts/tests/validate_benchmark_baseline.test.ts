import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { readData, selectSuite } from "../validate_benchmark_baseline.ts";

const WORKFLOW_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "workflows",
  "perform-benchmarks.yml",
);

test("rejects ambiguous duplicate job names without changing history", () => {
  const data = {
    entries: {
      "Benchmark net10.0": [
        {
          tool: "benchmarkdotnet",
          benches: [
            { name: "IssueWithHmac(50)", value: 206014.1846923828 },
            { name: "IssueWithHmac(50)", value: 239807.73502604166 },
          ],
        },
      ],
    },
  };
  const original = structuredClone(data);
  assert.throws(() => selectSuite(data, "net10.0"), /Ambiguous.*job.*IssueWithHmac/);
  assert.deepEqual(data, original);
});

test("rejects duplicate names even when values match", () => {
  const data = {
    entries: {
      "Benchmark net8.0": [
        {
          tool: "benchmarkdotnet",
          benches: [
            { name: "SameMethod", value: 1 },
            { name: "SameMethod", value: 1 },
          ],
        },
      ],
    },
  };
  assert.throws(() => selectSuite(data, "net8.0"), /Ambiguous/);
});

test("selects only the requested framework", () => {
  const entries: Record<string, unknown> = {};
  for (const version of [8, 9, 10]) {
    entries[`Benchmark net${version}.0`] = [
      { tool: "benchmarkdotnet", benches: [{ name: "SameMethod", value: version }] },
    ];
  }
  const data = { entries };
  for (const version of [8, 9, 10]) {
    const name = selectSuite(data, `net${version}.0`);
    assert.equal(name, `Benchmark net${version}.0`);
    const list = data.entries[name] as Array<{ benches: Array<{ value: number }> }>;
    assert.equal(list[list.length - 1].benches[0].value, version);
  }
});

test("does not fall back to another framework or legacy history", () => {
  const history = [{ tool: "benchmarkdotnet", benches: [{ value: 1 }] }];
  for (const name of ["Benchmark", "Benchmark net9.0", "Benchmark net10.0"]) {
    assert.throws(() => selectSuite({ entries: { [name]: history } }, "net8.0"), /Missing.*net8\.0/);
  }
});

test("missing or empty history fails", () => {
  for (const history of [null, [], [{ tool: "benchmarkdotnet", benches: [] }]]) {
    assert.throws(
      () => selectSuite({ entries: { "Benchmark net8.0": history } }, "net8.0"),
      /baseline.*net8\.0/,
    );
  }
});

test("other benchmark tool fails", () => {
  assert.throws(
    () =>
      selectSuite(
        { entries: { "Benchmark net8.0": [{ tool: "customSmallerIsBetter", benches: [{ value: 1 }] }] } },
        "net8.0",
      ),
    /Invalid/,
  );
});

test("invalid framework fails", () => {
  for (const framework of ["net8.0\nname=Benchmark", "Benchmark", ""]) {
    assert.throws(() => selectSuite({}, framework), /Invalid target framework/);
  }
});

test("reads json without executing javascript", () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-baseline-"));
  try {
    const filePath = path.join(tmp, "data.js");
    writeFileSync(filePath, 'window.BENCHMARK_DATA = {"entries": {}};\n');
    assert.deepEqual(readData(filePath), { entries: {} });
    writeFileSync(filePath, "window.BENCHMARK_DATA = {}; process.exit(0);");
    assert.throws(() => readData(filePath));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("workflow uses only the validated suite name", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  assert.ok(workflow.includes("name: ${{ steps.baseline.outputs.name }}"));
  assert.ok(workflow.includes("validate_benchmark_baseline.ts"));
  assert.ok(workflow.includes("BENCHMARK_ALERT_THRESHOLD: '105%'"));
  assert.ok(workflow.includes("alert-threshold: ${{ env.BENCHMARK_ALERT_THRESHOLD }}"));
  assert.ok(workflow.includes("fail-on-alert: true"));
});
