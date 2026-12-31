import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { collectReports, encode } from "../collect_benchmark_reports.ts";

const SCRIPTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const COLLECT_SCRIPT = path.join(SCRIPTS_DIR, "collect_benchmark_reports.ts");
const WORKFLOW_PATH = path.resolve(SCRIPTS_DIR, "..", "workflows", "perform-benchmarks.yml");

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function fixtures(): Record<string, Record<string, unknown>> {
  const methods: Record<string, Array<[string, string]>> = {
    IssuanceBenchmarks: ["Hmac", "Rsa", "Ecdsa"].flatMap((alg) =>
      [10, 50, 100].map((count): [string, string] => [`IssueWith${alg}`, `claimCount=${count}`]),
    ),
    PresentationBenchmarks: ["AllClaims", "FewClaims", "ManyClaims", "WithKeyBinding"].map(
      (suffix): [string, string] => [`CreatePresentation${suffix}`, ""],
    ),
    VerificationBenchmarks: [
      "VerifyWithoutKeyBinding",
      "VerifyWithKeyBinding",
      "TryVerifyWithoutKeyBinding",
    ].map((method): [string, string] => [method, ""]),
  };

  const reports: Record<string, Record<string, unknown>> = {};
  for (const [typeName, cases] of Object.entries(methods)) {
    const rows: unknown[] = [];
    for (const [method, parameters] of cases) {
      let fullName = `HeroSdJwt.Benchmarks.${typeName}.${method}`;
      if (parameters) {
        fullName += `(${parameters.replaceAll("=", ": ")})`;
      }
      for (const [job, count] of [
        ["Job-ABCDEF", 10],
        ["ShortRun", 3],
      ] as const) {
        let display = `${typeName}.${method}: ${job}(IterationCount=${count}, LaunchCount=1, WarmupCount=3)`;
        if (parameters) {
          display += ` [${parameters}]`;
        }
        rows.push({
          Namespace: "HeroSdJwt.Benchmarks",
          Type: typeName,
          Method: method,
          Parameters: parameters,
          FullName: fullName,
          DisplayInfo: display,
          Statistics: { Mean: 100, StandardDeviation: 1, N: count - 1 },
          Measurements: [
            {
              IterationMode: "Workload",
              IterationStage: "Warmup",
              LaunchIndex: 1,
              IterationIndex: 1,
              Nanoseconds: 100,
              Operations: 1,
            },
            ...Array.from({ length: count - 1 }, (_, i) => ({
              IterationMode: "Workload",
              IterationStage: "Result",
              LaunchIndex: 1,
              IterationIndex: i + 1,
              Nanoseconds: 100,
              Operations: 1,
            })),
          ],
          Memory: { BytesAllocatedPerOperation: 20 },
        });
      }
    }
    reports[`HeroSdJwt.Benchmarks.${typeName}-report-full-compressed.json`] = {
      Title: `${typeName}-timestamp`,
      HostEnvironmentInfo: {
        BenchmarkDotNetVersion: "0.15.8",
        RuntimeVersion: ".NET 10.0.13 (x)",
        DotNetCliVersion: "10.0.402",
      },
      Benchmarks: rows,
    };
  }
  return reports;
}

function collect(reports: Record<string, Record<string, unknown>> = fixtures(), framework = "net10.0") {
  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-collect-"));
  try {
    const raw = new Map<string, Buffer>();
    for (const [name, data] of Object.entries(reports)) {
      const content = Buffer.from(JSON.stringify(data), "utf8");
      writeFileSync(path.join(tmp, name), content);
      raw.set(name, content);
    }
    const result = collectReports(tmp, framework, "a".repeat(40), "b".repeat(40));
    for (const [name, content] of raw.entries()) {
      assert.deepEqual(readFileSync(path.join(tmp, name)), content);
    }
    return { result, raw };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

test("preserves all 32 rows and binds each to exact source hash", () => {
  const {
    result: [combined, manifest],
    raw,
  } = collect();
  assert.equal((combined.Benchmarks ?? []).length, 32);
  const expected = Object.entries(fixtures())
    .sort(([a], [b]) => a.localeCompare(b))
    .flatMap(([, data]) => data.Benchmarks as unknown[]);
  assert.deepEqual(combined.Benchmarks, expected);
  assert.equal(new Set(manifest.rows.map((r) => r.fullname)).size, 16);
  assert.deepEqual(new Set(manifest.rows.map((r) => r.iteration_count)), new Set([3, 10]));
  assert.equal(manifest.source_revision, "a".repeat(40));
  assert.equal(manifest.source_tree, "b".repeat(40));
  assert.equal(manifest.unit, "ns");
  assert.equal(manifest.current_report_complete, true);
  assert.equal(manifest.historical_coverage, "historical_coverage_unverified");
  assert.equal(manifest.historical_acceptance_passed, false);
  for (const r of manifest.reports) {
    assert.equal(r.sha256, sha256Hex(raw.get(r.file)!));
  }
  for (const row of manifest.rows) {
    assert.equal(row.raw_report_sha256, sha256Hex(raw.get(row.file)!));
  }
  assert.equal(manifest.combined_sha256, sha256Hex(encode(combined)));
});

test("rejects missing, extra, and duplicate report files", () => {
  for (const change of ["missing", "extra", "duplicate"]) {
    const reports = fixtures();
    const firstName = Object.keys(reports)[0];
    if (change === "missing") {
      delete reports[firstName];
    } else {
      const target =
        change === "duplicate" ? firstName.replace("full-compressed", "full") : "Unknown-report-full.json";
      reports[target] = structuredClone(reports[firstName]);
    }
    assert.throws(() => collect(reports), /file set/);
  }
});

test("rejects incomplete, extra, duplicate, and unknown cases", () => {
  for (const change of ["missing", "extra", "duplicate_job", "unknown", "wrong_file"]) {
    const reports = fixtures();
    const vals = Object.values(reports);
    const rows = vals[0].Benchmarks as Array<Record<string, unknown>>;
    if (change === "missing") {
      rows.pop();
    } else if (change === "extra") {
      rows.push(structuredClone(rows[0]));
    } else if (change === "duplicate_job") {
      rows[1] = structuredClone(rows[0]);
    } else if (change === "unknown") {
      rows[0].FullName = "Unexpected.Method";
    } else {
      const other = vals[1].Benchmarks as Array<Record<string, unknown>>;
      [rows[0], other[0]] = [other[0], rows[0]];
    }
    assert.throws(() => collect(reports));
  }
});

test("rejects unknown or inconsistent job identity", () => {
  for (const display of [
    "NewJob(IterationCount=10, LaunchCount=1, WarmupCount=3)",
    "ShortRun(IterationCount=10, LaunchCount=1, WarmupCount=3)",
    "Job-ABCDEF(IterationCount=10, LaunchCount=2, WarmupCount=3)",
  ]) {
    const reports = fixtures();
    const row = (Object.values(reports)[0].Benchmarks as Array<Record<string, unknown>>)[0];
    row.DisplayInfo = `IssuanceBenchmarks.IssueWithHmac: ${display} [claimCount=10]`;
    assert.throws(() => collect(reports));
  }
});

test("rejects metadata identity disagreement", () => {
  for (const [field, value] of [
    ["Type", "Other"],
    ["Method", "Other"],
    ["Parameters", "claimCount=50"],
    ["Namespace", "Other"],
    ["DisplayInfo", "Wrong.Method: ShortRun(IterationCount=3, LaunchCount=1, WarmupCount=3)"],
  ] as const) {
    const reports = fixtures();
    const row = (Object.values(reports)[0].Benchmarks as Array<Record<string, unknown>>)[0];
    row[field] = value;
    assert.throws(() => collect(reports));
  }
});

test("rejects wrong framework, host, or exporter", () => {
  for (const [field, value] of [
    ["RuntimeVersion", ".NET 9.0.21 (x)"],
    ["DotNetCliVersion", "different"],
    ["BenchmarkDotNetVersion", "0.15.9"],
  ] as const) {
    const reports = fixtures();
    (Object.values(reports)[0].HostEnvironmentInfo as Record<string, unknown>)[field] = value;
    assert.throws(() => collect(reports));
  }
  assert.throws(() => collect(fixtures(), "net9.0"));
});

test("rejects invalid measurements and wrong units", () => {
  for (const field of ["Mean", "StandardDeviation"]) {
    for (const value of [-1, true, null, "100"]) {
      const reports = fixtures();
      const row = (Object.values(reports)[0].Benchmarks as Array<Record<string, unknown>>)[0];
      (row.Statistics as Record<string, unknown>)[field] = value;
      assert.throws(() => collect(reports));
    }
  }
  for (const location of ["report", "row", "statistics"]) {
    const reports = fixtures();
    const data = Object.values(reports)[0];
    const row = (data.Benchmarks as Array<Record<string, unknown>>)[0];
    const target = location === "report" ? data : location === "row" ? row : (row.Statistics as Record<string, unknown>);
    target.Unit = "us";
    assert.throws(() => collect(reports));
  }
});

test("rejects missing raw measurements, bad hashes, and sample count mismatch", () => {
  const emptyMeas = fixtures();
  (Object.values(emptyMeas)[0].Benchmarks as Array<Record<string, unknown>>)[0].Measurements = [];
  assert.throws(() => collect(emptyMeas));

  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-collect-bad-"));
  try {
    assert.throws(() => collectReports(tmp, "net10.0", "unknown", "b".repeat(40)));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  const noResults = fixtures();
  const row = (Object.values(noResults)[0].Benchmarks as Array<Record<string, unknown>>)[0];
  row.Measurements = (row.Measurements as Array<Record<string, unknown>>).filter((m) => m.IterationStage !== "Result");
  assert.throws(() => collect(noResults), /workload result/);

  for (const count of [0, -1, true, null, "9", 9.5, 10]) {
    const mismatch = fixtures();
    const mRow = (Object.values(mismatch)[0].Benchmarks as Array<Record<string, unknown>>)[0];
    (mRow.Statistics as Record<string, unknown>).N = count;
    assert.throws(() => collect(mismatch), /sample count/);
  }
});

test("cli publishes only after validation and never replaces existing evidence", () => {
  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-collect-cli-"));
  try {
    const reports = fixtures();
    for (const [name, data] of Object.entries(reports)) {
      writeFileSync(path.join(tmp, name), JSON.stringify(data));
    }
    const args = [COLLECT_SCRIPT, tmp, "net10.0", "a".repeat(40), "b".repeat(40)];
    const first = spawnSync(process.execPath, args, { encoding: "utf8" });
    assert.equal(first.status, 0, first.stderr);
    assert.ok(existsSync(path.join(tmp, "combined-report-net10.0.json")));
    assert.ok(existsSync(path.join(tmp, "current-evidence-net10.0.json")));
    const second = spawnSync(process.execPath, args, { encoding: "utf8" });
    assert.notEqual(second.status, 0, "Must not overwrite previous evidence bundle");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("workflow collects before history without allowing failed history to store", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8").replaceAll("\r\n", "\n");
  assert.ok(workflow.indexOf("collect_benchmark_reports.ts") < workflow.indexOf("id: baseline"));
  assert.equal((workflow.match(/continue-on-error:/g) ?? []).length, 1);
  const baselineStep = workflow
    .split("    - name: Validate framework-specific benchmark baseline\n")[1]
    .split("    - name: ")[0];
  assert.ok(baselineStep.includes("      continue-on-error: true\n"));
  assert.ok(workflow.includes("if: success() && steps.baseline.outcome == 'success'"));
  assert.ok(workflow.includes("if: success() && steps.comparison.outcome == 'success'"));
  assert.ok(!workflow.includes("jq -s"));
  assert.ok(workflow.includes("timeout-minutes: 60"));
  assert.ok(workflow.includes("git rev-parse HEAD^{tree}"));
  assert.ok(workflow.indexOf("id: baseline") < workflow.indexOf("id: comparison"));
  assert.ok(workflow.indexOf("id: comparison") < workflow.indexOf("id: storebenchmark"));
});
