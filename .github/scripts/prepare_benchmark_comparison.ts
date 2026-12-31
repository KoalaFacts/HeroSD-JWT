// Give each configured BDN job a stable comparison identity without editing raw evidence.
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readData, selectSuite } from "./validate_benchmark_baseline.ts";
import type { BenchmarkData, BenchmarkEntry, BenchmarkHistoryItem } from "./validate_benchmark_baseline.ts";

export interface BenchmarkRow {
  FullName?: unknown;
  DisplayInfo?: unknown;
  Namespace?: unknown;
  Type?: unknown;
  Method?: unknown;
  Parameters?: unknown;
  Unit?: unknown;
  Statistics?: {
    Mean?: unknown;
    StandardDeviation?: unknown;
    N?: unknown;
    Unit?: unknown;
    [key: string]: unknown;
  };
  Measurements?: Array<{
    Nanoseconds?: unknown;
    Operations?: unknown;
    IterationMode?: unknown;
    IterationStage?: unknown;
    [key: string]: unknown;
  }>;
  [key: string]: unknown;
}

export interface BenchmarkReport {
  HostEnvironmentInfo?: Record<string, unknown>;
  Unit?: unknown;
  Benchmarks?: BenchmarkRow[];
  [key: string]: unknown;
}

export function numericValue(value: unknown, identity: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(`Benchmark value must be a finite nonnegative number: ${identity}`);
  }
  return value;
}

export function jobIdentity(benchmark: BenchmarkRow): [string, number] {
  const name = benchmark.FullName;
  if (typeof name !== "string" || name.length === 0) {
    throw new Error("Missing current benchmark FullName");
  }
  const display = typeof benchmark.DisplayInfo === "string" ? benchmark.DisplayInfo : "";
  const match = /^.+: (Job-[A-Z]+|ShortRun)\(IterationCount=(10|3), LaunchCount=1, WarmupCount=3\)(?: \[.+\])?$/.exec(
    display,
  );
  if (!match || (match[1] === "ShortRun") !== (match[2] === "3")) {
    throw new Error(`Unsupported benchmark job configuration: ${display}`);
  }
  const identity = `${name} [job:IterationCount=${match[2]},LaunchCount=1,WarmupCount=3]`;
  return [identity, Number.parseInt(match[2], 10)];
}

function getPreviousEntry(data: BenchmarkData, suite: string, currentCommit: string): BenchmarkHistoryItem {
  const history = data.entries?.[suite] as BenchmarkHistoryItem[];
  const previous = [...history].reverse().find((entry) => entry.commit?.id !== currentCommit);
  if (!previous) {
    throw new Error(`No previous distinct-commit baseline: ${suite}`);
  }
  return previous;
}

export function prepareReport(
  data: BenchmarkData,
  framework: string,
  report: BenchmarkReport,
  currentCommit: string,
): BenchmarkReport {
  const suite = selectSuite(data, framework, currentCommit);
  const previous = getPreviousEntry(data, suite, currentCommit);
  const benches = previous.benches as BenchmarkEntry[];
  const expected = new Set<string>();
  for (const benchmark of benches) {
    const benchName = benchmark.name as string;
    if (benchmark.unit !== "ns") {
      throw new Error(`Unsupported baseline unit for ${benchName}: ${String(benchmark.unit)}`);
    }
    numericValue(benchmark.value, benchName);
    expected.add(benchName);
  }

  const prepared = structuredClone(report);
  const benchmarks = prepared.Benchmarks;
  if (!Array.isArray(benchmarks) || benchmarks.length === 0) {
    throw new Error("Missing or empty current benchmark report");
  }

  const seen = new Set<string>();
  for (const benchmark of benchmarks) {
    const [identity] = jobIdentity(benchmark);
    const statistics = benchmark.Statistics;
    numericValue(
      statistics !== null && typeof statistics === "object" && !Array.isArray(statistics)
        ? statistics.Mean
        : undefined,
      identity,
    );
    if (seen.has(identity)) {
      throw new Error(`Duplicate current job identity: ${identity}`);
    }
    seen.add(identity);
    benchmark.FullName = identity;
  }

  const missing = [...expected].filter((item) => !seen.has(item)).sort();
  const extra = [...seen].filter((item) => !expected.has(item)).sort();
  if (missing.length > 0 || extra.length > 0) {
    throw new Error(
      "Benchmark job identity mismatch; missing current identities: " +
        `${JSON.stringify(missing)}; identities without a verified baseline: ` +
        `${JSON.stringify(extra)}. No unmatched measurement may be skipped.`,
    );
  }

  return prepared;
}

export function checkSnapshot(
  data: BenchmarkData,
  framework: string,
  prepared: BenchmarkReport,
  currentCommit: string,
  threshold: string,
): void {
  if (typeof threshold !== "string" || !/^\d+(?:\.\d+)?%$/.test(threshold)) {
    throw new Error("Invalid percentage threshold");
  }
  const limit = Number.parseFloat(threshold.slice(0, -1)) / 100;
  if (!Number.isFinite(limit) || limit <= 0) {
    throw new Error("Invalid percentage threshold");
  }
  const suite = selectSuite(data, framework, currentCommit);
  const previous = getPreviousEntry(data, suite, currentCommit);
  const byName = new Map<string, BenchmarkEntry>();
  for (const benchmark of previous.benches as BenchmarkEntry[]) {
    byName.set(benchmark.name as string, benchmark);
  }

  const failures: string[] = [];
  for (const benchmark of prepared.Benchmarks ?? []) {
    const name = benchmark.FullName as string;
    const oldVal = byName.get(name)?.value as number;
    const current = benchmark.Statistics?.Mean as number;
    const ratio = oldVal ? current / oldVal : current === 0 ? 1 : Number.POSITIVE_INFINITY;
    if (ratio > limit) {
      failures.push(`${name}: ${current} ns / ${oldVal} ns = ${ratio.toPrecision(9).replace(/\.?0+$/, "")} > ${limit.toPrecision(9).replace(/\.?0+$/, "")}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`Performance regression against verified snapshot:\n${failures.join("\n")}`);
  }
  console.log(
    `Verified ${(prepared.Benchmarks ?? []).length} job identities against retained ${suite} snapshot at ${threshold}`,
  );
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const args = process.argv.slice(2);
    if ((args.length !== 5 && args.length !== 7) || (args.length === 7 && args[5] !== "--check")) {
      throw new Error(
        "Usage: prepare_benchmark_comparison.ts DATA_JS FRAMEWORK RAW_JSON OUTPUT_JSON CURRENT_COMMIT [--check THRESHOLD]",
      );
    }
    const [baselinePath, framework, rawPath, outputPath, commit] = args;
    const resolvedOutput = path.resolve(outputPath);
    if (resolvedOutput === path.resolve(baselinePath) || resolvedOutput === path.resolve(rawPath)) {
      throw new Error("Comparison output must not overwrite baseline or raw evidence");
    }
    const data = readData(baselinePath);
    const rawReport = JSON.parse(readFileSync(rawPath, "utf8")) as BenchmarkReport;
    const prepared = prepareReport(data, framework, rawReport, commit);
    writeFileSync(outputPath, `${JSON.stringify(prepared, null, 2)}\n`, "utf8");
    if (args.length === 7) {
      checkSnapshot(data, framework, prepared, commit, args[6]);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Benchmark comparison preparation failed: ${message}`);
    process.exit(1);
  }
}
