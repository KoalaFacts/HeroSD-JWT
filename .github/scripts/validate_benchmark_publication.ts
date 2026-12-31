// Validate the action's immutable local commit before any remote publication.
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkSnapshot, numericValue, prepareReport } from "./prepare_benchmark_comparison.ts";
import type { BenchmarkReport } from "./prepare_benchmark_comparison.ts";
import { readData, selectSuite } from "./validate_benchmark_baseline.ts";
import type { BenchmarkData, BenchmarkEntry, BenchmarkHistoryItem } from "./validate_benchmark_baseline.ts";

const DATA_PATH = "dev/bench/data.js";
const INDEX_PATH = "dev/bench/index.html";

function git(...args: string[]): string {
  return execFileSync("git", args, { encoding: "utf8" });
}

function gitData(commit: string): BenchmarkData {
  const text = git("show", `${commit}:${DATA_PATH}`);
  const prefix = "window.BENCHMARK_DATA = ";
  if (!text.startsWith(prefix)) {
    throw new Error("Expected a github-action-benchmark data.js file");
  }
  const trimmed = text.slice(prefix.length).trimEnd();
  const jsonText = trimmed.endsWith(";") ? trimmed.slice(0, -1) : trimmed;
  return JSON.parse(jsonText) as BenchmarkData;
}

export function sameJson(left: unknown, right: unknown): boolean {
  if (typeof left === "number" && typeof right === "number") {
    return Number.isFinite(left) && Number.isFinite(right) && left === right;
  }
  if (typeof left !== typeof right || left === null || right === null) {
    return left === right;
  }
  if (Array.isArray(left) || Array.isArray(right)) {
    return (
      Array.isArray(left) &&
      Array.isArray(right) &&
      left.length === right.length &&
      left.every((item, index) => sameJson(item, right[index]))
    );
  }
  if (typeof left === "object") {
    const objL = left as Record<string, unknown>;
    const objR = right as Record<string, unknown>;
    const keysL = Object.keys(objL);
    const keysR = Object.keys(objR);
    return (
      keysL.length === keysR.length &&
      keysL.every((key) => Object.hasOwn(objR, key) && sameJson(objL[key], objR[key]))
    );
  }
  return left === right;
}

export function validatePublication(
  retained: BenchmarkData,
  framework: string,
  raw: BenchmarkReport,
  currentCommit: string,
  threshold: string,
): string {
  const candidate = git("rev-parse", "refs/heads/gh-pages^{commit}").trim();
  const parents = git("rev-list", "--parents", "-n", "1", candidate).trim().split(/\s+/);
  if (parents.length !== 2) {
    throw new Error("Prepared commit must have exactly one parent");
  }
  const parent = parents[1];
  const changed = new Set(
    git("diff-tree", "--no-commit-id", "--name-only", "-r", candidate)
      .split(/\r?\n/)
      .filter((line) => line.length > 0),
  );
  if (!changed.has(DATA_PATH) || [...changed].some((file) => file !== DATA_PATH && file !== INDEX_PATH)) {
    throw new Error("Unexpected prepared commit files");
  }
  if (changed.has(INDEX_PATH)) {
    const existing = spawnSync("git", ["cat-file", "-e", `${parent}:${INDEX_PATH}`]);
    if (existing.status === 0) {
      throw new Error("Prepared commit must not replace an existing index");
    }
  }

  const base = gitData(parent);
  let prepared: BenchmarkReport | null = null;
  for (const snapshot of [retained, base]) {
    prepared = prepareReport(snapshot, framework, raw, currentCommit);
    checkSnapshot(snapshot, framework, prepared, currentCommit, threshold);
  }
  const suite = selectSuite(base, framework, currentCommit);
  const updated = gitData(candidate);
  const entries = (updated.entries ?? {}) as Record<string, unknown>;
  const previous = (base.entries ?? {}) as Record<string, unknown>;
  const currentHistory = entries[suite];
  const previousHistory = previous[suite] as unknown[];
  const entryKeys = Object.keys(entries);
  const prevKeys = Object.keys(previous);

  if (
    entryKeys.length !== prevKeys.length ||
    !entryKeys.every((key) => Object.hasOwn(previous, key)) ||
    !Array.isArray(currentHistory) ||
    currentHistory.length !== previousHistory.length + 1 ||
    !sameJson(currentHistory.slice(0, -1), previousHistory) ||
    prevKeys.some((name) => name !== suite && !sameJson(entries[name], previous[name]))
  ) {
    throw new Error("Prepared commit must preserve history and append exactly one result");
  }

  const entry = currentHistory[currentHistory.length - 1] as BenchmarkHistoryItem;
  if (entry.commit?.id !== currentCommit || entry.tool !== "benchmarkdotnet") {
    throw new Error("Prepared result has the wrong commit or tool");
  }

  const expected = new Map<string, number>();
  for (const row of prepared!.Benchmarks ?? []) {
    expected.set(row.FullName as string, row.Statistics!.Mean as number);
  }

  const benches = entry.benches;
  if (!Array.isArray(benches) || benches.length !== expected.size) {
    throw new Error("Prepared result differs from raw measurements");
  }

  const seen = new Set<string>();
  for (const bench of benches as BenchmarkEntry[]) {
    const name = bench.name as string;
    const value = numericValue(bench.value, name);
    if (seen.has(name) || !expected.has(name) || bench.unit !== "ns" || !sameJson(value, expected.get(name))) {
      throw new Error("Prepared result differs from raw measurements");
    }
    seen.add(name);
  }

  return candidate;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 5) {
      throw new Error(
        "Usage: validate_benchmark_publication.ts SNAPSHOT FRAMEWORK RAW_JSON CURRENT_COMMIT THRESHOLD",
      );
    }
    const [snapshot, framework, source, commit, threshold] = args;
    // Keep stdout suitable for GITHUB_OUTPUT; route validation diagnostics to stderr.
    const originalLog = console.log;
    console.log = (...items: unknown[]) => console.error(...items);
    let candidate: string;
    try {
      const rawReport = JSON.parse(readFileSync(source, "utf8")) as BenchmarkReport;
      candidate = validatePublication(readData(snapshot), framework, rawReport, commit, threshold);
    } finally {
      console.log = originalLog;
    }
    console.log(`commit=${candidate}`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Benchmark publication validation failed: ${message}`);
    process.exit(1);
  }
}
