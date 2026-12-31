// Require a saved baseline for exactly the framework being benchmarked.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface BenchmarkEntry {
  name?: unknown;
  value?: unknown;
  unit?: unknown;
}

export interface BenchmarkHistoryItem {
  commit?: { id?: unknown };
  tool?: unknown;
  benches?: unknown;
  [key: string]: unknown;
}

export interface BenchmarkData {
  entries?: Record<string, unknown>;
  [key: string]: unknown;
}

export function selectSuite(
  data: BenchmarkData,
  framework: string,
  currentCommit: string | null = null,
): string {
  if (!/^net\d+\.\d+$/.test(framework)) {
    throw new Error(`Invalid target framework: ${framework}`);
  }

  const name = `Benchmark ${framework}`;
  const entries = data?.entries;
  const history =
    entries && typeof entries === "object" && !Array.isArray(entries)
      ? entries[name]
      : undefined;
  if (!Array.isArray(history) || history.length === 0) {
    throw new Error(`Missing framework-specific baseline: ${name}`);
  }

  let latest: BenchmarkHistoryItem | undefined = history[history.length - 1] as BenchmarkHistoryItem;
  if (currentCommit !== null) {
    latest = [...history]
      .reverse()
      .find((entry) => (entry as BenchmarkHistoryItem)?.commit?.id !== currentCommit) as
      | BenchmarkHistoryItem
      | undefined;
    if (!latest) {
      throw new Error(`No previous distinct-commit baseline: ${name}`);
    }
  }

  if (latest?.tool !== "benchmarkdotnet" || !Array.isArray(latest.benches) || latest.benches.length === 0) {
    throw new Error(`Invalid or empty framework-specific baseline: ${name}`);
  }

  const seen = new Set<string>();
  for (const benchmark of latest.benches) {
    const identity =
      benchmark !== null && typeof benchmark === "object" && !Array.isArray(benchmark)
        ? (benchmark as BenchmarkEntry).name
        : undefined;
    if (typeof identity !== "string" || identity.length === 0) {
      throw new Error(`Invalid benchmark identity in baseline: ${name}`);
    }
    if (seen.has(identity)) {
      throw new Error(
        `Ambiguous baseline job identity in ${name}: ${identity}. ` +
          "Historical rows do not identify their jobs; recover verified job " +
          "provenance before comparison. Do not infer jobs from row order, " +
          "discard rows, or reset the baseline.",
      );
    }
    seen.add(identity);
  }

  return name;
}

export function readData(filePath: string): BenchmarkData {
  const prefix = "window.BENCHMARK_DATA = ";
  const text = readFileSync(filePath, "utf8");
  if (!text.startsWith(prefix)) {
    throw new Error("Expected a github-action-benchmark data.js file");
  }
  const trimmed = text.slice(prefix.length).trimEnd();
  const jsonText = trimmed.endsWith(";") ? trimmed.slice(0, -1) : trimmed;
  return JSON.parse(jsonText) as BenchmarkData;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 2 && args.length !== 3) {
      throw new Error("Usage: validate_benchmark_baseline.ts DATA_JS FRAMEWORK [CURRENT_COMMIT]");
    }
    const commit = args.length === 3 ? args[2] : null;
    console.log(`name=${selectSuite(readData(args[0]), args[1], commit)}`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Benchmark baseline validation failed: ${message}`);
    process.exit(1);
  }
}
