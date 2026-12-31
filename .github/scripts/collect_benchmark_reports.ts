// Retain complete current BDN evidence, independently of historical acceptance.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { jobIdentity, numericValue } from "./prepare_benchmark_comparison.ts";
import type { BenchmarkReport, BenchmarkRow } from "./prepare_benchmark_comparison.ts";

const PREFIX = "HeroSdJwt.Benchmarks.";
const CASES: Record<string, Set<string>> = {
  IssuanceBenchmarks: new Set(
    ["Hmac", "Rsa", "Ecdsa"].flatMap((alg) => [10, 50, 100].map((count) => `IssueWith${alg}(claimCount: ${count})`)),
  ),
  PresentationBenchmarks: new Set(
    ["AllClaims", "FewClaims", "ManyClaims", "WithKeyBinding"].map((suffix) => `CreatePresentation${suffix}`),
  ),
  VerificationBenchmarks: new Set([
    "VerifyWithoutKeyBinding",
    "VerifyWithKeyBinding",
    "TryVerifyWithoutKeyBinding",
  ]),
};

export function encode(value: unknown): Buffer {
  return Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
}

export function digest(value: Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export function validateNumbers(value: unknown): void {
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new Error("Non-finite number in raw report");
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      validateNumbers(item);
    }
  } else if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) {
      validateNumbers(item);
    }
  }
}

export function validateRow(row: BenchmarkRow, typeName: string): [string, number] {
  const name = row.FullName;
  const method = row.Method;
  const parameters = row.Parameters;
  if (typeof method !== "string" || typeof parameters !== "string") {
    throw new Error("Missing raw benchmark method/parameters");
  }
  let declaredName = `${PREFIX}${typeName}.${method}`;
  if (parameters) {
    declaredName += `(${parameters.replaceAll("=", ": ")})`;
  }
  const display = typeof row.DisplayInfo === "string" ? row.DisplayInfo : "";
  if (
    row.Namespace !== PREFIX.slice(0, -1) ||
    row.Type !== typeName ||
    name !== declaredName ||
    !display.startsWith(`${typeName}.${method}: `) ||
    (parameters.length > 0 && !display.endsWith(` [${parameters}]`)) ||
    (parameters.length === 0 && display.includes(" ["))
  ) {
    throw new Error(`Inconsistent benchmark metadata identity: ${String(name)}`);
  }

  const [identity, iterations] = jobIdentity(row);
  const statistics = row.Statistics;
  if (statistics === null || typeof statistics !== "object" || Array.isArray(statistics)) {
    throw new Error(`Missing benchmark statistics: ${identity}`);
  }
  for (const container of [row, statistics]) {
    const unit = "Unit" in container ? container.Unit : "ns";
    if (unit !== "ns") {
      throw new Error("Unsupported benchmark unit");
    }
  }
  numericValue(statistics.Mean, identity);
  numericValue(statistics.StandardDeviation, identity);

  const measurements = row.Measurements;
  if (!Array.isArray(measurements) || measurements.length === 0) {
    throw new Error(`Missing raw measurements: ${identity}`);
  }
  for (const measurement of measurements) {
    numericValue(measurement.Nanoseconds, identity);
    const operations = measurement.Operations;
    if (typeof operations !== "number" || !Number.isInteger(operations) || operations <= 0) {
      throw new Error(`Invalid raw operation count: ${identity}`);
    }
  }

  const results = measurements.filter(
    (m) => m.IterationMode === "Workload" && m.IterationStage === "Result",
  );
  if (results.length === 0) {
    throw new Error(`Missing workload result measurements: ${identity}`);
  }
  const sampleCount = statistics.N;
  if (typeof sampleCount !== "number" || !Number.isInteger(sampleCount) || sampleCount !== results.length) {
    throw new Error(`Statistics sample count differs from workload results: ${identity}`);
  }

  return [identity, iterations];
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) {
    return true;
  }
  if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => deepEqual(v, b[i]));
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  return keysA.length === keysB.length && keysA.every((key) => Object.hasOwn(objB, key) && deepEqual(objA[key], objB[key]));
}

export interface EvidenceManifest {
  schema: string;
  framework: string;
  unit: string;
  source_revision: string;
  source_tree: string;
  current_report_complete: boolean;
  historical_coverage: string;
  historical_acceptance_passed: boolean;
  reports: Array<{ file: string; sha256: string; rows: number }>;
  rows: Array<{
    fullname: string;
    iteration_count: number;
    launch_count: number;
    warmup_count: number;
    file: string;
    raw_report_sha256: string;
  }>;
  host_environment?: Record<string, unknown>;
  combined_sha256?: string;
}

export function collectReports(
  directory: string,
  framework: string,
  sourceRevision: string,
  sourceTree: string,
): [BenchmarkReport, EvidenceManifest] {
  if (!["net8.0", "net9.0", "net10.0"].includes(framework)) {
    throw new Error(`Unsupported benchmark framework: ${framework}`);
  }
  for (const value of [sourceRevision, sourceTree]) {
    if (typeof value !== "string" || !/^[0-9a-f]{40}$/.test(value)) {
      throw new Error("Missing full source revision/tree hash");
    }
  }

  const fileNames = readdirSync(directory)
    .filter((name) => name.includes("-report-full") && name.endsWith(".json"))
    .sort();
  const byType = new Map<string, string>();
  for (const name of fileNames) {
    const fullPath = path.join(directory, name);
    const stat = lstatSync(fullPath);
    const match = /^HeroSdJwt\.Benchmarks\.(\w+)-report-full(?:-compressed)?\.json$/.exec(name);
    if (stat.isSymbolicLink() || !stat.isFile() || !match || !(match[1] in CASES) || byType.has(match[1])) {
      throw new Error(`Unexpected or duplicate raw report file set: ${name}`);
    }
    byType.set(match[1], fullPath);
  }
  if (byType.size !== Object.keys(CASES).length) {
    throw new Error("Incomplete raw report file set");
  }

  let host: Record<string, unknown> | null = null;
  let combined: BenchmarkReport | null = null;
  const manifest: EvidenceManifest = {
    schema: "hero-jwt-current-evidence-v1",
    framework,
    unit: "ns",
    source_revision: sourceRevision,
    source_tree: sourceTree,
    current_report_complete: true,
    historical_coverage: "historical_coverage_unverified",
    historical_acceptance_passed: false,
    reports: [],
    rows: [],
  };

  for (const [typeName, fullPath] of [...byType.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const raw = readFileSync(fullPath);
    const fileName = path.basename(fullPath);
    const report = JSON.parse(raw.toString("utf8")) as BenchmarkReport;
    validateNumbers(report);

    const currentHost = report.HostEnvironmentInfo;
    const runtimeRegex = new RegExp(`^\\.NET ${escapeRegExp(framework.slice(3))}\\.\\d+(?: \\(.+\\))?$`);
    const unit = "Unit" in report ? report.Unit : "ns";
    if (
      currentHost === null ||
      typeof currentHost !== "object" ||
      Array.isArray(currentHost) ||
      currentHost.BenchmarkDotNetVersion !== "0.15.8" ||
      typeof currentHost.RuntimeVersion !== "string" ||
      !runtimeRegex.test(currentHost.RuntimeVersion) ||
      unit !== "ns"
    ) {
      throw new Error(`Unsupported exporter, framework or unit: ${fileName}`);
    }
    if (host !== null && !deepEqual(host, currentHost)) {
      throw new Error("Host metadata differs between raw reports");
    }
    host = currentHost;
    if (combined === null) {
      combined = structuredClone(report);
      combined.Benchmarks = [];
    }

    const rows = report.Benchmarks;
    if (!Array.isArray(rows)) {
      throw new Error("Missing raw Benchmarks array");
    }

    const expected = new Set<string>();
    for (const c of CASES[typeName]) {
      for (const iterations of [3, 10]) {
        expected.add(`${PREFIX}${typeName}.${c}\0${iterations}`);
      }
    }

    const seen = new Set<string>();
    const rawHash = digest(raw);
    for (const row of rows) {
      const [identity, iterations] = validateRow(row, typeName);
      const key = `${row.FullName as string}\0${iterations}`;
      if (!expected.has(key) || seen.has(key)) {
        throw new Error(`Unexpected or duplicate current case identity: ${identity}`);
      }
      seen.add(key);
      manifest.rows.push({
        fullname: row.FullName as string,
        iteration_count: iterations,
        launch_count: 1,
        warmup_count: 3,
        file: fileName,
        raw_report_sha256: rawHash,
      });
    }
    if (seen.size !== expected.size) {
      throw new Error(`Incomplete current case identity set: ${fileName}`);
    }
    combined.Benchmarks!.push(...structuredClone(rows));
    manifest.reports.push({ file: fileName, sha256: rawHash, rows: rows.length });
  }

  manifest.host_environment = structuredClone(host!);
  manifest.combined_sha256 = digest(encode(combined!));
  return [combined!, manifest];
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 4) {
      throw new Error("Usage: collect_benchmark_reports.ts REPORT_DIR FRAMEWORK SOURCE_REVISION SOURCE_TREE");
    }
    const [directory, framework, revision, tree] = args;
    const [combined, manifest] = collectReports(directory, framework, revision, tree);
    const outputs: ReadonlyArray<readonly [string, unknown]> = [
      [path.join(directory, `combined-report-${framework}.json`), combined],
      [path.join(directory, `current-evidence-${framework}.json`), manifest],
    ];
    if (outputs.some(([filePath]) => existsSync(filePath))) {
      throw new Error("Refusing to replace existing current evidence");
    }
    for (const [filePath, data] of outputs) {
      writeFileSync(filePath, encode(data), { flag: "wx" });
    }
    console.log(`Retained 32 current job identities for ${framework}; historical acceptance remains unverified`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Current benchmark evidence collection failed: ${message}`);
    process.exit(1);
  }
}
