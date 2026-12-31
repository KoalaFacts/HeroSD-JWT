import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const WORKFLOW_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "workflows",
  "perform-benchmarks.yml",
);

function findBash(): string {
  if (process.platform === "win32") {
    const candidates = [
      path.join(process.env.LOCALAPPDATA ?? "", "Programs", "Git", "bin", "bash.exe"),
      "C:\\Program Files\\Git\\bin\\bash.exe",
    ];
    for (const candidate of candidates) {
      if (candidate && existsSync(candidate)) {
        return candidate;
      }
    }
  }
  return "bash";
}

function getSteps(workflow: string): string[] {
  return workflow.match(/^    - name:[\s\S]*?(?=^    - name:|$(?![\r\n]))/gm) ?? [];
}

function getStep(steps: string[], name: string): string {
  const found = steps.find((step) => step.startsWith(`    - name: ${name}`));
  assert.ok(found, `Missing step: ${name}`);
  return found;
}

function dedent(text: string): string {
  const lines = text.split(/\r?\n/);
  const minIndent = Math.min(
    ...lines.filter((line) => line.trim().length > 0).map((line) => /^ */.exec(line)![0].length),
  );
  return lines.map((line) => (line.length >= minIndent ? line.slice(minIndent) : line)).join("\n");
}

test("only historical baseline errors are nonblocking", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  const steps = getSteps(workflow);
  const baseline = getStep(steps, "Validate framework-specific benchmark baseline");
  assert.ok(baseline.includes("      continue-on-error: true"));
  assert.equal((workflow.match(/continue-on-error:/g) ?? []).length, 1);
  assert.ok(
    workflow.indexOf("Collect complete current benchmark evidence") <
      workflow.indexOf("Validate framework-specific benchmark baseline"),
  );
});

test("comparison requires a valid baseline and previous success", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  const comparison = getStep(getSteps(workflow), "Validate job identities and snapshot performance before storage");
  assert.ok(comparison.includes("      if: success() && steps.baseline.outcome == 'success'"));
  assert.ok(!comparison.includes("continue-on-error"));
  assert.ok(comparison.includes('--check "$BENCHMARK_ALERT_THRESHOLD"'));
  assert.ok(workflow.includes("BENCHMARK_ALERT_THRESHOLD: '105%'"));
});

test("no storage or publication after an inconclusive comparison", () => {
  const steps = getSteps(readFileSync(WORKFLOW_PATH, "utf8"));
  const storage = getStep(steps, "Prepare local benchmark result");
  const publication = getStep(steps, "Validate prepared benchmark commit");
  const push = getStep(steps, "Publish verified benchmark commit");
  assert.ok(storage.includes("      if: success() && steps.comparison.outcome == 'success'"));
  assert.ok(publication.includes("      if: success() && steps.storebenchmark.outcome == 'success'"));
  assert.ok(push.includes("steps.publication.outcome == 'success'"));
  assert.ok(push.includes("github.event_name == 'push'"));
  assert.ok(push.includes("github.ref == 'refs/heads/main'"));
  assert.ok(storage.includes("fail-on-alert: true"));
  assert.ok(storage.includes("auto-push: false"));
  for (const step of [storage, publication, push]) {
    assert.ok(!step.includes("continue-on-error"));
  }
});

test("warning records inconclusive not performance pass", () => {
  const warning = getStep(getSteps(readFileSync(WORKFLOW_PATH, "utf8")), "Report unavailable historical comparison");
  assert.ok(warning.includes("      if: always() && steps.baseline.outcome == 'failure'"));
  const runMatch = /^      run: \|\r?\n((?:        .*\r?\n|\r?\n)+)/m.exec(warning);
  assert.ok(runMatch);

  const tmp = mkdtempSync(path.join(tmpdir(), "herosdjwt-warning-"));
  try {
    const summaryPath = path.join(tmp, "summary.md");
    const result = spawnSync(findBash(), ["-e", "-o", "pipefail", "-c", dedent(runMatch[1])], {
      env: { ...process.env, FRAMEWORK: "net10.0", GITHUB_STEP_SUMMARY: summaryPath },
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.stdout.includes("::warning::"));
    assert.ok(result.stdout.includes("INCONCLUSIVE"));
    const summary = readFileSync(summaryPath, "utf8");
    assert.ok(summary.includes("net10.0"));
    assert.ok(summary.includes("not a performance pass"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("measurement and current evidence failures remain blocking", () => {
  const steps = getSteps(readFileSync(WORKFLOW_PATH, "utf8"));
  for (const name of [
    "Test benchmark evidence validation",
    "Restore dependencies",
    "Build benchmarks",
    "Run benchmarks",
    "Collect complete current benchmark evidence",
  ]) {
    const step = getStep(steps, name);
    assert.ok(!step.includes("continue-on-error"), `Unexpected continue-on-error in ${name}`);
    assert.ok(!step.includes("|| true"), `Unexpected || true in ${name}`);
  }
  assert.match(getStep(steps, "Upload benchmark artifacts"), /^      if: always\(\)$/m);
});

test("verified snapshot gate still runs when comparison succeeds", () => {
  const gate = getStep(getSteps(readFileSync(WORKFLOW_PATH, "utf8")), "Enforce verified snapshot performance gate");
  assert.ok(gate.includes("if: always() && steps.comparison.outcome == 'success'"));
  assert.ok(gate.includes('--check "$BENCHMARK_ALERT_THRESHOLD"'));
  assert.ok(!gate.includes("continue-on-error"));
});
