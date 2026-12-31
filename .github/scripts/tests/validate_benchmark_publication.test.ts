// Local Git fixtures only: no credentials, network, or real gh-pages writes.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { history, identity, report } from "./benchmark_fixtures.ts";

const SCRIPTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(SCRIPTS_DIR, "validate_benchmark_publication.ts");
const WORKFLOW_PATH = path.resolve(SCRIPTS_DIR, "..", "workflows", "perform-benchmarks.yml");
const DATA_PATH = "dev/bench/data.js";

interface Fixture {
  root: string;
  remote: string;
  work: string;
  current: string;
  raw: ReturnType<typeof report>;
  source: string;
  retained: string;
  parent: string;
  git: (...args: string[]) => string;
  candidate: (opts?: {
    parentValue?: number;
    mutateParent?: (data: any) => void;
    mutateCandidate?: (data: any) => void;
  }) => string;
  validate: () => ReturnType<typeof spawnSync>;
  remoteTip: () => string;
  cleanup: () => void;
}

function writeData(filePath: string, data: unknown): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, `window.BENCHMARK_DATA = ${JSON.stringify(data)}`);
}

function createFixture(): Fixture {
  const root = mkdtempSync(path.join(tmpdir(), "herosdjwt-val-pub-"));
  const remote = path.join(root, "remote.git");
  const work = path.join(root, "work");
  mkdirSync(work, { recursive: true });

  const git = (...args: string[]): string => {
    const res = spawnSync("git", args, { cwd: work, encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    return res.stdout;
  };

  git("init", "--bare", remote);
  git("init", "--initial-branch=source");
  git("config", "user.name", "Offline fixture");
  git("config", "user.email", "fixture@example.invalid");
  writeFileSync(path.join(work, "README"), "Local fixture\n");
  git("add", "README");
  git("commit", "-m", "source");
  const current = git("rev-parse", "HEAD").trim();
  git("remote", "add", "origin", pathToFileURL(remote).href);

  const raw = report();
  raw.Benchmarks[0].Statistics.Mean = 104;
  const source = path.join(root, "raw.json");
  writeFileSync(source, JSON.stringify(raw));
  const retained = path.join(root, "retained.js");
  writeData(retained, history());

  const fixture: Fixture = {
    root,
    remote,
    work,
    current,
    raw,
    source,
    retained,
    parent: "",
    git,
    candidate({ parentValue = 100, mutateParent, mutateCandidate } = {}) {
      git("switch", "-c", "gh-pages");
      const parent = history();
      parent.entries["Benchmark net10.0"][0].benches[0].value = parentValue;
      mutateParent?.(parent);
      writeData(path.join(work, DATA_PATH), parent);
      git("add", DATA_PATH);
      git("commit", "-m", "history used by action");
      fixture.parent = git("rev-parse", "HEAD").trim();
      git("push", "origin", "gh-pages");

      const data: any = structuredClone(parent);
      data.lastUpdate = 123;
      data.repoUrl = "https://example.invalid/offline";
      data.entries["Benchmark net10.0"].push({
        commit: { id: fixture.current },
        tool: "benchmarkdotnet",
        benches: [10, 3].map((n, i) => ({
          name: identity(n),
          value: fixture.raw.Benchmarks[i].Statistics.Mean,
          unit: "ns",
        })),
      });
      mutateCandidate?.(data);
      writeData(path.join(work, DATA_PATH), data);
      git("add", DATA_PATH);
      git("commit", "-m", "locally prepared result");
      const candidate = git("rev-parse", "HEAD").trim();
      git("switch", "source");
      return candidate;
    },
    validate() {
      return spawnSync(process.execPath, [SCRIPT, retained, "net10.0", source, fixture.current, "105%"], {
        cwd: work,
        encoding: "utf8",
      });
    },
    remoteTip() {
      return git("ls-remote", "origin", "refs/heads/gh-pages").split(/\s+/)[0];
    },
    cleanup() {
      rmSync(root, { recursive: true, force: true });
    },
  };

  return fixture;
}

function withFixture(fn: (f: Fixture) => void): void {
  const f = createFixture();
  try {
    fn(f);
  } finally {
    f.cleanup();
  }
}

test("upstream action cannot publish before its alerts and gates stay ordered", () => {
  const workflow = readFileSync(WORKFLOW_PATH, "utf8");
  assert.match(workflow, /^        auto-push: false$/m);
  assert.ok(workflow.includes("        fail-on-alert: true"));
  assert.ok(workflow.includes("validate_benchmark_publication.ts"));

  const steps = workflow.match(/^    - name:[\s\S]*?(?=^    - name:|$(?![\r\n]))/gm) ?? [];
  const markers = [
    "id: comparison",
    "id: storebenchmark",
    "name: Enforce verified snapshot",
    "id: publication",
    "id: publishbenchmark",
  ];
  const positions = markers.map((marker) => {
    const idx = steps.findIndex((step) => step.includes(marker));
    assert.ok(idx >= 0, `Missing marker ${marker}`);
    assert.ok(!steps[idx].includes("continue-on-error"));
    return idx;
  });
  assert.deepEqual(positions, [...positions].sort((a, b) => a - b));
  assert.ok(steps[positions[3]].includes("if: success() && steps.storebenchmark.outcome == 'success'"));
  assert.ok(steps[positions[4]].includes("if: success() && github.event_name == 'push' && github.ref == 'refs/heads/main'"));
  assert.ok(workflow.includes("max-parallel: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' && 1 || 3 }}"));
});

test("valid commit publishes exact validated sha and rejects concurrent forward update", () => {
  withFixture((f) => {
    const candidate = f.candidate();
    const res = f.validate();
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout.trim(), `commit=${candidate}`);
    assert.equal(f.remoteTip(), f.parent);

    // Moving local branch does not change published SHA.
    f.git("branch", "-f", "gh-pages", "source");
    const push = spawnSync("git", ["push", "origin", `${candidate}:refs/heads/gh-pages`], {
      cwd: f.work,
      encoding: "utf8",
    });
    assert.equal(push.status, 0, push.stderr);
    assert.equal(f.remoteTip(), candidate);
  });

  withFixture((f) => {
    const candidate = f.candidate();
    assert.equal(f.validate().status, 0);
    f.git("switch", "-c", "competitor", f.parent);
    writeFileSync(path.join(f.work, "competitor"), "A newer history publisher won\n");
    f.git("add", "competitor");
    f.git("commit", "-m", "concurrent remote update");
    const competing = f.git("rev-parse", "HEAD").trim();
    f.git("push", "origin", "HEAD:refs/heads/gh-pages");
    f.git("switch", "source");
    const push = spawnSync("git", ["push", "origin", `${candidate}:refs/heads/gh-pages`], {
      cwd: f.work,
      encoding: "utf8",
    });
    assert.notEqual(push.status, 0);
    assert.match(push.stderr, /rejected/);
    assert.equal(f.remoteTip(), competing);
  });
});

test("rejects stale snapshot, permissive parent, ambiguous parent, and mutated candidate", () => {
  withFixture((f) => {
    f.candidate({ parentValue: 90 });
    const res = f.validate();
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Performance regression against verified snapshot/);
    assert.equal(f.remoteTip(), f.parent);
  });

  withFixture((f) => {
    f.raw.Benchmarks[0].Statistics.Mean = 108;
    writeFileSync(f.source, JSON.stringify(f.raw));
    f.candidate({ parentValue: 110 });
    const res = f.validate();
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Performance regression against verified snapshot/);
    assert.equal(f.remoteTip(), f.parent);
  });

  withFixture((f) => {
    f.candidate({ mutateParent: (d) => (d.entries["Benchmark net10.0"][0].benches[1].name = identity(10)) });
    const res = f.validate();
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Ambiguous baseline job identity/);
  });

  withFixture((f) => {
    f.candidate({ mutateCandidate: (d) => (d.entries["Benchmark net10.0"].at(-1).benches[0].value = 1) });
    assert.match(f.validate().stderr, /Prepared result differs from raw measurements/);
  });

  withFixture((f) => {
    f.candidate({ mutateCandidate: (d) => (d.entries["Benchmark net10.0"].at(-1).commit.id = "wrong") });
    assert.match(f.validate().stderr, /Prepared result has the wrong commit or tool/);
  });

  withFixture((f) => {
    f.candidate({
      mutateCandidate: (d) => {
        const benches = d.entries["Benchmark net10.0"].at(-1).benches;
        benches[1] = structuredClone(benches[0]);
      },
    });
    assert.match(f.validate().stderr, /Prepared result differs from raw measurements/);
  });

  withFixture((f) => {
    f.candidate({
      mutateParent: (d) => (d.entries["Benchmark net10.0"][0].marker = true),
      mutateCandidate: (d) => (d.entries["Benchmark net10.0"][0].marker = 1),
    });
    assert.match(f.validate().stderr, /Prepared commit must preserve history/);
  });

  withFixture((f) => {
    f.candidate({
      mutateParent: (d) => (d.entries["Benchmark net8.0"] = structuredClone(d.entries["Benchmark net10.0"])),
      mutateCandidate: (d) => (d.entries["Benchmark net8.0"] = []),
    });
    assert.match(f.validate().stderr, /Prepared commit must preserve history/);
  });

  withFixture((f) => {
    f.candidate({
      mutateCandidate: (d) => d.entries["Benchmark net10.0"].push(structuredClone(d.entries["Benchmark net10.0"].at(-1))),
    });
    assert.match(f.validate().stderr, /Prepared commit must preserve history/);
  });

  withFixture((f) => {
    f.candidate({ mutateCandidate: (d) => d.entries["Benchmark net10.0"].shift() });
    assert.match(f.validate().stderr, /Prepared commit must preserve history/);
  });
});

test("handles index.html creation, rejects replacement, and rejects unrelated files", () => {
  withFixture((f) => {
    f.candidate();
    f.git("switch", "gh-pages");
    writeFileSync(path.join(f.work, "dev/bench/index.html"), "Default chart\n");
    f.git("add", "dev/bench/index.html");
    f.git("commit", "--amend", "--no-edit");
    const candidate = f.git("rev-parse", "HEAD").trim();
    f.git("switch", "source");
    const res = f.validate();
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stdout.trim(), `commit=${candidate}`);
  });

  withFixture((f) => {
    f.candidate({
      mutateParent: () => {
        const indexPath = path.join(f.work, "dev/bench/index.html");
        mkdirSync(path.dirname(indexPath), { recursive: true });
        writeFileSync(indexPath, "Existing chart\n");
        f.git("add", "dev/bench/index.html");
      },
    });
    f.git("switch", "gh-pages");
    writeFileSync(path.join(f.work, "dev/bench/index.html"), "Unexpected replacement\n");
    f.git("add", "dev/bench/index.html");
    f.git("commit", "--amend", "--no-edit");
    f.git("switch", "source");
    const res = f.validate();
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Prepared commit must not replace an existing index/);
  });

  withFixture((f) => {
    f.candidate();
    f.git("switch", "gh-pages");
    writeFileSync(path.join(f.work, "README"), "Unexpected overwrite\n");
    f.git("add", "README");
    f.git("commit", "--amend", "--no-edit");
    f.git("switch", "source");
    const res = f.validate();
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Unexpected prepared commit files/);
  });
});
