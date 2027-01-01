import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const WORKFLOWS_DIR = path.join(REPO_ROOT, ".github", "workflows");
const ACTIONS_DIR = path.join(REPO_ROOT, ".github", "actions");
const SCRIPTS_DIR = path.join(REPO_ROOT, ".github", "scripts");

const EXACT_SHA_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.\-/]+@[0-9a-f]{40}(?:\s+#.*)?$/;
const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const EXACT_SDK_RE = /^\d+\.\d+\.\d+$/;
const LATEST_RUNNER_RE = /\b(?:ubuntu|windows|macos)-latest\b/;
const RUNS_ON_LATEST_RE = /runs-on:\s*['"]?[^\s#'"]*-latest\b/;
const DOTNET_VERSION_RE = /^\s*dotnet-version:\s*['"]?([^'"\s#]+)['"]?/;
const NODE_VERSION_RE = /^\s*node-version:\s*['"]?([^'"\s#]+)['"]?/;
const TOOL_INSTALL_RE = /\bdotnet\s+tool\s+install\b(.*)/;
const TOOL_VERSION_FLAG_RE = /--version\s+['"]?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)['"]?/;
const IMAGE_LINE_RE = /^\s*image:\s*['"]?([^'"\s#]+)['"]?/;
const IMAGE_DIGEST_RE = /@sha256:[0-9a-f]{64}$/;

function workflowFiles(): string[] {
  return readdirSync(WORKFLOWS_DIR)
    .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
    .sort()
    .map((name) => path.join(WORKFLOWS_DIR, name));
}

function actionFiles(): string[] {
  if (!existsSync(ACTIONS_DIR)) {
    return [];
  }
  return walkFiles(ACTIONS_DIR)
    .filter((filePath) => {
      const base = path.basename(filePath);
      return base === "action.yml" || base === "action.yaml";
    })
    .sort();
}

function walkFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === ".git" || entry === "bin" || entry === "obj" || entry === ".vs" || entry === ".claude" || entry === "__pycache__" || entry === "node_modules") {
      continue;
    }
    const fullPath = path.join(dir, entry);
    if (statSync(fullPath).isDirectory()) {
      results.push(...walkFiles(fullPath));
    } else {
      results.push(fullPath);
    }
  }
  return results.sort();
}

function rel(filePath: string): string {
  return path.relative(REPO_ROOT, filePath).replaceAll("\\", "/");
}

function parseXmlPropertyValues(xml: string): Record<string, string> {
  const props: Record<string, string> = {};
  const groupRe = /<PropertyGroup\b[^>]*>([\s\S]*?)<\/PropertyGroup>/g;
  const tagRe = /<([A-Za-z0-9_]+)(?:\s[^>]*)?>([^<]*)<\/\1>/g;
  let gm: RegExpExecArray | null;
  while ((gm = groupRe.exec(xml)) !== null) {
    let tm: RegExpExecArray | null;
    while ((tm = tagRe.exec(gm[1])) !== null) {
      props[tm[1]] = tm[2].trim();
    }
  }
  return props;
}

test("github actions are pinned to full commit sha", () => {
  const violations: string[] = [];
  for (const filePath of [...workflowFiles(), ...actionFiles()]) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].trim();
      if (stripped.startsWith("#")) {
        continue;
      }
      const match = /\buses:\s*(.+)$/.exec(stripped);
      if (!match) {
        continue;
      }
      const ref = match[1].trim().replace(/^['"]|['"]$/g, "");
      if (ref.startsWith("./")) {
        continue;
      }
      if (!EXACT_SHA_RE.test(ref)) {
        violations.push(`${rel(filePath)}:${i + 1}: ${ref}`);
      }
    }
  }
  assert.deepEqual(violations, [], `Unpinned GitHub Actions found:\n${violations.join("\n")}`);
});

test("runner images are not floating latest", () => {
  const violations: string[] = [];
  for (const filePath of workflowFiles()) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].trim().startsWith("#")) {
        continue;
      }
      if (LATEST_RUNNER_RE.test(lines[i]) || RUNS_ON_LATEST_RE.test(lines[i])) {
        violations.push(`${rel(filePath)}:${i + 1}: ${lines[i].trim()}`);
      }
    }
  }
  assert.deepEqual(violations, [], `Floating *-latest runner labels found:\n${violations.join("\n")}`);
});

test("container images in workflows are pinned", () => {
  const violations: string[] = [];
  for (const filePath of workflowFiles()) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].trim().startsWith("#")) {
        continue;
      }
      const match = IMAGE_LINE_RE.exec(lines[i]);
      if (!match) {
        continue;
      }
      const image = match[1];
      if (image.includes(":latest") || !IMAGE_DIGEST_RE.test(image)) {
        violations.push(`${rel(filePath)}:${i + 1}: ${image} (must be pinned with @sha256:<64 hex>)`);
      }
    }
  }
  assert.deepEqual(violations, [], `Unpinned container images found:\n${violations.join("\n")}`);
});

test("actions/checkout steps disable persist-credentials", () => {
  const violations: string[] = [];
  for (const filePath of [...workflowFiles(), ...actionFiles()]) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const usesMatch = /^(\s*)(?:-\s+)?uses:\s*actions\/checkout@/.exec(lines[i]);
      if (!usesMatch) {
        continue;
      }
      const baseIndent = usesMatch[1].length;
      let hasPersistFalse = false;
      for (let j = i + 1; j < lines.length; j++) {
        const nextLine = lines[j];
        const trimmed = nextLine.trim();
        if (trimmed === "" || trimmed.startsWith("#")) {
          continue;
        }
        const indent = nextLine.length - nextLine.trimStart().length;
        if (trimmed.startsWith("- ") && indent <= baseIndent) {
          break;
        }
        if (/^persist-credentials:\s*false\b/.test(trimmed)) {
          hasPersistFalse = true;
          break;
        }
      }
      if (!hasPersistFalse) {
        violations.push(`${rel(filePath)}:${i + 1}: actions/checkout missing 'persist-credentials: false'`);
      }
    }
  }
  assert.deepEqual(violations, [], `Checkout steps persisting credentials found:\n${violations.join("\n")}`);
});

test("dotnet sdks, node runtimes, and tools in workflows are pinned", () => {
  const violations: string[] = [];
  for (const filePath of [...workflowFiles(), ...actionFiles()]) {
    const lines = readFileSync(filePath, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].trim();
      if (stripped.startsWith("#")) {
        continue;
      }

      const sdkMatch = DOTNET_VERSION_RE.exec(lines[i]);
      if (sdkMatch) {
        const value = sdkMatch[1];
        if (!value.startsWith("${{") && (value.toLowerCase().includes(".x") || value.includes("*") || !EXACT_SDK_RE.test(value))) {
          violations.push(`${rel(filePath)}:${i + 1}: unpinned dotnet-version '${value}'`);
        }
      }

      const nodeMatch = NODE_VERSION_RE.exec(lines[i]);
      if (nodeMatch) {
        const value = nodeMatch[1];
        if (!value.startsWith("${{") && (value.toLowerCase().includes(".x") || value.includes("*") || !EXACT_SEMVER_RE.test(value))) {
          violations.push(`${rel(filePath)}:${i + 1}: unpinned node-version '${value}'`);
        }
      }

      const toolMatch = TOOL_INSTALL_RE.exec(stripped);
      if (toolMatch && !TOOL_VERSION_FLAG_RE.test(toolMatch[1])) {
        violations.push(`${rel(filePath)}:${i + 1}: unpinned dotnet tool install: ${stripped}`);
      }
    }
  }
  assert.deepEqual(violations, [], `Unpinned SDKs, Node versions, or CLI tools found:\n${violations.join("\n")}`);
});

test("scripts under .github/scripts are TypeScript-only", () => {
  const violations: string[] = [];
  for (const filePath of walkFiles(SCRIPTS_DIR)) {
    const relative = rel(filePath);
    if (relative === ".github/scripts/package.json") {
      continue;
    }
    if (!relative.endsWith(".ts")) {
      violations.push(relative);
    }
  }
  assert.deepEqual(
    violations,
    [],
    `Only TypeScript (.ts) scripts are allowed under .github/scripts/:\n${violations.join("\n")}`,
  );
});

test("repository contains no .py or .sh files", () => {
  const violations = walkFiles(REPO_ROOT)
    .map(rel)
    .filter((relative) => relative.endsWith(".py") || relative.endsWith(".sh"));
  assert.deepEqual(
    violations,
    [],
    `Forbidden .py or .sh files found (use TypeScript .ts on Node 24 instead):\n${violations.join("\n")}`,
  );
});

test("global.json and Directory.Build.props pin sdks and lockfiles", () => {
  const globalJson = JSON.parse(readFileSync(path.join(REPO_ROOT, "global.json"), "utf8")) as {
    sdk: { version: string; rollForward: string; allowPrerelease?: boolean };
  };
  assert.match(globalJson.sdk.version, EXACT_SDK_RE);
  assert.equal(globalJson.sdk.rollForward, "disable");
  assert.equal(globalJson.sdk.allowPrerelease ?? false, false);

  const props = parseXmlPropertyValues(readFileSync(path.join(REPO_ROOT, "Directory.Build.props"), "utf8"));
  assert.equal(props.RestorePackagesWithLockFile, "true");
  assert.equal(props.RestoreLockedMode, "true");

  const sdks = (props.SupportedSdkVersions ?? "")
    .split(";")
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  assert.ok(sdks.length > 0, "SupportedSdkVersions must not be empty");
  for (const version of sdks) {
    assert.match(version, EXACT_SDK_RE, `Unpinned SDK in SupportedSdkVersions: ${version}`);
  }
});

test("cpm and lockfiles pin all nuget dependencies", () => {
  const packagesPropsXml = readFileSync(path.join(REPO_ROOT, "Directory.Packages.props"), "utf8");
  const props = parseXmlPropertyValues(packagesPropsXml);
  assert.equal(props.ManagePackageVersionsCentrally, "true");
  assert.equal(props.CentralPackageTransitivePinningEnabled, "true");
  assert.equal(props.CentralPackageVersionOverrideEnabled, "false");

  const packageVersions: Array<[string, string]> = [];
  const pvRe = /<PackageVersion\s+([^>]*?)\/>/g;
  let match: RegExpExecArray | null;
  while ((match = pvRe.exec(packagesPropsXml)) !== null) {
    const id = /\bInclude="([^"]+)"/.exec(match[1])?.[1] ?? "";
    const ver = /\bVersion="([^"]+)"/.exec(match[1])?.[1] ?? "";
    packageVersions.push([id, ver]);
  }
  assert.ok(packageVersions.length > 0, "Expected PackageVersion entries in Directory.Packages.props");

  for (const [pkgId, version] of packageVersions) {
    assert.match(version, EXACT_SEMVER_RE, `PackageVersion '${pkgId}' is not an exact pinned version: '${version}'`);
    for (const forbidden of ["*", "[", "]", "(", ")"]) {
      assert.ok(!version.includes(forbidden), `PackageVersion '${pkgId}' uses floating syntax: '${version}'`);
    }
  }

  const missingLockfiles: string[] = [];
  const inlineVersions: string[] = [];
  for (const base of ["src", "tests", "benchmarks", "examples"]) {
    const baseDir = path.join(REPO_ROOT, base);
    if (!existsSync(baseDir)) {
      continue;
    }
    for (const filePath of walkFiles(baseDir)) {
      if (!filePath.endsWith(".csproj")) {
        continue;
      }
      if (!existsSync(path.join(path.dirname(filePath), "packages.lock.json"))) {
        missingLockfiles.push(rel(filePath));
      }
      const csprojXml = readFileSync(filePath, "utf8");
      const prRe = /<PackageReference\b([^>]*?)(?:\/>|>)/g;
      let pm: RegExpExecArray | null;
      while ((pm = prRe.exec(csprojXml)) !== null) {
        const verMatch = /\bVersion="([^"]+)"/.exec(pm[1]);
        if (verMatch) {
          const inc = /\bInclude="([^"]+)"/.exec(pm[1])?.[1] ?? "";
          inlineVersions.push(`${rel(filePath)}: ${inc}=${verMatch[1]}`);
        }
      }
    }
  }

  assert.deepEqual(missingLockfiles, [], `Projects missing packages.lock.json:\n${missingLockfiles.join("\n")}`);
  assert.deepEqual(inlineVersions, [], `Inline PackageReference Version attributes found:\n${inlineVersions.join("\n")}`);
});
