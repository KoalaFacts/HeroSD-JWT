"""Enforce exact version pinning for GitHub Actions, runner images, SDKs, tools, and NuGet dependencies."""

from __future__ import annotations

import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
ACTIONS_DIR = REPO_ROOT / ".github" / "actions"

EXACT_SHA_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-/]+@[0-9a-f]{40}(?:\s+#.*)?$")
EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
EXACT_SDK_RE = re.compile(r"^\d+\.\d+\.\d+$")
LATEST_RUNNER_RE = re.compile(r"\b(?:ubuntu|windows|macos)-latest\b")
RUNS_ON_LATEST_RE = re.compile(r"runs-on:\s*['\"]?[^\s#'\"]*-latest\b")
DOTNET_VERSION_RE = re.compile(r"^\s*dotnet-version:\s*['\"]?([^'\"\s#]+)['\"]?")
TOOL_INSTALL_RE = re.compile(r"\bdotnet\s+tool\s+install\b(.*)")
TOOL_VERSION_FLAG_RE = re.compile(r"--version\s+['\"]?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)['\"]?")
IMAGE_LINE_RE = re.compile(r"^\s*image:\s*['\"]?([^'\"\s#]+)['\"]?")


def _workflow_files() -> list[Path]:
    return sorted(WORKFLOWS_DIR.glob("*.yml"))


def _action_files() -> list[Path]:
    return sorted(ACTIONS_DIR.glob("*/action.yml"))


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


class CiPinningTests(unittest.TestCase):
    def test_github_actions_are_pinned_to_full_commit_sha(self) -> None:
        violations: list[str] = []
        for path in [*_workflow_files(), *_action_files()]:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                match = re.search(r"\buses:\s*(.+)$", stripped)
                if not match:
                    continue
                ref = match.group(1).strip().strip("'\"")
                if ref.startswith("./"):
                    continue
                if not EXACT_SHA_RE.match(ref):
                    violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {ref}")

        self.assertEqual(violations, [], f"Unpinned GitHub Actions found:\n" + "\n".join(violations))

    def test_runner_images_are_not_floating_latest(self) -> None:
        violations: list[str] = []
        for path in _workflow_files():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if line.strip().startswith("#"):
                    continue
                if LATEST_RUNNER_RE.search(line) or RUNS_ON_LATEST_RE.search(line):
                    violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")

        self.assertEqual(violations, [], f"Floating *-latest runner labels found:\n" + "\n".join(violations))

    def test_container_images_in_workflows_are_pinned(self) -> None:
        violations: list[str] = []
        for path in _workflow_files():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if line.strip().startswith("#"):
                    continue
                match = IMAGE_LINE_RE.match(line)
                if not match:
                    continue
                image = match.group(1)
                if ":latest" in image or ("@" not in image and ":" not in image):
                    violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {image}")

        self.assertEqual(violations, [], f"Unpinned container images found:\n" + "\n".join(violations))

    def test_dotnet_sdks_and_tools_in_workflows_are_pinned(self) -> None:
        violations: list[str] = []
        for path in [*_workflow_files(), *_action_files()]:
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue

                sdk_match = DOTNET_VERSION_RE.match(line)
                if sdk_match:
                    value = sdk_match.group(1)
                    if not value.startswith("${{") and (".x" in value.lower() or "*" in value or not EXACT_SDK_RE.match(value)):
                        violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: unpinned dotnet-version '{value}'")

                tool_match = TOOL_INSTALL_RE.search(stripped)
                if tool_match and not TOOL_VERSION_FLAG_RE.search(tool_match.group(1)):
                    violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: unpinned dotnet tool install: {stripped}")

        self.assertEqual(violations, [], f"Unpinned .NET SDKs or CLI tools found:\n" + "\n".join(violations))

    def test_global_json_and_directory_build_props_pin_sdks_and_lockfiles(self) -> None:
        global_json = json.loads((REPO_ROOT / "global.json").read_text(encoding="utf-8"))
        sdk = global_json["sdk"]
        self.assertRegex(sdk["version"], EXACT_SDK_RE)
        self.assertEqual(sdk["rollForward"], "disable")
        self.assertFalse(sdk.get("allowPrerelease", False))

        root = ET.parse(REPO_ROOT / "Directory.Build.props").getroot()
        props = {_strip_ns(child.tag): (child.text or "").strip() for group in root for child in group if _strip_ns(group.tag) == "PropertyGroup"}
        self.assertEqual(props.get("RestorePackagesWithLockFile"), "true")
        self.assertEqual(props.get("RestoreLockedMode"), "true")

        sdks = [v.strip() for v in props.get("SupportedSdkVersions", "").split(";") if v.strip()]
        self.assertTrue(sdks, "SupportedSdkVersions must not be empty")
        for version in sdks:
            self.assertRegex(version, EXACT_SDK_RE, f"Unpinned SDK in SupportedSdkVersions: {version}")

    def test_cpm_and_lockfiles_pin_all_nuget_dependencies(self) -> None:
        root = ET.parse(REPO_ROOT / "Directory.Packages.props").getroot()
        props: dict[str, str] = {}
        package_versions: list[tuple[str, str]] = []
        for elem in root:
            tag = _strip_ns(elem.tag)
            if tag == "PropertyGroup":
                for child in elem:
                    props[_strip_ns(child.tag)] = (child.text or "").strip()
            elif tag == "ItemGroup":
                for child in elem:
                    if _strip_ns(child.tag) == "PackageVersion":
                        package_versions.append((child.attrib.get("Include", ""), child.attrib.get("Version", "")))

        self.assertEqual(props.get("ManagePackageVersionsCentrally"), "true")
        self.assertEqual(props.get("CentralPackageTransitivePinningEnabled"), "true")
        self.assertEqual(props.get("CentralPackageVersionOverrideEnabled"), "false")
        self.assertTrue(package_versions, "Expected PackageVersion entries in Directory.Packages.props")

        for pkg_id, version in package_versions:
            self.assertRegex(
                version,
                EXACT_SEMVER_RE,
                f"PackageVersion '{pkg_id}' is not an exact pinned version: '{version}'",
            )
            for forbidden in ("*", "[", "]", "(", ")"):
                self.assertNotIn(forbidden, version, f"PackageVersion '{pkg_id}' uses floating syntax: '{version}'")

        missing_lockfiles: list[str] = []
        inline_versions: list[str] = []
        for base in ("src", "tests", "benchmarks", "examples"):
            for csproj in sorted((REPO_ROOT / base).rglob("*.csproj")):
                if not (csproj.parent / "packages.lock.json").is_file():
                    missing_lockfiles.append(str(csproj.relative_to(REPO_ROOT)))
                csproj_root = ET.parse(csproj).getroot()
                for ref in csproj_root.iter():
                    if _strip_ns(ref.tag) == "PackageReference" and "Version" in ref.attrib:
                        inline_versions.append(
                            f"{csproj.relative_to(REPO_ROOT)}: {ref.attrib.get('Include')}={ref.attrib['Version']}"
                        )

        self.assertEqual(missing_lockfiles, [], "Projects missing packages.lock.json:\n" + "\n".join(missing_lockfiles))
        self.assertEqual(inline_versions, [], "Inline PackageReference Version attributes found:\n" + "\n".join(inline_versions))


if __name__ == "__main__":
    unittest.main()
