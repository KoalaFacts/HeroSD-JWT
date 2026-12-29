# Publishing HeroSD-JWT

Maintainer runbook, updated for the **v3.0.0** dual-package release pipeline (`HeroSD-JWT` + `HeroSD-JWT.AspNetCore`). These instructions do not authorize a release.

## Normal release: current main → GitHub Release → NuGet

1. Review the **exact main SHA** and its Build/Test, Security, local-package consumer, and Native AOT smoke results. Queued/cancelled jobs are not passes. Review [the v3.0 upgrade guide](../users/upgrading-to-3.0.md) and `CHANGELOG.md` before a major release.
2. An authorized maintainer selects `main` and enters an explicit version such as `3.0.0` in [Actions → Create Release](https://github.com/KoalaFacts/HeroSD-JWT/actions/workflows/create-release.yml). **Do not push a tag manually.**
3. `create-release.yml` verifies that the checked-out SHA is still remote `main` and that the release tag is absent. It performs locked restore, Release build, tests, packs **both** `HeroSD-JWT.<version>.nupkg`/`.snupkg` and `HeroSD-JWT.AspNetCore.<version>.nupkg`/`.snupkg` in lockstep, smoke-tests installation on **.NET 8/9/10/11**, and runs the zero-warning **Native AOT consumer smoke gate** for both packages on `net11.0`.
4. That workflow records the source SHA and all **four** SHA-256 package digests in the **release-identity** artifact, generates **20 per-framework SBOMs** (Core: 6 TFMs × SPDX 2.2/3.0; AspNetCore: 4 TFMs × SPDX 2.2/3.0), then creates the GitHub Release/tag with auto-generated notes, version-specific breaking-change notice, and dual-package installation footer.
5. Successful completion triggers `publish-nuget.yml` via `workflow_run`. The automatic path reads the **exact triggering run's** identity artifact, checks release tag → source SHA, downloads all 4 named assets and compares all 4 package hashes **before** attestation, OIDC NuGet login, or publishing. The publish job uses the `production` environment and NuGet Trusted Publishing.
6. Verify the **exact published version** of both [HeroSD-JWT](https://www.nuget.org/packages/HeroSD-JWT/) and [HeroSD-JWT.AspNetCore](https://www.nuget.org/packages/HeroSD-JWT.AspNetCore/) on NuGet.org, including package metadata and symbols; install them into an independent consumer from NuGet.org to confirm actual distribution.

This workflow **does not automatically edit or commit `CHANGELOG.md`**. Release notes are generated from GitHub and wrapped with migration notice + footer.

The input validator accepts `MAJOR.MINOR.PATCH` or a single alphanumeric suffix, e.g. `3.0.0-rc`. Dotted pre-release identifiers such as `3.0.0-rc.1` are **not supported by the current workflow regex**.

## Required publishing configuration

On NuGet.org, Trusted Publishing must match owner `KoalaFacts`, repository `HeroSD-JWT`, workflow `publish-nuget.yml`, and environment `production` (for both package IDs). The GitHub Actions secret `NUGET_USERNAME` must hold the **NuGet account username**, not a long-lived API key. The workflow requests `id-token: write` for temporary OIDC credentials and `attestations: write` for provenance.

## Emergency manual republish

The **Publish to NuGet** workflow also supports `workflow_dispatch` for an existing GitHub Release. Prefer passing `release_run_id` alongside `version` so the exact `release-identity` artifact and all 4 SHA-256 hashes are verified automatically.

Do not invoke **Create Release** merely to inspect readiness: it creates a real GitHub Release and can trigger NuGet publishing. Do not delete/recreate tags or substitute assets to repair a failed publication. NuGet versions are immutable; correct defects in a new version.

## Practical verification / failures

- **CI evidence**: `ci.yml` runs .NET 8/9/10/11 across Windows/Linux/macOS, code-quality/format, dependency review, dual-package consumer smoke, and dual-package Native AOT consumer smoke.
- **Security**: review `scan-security.yml` (`netstandard2.0`, `netstandard2.1`, and `.NET 8.0–11.0` NuGet audit + BinSkim/CredScan on both shipped packages) for that same source SHA.
- **Create Release fails**: inspect main-SHA check, locked restore, tests, dual-package smoke, Native AOT smoke, package presence, and SBOM generation.
- **Publish fails**: inspect source-run identity, tag SHA, all 4 package hash checks, NuGet policy, `NUGET_USERNAME`, and production approval.

Source of truth: [Create Release workflow](../../.github/workflows/create-release.yml), [Publish workflow](../../.github/workflows/publish-nuget.yml), [CI](../../.github/workflows/ci.yml), [Security](../../.github/workflows/scan-security.yml), [changelog](../../CHANGELOG.md).
