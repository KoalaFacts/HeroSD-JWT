#!/usr/bin/env bash
# Verify exactly the core and AspNetCore packages (plus symbols) produced by the pinned Create Release run.
# Usage: verify_release_asset_hashes.sh VERSION PACKAGE_DIRECTORY CORE_NUPKG_SHA256 CORE_SNUPKG_SHA256 ASPNETCORE_NUPKG_SHA256 ASPNETCORE_SNUPKG_SHA256
set -euo pipefail
version="${1:?Provide the release version}"
package_dir="${2:?Provide the package directory}"
core_nupkg_sha256="${3:?Provide the core package SHA-256}"
core_snupkg_sha256="${4:?Provide the core symbol package SHA-256}"
aspnetcore_nupkg_sha256="${5:?Provide the AspNetCore package SHA-256}"
aspnetcore_snupkg_sha256="${6:?Provide the AspNetCore symbol package SHA-256}"

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+)?$ ]] ||
   [[ ! "$core_nupkg_sha256" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$core_snupkg_sha256" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$aspnetcore_nupkg_sha256" =~ ^[0-9a-f]{64}$ ]] ||
   [[ ! "$aspnetcore_snupkg_sha256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Invalid release version or SHA-256 digest" >&2
  exit 1
fi

# sha256sum exits non-zero for a missing or altered artifact; never proceed to attestation/publish.
printf '%s  %s\n' \
  "$core_nupkg_sha256" "$package_dir/HeroSD-JWT.$version.nupkg" \
  "$core_snupkg_sha256" "$package_dir/HeroSD-JWT.$version.snupkg" \
  "$aspnetcore_nupkg_sha256" "$package_dir/HeroSD-JWT.AspNetCore.$version.nupkg" \
  "$aspnetcore_snupkg_sha256" "$package_dir/HeroSD-JWT.AspNetCore.$version.snupkg" | sha256sum --check --status -
echo "All four release packages match the exact Create Release artifact hashes."
