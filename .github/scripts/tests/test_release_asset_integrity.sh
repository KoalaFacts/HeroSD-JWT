#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
verify="$root/.github/scripts/verify_release_asset_hashes.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
version=3.0.0
core_nupkg="$tmp/HeroSD-JWT.$version.nupkg"
core_snupkg="$tmp/HeroSD-JWT.$version.snupkg"
asp_nupkg="$tmp/HeroSD-JWT.AspNetCore.$version.nupkg"
asp_snupkg="$tmp/HeroSD-JWT.AspNetCore.$version.snupkg"
printf 'packed-core' > "$core_nupkg"
printf 'packed-core-symbols' > "$core_snupkg"
printf 'packed-aspnetcore' > "$asp_nupkg"
printf 'packed-aspnetcore-symbols' > "$asp_snupkg"
core_nupkg_sha="$(sha256sum "$core_nupkg" | cut -d' ' -f1)"
core_snupkg_sha="$(sha256sum "$core_snupkg" | cut -d' ' -f1)"
asp_nupkg_sha="$(sha256sum "$asp_nupkg" | cut -d' ' -f1)"
asp_snupkg_sha="$(sha256sum "$asp_snupkg" | cut -d' ' -f1)"

bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null
printf 'tampered' >> "$core_nupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Altered core artifact accepted' >&2; exit 1
fi
printf 'packed-core' > "$core_nupkg"
printf 'tampered' >> "$core_snupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Altered core symbol artifact accepted' >&2; exit 1
fi
printf 'packed-core-symbols' > "$core_snupkg"
printf 'tampered' >> "$asp_nupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Altered AspNetCore artifact accepted' >&2; exit 1
fi
printf 'packed-aspnetcore' > "$asp_nupkg"
printf 'tampered' >> "$asp_snupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Altered AspNetCore symbol artifact accepted' >&2; exit 1
fi
printf 'packed-aspnetcore-symbols' > "$asp_snupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "${asp_nupkg_sha%?}x" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Malformed hash accepted' >&2; exit 1
fi
rm "$asp_snupkg"
if bash "$verify" "$version" "$tmp" "$core_nupkg_sha" "$core_snupkg_sha" "$asp_nupkg_sha" "$asp_snupkg_sha" >/dev/null 2>&1; then
  echo 'Missing AspNetCore symbol artifact accepted' >&2; exit 1
fi
echo 'Release artifact integrity regression: valid 4-asset set accepted, modified/missing assets rejected.'
