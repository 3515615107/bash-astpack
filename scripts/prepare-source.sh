#!/usr/bin/env bash
# Prepare an isolated, patched copy of bash-5.3 in build/bash-5.3 from the
# pristine upstream archive.  The original source directory is never touched.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
archive=${BASH_SOURCE_ARCHIVE:-$HOME/bash-5.3.tar.gz}
work=$root/build/bash-5.3

force=0
if [ "${1:-}" = "--force" ]; then
  force=1
fi
if [ "$force" = 1 ]; then
  rm -rf "$work"
fi

if [ ! -d "$work" ]; then
  [ -f "$archive" ] || { echo "prepare-source: archive not found: $archive" >&2; exit 1; }
  mkdir -p "$root/build"
  tmp=$(mktemp -d "$root/build/.extract.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  tar -xzf "$archive" -C "$tmp"
  mv "$tmp/bash-5.3" "$work"
  (cd "$work" && patch -p1 < "$root/patches/bash-5.3-ast-embed.patch") >/dev/null
  rm -rf "$tmp"
  trap - EXIT
fi

# Keep the overlay in sync only when contents differ, so make timestamps stay
# meaningful between packer runs.
for f in ast_embed.c ast_embed.h ast_pack.c; do
  if ! cmp -s "$root/src/$f" "$work/$f"; then
    cp "$root/src/$f" "$work/$f"
  fi
done
