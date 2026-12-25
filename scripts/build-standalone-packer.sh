#!/usr/bin/env bash
# Build the single-file standalone packer binary at bin/packer.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$root/build/bash-5.3

mkdir -p "$root/build"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$root/build/.packer.lock"
  flock 9
fi

logdir=$root/build
"$root/scripts/prepare-source.sh"

if [ ! -f "$work/Makefile" ]; then
  (cd "$work" && ./configure --quiet)
fi

# Generate encrypted BASH_ENV.sh blob and build it into this packer.
baked_c=$work/bash_env_baked.c
baked_o=$work/bash_env_baked.o
if [ ! -f "$baked_c" ] || [ "$root/src/BASH_ENV.sh" -nt "$baked_c" ] || \
   [ "$root/scripts/gen_bash_env_baked.py" -nt "$baked_c" ]; then
  python3 "$root/scripts/gen_bash_env_baked.py" \
    "$root/src/BASH_ENV.sh" "$baked_c" || {
    echo "build-standalone-packer: generating baked BASH_ENV failed" >&2
    exit 1
  }
fi
make -C "$work" bash_env_baked.o >"$logdir/baked-env-build.log" 2>&1 || {
  cat "$logdir/baked-env-build.log" >&2
  echo "build-standalone-packer: compiling baked BASH_ENV failed" >&2
  exit 1
}
baked_o=$work/bash_env_baked.o

make -C "$work" -j"${JOBS:-$(nproc 2>/dev/null || echo 2)}" bash >"$logdir/standalone-host-build.log" 2>&1 || {
  cat "$logdir/standalone-host-build.log" >&2
  echo "build-standalone-packer: building objects failed" >&2
  exit 1
}

make -C "$work" shell_standalone.o >"$logdir/standalone-obj-build.log" 2>&1 || {
  cat "$logdir/standalone-obj-build.log" >&2
  echo "build-standalone-packer: compiling standalone shell failed" >&2
  exit 1
}

pack_obj=ast_pack.o
ollvm_cc=${OLLVM_CC:-/opt/ollvm-pluto/bin/clang}
if [ -x "$ollvm_cc" ]; then
  make -C "$work" -s "OLLVM_CC=$ollvm_cc" "OLLVM_PASSES=${OLLVM_PASSES:-sub,mba,bcf,idc,gle}" ast_pack.ollvm.o
  pack_obj=ast_pack.ollvm.o
else
  echo "build-standalone-packer: warning: OLLVM not found, using ast_pack.o" >&2
fi

tmpout=$root/bin/packer.new
rm -f "$tmpout"
make -C "$work" -s "Program=$tmpout" "SHELL_OBJ=shell_standalone.o" \
  "AST_PACK_OBJ=$pack_obj" "EMBEDDED_AST_OBJ=$baked_o" "$tmpout"
if command -v strip >/dev/null 2>&1; then
  strip -s "$tmpout"
fi
chmod +x "$tmpout"
mv -f "$tmpout" "$root/bin/packer"
echo "build-standalone-packer: wrote $root/bin/packer"
