#!/usr/bin/env bash
# packer -- pack a bash script into a standalone executable named SCRIPT.ast.
#
# Usage: packer [-o OUTPUT] [--no-strip] SCRIPT
#
# The script's parser AST is serialized, split into independently encrypted
# top-level command chunks with individually encrypted strings, and burned
# into an allocated .rodata section of a freshly linked copy of bash.  The
# AST cipher/loader is compiled with OLLVM-Pluto when available.  At startup
# bash reads the payload from memory; commands are decrypted and deserialized
# one at a time, only immediately before execution.

set -euo pipefail

usage() {
  echo "usage: ${0##*/} [-o OUTPUT] [--no-strip] SCRIPT" >&2
  exit 2
}

output=
no_strip=
while [ $# -gt 0 ]; do
  case $1 in
    -o)
      [ $# -ge 2 ] || usage
      output=$2
      shift 2
      ;;
    -o*)
      output=${1#-o}
      shift
      ;;
    --no-strip)
      no_strip=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "${0##*/}: unknown option: $1" >&2
      usage
      ;;
    *)
      break
      ;;
  esac
done

[ $# -eq 1 ] || usage

script=$1
[ -f "$script" ] || { echo "${0##*/}: $script: not a regular file" >&2; exit 1; }

case $script in
  /*) script_abs=$script ;;
  *) script_abs=$(pwd)/$script ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$root/build/bash-5.3

if [ -z "$output" ]; then
  out_abs=${script_abs}.ast
else
  case $output in
    /*) out_abs=$output ;;
    *) out_abs=$(pwd)/$output ;;
  esac
fi
out_dir=$(dirname "$out_abs")
[ -d "$out_dir" ] || { echo "${0##*/}: $out_dir: no such directory" >&2; exit 1; }

if [ "$out_abs" = "$script_abs" ]; then
  echo "${0##*/}: refusing to overwrite the input script" >&2
  exit 1
fi
if [ "$out_abs" = "$work/bash" ] || [ "$out_abs" = "$work/bash.bin" ]; then
  echo "${0##*/}: refusing to overwrite the host bash" >&2
  exit 1
fi

mkdir -p "$root/build"
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/bash-ast-pack.XXXXXX")
cleanup() { rm -rf "$tmpdir"; }
trap cleanup EXIT

# Serialize concurrent packer invocations sharing the isolated build tree.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$root/build/.packer.lock"
  flock 9
fi

"$root/scripts/prepare-source.sh"

if [ ! -f "$work/Makefile" ]; then
  (cd "$work" && ./configure --quiet) >"$tmpdir/configure.log" 2>&1 || {
    cat "$tmpdir/configure.log" >&2
    echo "${0##*/}: configure failed" >&2
    exit 1
  }
fi

if ! make -C "$work" -j"${JOBS:-$(nproc 2>/dev/null || echo 2)}" bash >"$tmpdir/build.log" 2>&1; then
  cat "$tmpdir/build.log" >&2
  echo "${0##*/}: building host bash failed" >&2
  exit 1
fi

# 1. Parse SCRIPT with bash itself and write the chunked encrypted AST blob.
if ! env -u BASH_ENV -u ENV -u POSIXLY_CORRECT \
     "$work/bash" --norc --noprofile --pack-ast --pack-blob \
     --pack-output "$tmpdir/payload.bin" "$script_abs" \
     >"$tmpdir/pack.out" 2>"$tmpdir/pack.err"; then
  cat "$tmpdir/pack.err" >&2
  cat "$tmpdir/pack.out" >&2
  echo "${0##*/}: packing $script failed" >&2
  exit 1
fi
if [ -s "$tmpdir/pack.err" ]; then
  cat "$tmpdir/pack.err" >&2
fi

# 2. Burn the blob into an allocated .rodata section with hidden symbols.
asm="$tmpdir/ast_burn.S"
cat >"$asm" <<EOF
	.section .rodata,"a",@progbits
	.balign 16
	.globl bash_ast_burned_start
	.hidden bash_ast_burned_start
	.type bash_ast_burned_start, @object
bash_ast_burned_start:
	.incbin "$tmpdir/payload.bin"
	.globl bash_ast_burned_end
	.hidden bash_ast_burned_end
	.type bash_ast_burned_end, @object
bash_ast_burned_end:
	.size bash_ast_burned_start, bash_ast_burned_end - bash_ast_burned_start
	.section .note.GNU-stack,"",@progbits
EOF

access="$tmpdir/ast_burn_access.c"
cat >"$access" <<'EOF'
#include <stddef.h>
extern const unsigned char bash_ast_burned_start[];
extern const unsigned char bash_ast_burned_end[];
int
bash_ast_burned_present (void)
{
  return 1;
}
const unsigned char *
bash_ast_burned_data (void)
{
  return bash_ast_burned_start;
}
size_t
bash_ast_burned_size (void)
{
  return (size_t) (bash_ast_burned_end - bash_ast_burned_start);
}
EOF

cc_cmd=$(sed -n 's/^CC = //p' "$work/Makefile" | head -n 1 || true)
if [ -n "$cc_cmd" ]; then
  read -r -a cc_arr <<<"$cc_cmd"
else
  cc_arr=(cc)
fi

if ! "${cc_arr[@]}" -fPIE -c -o "$tmpdir/ast_burn.o" "$asm" >"$tmpdir/cc.log" 2>&1 ||
   ! "${cc_arr[@]}" -fPIE -fvisibility=hidden -c -o "$tmpdir/ast_burn_access.o" "$access" >>"$tmpdir/cc.log" 2>&1; then
  cat "$tmpdir/cc.log" >&2
  echo "${0##*/}: compiling burned AST payload failed" >&2
  exit 1
fi

# 3. Build the OLLVM-obfuscated AST cipher/loader object.
pack_obj="$work/ast_pack.o"
ollvm_cc=${OLLVM_CC:-/opt/ollvm-pluto/bin/clang}
if [ -x "$ollvm_cc" ]; then
  ollvm_passes=${OLLVM_PASSES:-sub,mba,bcf,idc,gle}
  if ! make -C "$work" -s "OLLVM_CC=$ollvm_cc" "OLLVM_PASSES=$ollvm_passes" ast_pack.ollvm.o >"$tmpdir/ollvm.log" 2>&1; then
    cat "$tmpdir/ollvm.log" >&2
    echo "${0##*/}: OLLVM compilation failed" >&2
    exit 1
  fi
  pack_obj="$work/ast_pack.ollvm.o"
else
  echo "${0##*/}: warning: OLLVM not found at $ollvm_cc; using unobfuscated loader" >&2
fi

# 4. Relink a copy of bash with burned payload + accessors + OLLVM loader.
rm -f "$out_abs"
if ! make -C "$work" -s "Program=$out_abs" "AST_PACK_OBJ=$pack_obj" \
     "EMBEDDED_AST_OBJ=$tmpdir/ast_burn_access.o $tmpdir/ast_burn.o" \
     "$out_abs" >"$tmpdir/link.log" 2>&1; then
  cat "$tmpdir/link.log" >&2
  rm -f "$out_abs"
  echo "${0##*/}: linking burned bash failed" >&2
  exit 1
fi

if [ ! -x "$out_abs" ]; then
  echo "${0##*/}: packer did not create an executable $out_abs" >&2
  rm -f "$out_abs"
  exit 1
fi

# 5. Strip symbols unless --no-strip was requested.
if [ -z "$no_strip" ]; then
  strip_cmd=${STRIP:-strip}
  if ! "$strip_cmd" -s "$out_abs" >"$tmpdir/strip.log" 2>&1; then
    cat "$tmpdir/strip.log" >&2
    echo "${0##*/}: stripping $out_abs failed" >&2
    exit 1
  fi
fi

echo "${0##*/}: wrote $out_abs" >&2
