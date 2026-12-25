#!/usr/bin/env bash
# Build the single-file standalone packer for aarch64 Linux musl static-pie.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
archive=${BASH_SOURCE_ARCHIVE:-$HOME/bash-5.3.tar.gz}
crossroot=$root/build/aarch64-musl
src=$crossroot/bash-5.3
tol=$crossroot/toolchain
logdir=$crossroot/logs
out=$root/bin/packer-aarch64-musl-static-pie

musl_prefix=${MUSL_PREFIX:-/opt/musl-aarch64}
real_gcc=${AARCH64_GCC:-/usr/bin/aarch64-linux-gnu-gcc}
aarch64_ar=${AARCH64_AR:-/usr/bin/aarch64-linux-gnu-ar}
aarch64_ranlib=${AARCH64_RANLIB:-/usr/bin/aarch64-linux-gnu-ranlib}
aarch64_nm=${AARCH64_NM:-/usr/bin/aarch64-linux-gnu-nm}
aarch64_strip=${AARCH64_STRIP:-/usr/bin/aarch64-linux-gnu-strip}
aarch64_objdump=${AARCH64_OBJDUMP:-/usr/bin/aarch64-linux-gnu-objdump}
ollvm_cc=${OLLVM_CC:-/opt/ollvm-pluto/bin/clang}
ollvm_passes=${OLLVM_PASSES:-sub,mba,bcf,idc,gle}

for f in "$real_gcc" "$aarch64_ar" "$aarch64_ranlib" "$aarch64_nm" "$aarch64_strip"; do
  [ -x "$f" ] || { echo "missing required tool: $f" >&2; exit 1; }
done
[ -f "$musl_prefix/lib/libc.a" ] || { echo "missing musl libc: $musl_prefix/lib/libc.a" >&2; exit 1; }

mkdir -p "$crossroot" "$tol" "$logdir" "$root/bin"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$crossroot/.build.lock"
  flock 9
fi

force=0
if [ "${1:-}" = "--force" ]; then
  force=1
fi
if [ "$force" = 1 ]; then
  rm -rf "$src"
fi

if [ ! -d "$src" ]; then
  [ -f "$archive" ] || { echo "missing bash archive: $archive" >&2; exit 1; }
  tmp=$(mktemp -d "$crossroot/.extract.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  tar -xzf "$archive" -C "$tmp"
  mv "$tmp/bash-5.3" "$src"
  (cd "$src" && patch -p1 < "$root/patches/bash-5.3-ast-embed.patch") >/dev/null
  rm -rf "$tmp"
  trap - EXIT
fi

for f in ast_embed.c ast_embed.h ast_pack.c; do
  if ! cmp -s "$root/src/$f" "$src/$f"; then
    cp "$root/src/$f" "$src/$f"
  fi
done

# Cross compiler wrapper: compile with musl headers, link static-pie with
# musl's rcrt1.o / crt1 / libc.a via the system aarch64 GCC driver.
cat >"$tol/aarch64-musl-static-pie-gcc" <<EOF
#!/usr/bin/env bash
set -euo pipefail
GCC=$real_gcc
MUSL=$musl_prefix
GCC_INC=\$("\$GCC" -print-file-name=include)
CRT_BEGIN_S=\$("\$GCC" -print-file-name=crtbeginS.o)
CRT_END_S=\$("\$GCC" -print-file-name=crtendS.o)
passthrough=0
is_compile=0
for a in "\$@"; do
  case "\$a" in
    --version|-dumpmachine|-dumpversion|-print-*|-print-file-name=*|-print-libgcc-file-name|-print-search-dirs) passthrough=1 ;;
    -c|-S|-E|-M|-MM|-fsyntax-only) is_compile=1 ;;
  esac
done
if [ "\$passthrough" = 1 ]; then
  exec "\$GCC" "\$@"
fi
if [ "\$is_compile" = 1 ]; then
  exec "\$GCC" -fPIE -nostdinc -isystem "\$MUSL/include" -isystem "\$GCC_INC" "\$@"
fi
exec "\$GCC" -fPIE -nostdinc -isystem "\$MUSL/include" -isystem "\$GCC_INC" \\
  -static-pie -nostdlib \\
  "\$MUSL/lib/rcrt1.o" "\$MUSL/lib/crti.o" "\$CRT_BEGIN_S" \\
  "\$@" \\
  -L"\$MUSL/lib" -Wl,--start-group -lc -lgcc -lgcc_eh -Wl,--end-group \\
  "\$CRT_END_S" "\$MUSL/lib/crtn.o"
EOF
chmod +x "$tol/aarch64-musl-static-pie-gcc"

if [ -x "$ollvm_cc" ]; then
  cat >"$tol/ollvm-aarch64-musl-clang" <<EOF
#!/usr/bin/env bash
exec "$ollvm_cc" --target=aarch64-linux-musl -isystem "$musl_prefix/include" "\$@"
EOF
  chmod +x "$tol/ollvm-aarch64-musl-clang"
fi

# Generate encrypted BASH_ENV.sh blob and build it into this packer.
baked_c=$src/bash_env_baked.c
baked_o=$src/bash_env_baked.o
if [ ! -f "$baked_c" ] || [ "$root/src/BASH_ENV.sh" -nt "$baked_c" ] || \
   [ "$root/scripts/gen_bash_env_baked.py" -nt "$baked_c" ]; then
  python3 "$root/scripts/gen_bash_env_baked.py" \
    "$root/src/BASH_ENV.sh" "$baked_c" || {
    echo "aarch64-musl: generating baked BASH_ENV failed" >&2
    exit 1
  }
fi

if [ ! -f "$src/Makefile" ]; then
  (
    cd "$src"
    export CC="$tol/aarch64-musl-static-pie-gcc"
    export CC_FOR_BUILD=/usr/bin/gcc
    export AR="$aarch64_ar"
    export RANLIB="$aarch64_ranlib"
    export NM="$aarch64_nm"
    export STRIP="$aarch64_strip"
    export OBJDUMP="$aarch64_objdump"
    ./configure --host=aarch64-linux-musl --build=x86_64-pc-linux-gnu \
      --without-bash-malloc --disable-nls
  ) >"$logdir/configure.log" 2>&1 || {
    cat "$logdir/configure.log" >&2
    echo "aarch64-musl: configure failed" >&2
    exit 1
  }
fi

make -C "$src" -j"${JOBS:-$(nproc 2>/dev/null || echo 2)}" LOCAL_LDFLAGS= bash \
  >"$logdir/host-bash.log" 2>&1 || {
  cat "$logdir/host-bash.log" >&2
  echo "aarch64-musl: bash build failed" >&2
  exit 1
}

make -C "$src" LOCAL_LDFLAGS= shell_standalone.o >"$logdir/standalone-shell.log" 2>&1 || {
  cat "$logdir/standalone-shell.log" >&2
  echo "aarch64-musl: compiling standalone shell failed" >&2
  exit 1
}

make -C "$src" LOCAL_LDFLAGS= bash_env_baked.o >"$logdir/baked-env-build.log" 2>&1 || {
  cat "$logdir/baked-env-build.log" >&2
  echo "aarch64-musl: compiling baked BASH_ENV failed" >&2
  exit 1
}
baked_o=$src/bash_env_baked.o

pack_obj=ast_pack.o
if [ -x "$ollvm_cc" ] && [ -x "$tol/ollvm-aarch64-musl-clang" ]; then
  if ! make -C "$src" -s "OLLVM_CC=$tol/ollvm-aarch64-musl-clang" \
       "OLLVM_PASSES=$ollvm_passes" LOCAL_LDFLAGS= ast_pack.ollvm.o \
       >"$logdir/ast-ollvm.log" 2>&1; then
    cat "$logdir/ast-ollvm.log" >&2
    echo "aarch64-musl: OLLVM compilation failed" >&2
    exit 1
  fi
  pack_obj=ast_pack.ollvm.o
else
  echo "aarch64-musl: warning: OLLVM not found, using ast_pack.o" >&2
fi

rm -f "$out"
make -C "$src" -s LOCAL_LDFLAGS= "Program=$out" \
  "SHELL_OBJ=shell_standalone.o" "AST_PACK_OBJ=$pack_obj" \
  "EMBEDDED_AST_OBJ=$baked_o" "$out" \
  >"$logdir/link.log" 2>&1 || {
  cat "$logdir/link.log" >&2
  rm -f "$out"
  echo "aarch64-musl: linking standalone packer failed" >&2
  exit 1
}

"$aarch64_strip" -s "$out"
chmod +x "$out"
echo "aarch64-musl: wrote $out"
