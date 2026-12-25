# Runtime prelude for packed bash scripts.
#
# Shell code placed in this file is encrypted and built into the standalone
# packer at build time.  Every packed .ast embeds that code (encrypted) before
# the target script's AST and executes it first at runtime, in the same shell,
# just like BASH_ENV.  Variables, functions, options and traps set here are
# visible to the packed script.
#
# Edit this file, then rebuild bin/packer and/or
# bin/packer-aarch64-musl-static-pie with the scripts in scripts/.
