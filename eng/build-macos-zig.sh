#!/usr/bin/env bash
# Cross-compiles a Blood executable for macOS (aarch64-apple-darwin or x86_64-apple-darwin)
# on Linux using `blood build --emit ir`, `llvm-link`, `clang`, and `zig cc`.
#
# Merging the emitted LLVM IR shards with `llvm-link` before Mach-O object emission
# avoids cross-shard Mach-O subtraction relocation errors on x86_64-apple-darwin and
# produces clean arm64 and x86_64 Mach-O executables via Zig's bundled macOS linker.
#
# Usage:
#   ./eng/build-macos-zig.sh <entry> <target-triple> <output-path>
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <entry> <aarch64-apple-darwin|x86_64-apple-darwin> <output-path>" >&2
  exit 2
fi

ENTRY="$1"
TARGET="$2"
OUT="$3"

case "$TARGET" in
  aarch64-apple-darwin)
    CLANG_TARGET="arm64-apple-macosx15.0"
    ZIG_TARGET="aarch64-macos"
    EXPECT_ARCH="arm64"
    ;;
  x86_64-apple-darwin)
    CLANG_TARGET="x86_64-apple-macosx15.0"
    ZIG_TARGET="x86_64-macos"
    EXPECT_ARCH="x86_64"
    ;;
  *)
    echo "unsupported macOS target: $TARGET" >&2
    exit 2
    ;;
esac

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

mkdir -p "$(dirname "$OUT")"

blood build "$ENTRY" --emit ir --target "$TARGET" -o "$TMPDIR_WORK/ir"
llvm-link "$TMPDIR_WORK/ir"/*.ll -o "$TMPDIR_WORK/merged.bc"
clang -c --target="$CLANG_TARGET" -O2 -Wno-override-module "$TMPDIR_WORK/merged.bc" -o "$TMPDIR_WORK/merged.o"
zig cc -target "$ZIG_TARGET" "$TMPDIR_WORK/merged.o" -o "$OUT"

file "$OUT" | tee "$TMPDIR_WORK/file.txt"
grep -qi "Mach-O 64-bit.*${EXPECT_ARCH}" "$TMPDIR_WORK/file.txt"
