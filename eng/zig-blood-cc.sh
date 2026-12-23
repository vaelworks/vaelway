#!/usr/bin/env bash
# BLOOD_CC wrapper that uses `zig cc` (with Zig's bundled macOS Mach-O linker and
# libSystem stubs) to cross-compile Blood binaries for macOS from Linux.
#
# Usage:
#   BLOOD_CC=./eng/zig-blood-cc.sh blood build vaelway.cli.main --target aarch64-apple-darwin -o dist/vaelway
set -euo pipefail

is_compile=0
clang_args=()
zig_args=()

for arg in "$@"; do
  if [ "$arg" = "-c" ]; then
    is_compile=1
  fi
  case "$arg" in
    --)
      clang_args+=("$arg")
      ;;
    --target=arm64-apple-macosx*|arm64-apple-macosx*|aarch64-apple-darwin*)
      clang_args+=("$arg")
      zig_args+=("-target" "aarch64-macos")
      ;;
    --target=x86_64-apple-macosx*|x86_64-apple-macosx*|x86_64-apple-darwin*)
      clang_args+=("$arg")
      zig_args+=("-target" "x86_64-macos")
      ;;
    -mcpu=apple-m*)
      clang_args+=("$arg")
      zig_args+=("-mcpu=apple_m${arg#-mcpu=apple-m}")
      ;;
    -march=x86-64-v3)
      clang_args+=("$arg")
      zig_args+=("-mcpu=x86_64_v3")
      ;;
    *)
      clang_args+=("$arg")
      zig_args+=("$arg")
      ;;
  esac
done

if [ "$is_compile" -eq 1 ]; then
  exec clang "${clang_args[@]}"
else
  exec zig cc "${zig_args[@]}"
fi
