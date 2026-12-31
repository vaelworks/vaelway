#!/usr/bin/env bash
# Unified, hardened Linux cross-compiler for Blood v0.0.28 binaries.
#
# Supports all 8 release targets from a single Linux (x86_64) build host:
#   linux-amd64      -> x86_64-unknown-linux-gnu   (parallel clang -c + zig cc -target x86_64-linux-gnu.2.31 -pie -s)
#   linux-arm64      -> aarch64-unknown-linux-gnu  (parallel clang -c + zig cc -target aarch64-linux-gnu.2.31 -pie -s)
#   linux-amd64-musl -> x86_64-unknown-linux-musl  (parallel clang -c + zig cc -target x86_64-linux-musl -static -s)
#   linux-arm64-musl -> aarch64-unknown-linux-musl (parallel clang -c + zig cc -target aarch64-linux-musl -static -s)
#   macos-arm64      -> aarch64-apple-darwin       (llvm-link + clang -c + zig cc -target aarch64-macos)
#   macos-amd64      -> x86_64-apple-darwin        (llvm-link + clang -c + zig cc -target x86_64-macos)
#   windows-amd64    -> x86_64-pc-windows-msvc     (parallel clang -c + lld-link + xwin)
#   windows-arm64    -> aarch64-pc-windows-msvc    (parallel clang -c + lld-link + xwin)
#
# Usage:
#   ./eng/build-target.sh <slug> <entry> <output-path>
#
# Environment:
#   XWIN_DIR       Path to splatted xwin sysroot (required for windows-* targets)
#   GLIBC_FLOOR    Minimum glibc version for Linux targets (default: 2.31)
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <linux-amd64|linux-arm64|linux-amd64-musl|linux-arm64-musl|macos-arm64|macos-amd64|windows-amd64|windows-arm64> <entry> <output-path>" >&2
  exit 2
fi

SLUG="$1"
ENTRY="$2"
OUT="$3"
GLIBC_FLOOR="${GLIBC_FLOOR:-2.31}"
MACOS_MIN_VERSION="${MACOS_MIN_VERSION:-14.0}"

# Portable ISA baseline across all 8 targets (avoids host-specific AVX2 / v8.2a / apple-m1).
export BLOOD_CPU=generic

case "$SLUG" in
  linux-amd64)
    TRIPLE="x86_64-unknown-linux-gnu"
    OS_KIND="linux"
    ZIG_TARGET="x86_64-linux-gnu.${GLIBC_FLOOR}"
    ARCHIVE_TARGET="linux-x64"
    EXPECT_FILE="ELF 64-bit LSB pie executable, x86-64"
    ;;
  linux-arm64)
    TRIPLE="aarch64-unknown-linux-gnu"
    OS_KIND="linux"
    ZIG_TARGET="aarch64-linux-gnu.${GLIBC_FLOOR}"
    ARCHIVE_TARGET="linux-arm64"
    EXPECT_FILE="ELF 64-bit LSB pie executable, ARM aarch64"
    ;;
  linux-amd64-musl)
    TRIPLE="x86_64-unknown-linux-musl"
    OS_KIND="linux-musl"
    ZIG_TARGET="x86_64-linux-musl"
    ARCHIVE_TARGET=""
    EXPECT_FILE="ELF 64-bit LSB executable, x86-64"
    ;;
  linux-arm64-musl)
    TRIPLE="aarch64-unknown-linux-musl"
    OS_KIND="linux-musl"
    ZIG_TARGET="aarch64-linux-musl"
    ARCHIVE_TARGET=""
    EXPECT_FILE="ELF 64-bit LSB executable, ARM aarch64"
    ;;
  macos-arm64)
    TRIPLE="aarch64-apple-darwin"
    OS_KIND="macos"
    CLANG_MACOS_TARGET="arm64-apple-macosx${MACOS_MIN_VERSION}"
    ZIG_TARGET="aarch64-macos.${MACOS_MIN_VERSION}"
    ARCHIVE_TARGET="macos-arm64"
    EXPECT_FILE="Mach-O 64-bit arm64 executable"
    ;;
  macos-amd64)
    TRIPLE="x86_64-apple-darwin"
    OS_KIND="macos"
    CLANG_MACOS_TARGET="x86_64-apple-macosx${MACOS_MIN_VERSION}"
    ZIG_TARGET="x86_64-macos.${MACOS_MIN_VERSION}"
    ARCHIVE_TARGET="macos-x64"
    EXPECT_FILE="Mach-O 64-bit x86_64 executable"
    ;;
  windows-amd64)
    TRIPLE="x86_64-pc-windows-msvc"
    OS_KIND="windows"
    XWIN_ARCH="x86_64"
    ARCHIVE_TARGET="windows-x64"
    EXPECT_MACHINE="0x8664"
    ;;
  windows-arm64)
    TRIPLE="aarch64-pc-windows-msvc"
    OS_KIND="windows"
    XWIN_ARCH="aarch64"
    ARCHIVE_TARGET=""
    EXPECT_MACHINE="0xAA64"
    ;;
  *)
    echo "ERROR: unsupported target slug '$SLUG'" >&2
    exit 2
    ;;
esac

if [ "$OS_KIND" = "windows" ]; then
  if [ -z "${XWIN_DIR:-}" ] || [ ! -d "$XWIN_DIR/crt/lib/$XWIN_ARCH" ]; then
    echo "ERROR: XWIN_DIR must point to a splatted xwin sysroot containing crt/lib/$XWIN_ARCH" >&2
    exit 1
  fi
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
mkdir -p "$(dirname "$OUT")" "$TMPDIR_WORK/obj"

echo "==> [$SLUG] emitting IR for $ENTRY ($TRIPLE, BLOOD_CPU=$BLOOD_CPU)"
blood build "$ENTRY" --emit ir --target "$TRIPLE" -o "$TMPDIR_WORK/ir"

MANIFEST="$TMPDIR_WORK/ir/MANIFEST.txt"
if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: missing $MANIFEST after blood build --emit ir" >&2
  exit 1
fi

# Collect optional C11 FFI sources and pinned static Ffi.archives when present in MANIFEST.txt.
NATIVE_SRCS=()
NATIVE_CFLAGS=()
NATIVE_ARCHIVE_FILES=()
if grep -q '^native-src:' "$MANIFEST"; then
  if [ -z "$ARCHIVE_TARGET" ]; then
    echo "ERROR: MANIFEST.txt contains native-src FFI entries, but target '$SLUG' has no published Ffi.archives (use vaelway.cli_pure.main)" >&2
    exit 1
  fi
  while IFS= read -r rel_src; do
    [ -n "$rel_src" ] && NATIVE_SRCS+=("$TMPDIR_WORK/ir/$rel_src")
  done < <(awk '/^native-src: / { print $2 }' "$MANIFEST")

  NATIVE_CFLAGS_RAW="$(sed -n 's/^native-cflags: //p' "$MANIFEST")"
  read -r -a NATIVE_CFLAGS_TMP <<< "$NATIVE_CFLAGS_RAW"
  for f in "${NATIVE_CFLAGS_TMP[@]}"; do
    case "$f" in
      -Inative/*) NATIVE_CFLAGS+=("-I$TMPDIR_WORK/ir/${f#-I}") ;;
      *) NATIVE_CFLAGS+=("$f") ;;
    esac
  done

  BLOOD_CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/blood/v1"
  if [ ! -f package.lock ]; then
    echo "ERROR: package.lock not found; required to locate cached Ffi.archives for '$ARCHIVE_TARGET'" >&2
    exit 1
  fi
  # Extract blake3 hashes of allow_ffi: true dependencies from package.lock,
  # then resolve each package's target archive sha256 from its cached package.blood.
  mapfile -t FFI_ARCHIVE_SHAS < <(
    awk '
      /LockedDep[[:space:]]*\{/ { hash=""; allow=0 }
      /hash:[[:space:]]*"blake3:/ {
        line=$0
        sub(/.*hash:[[:space:]]*"blake3:/, "", line)
        sub(/".*/, "", line)
        hash=line
      }
      /allow_ffi:[[:space:]]*true/ { allow=1 }
      /^[[:space:]]*\}/ {
        if (allow && hash != "") print hash
        hash=""; allow=0
      }
    ' package.lock | while IFS= read -r pkg_hash; do
      pkg_manifest="$BLOOD_CACHE/pkgs/$pkg_hash/package.blood"
      if [ -f "$pkg_manifest" ]; then
        awk -v tgt="$ARCHIVE_TARGET" '
          /Archive[[:space:]]*\{/ { in_arch=1; matched=0 }
          in_arch && $0 ~ ("target:[[:space:]]*\"" tgt "\"") { matched=1 }
          in_arch && matched && /sha256:[[:space:]]*"/ {
            line=$0
            sub(/.*sha256:[[:space:]]*"/, "", line)
            sub(/".*/, "", line)
            print line
            in_arch=0; matched=0
          }
          in_arch && /\}/ { in_arch=0; matched=0 }
        ' "$pkg_manifest"
      fi
    done | sort -u
  )
  if [ "${#FFI_ARCHIVE_SHAS[@]}" -eq 0 ]; then
    echo "ERROR: failed to resolve Ffi.archives sha256 for target '$ARCHIVE_TARGET' from package.lock" >&2
    exit 1
  fi
  for sha in "${FFI_ARCHIVE_SHAS[@]}"; do
    lib_dir="$BLOOD_CACHE/pkgs/native/$sha/lib"
    if [ ! -d "$lib_dir" ]; then
      echo "ERROR: expected unpacked Ffi.archives directory not found: $lib_dir" >&2
      exit 1
    fi
    if [ "$OS_KIND" = "windows" ]; then
      for lib_file in "$lib_dir"/*.lib; do
        [ -f "$lib_file" ] && NATIVE_ARCHIVE_FILES+=("$lib_file")
      done
    else
      for lib_file in "$lib_dir"/lib*.a; do
        [ -f "$lib_file" ] && NATIVE_ARCHIVE_FILES+=("$lib_file")
      done
    fi
  done
  if [ "${#NATIVE_ARCHIVE_FILES[@]}" -eq 0 ]; then
    echo "ERROR: no static archive files found in Ffi.archives for '$ARCHIVE_TARGET'" >&2
    exit 1
  fi
  echo "==> [$SLUG] FFI enabled: ${#NATIVE_SRCS[@]} C shim(s), ${#NATIVE_ARCHIVE_FILES[@]} static archive(s)"
fi

# Verify all non-empty target datalayout declarations across shards agree.
layouts="$(grep -h '^target datalayout = ' "$TMPDIR_WORK/ir"/*.ll | sort -u || true)"
layout_count="$(printf '%s\n' "$layouts" | sed '/^$/d' | wc -l)"
if [ "$layout_count" -ne 1 ]; then
  echo "ERROR: expected exactly 1 unique non-empty target datalayout across IR shards, found $layout_count:" >&2
  printf '%s\n' "$layouts" >&2
  exit 1
fi

# Extract Blood's exact MANIFEST.txt cflags.
CFLAGS_RAW="$(sed -n 's/^cflags: //p' "$MANIFEST")"
read -r -a MANIFEST_CFLAGS <<< "$CFLAGS_RAW"

JOBS="$(nproc 2>/dev/null || echo 4)"

if [ "$OS_KIND" = "macos" ]; then
  # Merge shards with llvm-link (explicitly ordering 0000-* first so 0021-rt.ll inherits
  # the exact target datalayout) to avoid Mach-O x86_64 cross-shard subtraction relocations.
  FIRST_SHARD="$(ls "$TMPDIR_WORK/ir"/0000-*.ll | head -n 1)"
  OTHER_SHARDS=()
  for f in "$TMPDIR_WORK/ir"/*.ll; do
    if [ "$f" != "$FIRST_SHARD" ]; then
      OTHER_SHARDS+=("$f")
    fi
  done
  llvm-link "$FIRST_SHARD" "${OTHER_SHARDS[@]}" -o "$TMPDIR_WORK/merged.bc"
  MACOS_CFLAGS=()
  for f in "${MANIFEST_CFLAGS[@]}"; do
    case "$f" in
      --target=*) MACOS_CFLAGS+=("--target=${CLANG_MACOS_TARGET}") ;;
      *) MACOS_CFLAGS+=("$f") ;;
    esac
  done
  clang -c "${MACOS_CFLAGS[@]}" "$TMPDIR_WORK/merged.bc" -o "$TMPDIR_WORK/obj/merged.o"
  NATIVE_OBJS=()
  if [ "${#NATIVE_SRCS[@]}" -gt 0 ]; then
    ZIG_NATIVE_CFLAGS=()
    for f in "${NATIVE_CFLAGS[@]}"; do
      case "$f" in
        --target=*) ;;
        *) ZIG_NATIVE_CFLAGS+=("$f") ;;
      esac
    done
    idx=0
    for src in "${NATIVE_SRCS[@]}"; do
      out_obj="$TMPDIR_WORK/obj/native_${idx}.o"
      zig cc -c -target "$ZIG_TARGET" "${ZIG_NATIVE_CFLAGS[@]}" "$src" -o "$out_obj"
      NATIVE_OBJS+=("$out_obj")
      idx=$((idx + 1))
    done
  fi
  zig cc -target "$ZIG_TARGET" "$TMPDIR_WORK/obj/merged.o" "${NATIVE_OBJS[@]}" "${NATIVE_ARCHIVE_FILES[@]}" -o "$OUT" -lpthread
  file "$OUT" | tee "$TMPDIR_WORK/file.txt"
  grep -qi "$EXPECT_FILE" "$TMPDIR_WORK/file.txt"
elif [ "$OS_KIND" = "linux" ]; then
  # Compile shards in parallel with clang -c (preserving MANIFEST.txt flags + -fPIC).
  export TMPDIR_WORK
  printf '%s\0' "$TMPDIR_WORK/ir"/*.ll | xargs -0 -I{} -P "$JOBS" \
    bash -c 'src="$1"; shift; base="$(basename "$src" .ll)"; clang -c -fPIC "$@" "$src" -o "$TMPDIR_WORK/obj/$base.o"' _ {} "${MANIFEST_CFLAGS[@]}"
  if [ "${#NATIVE_SRCS[@]}" -gt 0 ]; then
    ZIG_NATIVE_CFLAGS=()
    for f in "${NATIVE_CFLAGS[@]}"; do
      case "$f" in
        --target=*) ;;
        *) ZIG_NATIVE_CFLAGS+=("$f") ;;
      esac
    done
    idx=0
    for src in "${NATIVE_SRCS[@]}"; do
      zig cc -c -target "$ZIG_TARGET" -fPIC "${ZIG_NATIVE_CFLAGS[@]}" "$src" -o "$TMPDIR_WORK/obj/native_${idx}.o"
      idx=$((idx + 1))
    done
  fi
  if [ "${#NATIVE_ARCHIVE_FILES[@]}" -gt 0 ]; then
    zig cc -target "$ZIG_TARGET" -fPIC -pie -s -Wl,--gc-sections "$TMPDIR_WORK/obj"/*.o -Wl,--start-group "${NATIVE_ARCHIVE_FILES[@]}" -Wl,--end-group -o "$OUT" -lpthread -ldl -lm
  else
    zig cc -target "$ZIG_TARGET" -fPIC -pie -s -Wl,--gc-sections "$TMPDIR_WORK/obj"/*.o -o "$OUT" -lpthread -ldl -lm
  fi
  file "$OUT" | tee "$TMPDIR_WORK/file.txt"
  grep -qi "$EXPECT_FILE" "$TMPDIR_WORK/file.txt"
  # Verify glibc floor and absence of GLIBC_ABI_DT_RELR.
  readelf --version-info "$OUT" > "$TMPDIR_WORK/ver.txt"
  if grep -q 'GLIBC_ABI_DT_RELR' "$TMPDIR_WORK/ver.txt"; then
    echo "ERROR: $OUT depends on GLIBC_ABI_DT_RELR (breaks glibc < 2.36)" >&2
    exit 1
  fi
  max_glibc="$(grep -oE 'GLIBC_[0-9]+\.[0-9]+' "$TMPDIR_WORK/ver.txt" | sort -uV | tail -n 1 || true)"
  echo "==> [$SLUG] max glibc symbol version: ${max_glibc:-none}"
  if [ -n "$max_glibc" ]; then
    ver_num="${max_glibc#GLIBC_}"
    if [ "$(printf '%s\n%s\n' "$GLIBC_FLOOR" "$ver_num" | sort -V | tail -n 1)" != "$GLIBC_FLOOR" ]; then
      echo "ERROR: $OUT requires $max_glibc > declared floor GLIBC_$GLIBC_FLOOR" >&2
      exit 1
    fi
  fi
elif [ "$OS_KIND" = "linux-musl" ]; then
  # Compile shards in parallel with clang -c (preserving MANIFEST.txt flags) and link statically with musl.
  export TMPDIR_WORK
  printf '%s\0' "$TMPDIR_WORK/ir"/*.ll | xargs -0 -I{} -P "$JOBS" \
    bash -c 'src="$1"; shift; base="$(basename "$src" .ll)"; clang -c "$@" "$src" -o "$TMPDIR_WORK/obj/$base.o"' _ {} "${MANIFEST_CFLAGS[@]}"
  zig cc -target "$ZIG_TARGET" -static -s -Wl,--gc-sections "$TMPDIR_WORK/obj"/*.o -o "$OUT"
  file "$OUT" | tee "$TMPDIR_WORK/file.txt"
  grep -qi "$EXPECT_FILE" "$TMPDIR_WORK/file.txt"
  grep -qi "statically linked" "$TMPDIR_WORK/file.txt"
elif [ "$OS_KIND" = "windows" ]; then
  # Compile shards in parallel with clang -c (preserving MANIFEST.txt flags including -fms-runtime-lib=dll).
  export TMPDIR_WORK
  printf '%s\0' "$TMPDIR_WORK/ir"/*.ll | xargs -0 -I{} -P "$JOBS" \
    bash -c 'src="$1"; shift; base="$(basename "$src" .ll)"; clang -c "$@" "$src" -o "$TMPDIR_WORK/obj/$base.obj"' _ {} "${MANIFEST_CFLAGS[@]}"
  if [ "${#NATIVE_SRCS[@]}" -gt 0 ]; then
    idx=0
    for src in "${NATIVE_SRCS[@]}"; do
      clang -c "${NATIVE_CFLAGS[@]}" \
        -isystem "$XWIN_DIR/crt/include" \
        -isystem "$XWIN_DIR/sdk/include/ucrt" \
        -isystem "$XWIN_DIR/sdk/include/um" \
        -isystem "$XWIN_DIR/sdk/include/shared" \
        "$src" -o "$TMPDIR_WORK/obj/native_${idx}.obj"
      idx=$((idx + 1))
    done
  fi
  printf '"%s"\n' "$TMPDIR_WORK/obj"/*.obj > "$TMPDIR_WORK/objects.rsp"
  if [ "${#NATIVE_ARCHIVE_FILES[@]}" -gt 0 ]; then
    printf '"%s"\n' "${NATIVE_ARCHIVE_FILES[@]}" >> "$TMPDIR_WORK/objects.rsp"
  fi
  lld-link \
    "/OUT:$OUT" \
    /Brepro \
    /NODEFAULTLIB:libcmt \
    /STACK:8388608 \
    /OPT:REF \
    /OPT:SAFEICF \
    /DEBUG:NONE \
    "/LIBPATH:$XWIN_DIR/crt/lib/$XWIN_ARCH" \
    "/LIBPATH:$XWIN_DIR/sdk/lib/um/$XWIN_ARCH" \
    "/LIBPATH:$XWIN_DIR/sdk/lib/ucrt/$XWIN_ARCH" \
    "@$TMPDIR_WORK/objects.rsp" \
    kernel32.lib \
    synchronization.lib \
    advapi32.lib \
    user32.lib \
    bcrypt.lib \
    ws2_32.lib \
    legacy_stdio_definitions.lib \
    msvcrt.lib \
    ucrt.lib \
    vcruntime.lib
  file "$OUT"
  llvm-readobj --file-headers "$OUT" | tee "$TMPDIR_WORK/pe.txt" | grep -q "$EXPECT_MACHINE"
  echo "==> [$SLUG] verified PE machine $EXPECT_MACHINE"
fi

echo "==> [$SLUG] OK -> $OUT"
