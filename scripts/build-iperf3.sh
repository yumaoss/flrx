#!/bin/sh
# Build the pinned iperf3 binaries that ship as flrx release assets
# (route B: managed one-shot bandwidth tests between panel nodes).
#
# Supply chain: ESnet publishes no Linux binaries, only the source
# tarball + SHA-256. This script downloads the official tarball,
# verifies the pinned SHA-256 below, and builds fully static musl
# binaries (--enable-static-bin --without-openssl --without-sctp)
# for amd64 and arm64. The resulting artifact SHA-256 values are
# pinned in crates/flyx-common/src/iperf.rs; agents refuse to
# execute anything whose hash differs, regardless of download
# channel (GitHub release asset or panel file cache).
#
# Release procedure: attach the exact artifacts this script produced
# (iperf3-<version>-linux-amd64, iperf3-<version>-linux-arm64,
# iperf3-<version>-LICENSE) to every flrx release. Do NOT rebuild
# per release: a rebuild changes the hashes and every agent would
# reject the binary until the pins in iperf.rs are updated in the
# same commit that bumps IPERF3_VERSION / the artifact pins.
#
# Toolchains (musl):
#   amd64: $CC_AMD64, else x86_64-linux-musl-gcc, else musl-gcc
#          (Debian: apt install musl-tools; Alpine native gcc is
#          already musl: CC_AMD64=gcc)
#   arm64: $CC_ARM64, else aarch64-linux-musl-gcc, else
#          /opt/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc
#          (musl.cc cross toolchain)
# Alpine example:
#   apk add build-base linux-headers curl
#   CC_AMD64=gcc ./scripts/build-iperf3.sh
#
# Output: ${OUT_DIR:-dist/iperf3}/ with binaries, LICENSE, NOTICE
# and SHA256SUMS. iperf3 is BSD-3-Clause; the LICENSE file must be
# attached to the release alongside the binaries.
set -eu

IPERF_VERSION="${IPERF_VERSION:-3.22.2}"
SRC_URL="https://downloads.es.net/pub/iperf/iperf-${IPERF_VERSION}.tar.gz"
# Official SHA-256 of iperf-3.22.2.tar.gz (ESnet download page).
SRC_SHA256="b9c1cc6c7e16152e0fff7921bd3a88d9d242c4670edf4df6ef815e89d9b260a4"
OUT_DIR="${OUT_DIR:-dist/iperf3}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"

if [ "$IPERF_VERSION" != "3.22.2" ]; then
    echo "error: SRC_SHA256 pin is for 3.22.2 only; update the pin when bumping IPERF_VERSION" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

echo "==> downloading $SRC_URL"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' -o "$WORK/iperf.tar.gz" "$SRC_URL"
elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$WORK/iperf.tar.gz" "$SRC_URL"
else
    echo "error: need curl or wget" >&2
    exit 1
fi

echo "==> verifying source SHA-256"
echo "${SRC_SHA256}  $WORK/iperf.tar.gz" | sha256sum -c -

tar -xzf "$WORK/iperf.tar.gz" -C "$WORK"
SRC_DIR="$WORK/iperf-${IPERF_VERSION}"
[ -f "$SRC_DIR/LICENSE" ] || { echo "error: LICENSE missing in tarball" >&2; exit 1; }
cp "$SRC_DIR/LICENSE" "$OUT_DIR/iperf3-${IPERF_VERSION}-LICENSE"

pick_cc() {
    # $1 = env override value, rest = candidates
    override="$1"; shift
    if [ -n "$override" ]; then
        command -v "$override" >/dev/null 2>&1 || [ -x "$override" ] || {
            echo "error: compiler not found: $override" >&2; exit 1; }
        echo "$override"; return
    fi
    for c in "$@"; do
        if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then
            echo "$c"; return
        fi
    done
    echo "error: no musl compiler found (tried: $*)" >&2
    exit 1
}

build_one() {
    arch="$1"; cc="$2"; host="$3"
    echo "==> building iperf3 ${IPERF_VERSION} for linux/${arch} with ${cc}"
    build_dir="$WORK/build-${arch}"
    mkdir -p "$build_dir"
    # Out-of-tree build keeps the two arch builds independent.
    ( cd "$build_dir" && \
      CC="$cc" CFLAGS="-O2" LDFLAGS="-static" \
      "$SRC_DIR/configure" \
        --host="$host" \
        --enable-static-bin \
        --without-openssl \
        --without-sctp \
        --disable-shared \
        >/dev/null )
    make -C "$build_dir" -j"$JOBS" >/dev/null
    out="$OUT_DIR/iperf3-${IPERF_VERSION}-linux-${arch}"
    cp "$build_dir/src/iperf3" "$out"
    strip_cmd="${cc%-gcc}-strip"
    if command -v "$strip_cmd" >/dev/null 2>&1 || [ -x "$strip_cmd" ]; then
        "$strip_cmd" "$out"
    else
        strip "$out"
    fi
    chmod 755 "$out"
    if command -v file >/dev/null 2>&1; then
        desc="$(file -b "$out")"
        echo "    $desc"
        case "$desc" in
            *"statically linked"*|*"static-pie linked"*) ;;
            *) echo "error: $out is not statically linked" >&2; exit 1 ;;
        esac
    fi
}

CC_AMD64_PICK="$(pick_cc "${CC_AMD64:-}" x86_64-linux-musl-gcc musl-gcc)"
CC_ARM64_PICK="$(pick_cc "${CC_ARM64:-}" aarch64-linux-musl-gcc \
    /opt/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc)"

build_one amd64 "$CC_AMD64_PICK" x86_64-linux-musl
build_one arm64 "$CC_ARM64_PICK" aarch64-linux-musl

cat > "$OUT_DIR/iperf3-${IPERF_VERSION}-NOTICE.txt" <<EOF
iperf3 ${IPERF_VERSION} static musl binaries, built by flrx
(scripts/build-iperf3.sh) from the official ESnet source tarball:
  ${SRC_URL}
  SHA-256: ${SRC_SHA256}
Build flags: --enable-static-bin --without-openssl --without-sctp
iperf3 is licensed under BSD-3-Clause; see iperf3-${IPERF_VERSION}-LICENSE.
EOF

( cd "$OUT_DIR" && sha256sum \
    "iperf3-${IPERF_VERSION}-linux-amd64" \
    "iperf3-${IPERF_VERSION}-linux-arm64" \
    "iperf3-${IPERF_VERSION}-LICENSE" > SHA256SUMS )
echo "==> artifacts in $OUT_DIR"
cat "$OUT_DIR/SHA256SUMS"
ls -l "$OUT_DIR"
