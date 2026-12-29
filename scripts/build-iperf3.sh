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
# Reproducibility: the build below is deterministic (fixed
# SOURCE_DATE_EPOCH, LC_ALL=C, TZ=UTC, umask 022, ZERO_AR_DATE,
# -Wdate-time, -ffile-prefix-map for the random mktemp work dir,
# -s and --build-id=none at link, strip, normalized mtimes), so
# two consecutive runs with the same toolchain produce identical
# SHA-256 hashes. The random work-dir path was the original
# non-determinism: it leaked into the binary via __FILE__ (e.g.
# /tmp/tmp.XXXXXXXX/iperf-3.22.2/src/units.c).
#
# IMPORTANT -- current pins vs. rebuilds: the artifact pins now in
# crates/flyx-common/src/iperf.rs
#   amd64 190d932b259dfae22eca39bf5b0d778c010f5beb26498d359c266da3a2bc2393
#   arm64 b6c5723407542fd83606908d8039f187065a649855c58d20ea014e44fd99c97f
# were built BEFORE these reproducibility flags, so rebuilding
# with the current script yields DIFFERENT hashes. Do NOT change
# the pins to match a rebuild, and do NOT upload rebuilt binaries
# for the current pinned version: every release must attach the
# archived pinned artifacts verbatim (amd64 + arm64 + LICENSE,
# hashes equal to the pins), otherwise agents reject the binary
# (and a release without the assets makes the download 404).
# Reproducibility here is for the next IPERF3_VERSION bump: build
# twice, verify identical hashes, then update the pins in the
# same commit that bumps the version.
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

# Deterministic build environment (see header). SOURCE_DATE_EPOCH
# is fixed for the pinned 3.22.2 artifacts; overriding it (or the
# toolchain) changes the output hashes, so a version bump that
# re-pins must record the value used. -D_FORTIFY_SOURCE is
# deliberately not added: musl does not provide glibc fortify,
# and it would change runtime behaviour, not just determinism.
umask 022
LC_ALL=C
TZ=UTC
ZERO_AR_DATE=1
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"
export LC_ALL TZ ZERO_AR_DATE SOURCE_DATE_EPOCH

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

START_DIR="$(pwd)"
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
    # -ffile-prefix-map rewrites the random mktemp path (and the
    # invocation dir) out of __FILE__/debug info; -Wdate-time
    # flags any __DATE__/__TIME__ use (GCC then substitutes
    # SOURCE_DATE_EPOCH); -s + --build-id=none remove symbol
    # table and build-id variance. The explicit strip below is
    # kept as a second pass. Map order matters: GCC lets the
    # last matching map win, so $WORK (the random path, possibly
    # under $START_DIR, e.g. when invoked from /tmp) goes last.
    ( cd "$build_dir" && \
      CC="$cc" \
      CFLAGS="-O2 -Wdate-time -ffile-prefix-map=$START_DIR=. -ffile-prefix-map=$WORK=." \
      LDFLAGS="-static -s -Wl,--build-id=none" \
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
Reproducible build: SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}, -ffile-prefix-map, --build-id=none.
iperf3 is licensed under BSD-3-Clause; see iperf3-${IPERF_VERSION}-LICENSE.
EOF

chmod 644 "$OUT_DIR/iperf3-${IPERF_VERSION}-LICENSE" \
    "$OUT_DIR/iperf3-${IPERF_VERSION}-NOTICE.txt"
( cd "$OUT_DIR" && sha256sum \
    "iperf3-${IPERF_VERSION}-linux-amd64" \
    "iperf3-${IPERF_VERSION}-linux-arm64" \
    "iperf3-${IPERF_VERSION}-LICENSE" > SHA256SUMS )
chmod 644 "$OUT_DIR/SHA256SUMS"
# Normalize mtimes to SOURCE_DATE_EPOCH (metadata only; the
# hashes above do not depend on it). GNU/BusyBox touch accept
# -d @epoch; ignore failure on touch implementations that don't.
for f in "$OUT_DIR/iperf3-${IPERF_VERSION}-linux-amd64" \
         "$OUT_DIR/iperf3-${IPERF_VERSION}-linux-arm64" \
         "$OUT_DIR/iperf3-${IPERF_VERSION}-LICENSE" \
         "$OUT_DIR/iperf3-${IPERF_VERSION}-NOTICE.txt" \
         "$OUT_DIR/SHA256SUMS"; do
    touch -d "@${SOURCE_DATE_EPOCH}" "$f" 2>/dev/null || true
done
echo "==> artifacts in $OUT_DIR"
cat "$OUT_DIR/SHA256SUMS"
ls -l "$OUT_DIR"
