#!/bin/sh
# Usage: ./build-dropbear.sh
#   static PowerPC 405 dropbear, dropbearkey and scp in one binary (needs zig), in dist/
set -eu
cd "$(dirname "$0")"
. ./versions.env
root=$PWD
name=dropbear-$DROPBEAR_VERSION
tarball=build/$name.tar.bz2
out=dist/dropbearmulti-ppc
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)

command -v zig >/dev/null || { echo "zig $ZIG_VERSION is required" >&2; exit 1; }
mkdir -p build dist
check() { echo "$DROPBEAR_SHA256  $tarball" | shasum -a 256 -c - >/dev/null 2>&1; }
if ! check; then
    curl -fsSL --retry 3 -o "$tarball" "https://matt.ucc.asn.au/dropbear/releases/$name.tar.bz2"
    check || { echo "checksum mismatch: $tarball" >&2; exit 1; }
fi

src=build/dropbear/$name
rm -rf build/dropbear; mkdir -p build/dropbear
tar xjf "$tarball" -C build/dropbear
cp dropbear/localoptions.h "$src/"
(
    cd "$src"
    # --disable-harden: its PIE option doesn't suit a static binary on this kernel
    CC="$root/tools/ppc405-cc" AR="$root/tools/ppc405-ar" RANLIB="$root/tools/ppc405-ranlib" STRIP=true \
    CFLAGS="-Os -fstack-protector-strong" LDFLAGS=-s ./configure --host=powerpc-linux-musl --enable-static \
        --disable-harden --disable-zlib --disable-syslog \
        --disable-lastlog --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx \
        --disable-pututline --disable-pututxline
    make -j"$jobs" MULTI=1 PROGRAMS="dropbear dropbearkey scp"
) > build/dropbear/build.log 2>&1 || { tail -40 build/dropbear/build.log >&2; exit 1; }

cp "$src/dropbearmulti" "$out"
if grep -aqE '/etc/dropbear|/var/log|/[uw]tmp|/lastlog' "$out"; then
    echo "binary refers to persistent paths" >&2; exit 1
fi
file "$out"
(cd dist && shasum -a 256 dropbearmulti-ppc | tee dropbearmulti-ppc.sha256)
