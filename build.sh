#!/bin/sh
# Usage: ./build.sh [ppc|native]
#   ppc     static PowerPC 405 binary for the KX II (needs zig), in dist/
#   native  build for this machine with cc, for local testing
set -eu
cd "$(dirname "$0")"
. ./versions.env
target=${1:-ppc}
root=$PWD
name=openssl-$OPENSSL_VERSION
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
options="no-shared no-tests no-docs no-module no-apps"

case $target in
ppc)
    command -v zig >/dev/null || { echo "zig $ZIG_VERSION is required" >&2; exit 1; }
    [ "$(zig version)" = "$ZIG_VERSION" ] || echo "warning: tested with zig $ZIG_VERSION, found $(zig version)" >&2
    export CC="$root/tools/ppc405-cc" AR="$root/tools/ppc405-ar" RANLIB="$root/tools/ppc405-ranlib"
    set -- linux-ppc $options -static -Os
    link=-static ;;
native)
    CC=${CC:-cc}; export CC
    set -- $options
    link= ;;
*)  sed -n '2,4p' "$0" >&2; exit 2 ;;
esac

mkdir -p build dist
tarball=build/$name.tar.gz
check() { echo "$OPENSSL_SHA256  $tarball" | shasum -a 256 -c - >/dev/null 2>&1; }
if ! check; then
    curl -fsSL -o "$tarball" "https://github.com/openssl/openssl/releases/download/$name/$name.tar.gz"
    check || { echo "checksum mismatch: $tarball" >&2; exit 1; }
fi

ssl=build/$target/$name
if [ ! -f "$ssl/.built" ]; then
    rm -rf "$ssl"; mkdir -p "build/$target"
    tar xzf "$tarball" -C "build/$target"
    (cd "$ssl" && ./Configure "$@" && make -j"$jobs" build_libs) > "build/$target/openssl.log" 2>&1 ||
        { tail -40 "build/$target/openssl.log" >&2; exit 1; }
    touch "$ssl/.built"
fi

out=dist/tlsfront-$target
"$CC" $link -Os -Wall -Wextra -Wno-deprecated-declarations -I"$ssl/include" \
    src/tlsfront.c -o "$out" "$ssl/libssl.a" "$ssl/libcrypto.a" -lpthread
file "$out"
(cd dist && shasum -a 256 "tlsfront-$target" | tee "tlsfront-$target.sha256")
