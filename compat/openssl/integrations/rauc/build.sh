#!/usr/bin/env bash
#     ____             _________                __                _
#    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
#   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
#  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
# /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
#                                                       /____/
#
#                 SharkSSL Embedded SSL/TLS Stack
# ***************************************************************************
#   PROGRAM MODULE
#
#   $Id: build.sh 7120 2026-12-07 22:26:12Z wini $
#
#   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
#
#   This software is copyrighted by and is the sole property of Real
#   Time Logic LLC.  All rights, title, ownership, or other interests in
#   the software remain the property of Real Time Logic LLC.  This
#   software may only be used in accordance with the terms and
#   conditions stipulated in the corresponding license agreement under
#   which the software has been supplied.  Any unauthorized use,
#   duplication, transmission, distribution, or disclosure of this
#   software is expressly forbidden.
#
#   This Copyright notice may not be removed or modified without prior
#   written consent of Real Time Logic LLC.
#
#   Real Time Logic LLC. reserves the right to modify this software
#   without notice.
#
#               http://www.realtimelogic.com
#               http://www.sharkssl.com
# ***************************************************************************

set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh RAUC_1.13_SOURCE BUILD_DIR" >&2
    exit 2
fi
source_dir=$(cd "$1" && pwd)
profile=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$profile/../../../.." && pwd)
adapter="$root/compat/openssl"
mkdir -p "$2"
build=$(cd "$2" && pwd)
stage=$(mktemp -d "$build/rauc.XXXXXX")
(
    cd "$source_dir"
    sha256sum --check <<'DIGESTS'
e6372ee58f73c2370204ee5d80052149b78e96267f71e076957008f3a15660cc  src/signature.c
64d97a4db019fb942a5cbc9747344ffdb670b106e6a4c24495f978bd87b0d7b1  src/bundle.c
DIGESTS
)
if [[ -n ${SHARKSSL_OSSL_PREFIX:-} ]]; then
    prefix=$(cd "$SHARKSSL_OSSL_PREFIX" && pwd)
else
    prefix="$stage/adapter"
    bash "$adapter/hosted/build.sh" "$prefix"
fi
test -s "$prefix/lib/libcrypto.a"
meson_args=()
pc_dir="$prefix/lib/pkgconfig"
if [[ -n ${MESON_CROSS_FILE:-} || -n ${HOST_TRIPLET:-} ]]; then
    : "${MESON_CROSS_FILE:?Set MESON_CROSS_FILE to the device SDK Meson cross file}"
    meson_args+=(--cross-file "$MESON_CROSS_FILE" --prefix=/usr --bindir=bin)
    # Traditional pkg-config prepends the sysroot to absolute -I and -L flags.
    # Describe a staged adapter by its installed device path.
    if [[ -n ${PKG_CONFIG_SYSROOT_DIR:-} ]]; then
        sysroot=$(realpath "$PKG_CONFIG_SYSROOT_DIR")
        if [[ $prefix == "$sysroot/"* ]]; then
            pc_dir="$stage/pkgconfig"
            mkdir "$pc_dir"
            printf 'prefix=/%s\n' "${prefix#"$sysroot/"}" > "$pc_dir/openssl.pc"
            sed '/^prefix=/d' "$prefix/lib/pkgconfig/openssl.pc" >> "$pc_dir/openssl.pc"
        fi
    fi
fi
export PKG_CONFIG_PATH="$pc_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
meson setup "${meson_args[@]}" "$stage/reader" "$source_dir" --wrap-mode=nofallback --buildtype=release \
    -Dtests=false -Dservice=false -Dnetwork=false -Dstreaming=false \
    -Djson=disabled -Dgpt=disabled -Dcreate=false \
    -Dc_args="-ffunction-sections -fdata-sections -Werror=implicit-function-declaration -Werror=int-conversion" \
    -Dc_link_args="-Wl,--gc-sections"
# The Meson cross file can select a different compiler from the shell's CC.
# Use the configured reader compiler, including any target or sysroot options.
meson introspect "$stage/reader" --targets > "$stage/targets.json"
mapfile -t reader_cc < <(python3 - "$stage/targets.json" <<'PY'
import json, sys
with open(sys.argv[1]) as targets:
    target = next(t for t in json.load(targets) if t['name'] == 'rauc' and t['type'] == 'executable')
    print(*next(s['compiler'] for s in target['target_sources'] if s['language'] == 'c'), sep='\n')
PY
)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${reader_cc[@]}")
if [[ -n $page_flag ]]; then
    meson configure "$stage/reader" "-Dc_link_args=-Wl,--gc-sections $page_flag"
fi
ninja -C "$stage/reader" -j"${JOBS:-4}" rauc
binary="$stage/reader/rauc"
if [[ -n ${MESON_CROSS_FILE:-} ]]; then
    # Meson removes build-time library search paths during installation.
    DESTDIR="$stage/image" meson install -C "$stage/reader" --no-rebuild
    binary="$stage/image/usr/bin/rauc"
fi
readelf -d "$binary" > "$stage/dependencies.txt"
if [[ -z ${MESON_CROSS_FILE:-} ]]; then ldd "$binary" >> "$stage/dependencies.txt"; fi
if grep -Eq 'lib(crypto|ssl)\.so' "$stage/dependencies.txt"; then
    echo 'Unexpected OpenSSL runtime dependency' >&2
    exit 1
fi
ninja -C "$stage/reader" -t deps > "$stage/headers.txt"
if grep -E '/(usr|usr/local)/include/([^ /]+/)?openssl/' "$stage/headers.txt"; then
    echo 'Unexpected system OpenSSL headers' >&2
    exit 1
fi
grep -Fq "/include/openssl/cms.h" "$stage/headers.txt"
nm "$binary" > "$stage/symbols.txt"
grep -Eq ' T SharkSslOssl_CMS_verify$' "$stage/symbols.txt"
cp "$binary" "$stage/rauc"
mv -f "$stage/rauc" "$build/rauc"
if [[ -z ${MESON_CROSS_FILE:-} ]]; then "$build/rauc" --version; fi
