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
#   $Id: build.sh 7127 2026-12-07 23:56:57Z wini $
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

# Usage: bash build.sh /path/to/openvpn-2.6.13 /path/to/build
set -euo pipefail
if [[ $# != 2 || ! -x "$1/configure" ]]; then
    echo "Usage: bash build.sh OPENVPN_2.6.13_SOURCE BUILD_DIR" >&2
    exit 2
fi
src=$(cd "$1" && pwd)
profile=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
root=$(cd "$profile/../../../.." && pwd)
adapter="$root/compat/openssl"
mkdir -p "$2"
build=$(cd "$2" && pwd)
stage=$(mktemp -d "$build/objects.XXXXXX")
mkdir "$stage/package"
(
    cd "$src/src/openvpn"
    sha256sum --check <<'DIGESTS'
838effc2b689ab614bf9990086346227dfa60bcb5175215ba20a97263d65c3fd  crypto_openssl.c
093cf1a6d713ae5cbcfa955e1deea6ea3c7d8b08cb6225e17b54133527a99665  ssl_openssl.c
f0c2dadd074af8749bc2498b88a451b69f2c29ec3bcf7d175daba14b30bd81c2  ssl_verify_openssl.c
DIGESTS
)
if [[ -n ${SHARKSSL_OSSL_PREFIX:-} ]]; then
    prefix=$(cd "$SHARKSSL_OSSL_PREFIX" && pwd)
else
    prefix="$stage/adapter"
    bash "$adapter/hosted/build.sh" "$prefix"
fi
test -s "$prefix/lib/libcrypto.a"
cd "$stage/package"
args=()
if [[ -n ${HOST_TRIPLET:-} ]]; then
    args+=(--build="$("$src/config.guess")" --host="$HOST_TRIPLET")
fi
export OPENSSL_CFLAGS="-I$prefix/include -include SharkSslOsslHostedClient.h"
export OPENSSL_LIBS="$prefix/lib/libcrypto.a -pthread"
export LDFLAGS="${LDFLAGS:-} -Wl,--gc-sections${page_flag:+ $page_flag}"
"$src/configure" "${args[@]}" --disable-lzo --disable-lz4 --disable-plugins --disable-dco \
    --enable-iproute2 --disable-unit-tests --disable-management --enable-small \
    --disable-ofb-cfb --with-openssl-engine=no
make -C src/compat -j"${JOBS:-4}"
make -C src/openvpn -j"${JOBS:-4}" openvpn
binary="$stage/package/src/openvpn/openvpn"
readelf -d "$binary" >"$stage/dependencies.txt"
if grep -E 'NEEDED.*lib(ssl|crypto)\.' "$stage/dependencies.txt"; then
    echo 'Unexpected runtime crypto dependency' >&2
    exit 1
fi
if grep -El '/(usr|usr/local)/include/([^ /]+/)?openssl/' src/openvpn/.deps/*.Po; then
    echo 'Unexpected system OpenSSL headers' >&2
    exit 1
fi
for module in crypto_openssl ssl_openssl ssl_verify_openssl; do
    dependencies="src/openvpn/.deps/$module.Po"
    grep -Fq "$src/src/openvpn/$module.c" "$dependencies"
    grep -Fq "$src/src/openvpn/openssl_compat.h" "$dependencies"
done
cp "$binary" "$stage/openvpn"
mv -f "$stage/openvpn" "$build/openvpn"
printf 'Built %s\n' "$build/openvpn"
