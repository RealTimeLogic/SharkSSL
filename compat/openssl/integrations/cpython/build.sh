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

# Build the original CPython extension against the hosted SharkSSL prefix.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh Python-3.12.9.tar.xz NEW_BUILD_DIRECTORY" >&2
    exit 2
fi
profile=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
if [[ -n $page_flag ]]; then export LDFLAGS="${LDFLAGS:+$LDFLAGS }$page_flag"; fi
archive=$(realpath -- "$1")
out=$(realpath -m -- "$2")
digest=7220835d9f90b37c006e9842a8dff4580aaca4318674f947302b8d28f3f81112
echo "$digest  $archive" | sha256sum --check
mkdir -- "$out"
prefix="$out/sharkssl"
bash "$profile/../../hosted/build.sh" --keylog "$prefix"
tar -xJf "$archive" -C "$out"
mkdir -p "$out/build/Modules"
cd "$out/build"

# This client uses the standard library's built-in hashes. _hashlib is a separate extension.
printf '*disabled*\n_hashlib\n' > Modules/Setup.local
args=()
if [[ -n ${HOST_TRIPLET:-} ]]; then
    : "${BUILD_PYTHON:?Set BUILD_PYTHON to the native CPython 3.12 interpreter}"
    args+=(--build="$(../Python-3.12.9/config.guess)" --host="$HOST_TRIPLET" --with-build-python="$BUILD_PYTHON")
    # Native pkg-config could select development libraries from the build computer.
    if [[ -z ${PKG_CONFIG:-} && -z ${PKG_CONFIG_LIBDIR:-} ]]; then
        args+=(--with-pkg-config=no)
    fi
fi
CPPFLAGS="${CPPFLAGS:-} -I$prefix/include -include SharkSslOsslHostedClient.h" \
    ../Python-3.12.9/configure --without-ensurepip --disable-test-modules \
    --with-openssl="$prefix" "${args[@]}" > configure.log 2>&1 || { tail -50 configure.log >&2; exit 1; }
grep -Fx 'MODULE__SSL_STATE=yes' Makefile

# Pin the archive for _ssl even if the build host also provides libssl.so.
make -j"${JOBS:-4}" MODULE__SSL_CFLAGS="-I$prefix/include -MD -MF _ssl.d" \
    MODULE__SSL_LDFLAGS="$prefix/lib/libssl.a -Wl,--exclude-libs,ALL -pthread" > make.log 2>&1 || {
    tail -60 make.log >&2
    exit 1
}
if [[ -n ${HOST_TRIPLET:-} ]]; then
    modules=(Modules/_ssl.*.so)
    [[ ${#modules[@]} == 1 && -f ${modules[0]} ]]
    module=${modules[0]}
else
    module=$(./python -I -c 'import _ssl; print(_ssl.__file__)')
    [[ $(realpath -- "$module") == "$out/build/Modules/"* ]]
fi
readelf -d "$module" > _ssl.dynamic
nm --defined-only "$module" > _ssl.symbols
grep ' SharkSslOssl_SSL_do_handshake$' _ssl.symbols
grep ' SharkSslCon_decrypt$' _ssl.symbols
if grep -E 'NEEDED.*lib(ssl|crypto)\.so' _ssl.dynamic ||
   grep -E '/(usr|usr/local)/include/([^ /]+/)?openssl/' _ssl.d; then
    echo "Unexpected system OpenSSL dependency in the SharkSSL module" >&2
    exit 1
fi

printf 'Built CPython with %s\n' "$(realpath "$module")"
