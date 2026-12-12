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
#   $Id: build-wheel.sh 7159 2026-12-12 21:38:21Z wini $
#
#   COPYRIGHT:  Real Time Logic LLC, 2026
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

# Build a Python wheel against its own hosted SharkSSL prefix.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash build-wheel.sh cryptography.tar.gz NEW_BUILD_DIRECTORY" >&2
    exit 2
fi
profile=$(cd "$(dirname "$0")" && pwd)
adapter=$(cd "$profile/../.." && pwd)
archive=$(realpath -- "$1")
out=$(realpath -m -- "$2")
mkdir -- "$out"
mkdir "$out/source"
tar -xzf "$archive" --strip-components=1 -C "$out/source"
export OPENSSL_DIR="$out/sharkssl" OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
bash "$adapter/hosted/build.sh" --cryptography-wheel --keylog "$OPENSSL_DIR"
cp "$profile/SharkSslOsslWheelErr.h" "$OPENSSL_DIR/include/"
# Check the raw Rust names as well as the prefixed adapter names before Cargo
# copies the archive. A normal static link would skip unreferenced members.
lib="$OPENSSL_DIR/lib/libcrypto.a"
"${NM:-nm}" -A -g --defined-only "$lib" | awk 'NF == 3 {print $3}' | LC_ALL=C sort | uniq -d > "$out/archive.duplicates"
if [[ -s "$out/archive.duplicates" ]]; then
    cat "$out/archive.duplicates" >&2
    exit 1
fi
"${CC:-cc}" -shared -Wl,-z,defs -Wl,--whole-archive "$lib" -Wl,--no-whole-archive -pthread -lm -o /dev/null

# CFFI still declares ENGINE callbacks and inspects the SRTP profile layout.
cat > "$OPENSSL_DIR/include/SharkSslOsslWheelClient.h" <<'HEADER'
#ifndef SHARKSSL_OSSL_WHEEL_CLIENT_H
#define SHARKSSL_OSSL_WHEEL_CLIENT_H
#define OPENSSL_NO_ENGINE 1
#define OPENSSL_NO_PSK 1
#define OPENSSL_NO_SRTP 1
/* Ciphers SharkSSL does not implement: openssl-sys reports these to the
   cryptography crates, which then leave them out of their registry. */
#define OPENSSL_NO_BF 1
#define OPENSSL_NO_CAMELLIA 1
#define OPENSSL_NO_CAST 1
#define OPENSSL_NO_IDEA 1
#define OPENSSL_NO_SEED 1
#define OPENSSL_NO_SM4 1
#include <SharkSslOsslHostedClient.h>

typedef struct ui_method_st UI_METHOD;
typedef struct srtp_protection_profile_st
{
   const char* name;
   unsigned long id;
} SRTP_PROTECTION_PROFILE;

#include <SharkSslOsslWheelErr.h>
#endif
HEADER

page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
if [[ -n $page_flag ]]; then
    if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
        export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$'\x1f'}-Clink-arg=$page_flag"
    else
        export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Clink-arg=$page_flag"
    fi
fi
cd "$out/source"
export CFLAGS="${CFLAGS:+$CFLAGS }-include SharkSslOsslWheelClient.h"
args=()
if [[ -n ${CARGO_BUILD_TARGET:-} ]]; then
    args+=(--target "$CARGO_BUILD_TARGET")
fi
exec maturin build --locked --release --out "$out/wheels" "${args[@]}"
