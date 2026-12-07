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
#   $Id: build.sh 7116 2026-12-07 18:02:02Z gianluca $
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
# Build a static hosted OpenSSL 1.1 source adapter for external build systems.
set -euo pipefail
keylog=0
if [[ ${1:-} == --keylog ]]; then
    keylog=1
    shift
fi
if [[ $# != 1 ]]; then
    echo 'Usage: bash build.sh [--keylog] OUTPUT_DIRECTORY' >&2
    exit 2
fi
adapter=$(cd "$(dirname "$0")/.." && pwd)
sdk=$(cd "$adapter/../.." && pwd)
# Publish a complete prefix in one rename, so failed or concurrent builds
# cannot leave new headers next to an older archive.
out=$(realpath -m -- "$1")
if [[ -e "$out" || -L "$out" ]]; then
    echo "Choose a new output directory: $out" >&2
    exit 2
fi
parent=$(dirname "$out")
mkdir -p "$parent"
work=$(mktemp -d "$parent/.sharkssl-build.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
stage="$work/prefix"
mkdir -p "$stage"/{include,lib/pkgconfig} "$work/objects"
cp -R "$sdk/inc/." "$stage/include/"
cp -R "$adapter/include/." "$stage/include/"
cp "$sdk/inc/arch/Posix/TargConfig.h" "$stage/include/"
cp "$adapter/hosted/SharkSslOsslHosted.h" "$stage/include/"
if ((keylog)); then
    sed -i '/^#define SHARKSSL_OSSL_HOSTED_CONFIG_H$/a #define SHARKSSL_ENABLE_KEYLOG 1' \
        "$stage/include/SharkSslOsslHosted.h"
fi
cat >"$stage/include/SharkSslOsslHostedClient.h" <<'HEADER'
#ifndef SHARKSSL_OSSL_HOSTED_CLIENT_H
#define SHARKSSL_OSSL_HOSTED_CLIENT_H
#include <SharkSslOsslHosted.h>
#define SHARKSSL_OSSL_API_1_1 1
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
#define OPENSSL_THREADS 1
#endif
#define OPENSSL_NO_COMP 1
#define OPENSSL_NO_SSL3 1
#define OPENSSL_NO_TLS1 1
#define OPENSSL_NO_TLS1_1 1
#define OPENSSL_NO_TLS1_2_METHOD 1
#define OPENSSL_NO_EC 1
#define OPENSSL_NO_DSA 1
#define OPENSSL_NO_DES 1
#include <openssl/opensslv.h>
#endif
HEADER
ln -s ../SharkSslOsslHostedClient.h "$stage/include/openssl/opensslconf.h"
cd "$work/objects"
flags=(-std=gnu11 -O2 -g -fPIC -fno-strict-aliasing -ffunction-sections -fdata-sections
       -Werror=implicit-function-declaration -Werror=int-conversion -pthread
       -I"$stage/include" -I"$stage/include/arch/Posix" -I"$sdk/src" -I"$adapter/src"
       -include SharkSslOsslHosted.h)
sources=("$sdk/src/SharkSSL.c" "$adapter/transport/SharkSslOsslSocket.c"
         "$adapter/src"/SharkSslOssl{Bio,BioMem,Cms,CmsStore,Compat11,Err,EvpCipher,EvpHash,EvpKdf,GcmStream,Hash,LinkAliases,Params,Pem11,Pkey,Rand,SshBn,SshRsa,Tls,TlsCredentials,TlsFiles,TlsIo,TlsTrace,TlsInspect,X509}.c)
if [[ -f "$sdk/src/SharkSslCon.c" ]]; then
    sources+=("$sdk/src"/{SharkSslASN1,SharkSslBigInt,SharkSslCert,SharkSslCipher,SharkSslCon,SharkSslCon_hs,SharkSslCrypto,SharkSslECC,SharkSslEx,SharkSslPublic}.c
              "$sdk/src/plugins/SharkSslCSR.c")
    # Only the key validator is needed from the full SDK's PSA provider.
    # The standalone SharkSSL.c already includes this code in the hosted profile.
    "${CC:-cc}" "${flags[@]}" -MD -c "$sdk/src/psa/SharkSslPSARSA.c" -o psa-rsa-full.o
    "${LD:-ld}" -r --gc-sections -u sharkssl_psa_RSA_validate psa-rsa-full.o -o SharkSslPSARSA.o
fi
printf '%s\0' "${sources[@]}" | xargs -0 -P "${JOBS:-4}" -n1 "${CC:-cc}" "${flags[@]}" -MD -c
"${AR:-ar}" rcs libcrypto.a Shark*.o
mv libcrypto.a "$stage/lib/libcrypto.a"
# Both conventional library names resolve to the same static implementation.
ln -sf libcrypto.a "$stage/lib/libssl.a"
cat > "$stage/lib/pkgconfig/openssl.pc" <<'PC'
prefix=${pcfiledir}/../..
includedir=${prefix}/include
libdir=${prefix}/lib
Name: OpenSSL
Description: SharkSSL hosted OpenSSL source adapter
Version: 1.1.1
Cflags: -I"${includedir}" -include SharkSslOsslHostedClient.h
Libs: -L"${libdir}" -lssl -lcrypto -pthread
PC

if grep -E '/(usr|usr/local)/include/([^ /]+/)?openssl/' ./*.d; then
    echo 'System OpenSSL headers found in adapter compilation' >&2
    exit 1
fi
mv -nT -- "$stage" "$out"
if [[ -d "$stage" ]]; then
    echo "Another build created $out" >&2
    exit 1
fi
