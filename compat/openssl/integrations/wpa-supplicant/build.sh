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
#   $Id: build.sh 7111 2026-12-06 22:04:33Z wini $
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

# Build the original wpa_supplicant 2.11 peer without libssl or libcrypto.
set -euo pipefail
if [[ $# != 2 || ! -f "$1/src/crypto/tls_openssl.c" || ! -f "$1/wpa_supplicant/Makefile" ]]; then
    echo "Usage: bash build.sh WPA_SUPPLICANT_SOURCE BUILD_DIRECTORY" >&2
    exit 2
fi
profile=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$profile/../../../.." && pwd)
src=$(cd "$1" && pwd)
mkdir -p "$2"
build=$(cd "$2" && pwd)
stage=$(mktemp -d "$build/objects.XXXXXX")
adapter="$root/compat/openssl"
flags=(-std=gnu99 -O2 -g -Wall -Wextra -Werror -fno-strict-aliasing -ffunction-sections -fdata-sections
       -pthread -include "$profile/WpaConfig.h" -I"$root/inc" -I"$root/inc/arch/Posix" -I"$root/src"
       -I"$adapter/include" -I"$adapter/src" -I"$profile")
if [[ "${SANITIZE:-0}" == 1 ]]; then
    flags+=(-O1 -fsanitize=address,undefined -fno-omit-frame-pointer)
fi
(
   cd "$stage"
   "${CC:-cc}" "${flags[@]}" -c "$root/src"/{SharkSSL,SharkSslASN1,SharkSslBigInt,SharkSslCert,SharkSslCipher,SharkSslCon,SharkSslCon_hs}.c \
      "$root/src"/{SharkSslCrypto,SharkSslCryptoMLKEM,SharkSslECC,SharkSslEx,SharkSslPublic}.c \
      "$adapter/src"/SharkSslOssl{Bio,BioMem,Err,EvpCipher,EvpHash,EvpKdf,GcmStream,Hash,Params,Pkey,Rand}.c \
      "$adapter/src"/SharkSslOssl{Tls,TlsCredentials,TlsFiles,TlsIo,TlsTrace,X509}.c "$profile"/Wpa{Credentials,Tls,Trace}.c
   "${AR:-ar}" rcs libshark-eap.a ./*.o
)
mv -f -- "$stage/libshark-eap.a" "$build/libshark-eap.a"
cat > "$stage/peer.config" <<'CONFIG'
CONFIG_DRIVER_NONE=y
CONFIG_IEEE8021X_EAPOL=y
CONFIG_EAP_TLS=y
CONFIG_EAP_TLSV1_3=y
CONFIG_EAPOL_TEST=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG
make -s -j"${JOBS:-4}" -C "$src/wpa_supplicant" -f Makefile -f "$profile/Eap.mk" \
   CONFIG_FILE="$stage/peer.config" BUILDDIR="$stage/upstream" SHARK_ROOT="$root" \
   SHARK_PROFILE="$profile" SHARK_BUILD="$build" shark_eapol_test
if readelf -d "$build/eapol_test" | grep -E 'NEEDED.*lib(ssl|crypto)\.'; then
    echo "Unexpected system TLS or crypto library dependency" >&2
    exit 1
fi
sha256sum "$src/src/crypto/tls_openssl.c" "$build/eapol_test"
