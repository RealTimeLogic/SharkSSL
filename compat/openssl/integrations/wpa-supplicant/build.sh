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
#   $Id: build.sh 7280 2026-12-30 21:45:56Z wini $
#
#   COPYRIGHT:  Real Time Logic LLC, 2026
#
#   For the license terms applicable to this software, see the
#   accompanying licensing information or your license agreement
#   with Real Time Logic LLC.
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
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
root=$(cd "$profile/../../../.." && pwd)
src=$(cd "$1" && pwd)
mkdir -p "$2"
build=$(cd "$2" && pwd)
stage=$(mktemp -d "$build/objects.XXXXXX")
adapter="$root/compat/openssl"
native=("$root/src/SharkSSL.c")
if [[ -f "$root/src/SharkSslCon.c" ]]; then
    native+=("$root/src"/{SharkSslASN1,SharkSslBigInt,SharkSslCert,SharkSslCipher,SharkSslCon,SharkSslCon_hs,SharkSslCrypto,SharkSslCryptoMLKEM,SharkSslECC,SharkSslEx,SharkSslPublic}.c)
fi
flags=(-std=gnu99 -O2 -g -Wall -Wextra -Werror -fno-strict-aliasing -ffunction-sections -fdata-sections
       -pthread -include "$profile/WpaConfig.h" -I"$root/inc" -I"$root/inc/arch/Posix" -I"$root/src"
       -I"$adapter/include" -I"$adapter/src" -I"$profile")
(
   cd "$stage"
   "${CC:-cc}" "${flags[@]}" -c "${native[@]}" \
      "$adapter/SharkSslOpenSSL.c" "$profile"/Wpa{Credentials,Tls,Trace}.c
   "${AR:-ar}" rcs libshark-eap.a ./*.o
)
mv -f -- "$stage/libshark-eap.a" "$build/libshark-eap.a"
cat > "$stage/peer.config" <<'CONFIG'
CONFIG_DRIVER_WIRED=y
CONFIG_CTRL_IFACE=y
CONFIG_IEEE8021X_EAPOL=y
CONFIG_EAP_TLS=y
CONFIG_EAP_TLSV1_3=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG
make -s -j"${JOBS:-4}" -C "$src/wpa_supplicant" -f Makefile -f "$profile/Eap.mk" \
   SHARK_PAGE_FLAG="$page_flag" CONFIG_FILE="$stage/peer.config" BUILDDIR="$stage/upstream" SHARK_ROOT="$root" \
   SHARK_PROFILE="$profile" SHARK_BUILD="$build" shark_supplicant
if readelf -d "$build/wpa_supplicant" | grep -E 'NEEDED.*lib(ssl|crypto)\.'; then
    echo "Unexpected system TLS or crypto library dependency" >&2
    exit 1
fi
printf 'Built %s\n' "$build/wpa_supplicant"
