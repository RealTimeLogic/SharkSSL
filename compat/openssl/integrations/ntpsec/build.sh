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

# Build the original NTPsec 1.2.3 daemon with the Linux SharkSSL NTS profile.
# Usage: bash build.sh NTPSEC_SOURCE BUILD_DIRECTORY [waf configure options]
set -euo pipefail
if [[ $# -lt 2 ]]; then
    echo "Usage: bash build.sh NTPSEC_SOURCE BUILD_DIRECTORY [waf configure options]" >&2
    exit 2
fi
profile=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
root=$(cd "$profile/../../../.." && pwd)
source_dir=$(cd "$1" && pwd)
mkdir -p "$2"
build=$(cd "$2" && pwd)
shift 2
if [[ ! -f "$source_dir/ntpd/nts_client.c" || ! -f "$source_dir/waf" ]]; then
    echo "Expected an unpacked NTPsec source tree." >&2
    exit 2
fi

# Use a private object directory so that rebuilding with another configuration
# cannot add stale members to the archive.
stage=$(mktemp -d "$build/ntpsec-objects.XXXXXX")
trap 'rm -f -- "$stage"/*.o "$stage/libcrypto.a"; rmdir -- "$stage"' EXIT
adapter="$root/compat/openssl"
native=("$root/src/SharkSSL.c")
if [[ -f "$root/src/SharkSslCon.c" ]]; then
    native+=("$root/src"/{SharkSslASN1,SharkSslBigInt,SharkSslCert,SharkSslCipher,SharkSslCon,SharkSslCon_hs,SharkSslCrypto,SharkSslCryptoMLKEM,SharkSslECC,SharkSslEx,SharkSslPublic}.c)
fi
mkdir -p "$build/pkgconfig"
(
    cd "$stage"
    "${CC:-cc}" -std=gnu99 -O2 -Wall -Wextra -Werror -fno-strict-aliasing \
        -ffunction-sections -fdata-sections -pthread -include "$profile/NtpsecConfig.h" \
        -I"$root/inc" -I"$root/inc/arch/Posix" -I"$root/src" -I"$adapter/include" -I"$adapter/src" -c \
        "${native[@]}" \
        "$adapter/src"/SharkSslOssl{Bio,BioMem,Err,EvpCipher,EvpHash,EvpKdf,GcmStream,Hash,Params,Rand}.c \
        "$adapter/src"/SharkSslOssl{Tls,TlsCredentials,TlsFiles,TlsIo,X509}.c \
        "$adapter/transport/SharkSslOsslSocket.c" "$profile/NtpsecTls.c"
    "${AR:-ar}" rcs libcrypto.a ./*.o
)
mv -f -- "$stage/libcrypto.a" "$build/libcrypto.a"
ln -sf libcrypto.a "$build/libssl.a"

# NTPsec probes both pkg-config packages and also links -lssl and -lcrypto
# directly. Give both paths the same archive and headers.
flags="-I\"$profile/include\" -I\"$adapter/include\" -I\"$root/inc\" -I\"$root/inc/arch/Posix\""
flags+=" -include \"$profile/NtpsecConfig.h\""
pc_cflags=$flags
pc_libdir="-L\"$build\" "
if [[ -n ${HOST_TRIPLET:-} ]]; then
    # Waf's target flags already carry both absolute build paths. Keep these
    # out of pkg-config so it can apply the SDK sysroot to other dependencies.
    pc_cflags=
    pc_libdir=
fi
for lib in ssl crypto; do
    printf 'Name: lib%s\nDescription: SharkSSL NTS profile\nVersion: 1.1.1\nCflags: %s\nLibs: %s-l%s -pthread\n' \
        "$lib" "$pc_cflags" "$pc_libdir" "$lib" > "$build/pkgconfig/lib$lib.pc"
done
export PKG_CONFIG_PATH="$build/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
target_cflags="$flags -Werror=implicit-function-declaration -Werror=incompatible-pointer-types ${CFLAGS:-}"
target_ldflags="-L\"$build\" ${LDFLAGS:-}${page_flag:+ $page_flag}"
waf_args=()
if [[ -n ${HOST_TRIPLET:-} ]]; then
    waf_args=(--cross-compiler="${CC:?Set CC to the target compiler}"
              --cross-cflags="-std=c99 -D_GNU_SOURCE $target_cflags" --cross-ldflags="$target_ldflags")
    # Waf first builds and runs its parser generator on the build computer.
    export CC="${HOSTCC:-cc}"
    unset CFLAGS CPPFLAGS LDFLAGS
else
    export CFLAGS="$target_cflags" LDFLAGS="$target_ldflags"
fi
cd "$source_dir"
python3 ./waf configure --disable-doc --out="$build/waf" "${waf_args[@]}" "$@"
python3 ./waf build_host -j"${JOBS:-4}"
daemon="$build/waf/main/ntpd/ntpd"
# Waf does not track the contents of a library supplied through -lssl.
# Relink after rebuilding SharkSSL, even if the NTPsec objects are current.
rm -f -- "$daemon"
python3 ./waf build_main --targets=ntpd --notests -j"${JOBS:-4}"

# Detect accidental links against the system OpenSSL installation.
if readelf -d "$daemon" | grep -E 'NEEDED.*lib(ssl|crypto)\.so' >/dev/null; then
    echo "ntpd unexpectedly depends on the system OpenSSL libraries." >&2
    exit 1
fi
symbols=$(nm --defined-only "$daemon")
for name in addr2refid SharkSslOssl_EVP_md5 SharkSslOssl_SSL_connect SharkSslOssl_CMAC_Final \
            SharkSslOssl_SSL_export_keying_material SharkSslOssl_X509_get_ext_d2i; do
    if ! grep -Eq "[[:space:]][Tt][[:space:]]+$name\$" <<< "$symbols"; then
        echo "Missing symbol in ntpd: $name" >&2
        exit 1
    fi
done
if [[ -z ${HOST_TRIPLET:-} ]]; then "$daemon" --version; fi
