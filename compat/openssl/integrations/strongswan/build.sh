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

set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh STRONGSWAN_5.9.14_TAR_BZ2 NEW_BUILD_DIR" >&2
    exit 2
fi
archive=$(realpath "$1")
mkdir -m 700 "$2"
build=$(realpath "$2")
profile=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
if [[ -n $page_flag ]]; then export LDFLAGS="${LDFLAGS:+$LDFLAGS }$page_flag"; fi
root=$(cd "$profile/../../../.." && pwd)
adapter="$root/compat/openssl"
cc=${CC:-cc}
jobs=${JOBS:-4}
printf '%s  %s\n' 728027ddda4cb34c67c4cec97d3ddb8c274edfbabdaeecf7e74693b54fc33678 "$archive" | sha256sum --check
tar -xjpf "$archive" -C "$build"
source_dir="$build/strongswan-5.9.14"
plugin="$source_dir/src/libstrongswan/plugins/openssl"
mkdir "$build"/{upstream,objects}
if [[ -n ${SHARKSSL_OSSL_PREFIX:-} ]]; then
    prefix=$(cd "$SHARKSSL_OSSL_PREFIX" && pwd)
else
    prefix="$build/adapter"
    bash "$adapter/hosted/build.sh" "$prefix"
fi
test -s "$prefix/lib/libcrypto.a"
cd "$build/upstream"
configure_args=(--prefix="$build/install" --sysconfdir="$build/etc")
install_args=(systemdsystemunitdir="$build/install/lib/systemd/system")
libdir="$build/install/lib/ipsec"
if [[ -n ${HOST_TRIPLET:-} ]]; then
    configure_args=(--build="$("$source_dir/config.guess")" --host="$HOST_TRIPLET"
                    --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc)
    install_args=(DESTDIR="$build/install" systemdsystemunitdir=/usr/lib/systemd/system)
    libdir="$build/install/usr/lib/ipsec"
    # During DESTDIR relinks libtool also passes the final device library path.
    # Resolve that lookup in the staged image, including with strict SDK compilers.
    {
        printf '#!/usr/bin/env bash\n'
        printf 'compiler=%q\nstaged_libdir=%q\n' "$(command -v "$cc")" "$libdir"
        cat <<'WRAPPER'
args=()
for arg in "$@"; do
    if [[ $arg == -L/usr/lib/ipsec ]]; then arg="-L$staged_libdir"; fi
    args+=("$arg")
done
exec "$compiler" "${args[@]}"
WRAPPER
    } > "$build/staged-cc"
    chmod +x "$build/staged-cc"
    export CC="$build/staged-cc"
fi
"$source_dir/configure" "${configure_args[@]}" --disable-defaults \
    --enable-charon --enable-ikev2 --enable-swanctl --enable-vici --enable-kernel-netlink \
    --enable-socket-default --enable-nonce --enable-random --enable-aes --enable-sha2 --enable-sha1 \
    --enable-hmac --enable-kdf --enable-gmp --enable-pubkey --enable-pem --enable-x509 \
    --enable-constraints --enable-pkcs1 --enable-pkcs8
make -j"$jobs"
make install "${install_args[@]}"
cd "$build/objects"
flags=(-O2 -g -fPIC -fno-strict-aliasing -fvisibility=hidden -ffunction-sections -fdata-sections
       -Werror=implicit-function-declaration -Werror=int-conversion -MD -I"$prefix/include"
       -include SharkSslOsslHostedClient.h)
for f in "$plugin/openssl_util.c" "$plugin/openssl_x_diffie_hellman.c" "$profile/SharkPlugin.c"; do
    "$cc" "${flags[@]}" -I"$source_dir/src/libstrongswan" -I"$plugin" -include "$build/upstream/config.h" \
        -include openssl/opensslv.h -c "$f"
done
module="$libdir/plugins/libstrongswan-sharkssl.so"
"$cc" -shared ${page_flag:+"$page_flag"} -Wl,--gc-sections,-z,defs -o "$module" SharkPlugin.o openssl_x_diffie_hellman.o openssl_util.o \
    "$prefix/lib/libcrypto.a" -L"$libdir" -lstrongswan -pthread
grep -Fq "$plugin/openssl_util.c" openssl_util.d
grep -Fq "$plugin/openssl_x_diffie_hellman.c" openssl_x_diffie_hellman.d
if grep -E '/(usr|usr/local)/include/([^ /]+/)?openssl/' ./*.d; then
    echo 'Unexpected OpenSSL headers in SharkSSL compilation' >&2; exit 1
fi
readelf -d "$module" > module.dependencies
if grep -E 'NEEDED.*lib(ssl|crypto)\.' module.dependencies; then
    echo 'Unexpected OpenSSL library dependency' >&2; exit 1
fi
printf 'Built %s\n' "$module"
