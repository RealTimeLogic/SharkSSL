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

set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh OPENSSH_RELEASE_TAR_GZ BUILD_DIR" >&2
    exit 2
fi
archive=$(realpath "$1")
mkdir -p "$2"
build=$(realpath "$2")
profile=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
root=$(cd "$profile/../../../.." && pwd)
adapter="$root/compat/openssl"
stage=$(mktemp -d "$build/openssh-build.XXXXXX")
echo "Build: $stage"
source_dir="$stage/source"
mkdir "$source_dir"
tar -xzf "$archive" --strip-components=1 -C "$source_dir"
if [[ -n ${SHARKSSL_OSSL_PREFIX:-} ]]; then
    prefix=$(cd "$SHARKSSL_OSSL_PREFIX" && pwd)
else
    prefix="$stage/adapter"
    bash "$adapter/hosted/build.sh" "$prefix"
fi
test -s "$prefix/lib/libcrypto.a"
mkdir "$stage/client"
cc=${CC:-cc}
jobs=${JOBS:-4}
cd "$stage/client"
args=()
if [[ -n ${HOST_TRIPLET:-} ]]; then
    args+=(--build="$("$source_dir/config.guess")" --host="$HOST_TRIPLET")
fi
CPPFLAGS="-I$prefix/include -include SharkSslOsslHostedClient.h" CFLAGS="-O2 -g -ffunction-sections -fdata-sections" \
    LDFLAGS="${LDFLAGS:+$LDFLAGS }-L$prefix/lib -Wl,--gc-sections${page_flag:+ $page_flag}" LIBS=-pthread \
    "$source_dir/configure" "${args[@]}" --without-zlib --without-pam --without-kerberos5 \
    --disable-pkcs11 --disable-security-key --without-libedit --disable-strip
make -j"$jobs" "CC=$cc -MD -Werror=implicit-function-declaration" ssh sftp
for program in ssh sftp; do
    readelf -d "$program" > "$program.dependencies"
    if grep -E 'NEEDED.*lib(crypto|ssl)\.' "$program.dependencies"; then
        echo "Unexpected OpenSSL runtime dependency in $program" >&2
        exit 1
    fi
done
if grep -E '/(usr|usr/local)/include/([^ /]+/)?openssl/' ./*.d openbsd-compat/*.d; then
    echo 'Unexpected system OpenSSL headers' >&2
    exit 1
fi
grep -Fq "$prefix/include/openssl/rsa.h" ssh-rsa.d
grep -Fq "$source_dir/ssh-rsa.c" ssh-rsa.d
cp ssh sftp "$build/"
printf 'Built %s and %s\n' "$build/ssh" "$build/sftp"
