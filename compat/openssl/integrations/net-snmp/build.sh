#!/usr/bin/env bash
# Build the upstream 5.9.4 snmpget client with the native SharkSSL adapter.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh NET_SNMP_SOURCE BUILD_DIRECTORY" >&2
    exit 2
fi
integration=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$integration/../linux-link-flags.sh" "${CC:-cc}")
shark=$(cd "${SHARKSSL_ROOT:-$integration/../../../..}" && pwd)
source_dir=$(cd "$1" && pwd)
grep -Eq 'net-snmp Version: 5[.]9[.]4[[:space:]]*$' "$source_dir/README" || { echo "Expected Net-SNMP 5.9.4." >&2; exit 2; }
if [[ ! -f "$shark/build/SharkSSLOpenSSLConfig.h" ]]; then
    echo "Set SHARKSSL_ROOT to the standalone SharkSSL checkout." >&2
    exit 2
fi
mkdir -p "$2"
build=$(cd "$2" && pwd)
jobs=${JOBS:-4}
cc=${CC:-cc}
ar=${AR:-ar}
tools=("CC=$cc" "AR=$ar" "RANLIB=${RANLIB:-ranlib}")
archive="$build/libsharkssl.a"
digest_flag=-DSHARKSSL_OSSL_ENABLE_SHA1=1
make -B "${tools[@]}" -j"$jobs" XCFLAGS="$digest_flag" -C "$shark/build" ODIR="$build/shark-obj" OSSL_LIB="$archive" "$archive"
flags="$digest_flag -I$integration/include -I$shark/compat/openssl/include -I$shark/inc/arch/Posix -I$shark/inc -include $shark/build/SharkSSLOpenSSLConfig.h"
"$cc" $flags -I"$shark/examples/openssl" -c "$shark/examples/openssl/HostStartup.c" -o "$build/entropy.o"
"$cc" $flags -I"$shark/examples/openssl" -c "$integration/random.c" -o "$build/random.o"
"$ar" rcs "$archive" "$build/entropy.o" "$build/random.o"

# The release prepends -lssl when checking libcrypto, even for UDP-only USM.
mkdir -p "$build/lib" "$build/net-snmp"
ln -sf "$archive" "$build/lib/libssl.a"
cd "$build/net-snmp"
configure_args=(--prefix="$build/install")
if [[ -n ${HOST_TRIPLET:-} ]]; then
    configure_args=(--prefix=/usr --build="$("$source_dir/config.guess")" --host="$HOST_TRIPLET")
fi
# Configure probes unprefixed symbols without the adapter headers. MD5 is its
# discovery sentinel and SHA-224 enables its combined SHA-224/SHA-256 table.
# Likewise, the low-level CFB probe enables scapi.c's actual EVP CFB calls.
ac_cv_func_EVP_md5=yes ac_cv_func_EVP_sha224=yes ac_cv_func_EVP_sha384=yes \
ac_cv_func_EVP_MD_CTX_new=yes ac_cv_func_EVP_MD_CTX_free=yes ac_cv_func_AES_cfb128_encrypt=yes \
OPENSSL_LIBS="-L$build -lsharkssl -pthread" OPENSSL_CFLAGS="$flags" CPPFLAGS="$flags" LDFLAGS="${LDFLAGS:+$LDFLAGS }-L$build/lib${page_flag:+ $page_flag}" \
"$source_dir/configure" "${configure_args[@]}" --with-defaults --disable-agent --disable-embedded-perl \
    --without-perl-modules --disable-manuals --disable-shared --enable-static \
    --disable-md5 --disable-des --with-security-modules=usm --with-openssl \
    --with-out-transports="TLSTCP DTLSUDP SSH"
make -j"$jobs" -C snmplib
# Net-SNMP does not list the external crypto archive as a Make prerequisite.
make -j"$jobs" -C apps --eval="snmpget: $archive" snmpget
