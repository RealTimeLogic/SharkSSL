#!/usr/bin/env bash
# Build the unmodified curl 8.12.1 CLI with the POSIX SharkSSL adapter.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh CURL_SOURCE BUILD_DIRECTORY" >&2
    exit 2
fi
integration=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$integration/../linux-link-flags.sh" "${CC:-cc}")
if [[ -n $page_flag ]]; then export LDFLAGS="${LDFLAGS:+$LDFLAGS }$page_flag"; fi
shark=$(cd "${SHARKSSL_ROOT:-$integration/../../../..}" && pwd)
source_dir=$(cd "$1" && pwd)
if [[ ! -f "$shark/build/SharkSSLOpenSSLConfig.h" ]]; then
    echo "Set SHARKSSL_ROOT to the standalone SharkSSL checkout." >&2
    exit 2
fi
if ! grep -Eq '^#define LIBCURL_VERSION_NUM +0x080c01$' "$source_dir/include/curl/curlver.h"; then
    echo "This profile targets curl 8.12.1." >&2
    exit 2
fi
mkdir -p "$2"
build=$(cd "$2" && pwd)
jobs=${JOBS:-4}
cc=${CC:-cc}
ar=${AR:-ar}
tools=("CC=$cc" "AR=$ar" "RANLIB=${RANLIB:-ranlib}")
archive="$build/libsharkssl.a"
adapter="$shark/compat/openssl/include"
headers="$build/include"
mkdir -p "$headers/openssl"

# Give FindOpenSSL and the compiler the same view of the available headers.
for header in "$adapter"/openssl/*.h; do
    ln -sf "$header" "$headers/openssl/"
done
ln -sf "$integration/opensslv.h" "$headers/openssl/opensslv.h"
for header in bn conf dh md5 opensslconf ossl_typ pkcs12 tls1; do
    [[ -f "$adapter/openssl/$header.h" ]] && continue
    printf '#include "CurlProfile.h"\n' > "$headers/openssl/$header.h"
done

make -B "${tools[@]}" -C "$shark/build" -j"$jobs" ODIR="$build/shark-obj" \
    OSSL_CONFIG="$integration/CurlConfig.h" XCFLAGS="-I$shark/build" OSSL_LIB="$archive" "$archive"
host=(-I"$adapter" -I"$shark/inc/arch/Posix" -I"$shark/inc" -I"$shark/build"
      -I"$shark/examples/openssl" -include "$integration/CurlConfig.h")
"$cc" "${host[@]}" -c "$shark/examples/openssl/HostStartup.c" -o "$build/entropy.o"
"$cc" "${host[@]}" -I"${SHARKSSL_CA_DIR:-$shark/examples}" -c "$integration/trust.c" -o "$build/trust.o"
"$ar" rcs "$archive" "$build/entropy.o" "$build/trust.o"

flags="-I$headers -I$integration ${host[*]} -include $integration/CurlProfile.h -Werror=implicit-function-declaration -Werror=incompatible-pointer-types"
cmake_args=()
if [[ -n ${HOST_TRIPLET:-} ]]; then
    : "${CMAKE_TOOLCHAIN_FILE:?Set CMAKE_TOOLCHAIN_FILE to the device SDK CMake toolchain file}"
    cmake_args+=("-DCMAKE_TOOLCHAIN_FILE=$CMAKE_TOOLCHAIN_FILE")
fi
cmake "${cmake_args[@]}" -S "$source_dir" -B "$build/curl" -G Ninja \
    -DCMAKE_C_FLAGS="$flags" -DHTTP_ONLY=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
    -DCURL_USE_OPENSSL=ON -DOPENSSL_INCLUDE_DIR="$headers" \
    -DOPENSSL_SSL_LIBRARY="$archive" -DOPENSSL_CRYPTO_LIBRARY="$archive" \
    -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none -DCURL_CA_FALLBACK=ON \
    -DUSE_NGHTTP2=OFF -DCURL_DISABLE_WEBSOCKETS=ON -DCURL_USE_LIBSSH2=OFF \
    -DCURL_USE_LIBPSL=OFF -DCURL_DISABLE_HTTP_AUTH=ON -DCURL_DISABLE_PROXY=ON \
    -DCURL_DISABLE_NTLM=ON -DCURL_DISABLE_DOH=ON -DCURL_DISABLE_VERBOSE_STRINGS=ON \
    -DCURL_DISABLE_OPENSSL_AUTO_LOAD_CONFIG=ON
cmake --build "$build/curl" --target curl -j "$jobs"
if [[ -z ${HOST_TRIPLET:-} ]]; then "$build/curl/src/curl" -V; fi
