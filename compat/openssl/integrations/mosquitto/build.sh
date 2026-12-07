#!/usr/bin/env bash
# Build the unmodified upstream 2.0.21 client tools and broker with the hosted adapter.
set -eu -o pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh MOSQUITTO_SOURCE BUILD_DIRECTORY" >&2
    exit 2
fi
i=$(cd "$(dirname "$0")" && pwd)
page_flag=$(sh "$i/../linux-link-flags.sh" "${CC:-cc}")
shark=$(cd "${SHARKSSL_ROOT:-$i/../../../..}" && pwd)
if [[ ! -f "$shark/build/SharkSSLOpenSSLConfig.h" ]]; then
    echo "Set SHARKSSL_ROOT to the standalone SharkSSL checkout containing build/SharkSSLOpenSSLConfig.h." >&2
    exit 2
fi
tree=$(cd "$1" && pwd)
mkdir -p "$2"
b=$(cd "$2" && pwd)
jobs=${JOBS:-4}
cc=${CC:-cc}
ar=${AR:-ar}
tools=("CC=$cc" "AR=$ar" "RANLIB=${RANLIB:-ranlib}")
make -B "${tools[@]}" -C "$shark/build" -j"$jobs" ODIR="$b/shark-obj" OSSL_CONFIG="$i/MosquittoConfig.h" \
    XCFLAGS="-I$shark/build" OSSL_LIB="$b/sharkssl.a" "$b/sharkssl.a" >"$b/shark-build.log" 2>&1
host=(-I"$shark/inc/arch/Posix" -I"$shark/inc" -I"$shark/build" -I"$shark/examples/openssl"
      -I"$shark/compat/openssl/include" -include "$i/MosquittoConfig.h")
"$cc" "${host[@]}" -c "$shark/examples/openssl/HostStartup.c" -o "$b/entropy.o"
"$cc" -c "$i/startup.c" -o "$b/startup.o"
libs="$b/startup.o $b/entropy.o $b/sharkssl.a -Wl,--wrap=main -pthread -lrt -ldl -lm${page_flag:+ $page_flag}"
flags="-D_GNU_SOURCE -I$i/include -I$i ${host[*]} -include $i/MosquittoTls.h -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -MD"
for part in lib client src; do
    targets=(all)
    if [[ $part == client ]]; then
        # Use the static library built with the same profile in the preceding step.
        targets=(-o ../lib/libmosquitto.a static_pub static_sub)
    fi
    if ! make -B "${tools[@]}" "CXX=${CXX:-c++}" -C "$tree/$part" -f "$i/package.mk" -j"$jobs" "CPPFLAGS=$flags" \
         "STATIC_LIB_DEPS=$libs" "BROKER_LDADD=$libs" "${targets[@]}" >"$b/adapter-$part.log" 2>&1; then
        tail -45 "$b/adapter-$part.log" >&2
        exit 1
    fi
    echo "Built adapter $part"
done
