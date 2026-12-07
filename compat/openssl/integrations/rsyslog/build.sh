#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: bash build.sh RSYSLOG_SOURCE BUILD_DIRECTORY" >&2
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
grep -Fq "PACKAGE_VERSION='8.2412.0'" "$source_dir/configure" || {
    echo "This profile requires the rsyslog 8.2412.0 release archive." >&2
    exit 2
}
mkdir -p "$2"
build=$(cd "$2" && pwd)
jobs=${JOBS:-4}
cc=${CC:-cc}
ar=${AR:-ar}
tools=("CC=$cc" "AR=$ar" "RANLIB=${RANLIB:-ranlib}")
archive="$build/libsharkssl.a"
make -B "${tools[@]}" -C "$shark/build" -j"$jobs" ODIR="$build/shark-obj" \
    OSSL_CONFIG="$integration/RsyslogConfig.h" XCFLAGS="-fPIC -I$shark/build" \
    OSSL_LIB="$archive" "$archive"
host=(-I"$shark/compat/openssl/include" -I"$shark/inc" -I"$shark/inc/arch/Posix"
      -I"$shark/build" -I"$shark/examples/openssl" -include "$integration/RsyslogConfig.h")
"$cc" -fPIC "${host[@]}" -c "$shark/examples/openssl/HostStartup.c" -o "$build/entropy.o"
"$cc" -fPIC "${host[@]}" -c "$integration/stream.c" -o "$build/stream.o"
"$ar" rcs "$archive" "$build/entropy.o" "$build/stream.o"
mkdir -p "$build/rsyslog"
cd "$build/rsyslog"
configure_args=(--prefix="$build/install")
if [[ -n ${HOST_TRIPLET:-} ]]; then
    configure_args=(--build="$("$source_dir/config.guess")" --host="$HOST_TRIPLET" --prefix=/usr --libdir=/usr/lib --sysconfdir=/etc)
fi
OPENSSL_CFLAGS="-I$integration/include -I$integration ${host[*]} -Werror=implicit-function-declaration -Werror=incompatible-pointer-types" \
OPENSSL_LIBS="$archive -Wl,--exclude-libs,ALL -pthread" \
"$source_dir/configure" "${configure_args[@]}" --enable-openssl --disable-fmhttp \
    --disable-liblogging-stdlog --disable-uuid --disable-imjournal --disable-libgcrypt \
    --disable-libsystemd --disable-klog
make -j"$jobs"
if [[ -n ${HOST_TRIPLET:-} ]]; then
    make DESTDIR="$build/install" install
else
    make install
fi
