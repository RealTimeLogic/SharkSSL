# Build curl and libcurl

Build the curl command-line client and the static libcurl library for HTTP and HTTPS. Both use trusted certificates compiled into the application. The example uses curl 8.12.1.

For HTTPS, curl uses the compiled CA list to verify the server's TLS
certificate. Your client certificate and private key serve a separate
purpose. See \ref shark_basics_trust before you select the CAs for your
service.

Extract curl and install GCC, GNU Make, CMake and Ninja. Run the commands from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL). Use paths without spaces. If you run this script from the full SDK, set `SHARKSSL_ROOT` to the standalone checkout.

```sh
bash compat/openssl/integrations/curl/build.sh \
    "$HOME/src/curl-8.12.1" "$HOME/build/curl-sharkssl"
```

The build links static libcurl into `$HOME/build/curl-sharkssl/curl/src/curl`.
To compile in your own trust anchors, set `SHARKSSL_CA_DIR` to the directory containing your `CA-list.h` before building.

## Cross-compile for 64-bit Arm

Set up the target compiler and sysroot in the [Linux toolchain guide](../README.md). Use the board SDK's CMake toolchain file if it supplies one. For a GCC toolchain, this file keeps CMake's library and header searches in the target sysroot and lets it run Ninja on the build computer.

```sh
mkdir -p "$HOME/build"
export CMAKE_TOOLCHAIN_FILE="$HOME/build/aarch64-linux.cmake"
cat > "$CMAKE_TOOLCHAIN_FILE" <<'EOF'
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER "$ENV{CC}")
set(CMAKE_SYSROOT "$ENV{SYSROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
EOF

out="$HOME/build/curl-arm64"
bash compat/openssl/integrations/curl/build.sh "$HOME/src/curl-8.12.1" "$out"
readelf -h "$out/curl/src/curl" | grep Machine
```

The executable is `$out/curl/src/curl` and the static library is `$out/curl/lib/libcurl.a`. The build links the Arm executable with 64 KiB segment alignment. With target zlib present, the executable also links to the device's zlib.

## Storage and RAM on 64-bit Arm Linux

For the HTTP/HTTPS client, linking SharkSSL saved **6.27 MiB of storage**. Both executables included libcurl, their TLS backend and the same trusted root certificate.

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped curl executable | 7,303,376 bytes | 725,376 bytes |
| Total resident RAM during HTTPS | 8,192 KiB | 2,880 KiB |
| Private resident RAM | 6,248 KiB | 1,008 KiB |
| Shared resident RAM | 1,944 KiB | 1,880 KiB |

**Build settings.** Both clients used GCC 14.2 with `-Os`, function and data sections, and linker garbage collection. Both used the system zlib and omitted the built-in manual. The OpenSSL build used Debian's general-purpose static TLS and crypto libraries, including their Zstandard dependency. The SharkSSL build used the curl profile in this guide. The storage figures are uncompressed executable sizes after `strip --strip-all`.

**RAM measurement.** Both clients verified the server certificate and downloaded the same 1 MiB file over TLS 1.3 with AES-256-GCM. The table gives the median of ten fresh curl processes per build, sampled from `/proc/<pid>/smaps_rollup` after each client wrote the first 64 KiB. Private RAM counts resident pages used by curl alone, including executable code. Shared RAM counts pages also in use by other processes. These figures describe the transfer at that point. Peak RAM depends on the workload.
