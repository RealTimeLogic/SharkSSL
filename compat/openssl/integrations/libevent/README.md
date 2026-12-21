# Build the Libevent TLS transport

Use Libevent to add TLS to a socket or filter bufferevent. Build the upstream event core and compile its OpenSSL transport against SharkSSL. The example uses Libevent 2.1.12-stable.

A Libevent bufferevent queues input and output and calls your code as I/O
progresses. The TLS transport encrypts the stream. One event may cover only
part of a message, so follow the TLS retry result in each callback. See \ref shark_basics_io.

Install CMake, Ninja and a C compiler. Set `src` to your Libevent source directory. From the SharkSSL root, build the hosted adapter in a new directory, then build Libevent with socket support.

```sh
src="$HOME/src/libevent-2.1.12-stable"
out="$HOME/build/libevent-shark"
prefix="$HOME/build/sharkssl-libevent"
bash compat/openssl/hosted/build.sh "$prefix"
profile="$PWD/compat/openssl/integrations/libevent"
# Only the core is built by CMake. The next command builds the TLS transport.
cmake -S "$src" -B "$out" -G Ninja -DEVENT__LIBRARY_TYPE=STATIC \
    -DEVENT__DISABLE_OPENSSL=ON -DEVENT__DISABLE_TESTS=ON \
    -DEVENT__DISABLE_REGRESS=ON -DEVENT__DISABLE_SAMPLES=ON
cmake --build "$out" --target event_core_static
"${CC:-cc}" -I"$prefix/include" -include SharkSslOsslHostedClient.h \
    -I"$profile" -include SharkSslOsslLibevent.h -DEVENT__HAVE_OPENSSL=1 -DSHARKSSL_OSSL_LIBEVENT_TRANSPORT \
    -I"$src/include" -I"$out/include" -I"$out" -I"$src" \
    -c "$src/bufferevent_openssl.c" -o "$out/transport.o"
```

CMake disables its OpenSSL backend for the core build. Define `EVENT__HAVE_OPENSSL=1` when compiling the separate TLS transport and application files that include Libevent's TLS header. This enables the bufferevent type check and the public TLS declarations. Use the same include paths and forced headers in the application. Define `SHARKSSL_OSSL_LIBEVENT_TRANSPORT` only when compiling `bufferevent_openssl.c`. Link your application objects with `transport.o`, `$out/lib/libevent_core.a`, `$prefix/lib/libssl.a` and `-pthread`, in that order.

For a cross-build, use a target adapter prefix and a fresh output directory. Add `-DCMAKE_TOOLCHAIN_FILE=/path/to/device-toolchain.cmake` to the CMake configure command and set `CC` to that toolchain's compiler for the transport. [Linux toolchain guide](../README.md)

From the SharkSSL root, link the application with the same target compiler used for the transport. Replace `app.o` with your compiled application objects. The helper selects 64 KiB segment alignment when the compiler targets 64-bit Arm Linux.

```sh
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")
"${CC:-cc}" ${page_flag:+"$page_flag"} -o "$out/client" app.o "$out/transport.o" \
    "$out/lib/libevent_core.a" "$prefix/lib/libssl.a" -pthread
```

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped socket client, including Libevent | 6,908,728 bytes | 330,560 bytes |
| Client RAM while waiting for a TLS reply | 6,888 KiB | 1,936 KiB |

Both clients used the same Libevent event core and socket bufferevent. After verifying the server certificate, each client sent four bytes and received a four-byte reply over TLS 1.3. RAM was sampled after the server received the request and before it sent the reply.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
