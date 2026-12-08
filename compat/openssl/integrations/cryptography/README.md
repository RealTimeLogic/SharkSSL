# Link the Rust RSA adapter

<!--
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 SharkSSL Embedded SSL/TLS Stack
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: README.md 7127 2026-12-07 23:56:57Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
 *
 *   This software is copyrighted by and is the sole property of Real
 *   Time Logic LLC.  All rights, title, ownership, or other interests in
 *   the software remain the property of Real Time Logic LLC. This
 *   software may only be used in accordance with the terms and
 *   conditions stipulated in the corresponding license agreement under
 *   which the software has been supplied. Any unauthorized use,
 *   duplication, transmission, distribution, or disclosure of this
 *   software is expressly forbidden.
 *
 *   This Copyright notice may not be removed or modified without prior
 *   written consent of Real Time Logic LLC.
 *
 *   Real Time Logic LLC. reserves the right to modify this software
 *   without notice.
 *
 *               https://realtimelogic.com
 ****************************************************************************
-->

Use `SharkSslOsslRustRsa.c` when linking a Rust program that constructs RSA public keys from a modulus and exponent and verifies PKCS#1 v1.5/SHA-256 signatures. It exports the OpenSSL 1.1 binary symbols used by `openssl` 0.10.68 and `openssl-sys` 0.9.104, the versions pinned by Python `cryptography` 44.0.2. The full Python wheel requires additional OpenSSL interfaces.

## Build and link on Linux

Start in the SharkSSL root with GCC, GNU binutils and Cargo available. Build the hosted archive and compile the Rust RSA adapter as a separate object.

```sh
sdk=$(pwd -P)
adapter="$sdk/compat/openssl"
work=$(mktemp -d)
export OPENSSL_DIR="$work/sharkssl" OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
bash "$adapter/hosted/build.sh" "$OPENSSL_DIR"
"${CC:-cc}" -std=gnu11 -fPIC -I"$OPENSSL_DIR/include" -I"$adapter/src" -I"$sdk/src" \
    -include SharkSslOsslHosted.h -c "$adapter/integrations/cryptography/SharkSslOsslRustRsa.c" \
    -o "$work/rust-rsa.o"
```

In the same shell, change to your Rust binary crate and link the object with the hosted archive. The forced include selects the adapter headers for C code compiled by Cargo.

```sh
page_flag=$(sh "$adapter/integrations/linux-link-flags.sh" "${CC:-cc}")
link_args=()
if [[ -n $page_flag ]]; then link_args+=(-C "link-arg=$page_flag"); fi
export CFLAGS="-I$OPENSSL_DIR/include -include SharkSslOsslHostedClient.h"
cargo rustc --release -- "${link_args[@]}" -C "link-arg=$work/rust-rsa.o" \
    -C "link-arg=$OPENSSL_DIR/lib/libcrypto.a"
```

### Cross-compile for 64-bit Arm Linux

Set the target compiler and sysroot in the [Linux toolchain guide](../README.md) before building the hosted archive and `rust-rsa.o` above. Install the matching Rust standard library, for example `rustup target add aarch64-unknown-linux-gnu` for a glibc image. In your binary crate, select the same target for Cargo and the C bindings. The final link uses 64 KiB segment alignment.

```sh
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$CC"
export CC_aarch64_unknown_linux_gnu="$CC"
export CFLAGS_aarch64_unknown_linux_gnu="-I$OPENSSL_DIR/include -include SharkSslOsslHostedClient.h"
page_flag=$(sh "$adapter/integrations/linux-link-flags.sh" "$CC")
cargo rustc --release --target aarch64-unknown-linux-gnu -- -C "link-arg=$page_flag" \
    -C "link-arg=$work/rust-rsa.o" -C "link-arg=$OPENSSL_DIR/lib/libcrypto.a"
```

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped Rust RSA verifier | 7,235,088 bytes | 526,688 bytes |
| Process RAM after verification | 6,032 KiB | 1,856 KiB |

This comparison covers the Rust RSA component of cryptography 44.0.2. Both executables used Rust 1.85.1 with size optimization (`-C opt-level=s`) and the same pinned crates. Each reconstructed a 2,048-bit public key, accepted a valid PKCS#1 v1.5/SHA-256 signature and rejected an altered message and an altered signature. RAM was sampled after those checks while the key was still in scope. The Python wheel is outside this measurement.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
