# Rust RSA and Python cryptography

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
 *   $Id: README.md 7224 2026-12-19 17:40:47Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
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

Choose the Rust or Python instructions below. Each build script selects the required options for `compat/openssl/SharkSslOpenSSL.c`.

These builds provide cryptographic operations without a TLS connection. To
verify a signature, use the public key your application intended to trust.
See \ref shark_basics_crypto for signatures and key agreement and \ref shark_basics_formats for key containers.

## Verify RSA signatures in Rust

This Linux build creates an RSA public key from its modulus and exponent and verifies PKCS#1 v1.5 signatures with SHA-256. The example uses the Rust packages `openssl` 0.10.68 and `openssl-sys` 0.9.104.

Start Bash in the SharkSSL root with GCC, GNU binutils and Cargo installed. When cross-compiling for 64-bit Arm Linux, [set up the target compiler first](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslIntegrations.html#SharkSslOpenSslRustArm).

```sh
# Build a separate static library for the Rust program.
adapter="$PWD/compat/openssl"
export OPENSSL_DIR="$(mktemp -d)/sharkssl" OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
bash "$adapter/hosted/build.sh" --rust-rsa "$OPENSSL_DIR"
```

In the same shell, change to your Rust application's directory.

```sh
# Use the adapter headers for C code built by Cargo.
export CFLAGS="-I$OPENSSL_DIR/include -include SharkSslOsslHostedClient.h"
page_flag=$(sh "$adapter/integrations/linux-link-flags.sh" "${CC:-cc}")
args=()
if [[ -n $page_flag ]]; then args+=(-C "link-arg=$page_flag"); fi
cargo rustc --release -- "${args[@]}" -C "link-arg=$OPENSSL_DIR/lib/libcrypto.a"
```

[Compare storage and RAM for the Rust verifier on 64-bit Arm Linux](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html#SharkSslOpenSslIntegrationSavings).

## Build the Python package

Use the **full SharkSSL SDK** on x86-64 or 64-bit Arm Linux to generate RSA keys, sign and verify data with ECDSA, or derive a shared secret with ECDH. Python's standard `ssl` module stays unchanged. The Python example uses `cryptography` 44.0.2.

Install GCC, GNU binutils, Rust with Cargo, and Python with its development headers and `venv`. From the SDK root, pass the path to your `cryptography` source archive (`.tar.gz`) and a new build directory to the script.

```sh
# Install in a separate Python environment.
python3 -m venv python-env
. python-env/bin/activate
python -m pip install maturin cffi setuptools
bash compat/openssl/integrations/cryptography/build-wheel.sh cryptography.tar.gz python-build
python -m pip install python-build/wheels/*.whl
```

**Choosing keys and algorithms**

- RSA key generation requires 2,048, 3,072 or 4,096 bits and exponent 65537. For RSA-OAEP, use SHA-1, SHA-256, SHA-384 or SHA-512 for both hash choices.
- For ECDSA signatures and ECDH key agreement, use P-256 or P-384.
- Avoid constructing a DSA key from numbers. This can stop the program.
- Using AES-CCM or checking for AES-OCB3 can raise `InternalError`.
- Reject embedded NUL bytes in PKCS#12 passwords.
