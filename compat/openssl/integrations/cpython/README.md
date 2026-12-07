# Build CPython 3.12.9 with the SharkSSL client adapter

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
 *   $Id: README.md 7121 2026-12-07 22:29:50Z wini $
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

Python applications can use the standard `ssl` module to connect to TLS servers with SharkSSL. This build produces a CPython 3.12.9 interpreter and links SharkSSL into `_ssl`, the native extension behind `ssl`. It disables the separate `_hashlib` extension.

## Build on Linux

Install GCC, GNU Make, binutils, GNU tar and xz. Download the CPython 3.12.9 `.tar.xz` release archive and leave it packed. The script checks the archive, extracts it and builds Python in a new directory.

```sh
mkdir -p "$HOME/build"
out="$HOME/build/cpython-sharkssl"
bash compat/openssl/integrations/cpython/build.sh "$HOME/src/Python-3.12.9.tar.xz" "$out"
# Check which TLS backend the new interpreter uses.
"$out/build/python" -I -c 'import ssl; print(ssl.OPENSSL_VERSION)'
```

The last command should print a version string containing `SharkSSL`. The build enables the adapter callback used by Python's TLS key logging. Python writes secrets only when key logging is enabled.

## Cross-compile

Set the target tools and `HOST_TRIPLET` as shown in the [Linux cross-compilation guide](../README.md). Set `BUILD_PYTHON` to the Python 3.12 interpreter that runs on the build computer.

To find optional target libraries such as zlib, set `PKG_CONFIG` to the board SDK's pkg-config wrapper or set `PKG_CONFIG_LIBDIR` to the directories containing the device's `.pc` files. Without either setting, the cross-build skips pkg-config. The three `ac_cv_` settings below answer checks that normally run on the device.

```sh
export BUILD_PYTHON="$HOME/build/cpython-sharkssl/build/python"
# These answers describe a glibc Linux device with /dev/ptmx, no /dev/ptc
# and working IPv6 getaddrinfo(). Adjust them to match your image.
ac_cv_file__dev_ptmx=yes ac_cv_file__dev_ptc=no ac_cv_buggy_getaddrinfo=no \
    bash compat/openssl/integrations/cpython/build.sh \
    "$HOME/src/Python-3.12.9.tar.xz" "$HOME/build/cpython-arm64"
```

The interpreter and its extension modules use 64 KiB segment alignment on 64-bit Arm Linux. The target interpreter is `$HOME/build/cpython-arm64/build/python`. Install it together with the matching standard library and extension modules using your image's CPython packaging procedure. On the device, run the installed interpreter and look for `SharkSSL` in its output.

```sh
python3.12 -I -c 'import ssl; print(ssl.OPENSSL_VERSION)'
```

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `_ssl` extension | 7,072,328 bytes | 486,936 bytes |
| Interpreter RAM during TLS 1.3 | 18,328 KiB | 13,168 KiB |

The same CPython 3.12.9 interpreter loaded each `_ssl` module, verified the server certificate and sent four bytes over TLS 1.3. RAM covers the entire Python process while it waited for the four-byte reply. The two builds used the same standard library and CA file.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
