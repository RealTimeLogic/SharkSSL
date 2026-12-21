# Build CPython with the SharkSSL client adapter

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

Python applications can use the standard `ssl` module to connect to TLS servers with SharkSSL. The build links SharkSSL into `_ssl`, the native extension behind `ssl`, and disables the separate `_hashlib` extension.

Configure server verification and trust in Python through `ssl`. You still
choose which servers to trust. See \ref shark_basics_trust for the separate
CA, hostname and date checks.

The example uses CPython 3.12.9.

## Build on Linux

Install GCC, GNU Make, binutils, GNU tar and xz. Download the CPython source archive in `.tar.xz` format. Use the path to your archive in the commands below. The script unpacks it and builds Python in a new directory.

```sh
mkdir -p "$HOME/build"
out="$HOME/build/cpython-sharkssl"
bash compat/openssl/integrations/cpython/build.sh "$HOME/src/Python-3.12.9.tar.xz" "$out"
# Check which TLS backend the new interpreter uses.
"$out/build/python" -I -c 'import ssl; print(ssl.OPENSSL_VERSION)'
```

The last command should print a version string containing `SharkSSL`. The build enables the adapter callback used by Python's TLS key logging. Python writes secrets only when key logging is enabled.

## Cross-compile

Set the target tools and `HOST_TRIPLET` as shown in the [Linux cross-compilation guide](../README.md). Set `BUILD_PYTHON` to a Python interpreter that runs on the build computer and matches the CPython release you are building. You can use the interpreter you just built from the same archive.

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

The same interpreter loaded each `_ssl` module, verified the server certificate and sent four bytes over TLS 1.3. RAM covers the entire Python process while it waited for the four-byte reply. The two builds used the same standard library and CA file.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)

## Large-block TLS throughput on x86-64 Linux

The comparison uses the same Python interpreter with SharkSSL and with Ubuntu's dynamically linked OpenSSL 3.0.13. SharkSSL uses AES-NI/PCLMULQDQ and a 16,424-byte output buffer per connection, leaving 16,384 bytes for application data in each TLS record. Both clients negotiate AES-128-GCM and X25519 with an OpenSSL server on loopback.

The table gives client throughput in MiB/s. Each value is the median of twelve 64 MiB transfers per direction, timed after the handshake. The client and server ran on separate cores of an AMD Ryzen 7 5700U under Ubuntu 24.04 on WSL2.

| TLS | Python block size | SharkSSL send | OpenSSL send | SharkSSL receive | OpenSSL receive |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.2 | 16 KiB | 323.3 | 393.1 | 339.7 | 218.1 |
| 1.2 | 64 KiB | 402.9 | 453.6 | 381.3 | 377.3 |
| 1.2 | 256 KiB | 409.8 | 429.4 | 368.5 | 324.2 |
| 1.2 | 1 MiB | 373.3 | 433.9 | 360.3 | 420.2 |
| 1.3 | 16 KiB | 336.4 | 399.4 | 351.6 | 317.0 |
| 1.3 | 64 KiB | 389.2 | 406.4 | 356.7 | 399.1 |
| 1.3 | 256 KiB | 380.3 | 409.3 | 334.6 | 386.8 |
| 1.3 | 1 MiB | 368.4 | 455.6 | 375.9 | 371.4 |

With 1 MiB Python writes over TLS 1.3, both clients send 64 full TLS records per MiB. OpenSSL has higher median send throughput. Median receive throughput differs by about 1%.

The output buffer size also affects send throughput. In a separate comparison with the same 1 MiB TLS 1.3 writes, increasing only the SharkSSL output buffer from 4,096 to 16,424 bytes raised median send throughput from 241.4 to 378.3 MiB/s (56.7%). OpenSSL reached 413.3 MiB/s in that comparison.

## Client RAM and module size on x86-64 Linux

With one TLS 1.3 connection open, the Python client used **4.77 MiB less resident RAM (22.5%)** with SharkSSL than with shared OpenSSL. The increase in proportional memory from before `import ssl` to the open connection was **50% lower than with shared OpenSSL and 70% lower than with static OpenSSL**.

| TLS | Backend | Connected RSS (MiB) | Connected PSS (MiB) | PSS increase (MiB) | Peak RSS (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| 1.2 | SharkSSL | 16.47 | 14.34 | 1.56 | 17.38 |
| 1.2 | Shared OpenSSL | 21.23 | 15.92 | 3.13 | 22.17 |
| 1.2 | Static OpenSSL | 20.30 | 18.05 | 5.28 | 21.21 |
| 1.3 | SharkSSL | 16.46 | 14.34 | 1.56 | 17.37 |
| 1.3 | Shared OpenSSL | 21.23 | 15.92 | 3.13 | 22.18 |
| 1.3 | Static OpenSSL | 20.30 | 18.08 | 5.28 | 21.24 |

Each row gives medians from twelve client processes with 1 MiB application blocks. Resident set size (RSS) counts all resident pages mapped by the Python process. Proportional set size (PSS) divides the cost of shared pages among the processes that map them. The PSS increase was measured within each run, with the application send buffer already allocated before the import. Peak RSS is the process high-water mark (`VmHWM`) read after the transfers.

On disk, the stripped `_ssl` module measured 590,016 bytes with SharkSSL and 5,350,064 bytes with statically linked OpenSSL, an 89% reduction.
