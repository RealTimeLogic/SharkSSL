# Third-party integrations

Which parts of the adapter you need depends on the application. An HTTPS
client uses TLS. A firmware verifier checks signatures. SSH and IPsec
clients use individual cryptographic operations within their own protocols.
See \ref shark_basics_crypto for the operations and \ref shark_basics_trust
for certificate authentication.

Choose the application you want to build. Check the [application versions used in the examples](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslTestedApplications.html). Replace the source paths with your own. If you use another release, check its OpenSSL calls against the [supported APIs](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslScope.html).

Run Linux commands in Bash from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL) unless the guide specifies the full SDK. For your own C or C++ application, [choose the source files and compiler settings](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslBuild.html#SharkSslOpenSslBuild_choose_components).

| Application or library | Component you can build |
| --- | --- |
| [CPython](cpython/README.md) | Standard-library TLS client (`ssl` and `_ssl`) |
| [Rust RSA and Python cryptography](cryptography/README.md) | Rust signature verifier and Python cryptography package (Python requires the full SDK) |
| [curl](curl/README.md) | HTTPS client and static libcurl with compiled-in trust anchors |
| [Eclipse Paho MQTT C](paho-mqtt/OpenSSL.md) | Synchronous publisher for Linux, Windows or Zephyr |
| [Eclipse Mosquitto](mosquitto/README.md) | MQTT broker, publisher, subscriber and static client library |
| [Libevent](libevent/README.md) | TLS transport for an application using Libevent |
| [Net-SNMP](net-snmp/README.md) | SNMPv3 `snmpget` client over UDP |
| [NTPsec](ntpsec/README.md) | Network Time Security client in `ntpd` |
| [OpenSSH Portable](openssh/README.md) | `ssh` and `sftp` clients with RSA authentication |
| [OpenVPN](openvpn/README.md) | Certificate-authenticated tunnel client |
| [RAUC](rauc/README.md) | Offline inspection and verification of signed plain-format bundles |
| [rsyslog](rsyslog/README.md) | Logging daemon and OpenSSL network stream module |
| [strongSwan](strongswan/README.md) | X25519 key exchange plugin for IKEv2 |
| [SWUpdate](swupdate/README.md) | Raw RSA signature verification for signed updates |
| [wpa_supplicant](wpa-supplicant/README.md) | Wired network access using EAP-TLS client certificates |

If a package supplies `include/openssl/` headers, put its `include/` directory before the shared adapter headers on your compiler's search path.

## How to read the Arm size and RAM figures

Each guide compares the same application workload on 64-bit Arm Linux. One build links the SharkSSL adapter and the other links Debian's general-purpose OpenSSL 3.5.7 static libraries. Both builds optimize the C application code for size with GCC 14.2 (`-Os`), place functions and data in separate sections, and discard unused sections at link time. When the Debian archives require Zstandard, its code is included in the measured file. The [savings table](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html#SharkSslOpenSslIntegrationSavings) gives the Rust compiler settings separately.

Storage is the uncompressed size of the stripped executable or module named in the table. Common system libraries are shared by both builds. For a plugin, the guide gives the plugin's size and the RAM used by the application that loads it.

Resident RAM includes private pages and shared pages currently mapped by the process. The guides report the median of repeated runs at the stated point in the workload. For short-lived commands, they report peak resident RAM over the whole command. Build options, library versions and the workload affect these figures.

## Cross-compile for an embedded Linux device

Use the compiler supplied for your device and its system directory (`sysroot`), which contains the target headers and libraries. Use a separate build directory for each processor type.

### Set up the 64-bit Arm toolchain

Set `PATH` and `CROSS` for your device SDK. Check that the compiler reports an AArch64 target and that `SYSROOT` points to the device's headers and libraries.

```sh
# Use the device SDK for every compiler and linker step.
export PATH="/opt/device-sdk/bin:$PATH"
export CROSS=aarch64-linux-gnu-
export CC="${CROSS}gcc" CXX="${CROSS}g++"
export AR="${CROSS}ar" LD="${CROSS}ld" RANLIB="${CROSS}ranlib" STRIP="${CROSS}strip"
export HOST_TRIPLET=$("$CC" -dumpmachine)
export SYSROOT=$("$CC" -print-sysroot)
printf 'Target %s\nSysroot %s\n' "$HOST_TRIPLET" "$SYSROOT"
```

The build scripts expect `CC` and `CXX` to name individual executables. If your SDK supplies a compiler command with options, place that command in an executable shell script, append `"$@"`, and export the script's absolute path. Keep the SDK's CPU, ABI and sysroot settings. If you stage additional target libraries in a writable copy of the sysroot, point the compiler and `SYSROOT` at that same copy.

The Linux profiles use 64 KiB ELF segment alignment for AArch64 executables, shared libraries and plugins. This lets the same binary load on devices with 4, 16 or 64 KiB kernel pages. The build selects the linker flag from the target compiler. When linking your own application against a static archive, use the final link command in its package guide.

On the build computer, run `readelf -lW FILE` on the executable or plugin. Each `LOAD` row should end in `0x10000`. On the device, `getconf PAGESIZE` reports the kernel page size in bytes.

Use your SDK's pkg-config wrapper if it provides one. Otherwise, set `PKG_CONFIG_LIBDIR` to the directories containing the target's `.pc` files.

```sh
# Search for target libraries only.
unset PKG_CONFIG_PATH
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export PKG_CONFIG_LIBDIR="$SYSROOT/usr/lib/aarch64-linux-gnu/pkgconfig:$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig"
```

### Cross-compile a Rust application for 64-bit Arm Linux

For an Arm device using glibc, select the C toolchain above and install Rust with Cargo. Before building the [Rust RSA library](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslIntegrationCryptography.html), run the following commands.

```sh
# Use the same target compiler for the Rust and C code.
rustup target add aarch64-unknown-linux-gnu
export CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$CC"
export CC_aarch64_unknown_linux_gnu="$CC"
```

In the Rust build instructions, use `CFLAGS_aarch64_unknown_linux_gnu` in place of `CFLAGS` so only the target uses the adapter headers.

### Build and inspect the OpenSSH clients

```sh
# Check the target architecture, loader, alignment and dependencies.
out="$HOME/build/openssh-arm64"
mkdir -p "$HOME/build"
bash compat/openssl/integrations/openssh/build.sh "$HOME/src/openssh-9.9p2.tar.gz" "$out"
readelf -h "$out/ssh" | grep Machine
readelf -l "$out/ssh" | grep interpreter
readelf -lW "$out/ssh" | grep LOAD
readelf -d "$out/ssh" | grep NEEDED
```

The machine should be `AArch64`. Check that the device image contains the ELF interpreter and shared libraries listed by `readelf`.

### Reuse a hosted adapter build

OpenSSH, OpenVPN, RAUC and strongSwan accept `SHARKSSL_OSSL_PREFIX` for an existing hosted adapter. Libevent and SWUpdate use its headers and archives directly. From the SharkSSL root, build it once per toolchain and configuration in a new directory. The example uses the target sysroot for cross-compilation and your build directory for a native Linux build. RAUC needs the cross-built prefix inside the writable target sysroot so pkg-config can resolve both SharkSSL and GLib.

```sh
# Choose a fresh installation path for this toolchain.
if [ -n "${HOST_TRIPLET:-}" ]; then
    export SHARKSSL_OSSL_PREFIX="${SYSROOT:?Set the target sysroot}/opt/sharkssl"
else
    export SHARKSSL_OSSL_PREFIX="$HOME/build/sharkssl-hosted"
fi
bash compat/openssl/hosted/build.sh "$SHARKSSL_OSSL_PREFIX"
```

Use a separate installation directory for Rust RSA (`--rust-rsa`) and for CPython with TLS key logging (`--keylog`). The Python `cryptography` script builds its own library, as do the curl, Mosquitto, Net-SNMP, rsyslog and NTPsec scripts.
