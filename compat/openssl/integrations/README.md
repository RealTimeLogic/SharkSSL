# Third-party integrations

We successfully tested the following integrations with the SharkSSL OpenSSL adapter. We’ve included the build scripts and SharkSSL configurations you need to build the component listed for each package. The included build scripts use specific package versions but should work with any newer package when updated. Please let Real Time Logic know if a package fails to compile. In the build options we replace OpenSSL with SharkSSL; thus the package still uses it’s default socket API.

Run the Linux commands in Bash from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL). If you use the full SDK, the package guides identify the builds that need the standalone Makefile.

| Application | Component you can build |
| --- | --- |
| [CPython 3.12.9](cpython/README.md) | Standard-library TLS client (`ssl` and `_ssl`) |
| [cryptography 44.0.2 (Rust RSA)](cryptography/README.md) | RSA signature verification from Rust using the crates pinned by cryptography. The full Python wheel requires additional interfaces. |
| [curl 8.12.1](curl/README.md) | HTTPS client and static libcurl with compiled-in trust anchors |
| [Eclipse Paho MQTT C 1.3.14](paho-mqtt/OpenSSL.md) | Synchronous publisher for Linux, Windows or Zephyr |
| [Eclipse Mosquitto 2.0.21](mosquitto/README.md) | MQTT broker, publisher, subscriber and static client library |
| [Libevent 2.1.12-stable](libevent/README.md) | TLS transport for an application using Libevent |
| [Net-SNMP 5.9.4](net-snmp/README.md) | SNMPv3 `snmpget` client over UDP |
| [NTPsec 1.2.3](ntpsec/README.md) | Network Time Security client in `ntpd` |
| [OpenSSH Portable 9.9p2](openssh/README.md) | `ssh` and `sftp` clients with RSA authentication |
| [OpenVPN 2.6.13](openvpn/README.md) | Certificate-authenticated tunnel client |
| [RAUC 1.13](rauc/README.md) | Offline inspection and verification of signed plain-format bundles |
| [rsyslog 8.2412.0](rsyslog/README.md) | Logging daemon and OpenSSL network stream module |
| [strongSwan 5.9.14](strongswan/README.md) | X25519 key exchange plugin for IKEv2 |
| [SWUpdate](swupdate/README.md) | Raw RSA signature verification for signed updates |
| [wpa_supplicant 2.11](wpa-supplicant/README.md) | Wired network access using EAP-TLS client certificates |

If a package supplies `include/openssl/` headers, put its `include/` directory before the shared adapter headers on your compiler's search path.

## How to read the Arm size and RAM figures

Each guide compares the same application workload on 64-bit Arm Linux. One build links the SharkSSL adapter and the other links Debian's general-purpose OpenSSL 3.5.7 static libraries. Both builds optimize the C application code for size with GCC 14.2 (`-Os`), place functions and data in separate sections, and discard unused sections at link time. When the Debian archives require Zstandard, its code is included in the measured file. The Rust guide gives its compiler settings separately.

Storage is the uncompressed size of the stripped executable or module named in the table. Common system libraries are shared by both builds. For a plugin, the guide gives the plugin's size and the RAM used by the application that loads it.

Resident RAM includes private pages and shared pages currently mapped by the process. The guides report the median of repeated runs at the stated point in the workload. For short-lived commands, they report peak resident RAM over the whole command. Build options, library versions and the workload affect these figures.

## Cross-compile for an embedded Linux device

Use the toolchain and sysroot supplied for your device image so the build targets its processor and C library. Use a separate output directory for each architecture.

### Set up the 64-bit Arm toolchain

Set `PATH` and `CROSS` for your device SDK. Check that the compiler reports an AArch64 target and that `SYSROOT` points to the device's headers and libraries.

```sh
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
unset PKG_CONFIG_PATH
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export PKG_CONFIG_LIBDIR="$SYSROOT/usr/lib/aarch64-linux-gnu/pkgconfig:$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig"
```

### Build and inspect the OpenSSH clients

```sh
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

OpenSSH, OpenVPN, RAUC and strongSwan accept `SHARKSSL_OSSL_PREFIX` for an existing hosted adapter. Libevent, SWUpdate and the Rust RSA verifier use its headers and archives directly. From the SharkSSL root, build it once per toolchain and configuration in a new directory. The example uses the target sysroot for cross-compilation and your build directory for a native Linux build. RAUC needs the cross-built prefix inside the writable target sysroot so pkg-config can resolve both SharkSSL and GLib.

```sh
if [ -n "${HOST_TRIPLET:-}" ]; then
    export SHARKSSL_OSSL_PREFIX="${SYSROOT:?Set the target sysroot}/opt/sharkssl"
else
    export SHARKSSL_OSSL_PREFIX="$HOME/build/sharkssl-hosted"
fi
bash compat/openssl/hosted/build.sh "$SHARKSSL_OSSL_PREFIX"
```

CPython's key-log profile needs a separate prefix built with `--keylog`. curl, Mosquitto, Net-SNMP and rsyslog build their own archives from the standalone SharkSSL checkout. NTPsec builds its archive from the SharkSSL sources in this checkout.
