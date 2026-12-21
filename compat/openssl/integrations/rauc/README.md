# Build the RAUC offline bundle reader

<!-- $Id: README.md 7224 2026-12-19 17:40:47Z wini $ -->

The RAUC reader checks a firmware bundle before installation. The example uses RAUC 1.13.

A bundle contains the update and its manifest. The Cryptographic Message
Syntax (CMS) signature is detached, so it sits outside the signed content.
The reader uses the authorities in your keyring to authenticate the signer
without opening a TLS connection. See \ref shark_basics_trust and \ref shark_basics_crypto for trust and signature checks.

Extract the RAUC sources. Install a C compiler, binutils, pkg-config, Meson, Ninja,
GLib and GIO development files (including gio-unix and `gdbus-codegen`), and the SquashFS tools.

```sh
bash compat/openssl/integrations/rauc/build.sh \
    "$HOME/src/rauc-1.13" "$HOME/build/rauc-shark"
```

The resulting bundle reader is `$HOME/build/rauc-shark/rauc`.

Use `rauc --keyring=/path/to/trusted-ca.pem info /path/to/update.raucb` to inspect a signed plain-format bundle. The profile disables bundle creation, the update service and networking.

## Cross-compile for 64-bit Arm

Follow the [Linux toolchain guide](../README.md) to set the compiler and pkg-config environment and build `SHARKSSL_OSSL_PREFIX` under `$SYSROOT/opt/sharkssl`. Install target GLib, GIO and gio-unix development files in the same sysroot. Install `gdbus-codegen` on the build computer. Meson runs it to generate C code.

Use an appropriate Meson cross file from your device SDK, or create one for the exported tools as follows.

```sh
mkdir -p "$HOME/build"
export MESON_CROSS_FILE="$HOME/build/rauc-arm64.ini"
cat > "$MESON_CROSS_FILE" <<EOF
[binaries]
c = '$CC'
ar = '$AR'
strip = '$STRIP'
pkgconfig = 'pkg-config'

[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
EOF

out="$HOME/build/rauc-arm64"
bash compat/openssl/integrations/rauc/build.sh "$HOME/src/rauc-1.13" "$out"
readelf -h "$out/rauc" | grep Machine
readelf -d "$out/rauc"
```

Copy `$out/rauc` into the device image. The Arm executable uses 64 KiB segment alignment. This is the installed executable with Meson's build-time library paths removed.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `rauc` bundle reader | 6,309,528 bytes | 466,856 bytes |
| Peak RAM during verified bundle inspection | 10,896 KiB | 6,288 KiB |

Both RAUC readers ran `rauc info` on the same signed plain-format bundle. Each verified the detached CMS signature against the trusted release root and printed the expected manifest. RAM is the median peak from process start through successful exit.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
