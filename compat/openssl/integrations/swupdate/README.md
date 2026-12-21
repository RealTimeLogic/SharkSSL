# Build SWUpdate with RSA signature verification

Build SWUpdate to verify raw RSA signatures on firmware updates. The example uses SWUpdate commit `0a76c81d` and libubootenv 0.3.6.

SWUpdate checks the signature against a public key you provision. The check
does not encrypt the payload. Here, raw RSA means SWUpdate's signature
format without a CMS certificate envelope. Use the exact format settings for
this profile. See \ref shark_basics_crypto for signatures and hashes.

Use a Linux C compiler, GNU Make, the tools required by SWUpdate's configuration system, and development files for your selected handlers. The raw-file build uses libconfig, json-c, zlib and libubootenv.

1. From the SharkSSL root, build a hosted adapter prefix in a new directory.
2. In a fresh SWUpdate source tree, configure the OpenSSL backend, signed images, raw RSA signatures, hash verification and the raw file handler. The configuration symbols are `CONFIG_SSL_IMPL_OPENSSL`, `CONFIG_SIGNED_IMAGES`, `CONFIG_SIGALG_RAWRSA`, `CONFIG_HASH_VERIFY` and `CONFIG_RAW`. Leave CMS, RSA-PSS and encrypted images disabled for this profile.
3. Put the profile's `include/` directory first on the compiler search path. Its `include/openssl/` headers select the declarations for raw RSA verification. The hosted configuration enables PEM key loading, file BIOs and the SHA-1 interface required by SWUpdate's checksum code.

```sh
# Start at the SharkSSL root and choose a new prefix for this architecture.
profile="$PWD/compat/openssl/integrations/swupdate"
prefix="$HOME/build/sharkssl-swupdate"
bash compat/openssl/hosted/build.sh "$prefix"
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")

# Use a SWUpdate checkout containing the .config selected above.
cd "$HOME/src/swupdate"
make olddefconfig
make CC="${CC:-cc} -I$profile/include -I$prefix/include -include SharkSslOsslHosted.h" \
    EXTRA_LDFLAGS="-L$prefix/lib" LDFLAGS_swupdate="$page_flag" swupdate
```

The executable is `swupdate` in the upstream tree. Install it with the target libraries for your selected handlers and the trusted public key used to verify the updates.

## Cross-compile for 64-bit Arm

Set up the target compiler, pkg-config and `CROSS` using the [Linux toolchain guide](../README.md). Install development headers and libraries for libconfig, json-c, zlib and libubootenv in the target sysroot. Use matching libubootenv headers and libraries that provide the namespace and configuration functions your SWUpdate release calls.

From the SharkSSL root, build the adapter for Arm or set `prefix` to an existing Arm hosted adapter. Use a freshly extracted SWUpdate tree for the following minimal raw-file configuration.

```sh
profile="$PWD/compat/openssl/integrations/swupdate"
prefix="$HOME/build/sharkssl-swupdate-arm64"
bash compat/openssl/hosted/build.sh "$prefix"
page_flag=$(sh "$profile/../linux-link-flags.sh" "${CC:-cc}")

cd "$HOME/src/swupdate"
cat > raw-rsa.config <<'EOF'
CONFIG_BOOTLOADER_NONE=y
CONFIG_BOOTLOADER_DEFAULT_NONE=y
CONFIG_SSL_IMPL_OPENSSL=y
CONFIG_HASH_VERIFY=y
CONFIG_SIGNED_IMAGES=y
CONFIG_SIGALG_RAWRSA=y
CONFIG_LIBCONFIG=y
CONFIG_RAW=y
EOF

KCONFIG_ALLCONFIG="$PWD/raw-rsa.config" make HOSTCC=cc CROSS_COMPILE="$CROSS" allnoconfig
make HOSTCC=cc CROSS_COMPILE="$CROSS" olddefconfig
make -j4 HOSTCC=cc CROSS_COMPILE="$CROSS" \
    CC="$CC -I$profile/include -I$prefix/include -include SharkSslOsslHosted.h" \
    EXTRA_LDFLAGS="-L$prefix/lib" LDFLAGS_swupdate="$page_flag" SKIP_STRIP=y swupdate
readelf -h swupdate | grep Machine
```

`HOSTCC` builds the configuration tools on the Linux computer. `CROSS_COMPILE` selects the device tools and includes the trailing hyphen. The Arm executable is `swupdate` in the source tree and uses 64 KiB segment alignment.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `swupdate` executable | 5,980,664 bytes | 335,040 bytes |
| Peak RAM while checking a signed update | 5,944 KiB | 2,080 KiB |

Both builds checked the same update archive with `swupdate -c`, using its RSA-2048 signature and SHA-256 payload digest. The archive contained one raw-file payload and both processes exited successfully after verification. The RAM measurement includes startup and verification.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
