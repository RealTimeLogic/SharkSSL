# Build the strongSwan X25519 plugin

<!-- $Id: README.md 7159 2026-12-12 21:38:21Z wini $ -->

Build the SharkSSL X25519 key exchange plugin for strongSwan. The plugin uses strongSwan's upstream X25519 implementation and registers it under the name `sharkssl`. Other strongSwan plugins provide authentication, certificate handling and the remaining IKEv2 algorithms. We tested with strongSwan 5.9.14.

Install GCC, GNU Make, binutils, GNU tar with bzip2 and the GMP development package. Pass your `.tar.bz2` release archive and a new directory under an existing parent.

```sh
mkdir -p "$HOME/build"
bash compat/openssl/integrations/strongswan/build.sh \
    "$HOME/src/strongswan-5.9.14.tar.bz2" "$HOME/build/strongswan-shark"
```

The build installs `libstrongswan-sharkssl.so` under `install/lib/ipsec/plugins/` in the output directory. Enable the `sharkssl` plugin in the device's strongSwan configuration and select `curve25519` in the IKE proposal.

## Cross-compile for 64-bit Arm

Set up the compiler, archiver and `HOST_TRIPLET` in the [Linux toolchain guide](../README.md). Install the target GMP development files in the sysroot. You can reuse a hosted adapter built for the same target by exporting `SHARKSSL_OSSL_PREFIX`. Choose a new output directory for each build. The Arm executables and loadable plugins use 64 KiB segment alignment.

```sh
mkdir -p "$HOME/build"
out="$HOME/build/strongswan-arm64"
bash compat/openssl/integrations/strongswan/build.sh "$HOME/src/strongswan-5.9.14.tar.bz2" "$out"
plugin="$out/install/usr/lib/ipsec/plugins/libstrongswan-sharkssl.so"
readelf -h "$plugin" | grep Machine
readelf -d "$plugin" | grep NEEDED
```

The `$out/install` tree contains the Arm build of `charon`, `swanctl`, `libstrongswan` and the plugins. Install the X25519 module at `/usr/lib/ipsec/plugins/libstrongswan-sharkssl.so` alongside the matching strongSwan libraries and plugins.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped X25519 plugin | 5,844,976 bytes | 133,312 bytes |
| Initiator RAM with the IPsec tunnel active | 9,472 KiB | 5,440 KiB |

Both plugins registered only the upstream strongSwan X25519 exchange and ran in the same `charon` daemon. The initiator and peer authenticated with RSA, established an IKEv2/IPsec security association and exchanged data in both directions. RAM covers the initiator after the transfer. The plugin sizes apply to this X25519 profile.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
