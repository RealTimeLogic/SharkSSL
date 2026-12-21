# Build rsyslog and its TLS module

Build rsyslog to forward logs to a TLS collector. Install both the daemon and the `lmnsd_ossl.so` module. The module uses the profile headers in `include/openssl/` to connect rsyslog's stream driver to SharkSSL. The example uses rsyslog 8.2412.0.

The log server (collector) must present a certificate that matches the
server name your device expects. An encrypted stream alone cannot establish
that identity. See \ref shark_basics_trust before you configure the CA file
and permitted peer name.

Extract rsyslog and install GCC, GNU Make, pkg-config and development packages for libestr, libfastjson and zlib. Run the commands from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL). Use paths without spaces. If you run this script from the full SDK, set `SHARKSSL_ROOT` to the standalone checkout.

```sh
bash compat/openssl/integrations/rsyslog/build.sh \
    "$HOME/src/rsyslog-8.2412.0" "$HOME/build/rsyslog-sharkssl"
```

Under `$HOME/build/rsyslog-sharkssl/install/`, the build places `rsyslogd` in `sbin/` and its modules in `lib/rsyslog/`.

For DNS-authenticated forwarding, set `streamDriverAuthMode="x509/name"`, set `streamDriverPermittedPeers` to the collector's DNS name and use `streamDriver.CAFile` to load its issuing CA. Build the module with a standalone adapter that preserves the socket's blocking mode when rsyslog calls `BIO_set_nbio()`. This lets rsyslog check the certificate name before sending queued records.

## Cross-compile for 64-bit Arm

Set up the target compiler, sysroot and pkg-config as shown in the [Linux toolchain guide](../README.md). Install target development files for libestr, libfastjson and zlib in the sysroot. The daemon and its loadable modules use 64 KiB segment alignment on 64-bit Arm Linux.

```sh
out="$HOME/build/rsyslog-arm64"
bash compat/openssl/integrations/rsyslog/build.sh "$HOME/src/rsyslog-8.2412.0" "$out"
readelf -h "$out/install/usr/sbin/rsyslogd" | grep Machine
readelf -h "$out/install/usr/lib/rsyslog/lmnsd_ossl.so" | grep Machine
```

The `$out/install` directory mirrors the device filesystem. Include the daemon, its selected modules and their target runtime libraries in the image.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `rsyslogd` | 688,400 bytes | 688,400 bytes |
| Stripped `lmnsd_ossl.so` TLS module | 7,742,344 bytes | 333,232 bytes |
| Daemon RAM after verified TLS delivery | 10,032 KiB | 3,952 KiB |

Both rsyslog daemons loaded their TLS module, verified the collector's certificate and DNS name, and forwarded the same log record over TCP. RAM was sampled in the sending daemon after the independent collector received the record. The size difference is in the TLS module.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
