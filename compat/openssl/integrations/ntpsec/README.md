# Build the NTPsec daemon

Build NTPsec's `ntpd` to synchronize a device clock using Network Time Security (NTS). The client uses TLS 1.3 and P-256 to establish the keys that authenticate time packets.

TLS protects the initial key exchange. The exporter in \ref SharkSslOpenSslInfo_exporter supplies the keying material that NTS uses to
authenticate later time packets. See \ref shark_basics_connection for the
handshake and \ref shark_basics_trust for certificate and clock
requirements.

The example uses NTPsec 1.2.3.

Extract the NTPsec sources and run the commands from the SharkSSL root. Install a C compiler,
GNU binutils, Python 3, Bison and pkg-config for NTPsec's waf build.

```sh
bash compat/openssl/integrations/ntpsec/build.sh \
    "$HOME/src/ntpsec-1.2.3" "$HOME/build/ntpsec-shark"
```

The resulting daemon is `$HOME/build/ntpsec-shark/waf/main/ntpd/ntpd`.

When compiling NTPsec, the script adds the package's `include/openssl/` headers for TLS, digest and object identifiers.

## Cross-compile for 64-bit Arm

Set up the target compiler, archiver and pkg-config in the [Linux toolchain guide](../README.md). Keep Python 3, Bison and a native C compiler on the build computer. Waf builds and runs a native parser generator before linking the Arm daemon with 64 KiB segment alignment.

Waf also checks the target Python headers when building only `ntpd`. Set `PYTHON_CONFIG` to the host-runnable configuration script from the target Python development installation. Adjust the script path to match your installation and check that its include options point into the target SDK. If the target SDK supplies libcap development files, include its runtime library in the image.

```sh
export HOSTCC=cc
export PYTHON_CONFIG="$SYSROOT/usr/local/bin/python3.12-config"
"$PYTHON_CONFIG" --cflags
out="$HOME/build/ntpsec-arm64"
bash compat/openssl/integrations/ntpsec/build.sh "$HOME/src/ntpsec-1.2.3" "$out" \
    --enable-pylib=none
readelf -h "$out/waf/main/ntpd/ntpd" | grep Machine
```

Install `$out/waf/main/ntpd/ntpd` on the device. The `keyword-gen` executable under `$out/waf/host` is a build tool.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `ntpd` | 7,104,784 bytes | 527,512 bytes |
| Daemon RAM after an authenticated time reply | 20,208 KiB | 12,000 KiB |

Both NTPsec daemons negotiated Network Time Security keys with the same trusted peer and received an authenticated IPv4 time response. RAM was sampled after the daemon reported a successful key exchange and a valid NTS reply.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
