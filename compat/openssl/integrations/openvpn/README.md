# Build the OpenVPN client

<!-- $Id: README.md 7120 2026-12-07 22:26:12Z wini $ -->

Extract OpenVPN 2.6.13. Install GCC, GNU Make, binutils, pkg-config,
iproute2 and the libcap-ng development package.

```sh
bash compat/openssl/integrations/openvpn/build.sh \
    "$HOME/src/openvpn-2.6.13" "$HOME/build/openvpn-shark"
```

The resulting client is `$HOME/build/openvpn-shark/openvpn`.

This profile builds a certificate-authenticated tunnel client. The device needs a kernel with TUN enabled and the iproute2 `ip` program. For a cross-build, export the target tools and `HOST_TRIPLET`. Supply libcap-ng headers, library and pkg-config metadata in the device sysroot and use the board SDK's pkg-config settings. Run the same build command with a fresh output directory. The 64-bit Arm client uses 64 KiB segment alignment. [Linux cross-compilation guide](../README.md)

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `openvpn` | 7,433,768 bytes | 789,984 bytes |
| Client RAM after a tunnel transfer | 7,952 KiB | 2,672 KiB |

Both OpenVPN 2.6.13 clients authenticated the server and presented a client certificate over TLS 1.3. Each negotiated AES-128-GCM for the data channel and exchanged the same byte-checked payload in both directions through the tunnel. RAM covers the client after that exchange.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
