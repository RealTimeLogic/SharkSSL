# Build the Net-SNMP client

Use `snmpget` to read a device value over UDP with SNMPv3 authentication and optional encryption. The example uses Net-SNMP 5.9.4.

Simple Network Management Protocol (SNMP) lets you query a device's
management agent. This build uses SNMPv3's own authentication and privacy
(encryption) functions without TLS. See \ref shark_basics_crypto for how
message authentication differs from encryption.

Extract Net-SNMP and install GCC, GNU Make and pkg-config. Run the commands from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL). Use paths without spaces. If you run this script from the full SDK, set `SHARKSSL_ROOT` to the standalone checkout.

```sh
bash compat/openssl/integrations/net-snmp/build.sh \
    "$HOME/src/net-snmp-5.9.4" "$HOME/build/snmpget-sharkssl"
```

The resulting client is `$HOME/build/snmpget-sharkssl/net-snmp/apps/snmpget`.

The script uses this package's `include/openssl/` headers when compiling Net-SNMP. Keep them first on the include path if you build the client in your own project.

## Cross-compile for 64-bit Arm

Export the target tools and `HOST_TRIPLET` from the [Linux toolchain guide](../README.md). The script builds the target SharkSSL archive, configures Net-SNMP for the device and links the client with the static Net-SNMP library. The 64-bit Arm client uses 64 KiB segment alignment.

```sh
out="$HOME/build/net-snmp-arm64"
bash compat/openssl/integrations/net-snmp/build.sh "$HOME/src/net-snmp-5.9.4" "$out"
readelf -h "$out/net-snmp/apps/snmpget" | grep Machine
```

The device executable is `$out/net-snmp/apps/snmpget`.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `snmpget` | 6,245,312 bytes | 468,512 bytes |
| Peak RAM for one authenticated, encrypted GET | 5,712 KiB | 2,112 KiB |

The Net-SNMP client read a system uptime value from the same agent using SNMPv3 over UDP, SHA-256 authentication and AES privacy. RAM is the median peak for the complete `snmpget` command, including key setup and processing the authenticated reply.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
