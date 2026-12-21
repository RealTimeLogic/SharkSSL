# Build the Mosquitto broker and clients

Build an MQTT broker, a publisher and a subscriber that use SharkSSL for certificate-based TLS. You can use the same build to obtain the static client library. The example uses Mosquitto 2.0.21.

The publisher and subscriber connect as TLS clients. The broker acts as the
TLS server and routes messages to subscribers by topic. Its policy controls
topic permissions. See \ref shark_basics_trust for the certificates and
trusted CAs each side needs.

Extract Mosquitto and install GCC and GNU Make. Run the commands from the root of the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL). Use paths without spaces. If you run this script from the full SDK, set `SHARKSSL_ROOT` to the standalone checkout.

```sh
bash compat/openssl/integrations/mosquitto/build.sh \
    "$HOME/src/mosquitto-2.0.21" "$HOME/build/mosquitto-sharkssl"
```

The upstream build puts `libmosquitto.a` in `lib/`, the `mosquitto_pub` and
`mosquitto_sub` clients in `client/`, and the `mosquitto` broker in `src/` of the extracted source tree.

The build uses Mosquitto's `include/openssl/` profile headers for the broker and clients. Pre-shared keys, bridging and WebSockets are disabled.

## Cross-compile for 64-bit Arm

Set the target C and C++ compilers, archiver and ranlib as shown in the [Linux toolchain guide](../README.md). Extract a fresh copy of Mosquitto for Arm because its Makefiles write objects and executables into the source tree.

```sh
src="$HOME/src/mosquitto-2.0.21"
bash compat/openssl/integrations/mosquitto/build.sh "$src" "$HOME/build/mosquitto-arm64"
for program in "$src/src/mosquitto" "$src/client/mosquitto_pub" "$src/client/mosquitto_sub"; do
    readelf -h "$program" | grep Machine
done
```

The Arm broker, publisher and subscriber use 64 KiB segment alignment. The target static client library is `$src/lib/libmosquitto.a`.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped broker | 7,040,112 bytes | 462,080 bytes |
| Stripped `mosquitto_pub` | 6,974,256 bytes | 330,600 bytes |
| Stripped `mosquitto_sub` | 6,974,304 bytes | 330,648 bytes |
| Broker RAM after QoS 1 delivery | 7,664 KiB | 2,448 KiB |
| Publisher RAM after QoS 1 delivery | 7,536 KiB | 2,240 KiB |
| Subscriber RAM after QoS 1 delivery | 7,440 KiB | 2,152 KiB |

Both Mosquitto builds used certificate-authenticated MQTT. Broker RAM was sampled after the subscriber received the message and the broker acknowledged the publisher. Client RAM was measured separately against the same reference broker, with both connections still open. The client tools each include their own static copy of the MQTT client library.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
