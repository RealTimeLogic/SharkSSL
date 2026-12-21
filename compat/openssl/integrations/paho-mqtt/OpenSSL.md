# Build the Paho MQTT C publisher

Use the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL) for the publisher's Makefile,
Visual Studio project and Zephyr application. The example uses Eclipse Paho MQTT C 1.3.14.

An MQTT broker routes messages to clients that subscribe to each topic. TLS
protects and authenticates the connection to the broker. Your application
still needs a policy for credentials and topic permissions. See \ref shark_basics_connection and \ref shark_basics_trust. For the Zephyr build,
see \ref SharkSslPsa for PSA roles and key handles.

From the SharkSSL root, clone Paho into the directory shared by all three builds.
Change the tag after `--branch` to select a different release.

```sh
git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git compat/openssl/integrations/paho-mqtt/paho.mqtt.c
```

## Linux

With GCC and GNU Make installed, build from the SharkSSL root.

```sh
make -C compat/openssl/integrations/paho-mqtt
```

The executable is `build/paho-mqtt` in the Paho integration directory.

To cross-compile for an embedded Linux device, start in a clean standalone checkout and pass your device compiler to Make. For example, use `make -C compat/openssl/integrations/paho-mqtt CC=aarch64-linux-gnu-gcc` for a 64-bit Arm toolchain configured with the device's sysroot. The Makefile links the publisher with 64 KiB segment alignment for this target. [Linux cross-compilation guide](../README.md)

### Publisher size and RAM on 64-bit Arm Linux

With SharkSSL, the Paho publisher used **6.27 MiB less storage** and **5.13 MiB less resident RAM** than the same publisher with Debian's OpenSSL 3.5.7.

| Measurement | OpenSSL | SharkSSL |
| --- | ---: | ---: |
| Stripped publisher | 6,974,584 bytes | 396,568 bytes |
| Resident RAM after the first QoS 1 acknowledgement | 7,536 KiB | 2,288 KiB |

Both builds used unchanged Paho sources and linked their TLS backend into the executable. The example initialized the chosen backend's random generator before connecting. Both publishers verified the same broker with the same CA file, and an independent subscriber received the published message. RAM is the median from ten fresh publishers per build, sampled while each connection was still open. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)

## Windows

Install Visual Studio with **Desktop development with C++** and the Windows SDK.
From a Visual Studio Developer Command Prompt at the SharkSSL root, build the x64 executable.

```bat
msbuild build\VS\PahoMQTT.vcxproj /m /p:Configuration=Release /p:Platform=x64
```

The executable is `build\VS\bin\x64\Release\PahoMQTT.exe`.

## Zephyr board example

This example builds the publisher for the NXP FRDM-RW612 using Trusted Firmware-M (TF-M). The build uses NXP's `nxp-v4.4.1.1` Zephyr workspace. Set `SHARKSSL_DIR` to the absolute path of your standalone SharkSSL checkout. From the workspace root, build the application and its secure firmware together. [Board setup instructions](https://github.com/RealTimeLogic/SharkSSL/blob/main/compat/openssl/integrations/paho-mqtt/README.md#zephyr-on-the-nxp-frdm-rw612)

```sh
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-paho-rw612 \
    "$SHARKSSL_DIR/compat/openssl/integrations/paho-mqtt/zephyr"
```

The combined image is `build-paho-rw612/zephyr/tfm_merged.hex`.
