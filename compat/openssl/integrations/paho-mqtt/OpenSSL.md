# Build the Paho MQTT C publisher {#SharkSslOpenSslIntegrationPaho}

Use the [standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL) for the publisher's Makefile,
Visual Studio project and Zephyr application. From its root directory, fetch
Paho MQTT C 1.3.14 into the location those builds expect.

```sh
git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git compat/openssl/integrations/paho-mqtt/paho.mqtt.c
```

## Linux

With GCC and GNU Make installed, build from the SharkSSL root.

```sh
make -C compat/openssl/integrations/paho-mqtt
```

The executable is `build/paho-mqtt` in the Paho integration directory.

## Windows

Install Visual Studio with **Desktop development with C++** and the Windows SDK.
From a Visual Studio Developer Command Prompt at the SharkSSL root, build the x64 executable.

```bat
msbuild build\VS\PahoMQTT.vcxproj /m /p:Configuration=Release /p:Platform=x64
```

The executable is `build\VS\bin\x64\Release\PahoMQTT.exe`.

## Zephyr on the NXP FRDM-RW612

Use an [NXP Zephyr workspace with TF-M](https://github.com/RealTimeLogic/SharkSSL/blob/main/compat/openssl/integrations/paho-mqtt/README.md#zephyr-on-the-nxp-frdm-rw612)
at release `nxp-v4.4.1.1`. Set `SHARKSSL_DIR` to the absolute path of your
standalone SharkSSL checkout. From the NXP workspace root, build the application and its secure firmware together.

```sh
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-paho-rw612 \
    "$SHARKSSL_DIR/compat/openssl/integrations/paho-mqtt/zephyr"
```

The combined image is `build-paho-rw612/zephyr/tfm_merged.hex`.
