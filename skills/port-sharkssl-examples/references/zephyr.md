# Run CertCheck on the FRDM-RW612

The [CertCheck project](../assets/zephyr-certcheck/CMakeLists.txt) compiles the public native API, `selib`, the Zephyr socket port and `examples/CertCheck.c`. It reuses the board configuration, Ethernet, network time synchronization and Trusted Firmware-M (TF-M) setup in this checkout. TF-M supplies PSA Crypto for the TLS 1.3 client. This application has no Paho source dependency.

1. Install the Zephyr tools and Arm cross compiler and activate the Python environment containing `west`. Prepare the NXP `nxp-v4.4.1.1` workspace with its pinned TF-M sources and Python requirements as described in [Prepare the Zephyr workspace](../../../compat/openssl/integrations/paho-mqtt/README.md#prepare-the-zephyr-workspace). The repository guide specifies Zephyr SDK 1.0.0.
2. Save the source path from the **SharkSSL repository root** in Bash.

~~~sh
export SHARKSSL_DIR="$PWD"
~~~

3. Build from the root of the prepared **NXP west workspace**.

~~~sh
# Build the nonsecure application and its matching secure firmware together.
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-certcheck "$SHARKSSL_DIR/skills/port-sharkssl-examples/assets/zephyr-certcheck"
~~~

The board binary is under `build-certcheck/zephyr/`. The build produces `zephyr.elf` and the combined secure/nonsecure `tfm_merged.hex`. To program a board, connect Ethernet and the MCU-Link probe, use the [FRDM-RW612 jumper, LinkServer and console instructions](../../../compat/openssl/integrations/paho-mqtt/README.md#build-and-flash), then run `west flash -d build-certcheck --runner linkserver` from the workspace. Watch the 115200-baud console for PSA initialization, synchronized UTC, and the per-server certificate trust result. A trusted server gets an HTTP request. Public endpoints and their issuers can change. Choose a known peer in `servers[]` and a corresponding trust anchor to check a specific installation.

[main.c](../assets/zephyr-certcheck/main.c) is the firmware entry point. The shared runtime initializes the provider and obtains UTC before invoking `mainTask(NULL)`. The Zephyr socket port supplies the millisecond timer and console hooks. The build puts the provider's PSA headers ahead of SharkSSL's include directory. To copy the application directory elsewhere, add `-- -DSHARKSSL_ROOT="$SHARKSSL_DIR"` to the build command.

For a **Paho MQTT publisher** on this board, follow the [publisher guide](../../../compat/openssl/integrations/paho-mqtt/README.md). Its application uses the OpenSSL adapter and Zephyr socket API. Use a separate build directory for each application.

For a **native SharkMQTT publisher**, use the [FRDM-RW612 MQTT prompt](zephyr-mqtt-prompt.md). It asks for a PSA-backed TLS 1.3 connection to EMQX and a numbered message every two seconds that you can watch with a second MQTT client.

For **hybrid post-quantum MQTT on a networked Zephyr board**, use the [hybrid MQTT publisher prompt](zephyr-hybrid-mqtt-prompt.md). Substitute your west board target and the board name you want in the MQTT topic. For example, `frdm_rw612` and `frdm-rw612` publish to `sharkssl/examples/frdm-rw612/status`.
