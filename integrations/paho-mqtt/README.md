# Eclipse Paho MQTT C with SharkSSL

The following instructions explain how to run the Paho MQTT C client on the Zephyr RTOS, Linux, and Windows:

The NXP FRDM-RW612 runs the **unmodified Eclipse Paho MQTT C client** under Zephyr. Every two seconds, the board publishes a numbered message to a public MQTT broker. You can watch the messages arrive on your computer with the included Python subscriber. Windows and Linux run the same publisher code. Paho handles MQTT and sockets, and SharkSSL provides Transport Layer Security (TLS) through the OpenSSL calls Paho already makes. [SharkSSL's OpenSSL adapter](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html)

On the RW612, SharkSSL requests cryptographic operations through Arm's **Platform Security Architecture (PSA) Crypto API**. Trusted Firmware-M (TF-M) carries out those requests in a secure environment that the chip's TrustZone hardware isolates from Zephyr. Your application can use that isolated crypto service through Paho's usual publish call, without adding chip-specific code to the MQTT client.

This Paho example uses PSA through SharkSSL to encrypt its connection to the broker. It connects anonymously and has no client credentials to store. However, our Xedge example for Zephyr runs a Lua application server on the same board and also uses PSA to protect stored secrets. When a browser connects over HTTPS, Xedge asks TF-M to sign the handshake. The private key stays inside the secure environment. Xedge also encrypts the configuration file containing its user database with a key derived from a device-specific secret in TF-M. A copy of that file on another board stays unreadable. See [Xedge on the FRDM-RW612](https://github.com/RealTimeLogic/Xedge4Zephyr/blob/main/doc/frdm-rw612.md) for details.

## Clone Paho once

From the **SharkSSL repository root**, clone the Paho version used by all three builds.

```sh
git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git integrations/paho-mqtt/paho.mqtt.c
```

Build the publisher for [Zephyr](#zephyr-on-the-nxp-frdm-rw612), [Windows](#windows) or [Linux](#linux). All three connect to `broker.emqx.io:8883` by default. SharkSSL checks the broker's hostname and verifies its certificate against the bundled list of trusted certificate authorities (CAs). Anyone using the public broker can subscribe to the example messages. [Bundled CA list](../../examples/CA-list.h) · [EMQX public broker](https://www.emqx.com/en/mqtt/public-mqtt5-broker)

## Zephyr on the NXP FRDM-RW612

The board uses Ethernet and needs only its internal SRAM for working memory. The publisher verifies the broker's identity. The public broker accepts anonymous MQTT clients, so you can run the example without a client certificate or broker account.

### Prepare the Zephyr workspace

On Linux or Windows Subsystem for Linux (WSL), install the Zephyr host tools and Arm toolchain (Zephyr SDK 1.0.0 works with this example). Activate the Python environment that contains `west`, Zephyr's build tool. Start at the SharkSSL repository root and keep the same shell open for the build. [Zephyr setup](https://docs.zephyrproject.org/latest/develop/getting_started/index.html) · [NXP ZSDK release](https://github.com/nxp-zephyr/nxp-zsdk/releases/tag/nxp-v4.4.1.1)

```sh
# Save the path to SharkSSL before switching workspaces.
SHARKSSL_DIR="$PWD"
```

For a new workspace, run the commands below. If you already have an RW612 workspace at NXP release `nxp-v4.4.1.1`, change to its root and continue with the Python requirements.

```sh
west init -m https://github.com/nxp-zephyr/nxp-zsdk.git --mr nxp-v4.4.1.1 ~/rw612-psa-ws
cd ~/rw612-psa-ws
west update
```

Install the Python requirements for both Zephyr and TF-M from the NXP workspace root.

```sh
python -m pip install -r zephyr/scripts/requirements.txt \
  -r modules/tee/tf-m/trusted-firmware-m/tools/requirements.txt
```

### Build and flash

From the NXP workspace root, build the Zephyr application and its matching secure firmware together.

```sh
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-paho-rw612 "$SHARKSSL_DIR/integrations/paho-mqtt/zephyr"
```

1. Leave JP3 open and connect the J10 MCU-Link USB port to the computer that will flash the board.
2. Plug Ethernet into a network with DHCP, DNS and internet access. Open the serial console at **115200 baud, 8 data bits, no parity, 1 stop bit**.
3. Install NXP LinkServer and make the probe available to that computer. Run the command below to flash the combined image, `build-paho-rw612/zephyr/tfm_merged.hex`. This example uses NXP's development boot keys. [NXP board and probe setup](https://github.com/nxp-zephyr/nxp-zephyr/blob/e5a841432a6262089eabb237e6f0f2eb87f81091/boards/nxp/frdm_rw612/doc/index.rst)

```sh
west flash -d build-paho-rw612 --runner linkserver
```

<details>
<summary>Flash with SEGGER J-Link firmware</summary>

Open J-Link Commander with device `RW612`, SWD and 4000 kHz. Enter the following commands, substituting the absolute path to the combined image.

```text
r0
sleep 200
r1
connect
h
loadfile /absolute/path/to/build-paho-rw612/zephyr/tfm_merged.hex
r0
sleep 200
r1
```

</details>

At startup the board initializes PSA and synchronizes its clock over the network so SharkSSL can check certificate dates. When Paho connects, the serial console prints the broker address, the topic for this run and `Published: Hello from Paho and SharkSSL #1`. Leave the board powered and open the Python subscriber on your computer to see the next messages arrive. [Watch the messages with Python](#watch-the-messages-with-python)

Paho checks `/proc/version` during startup, which can produce a single `fs: mount point not found!!` line on Zephyr. The numbered publishes continue. If startup stops at `No initialized UTC clock`, check that the board can reach a time server on UDP port 123.

To use another broker, append `-- -DPAHO_BROKER=ssl://your-broker.example:8883` to the build command and flash again. For a private CA, regenerate the example's `CA-list.h` with `SharkSSLParseCAList` before building. The board reads this list from flash. [Bundled CA list](../../examples/CA-list.h)

## Windows

Install Visual Studio with **Desktop development with C++** and the Windows SDK. Open the Paho project, choose **Release** and **x64**, then press **Ctrl+F5** to build and run. The project also supports Debug and Win32. If you use the main SharkSSL solution, set **PahoMQTT** as the startup project. The solution builds it automatically when the Paho checkout is present. [Paho project](../../build/VS/PahoMQTT.vcxproj) · [SharkSSL solution](../../build/VS/SharkSSL.sln)

You can also build and run from a Visual Studio Developer Command Prompt at the repository root.

```bat
msbuild build\VS\PahoMQTT.vcxproj /m /p:Configuration=Release /p:Platform=x64
build\VS\bin\x64\Release\PahoMQTT.exe
```

## Linux

With GNU Make and GCC installed, build and run from the repository root.

```sh
make -C integrations/paho-mqtt
./integrations/paho-mqtt/build/paho-mqtt
```

Git ignores the Paho checkout and build outputs. To clean the Linux build, run `make -C integrations/paho-mqtt clean`. This also removes any local broker test credentials in the build directory.

## Watch the messages with Python

Open a second terminal at the **SharkSSL repository root** on your computer. With Python 3.9 or newer, start the subscriber before or after starting the publisher.

```sh
python -m pip install "paho-mqtt>=2.1,<3"
python integrations/paho-mqtt/subscribe.py
```

The subscriber listens for `sharkssl/example/+`, which matches all running examples. Each publisher prints its own topic at startup and starts counting at `#1`. To follow one publisher, use the exact topic from its console in place of the sample topic below.

```sh
python integrations/paho-mqtt/subscribe.py sharkssl/example/shark-0123456789abcdef
```

The publisher prints each message after the broker acknowledges it. The subscriber displays the topic and message together. MQTT quality of service level 1 (QoS 1) allows duplicate deliveries, so you may see the same number twice. The subscriber checks the broker against your computer's trusted CAs and subscribes again if it reconnects. Press **Ctrl+C** to stop the subscriber or a desktop publisher. [C publisher](client.c) · [Python subscriber](subscribe.py)

## Use your own broker on Windows or Linux

Pass an `ssl://` URI to choose another MQTT 3.1.1 broker. The publisher needs permission to publish under `sharkssl/example/` and the subscriber needs permission to read the topic. For a private CA, pass its PEM file as the second publisher argument. Use the hostname in the broker certificate.

```bat
build\VS\bin\x64\Release\PahoMQTT.exe ssl://localhost:8883 C:\certs\ca.pem
```

```sh
./integrations/paho-mqtt/build/paho-mqtt ssl://localhost:8883 /path/to/ca.pem
```

Point the Python subscriber at the same broker and CA.

```sh
python integrations/paho-mqtt/subscribe.py --host localhost --port 8883 --ca /path/to/ca.pem
```

### Try it with a local Mosquitto broker on Linux

For a local test, install Mosquitto and the OpenSSL command-line tool. In a **second terminal**, start at the SharkSSL repository root. Generate a two-day CA and a server certificate for `localhost` under the ignored build directory.

```sh
mkdir -p integrations/paho-mqtt/build/local-broker
cd integrations/paho-mqtt/build/local-broker
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=Example-CA -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign' -keyout ca.key -out ca.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -keyout server.key -out server.csr
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 2 -extfile server.ext -out server.pem
```

Start the broker in that directory as your regular user. This configuration listens on the IPv4 loopback interface.

```sh
cat > mosquitto.conf <<'EOF'
listener 8883 127.0.0.1
allow_anonymous true
certfile server.pem
keyfile server.key
EOF
mosquitto -c mosquitto.conf -v
```

In the original terminal, run the example with the CA you just created.

```sh
./integrations/paho-mqtt/build/paho-mqtt ssl://localhost:8883 integrations/paho-mqtt/build/local-broker/ca.pem
```

Press Ctrl+C in the broker terminal when finished. The [Paho source](https://github.com/eclipse-paho/paho.mqtt.c/tree/v1.3.14) and [SharkSSL transport guide](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslTransport.html) describe the client and adapter profile.
