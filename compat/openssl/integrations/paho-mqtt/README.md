# Eclipse Paho MQTT C with SharkSSL

The [publisher](client.c) uses the unmodified **[Eclipse Paho MQTT C](https://eclipse.dev/paho/clients/c/)** library to send a numbered message every two seconds. By default, the [EMQX public MQTT broker](https://www.emqx.com/en/mqtt/public-mqtt5-broker) forwards each message to anyone subscribed to its topic. Run the included [Python subscriber](#watch-the-messages-with-python) on your computer to see the messages arrive.

Run the publisher on Windows, Linux or NXP's [FRDM-RW612](https://docs.zephyrproject.org/latest/boards/nxp/frdm_rw612/doc/index.html) development board running the [Zephyr](https://docs.zephyrproject.org/latest/introduction/index.html) real-time operating system. Paho handles MQTT and sockets. [SharkSSL's OpenSSL adapter](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html) implements the [OpenSSL](https://openssl-library.org/) library functions that Paho calls for Transport Layer Security (TLS). On Zephyr, Paho uses the native socket API directly without [SoDisp](https://realtimelogic.com/ba/doc/en/C/reference/html/structSoDisp.html), the optional dispatcher that notifies applications when sockets are ready.

Windows and Linux use SharkSSL's native cryptography. On the FRDM-RW612, SharkSSL requests cryptographic operations through the **Platform Security Architecture (PSA) Crypto API**. [Trusted Firmware-M (TF-M)](https://www.trustedfirmware.org/projects/tf-m/) is the board's secure firmware. It carries out those requests in an environment that the chip's Arm TrustZone hardware isolates from Zephyr. The supplied build files select the adapter settings, socket integration and platform startup for each target.

The publisher verifies the broker's identity and connects anonymously, so it needs no client certificate or broker account. To see how a server keeps its TLS private key in TF-M and uses PSA to protect stored credentials, see [Xedge for Zephyr](https://github.com/RealTimeLogic/Xedge4Zephyr/blob/main/doc/frdm-rw612.md), a Lua application server that runs on the same board.

## Clone Paho once

You need [Git](https://git-scm.com/) to clone the source and a local SharkSSL checkout. If needed, follow the [SharkSSL source checkout instructions](../../../../README.md#build-the-included-examples). You can skip the desktop examples and the [Real Time Logic JSON library](https://github.com/RealTimeLogic/JSON) that the LED example uses to read and write messages. From the **SharkSSL repository root**, clone the Paho version used by all three builds.

```sh
git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git compat/openssl/integrations/paho-mqtt/paho.mqtt.c
```

Build the publisher for [Zephyr](#zephyr-on-the-nxp-frdm-rw612), [Windows](#windows) or [Linux](#linux). All three connect to `broker.emqx.io:8883` by default. SharkSSL checks the broker's hostname and verifies its certificate against the [bundled list of trusted certificate authorities (CAs)](../../../../examples/CA-list.h).

## Zephyr on the NXP FRDM-RW612

The board uses Ethernet and needs only its internal SRAM for working memory. The supplied build includes PSA initialization, clock synchronization and the trusted CA list in flash. Follow the steps below to build and flash both Zephyr and its TF-M secure firmware.

### Prepare the Zephyr workspace

On Linux or [Windows Subsystem for Linux (WSL)](https://learn.microsoft.com/en-us/windows/wsl/about), follow the [Zephyr setup guide](https://docs.zephyrproject.org/latest/develop/getting_started/index.html) to install the host tools, Python and the Arm toolchain. The [Zephyr SDK](https://docs.zephyrproject.org/latest/develop/toolchains/zephyr_sdk.html) supplies the cross compiler for the board. Version 1.0.0 works with this example. Activate the Python environment that contains [`west`](https://docs.zephyrproject.org/latest/develop/west/index.html), Zephyr's tool for managing workspaces and building firmware. Use [NXP's ZSDK release](https://github.com/nxp-zephyr/nxp-zsdk/releases/tag/nxp-v4.4.1.1) for this board. It pins the matching Zephyr and TF-M sources. Start at the SharkSSL repository root and keep the same shell open for the build.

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

From the NXP workspace root, use [`pip`](https://pip.pypa.io/en/stable/) to install the Python packages that Zephyr and TF-M require.

```sh
python -m pip install -r zephyr/scripts/requirements.txt \
  -r modules/tee/tf-m/trusted-firmware-m/tools/requirements.txt
```

### Build and flash

From the NXP workspace root, build the Zephyr application and its matching secure firmware together.

```sh
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-paho-rw612 "$SHARKSSL_DIR/compat/openssl/integrations/paho-mqtt/zephyr"
```

1. Leave JP3 open and connect J10 to the computer that will flash the board. J10 is the USB port for the board's [MCU-Link](https://docs.zephyrproject.org/latest/boards/nxp/frdm_rw612/doc/index.html#programming-and-debugging) debug probe.
2. Plug Ethernet into a network with DHCP, DNS and internet access. Open the serial console at **115200 baud, 8 data bits, no parity, 1 stop bit**.
3. Install [NXP LinkServer](https://mcuxpresso.nxp.com/linkserver/latest/Readme.html#installation), the tool `west` uses to program flash through MCU-Link. Make the probe available to that computer and run the command below to flash the combined image, `build-paho-rw612/zephyr/tfm_merged.hex`. This example uses NXP's development boot keys. [NXP board and probe setup](https://github.com/nxp-zephyr/nxp-zephyr/blob/e5a841432a6262089eabb237e6f0f2eb87f81091/boards/nxp/frdm_rw612/doc/index.rst)

```sh
west flash -d build-paho-rw612 --runner linkserver
```

<details>
<summary>Flash with SEGGER J-Link firmware</summary>

Open [J-Link Commander](https://kb.segger.com/J-Link_Commander), SEGGER's command-line tool for programming the board through a probe running J-Link firmware. Select device `RW612`, interface SWD and speed 4000 kHz. Enter the following commands, substituting the absolute path to the combined image.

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

To use another broker, append `-- -DPAHO_BROKER=ssl://your-broker.example:8883` to the build command and flash again. For a private CA, use [`SharkSSLParseCAList`](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html#SharkSSLParseCAList) to convert your trusted CA certificates into a C array. Write its output to [`examples/CA-list.h`](../../../../examples/CA-list.h) in your SharkSSL checkout before building. The board reads this list from flash.

## Windows

Install [Visual Studio](https://visualstudio.microsoft.com/vs/), Microsoft's development environment, with **Desktop development with C++** and the [Windows SDK](https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/). Open the [Paho project](../../../../build/VS/PahoMQTT.vcxproj), choose **Release** and **x64**, then press **Ctrl+F5** to build and run. The project also supports Debug and Win32. If you use the main [SharkSSL solution](../../../../build/VS/SharkSSL.sln), set **PahoMQTT** as the startup project. The solution builds it automatically when the Paho checkout is present.

You can also use [MSBuild](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild), Visual Studio's command-line build tool. From a Visual Studio Developer Command Prompt at the repository root, build and run the publisher.

```bat
msbuild build\VS\PahoMQTT.vcxproj /m /p:Configuration=Release /p:Platform=x64
build\VS\bin\x64\Release\PahoMQTT.exe
```

## Linux

With the [GNU Make](https://www.gnu.org/software/make/) build tool and the [GCC](https://gcc.gnu.org/) C compiler installed, build and run from the repository root.

```sh
make -C compat/openssl/integrations/paho-mqtt
./compat/openssl/integrations/paho-mqtt/build/paho-mqtt
```

Git ignores the Paho checkout and build outputs. To clean the Linux build, run `make -C compat/openssl/integrations/paho-mqtt clean`. This also removes any local broker test credentials in the build directory.

## Watch the messages with Python

The [subscriber script](subscribe.py) uses [Eclipse Paho MQTT Python](https://eclipse.dev/paho/clients/python/), a separate MQTT client library for Python. Open a second terminal at the **SharkSSL repository root** on your computer and activate a Python environment with Python 3.9 or newer. The Zephyr build uses the Python version required by its setup guide. Start the subscriber before or after starting the publisher.

```sh
python -m pip install "paho-mqtt>=2.1,<3"
python compat/openssl/integrations/paho-mqtt/subscribe.py
```

At startup, each publisher generates a random topic suffix, prints its full topic, and starts counting at `#1`. The subscriber listens for `sharkssl/example/+` because the `+` wildcard matches any publisher's suffix. To follow one publisher, use the exact topic from its console in place of the sample topic below.

```sh
python compat/openssl/integrations/paho-mqtt/subscribe.py sharkssl/example/shark-0123456789abcdef
```

The publisher prints each message after the broker acknowledges it. The subscriber displays the topic and message together. MQTT quality of service level 1 (QoS 1) allows duplicate deliveries, so you may see the same number twice. The subscriber checks the broker against your computer's trusted CAs and subscribes again if it reconnects. Press **Ctrl+C** to stop the subscriber or a desktop publisher. [C publisher](client.c) · [Python subscriber](subscribe.py)

## Use your own broker on Windows or Linux

Pass an `ssl://` URI to choose another MQTT 3.1.1 broker. The publisher needs permission to publish under `sharkssl/example/` and the subscriber needs permission to read the topic. For a private CA, pass its PEM file as the second publisher argument. Use the hostname in the broker certificate.

```bat
build\VS\bin\x64\Release\PahoMQTT.exe ssl://localhost:8883 C:\certs\ca.pem
```

```sh
./compat/openssl/integrations/paho-mqtt/build/paho-mqtt ssl://localhost:8883 /path/to/ca.pem
```

Point the Python subscriber at the same broker and CA.

```sh
python compat/openssl/integrations/paho-mqtt/subscribe.py --host localhost --port 8883 --ca /path/to/ca.pem
```

### Try it with a local Mosquitto broker on Linux

[Eclipse Mosquitto](https://mosquitto.org/) is an MQTT broker you can run on your computer. Install it and the [OpenSSL command-line tool](https://docs.openssl.org/3.5/man1/openssl/) to generate the credentials for this test. In a **second terminal**, start at the SharkSSL repository root. Generate a two-day CA and a server certificate for `localhost` under the ignored build directory.

```sh
mkdir -p compat/openssl/integrations/paho-mqtt/build/local-broker
cd compat/openssl/integrations/paho-mqtt/build/local-broker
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
./compat/openssl/integrations/paho-mqtt/build/paho-mqtt ssl://localhost:8883 compat/openssl/integrations/paho-mqtt/build/local-broker/ca.pem
```

Press Ctrl+C in the broker terminal when finished. The [Paho source](https://github.com/eclipse-paho/paho.mqtt.c/tree/v1.3.14) and [Paho OpenSSL settings](OpenSSL.md) describe the client and adapter profile.
