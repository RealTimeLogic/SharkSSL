# Build the wpa_supplicant EAP-TLS peer

<!-- $Id: README.md 7224 2026-12-19 17:40:47Z wini $ -->

Use wpa_supplicant to connect a Linux device to a wired 802.1X network. With EAP-TLS, the device verifies the authentication server's certificate and presents its own client certificate. The build selects the wired driver and control interface. Its `include/openssl/` headers connect the upstream TLS backend to SharkSSL. The example uses wpa_supplicant 2.11.

The device that requests network access under 802.1X is the supplicant.
Extensible Authentication Protocol with TLS (EAP-TLS) uses certificates to
authenticate both sides before the network admits the device. Check the name
of the authentication server. It can differ from the name of the device or
Ethernet switch. See \ref shark_basics_trust for mutual TLS, identities and
trusted CAs.

Extract the wpa_supplicant source archive. Install GCC, GNU Make and binutils.

```sh
# Pass the release root containing src/ and wpa_supplicant/.
bash compat/openssl/integrations/wpa-supplicant/build.sh \
    "$HOME/src/wpa_supplicant-2.11" "$HOME/build/shark-eap"
```

Install `$HOME/build/shark-eap/wpa_supplicant` on the device. Supply a wpa_supplicant configuration with the network's trusted CA, expected authentication-server name, client certificate and private key. Select the wired driver with `-D wired` and select the Ethernet interface with `-i`.

For a cross-build, export the target `CC` and `AR` from the [Linux toolchain example](../README.md) before running the same command. Choose a separate output directory. The script links the 64-bit Arm executable with 64 KiB segment alignment.

## Storage and RAM on 64-bit Arm Linux

| Measurement | OpenSSL 3.5.7 | SharkSSL |
| --- | ---: | ---: |
| Stripped `wpa_supplicant` | 7,433,328 bytes | 789,720 bytes |
| Peer RAM after wired EAP-TLS authentication | 10,912 KiB | 2,392 KiB |

Both wpa_supplicant builds used the wired driver, the same trusted CA and the same client certificate. RAM was sampled in the supplicant after it reported EAP success against the reference authenticator.

The table gives stripped file sizes and median RAM from ten fresh runs per build on Debian 13. [Arm build and measurement settings](../README.md#how-to-read-the-arm-size-and-ram-figures)
