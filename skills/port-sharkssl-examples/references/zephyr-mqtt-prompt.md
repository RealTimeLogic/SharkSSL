# Prompt for a verified MQTT publisher on the FRDM-RW612

Use this checkout’s skills to generate a native SharkMQTT publisher for Zephyr on the NXP FRDM-RW612. Connect anonymously to `broker.emqx.io:8883` using the board’s TF-M PSA Crypto service. On every connection, require TLS 1.3, verify the broker’s CA chain and DNS hostname, and check that synchronized UTC falls within each certificate’s `notBefore` and `notAfter` dates. Send MQTT CONNECT only after all checks pass on that same session. No particular key-exchange group is required.

Use the CA certificate published by EMQX for this listener as the example’s trust anchor. Confirm that the board installs it successfully and receives an accepted MQTT CONNACK.

After CONNACK, publish a non-retained QoS 0 message every two seconds to `sharkssl/examples/frdm-rw612/status` for as long as the board is running. Include the board client ID and an increasing sequence number in the payload. Print the topic on the serial console. After a disconnect, reconnect with a delay and repeat all TLS checks before resuming publication.

Keep the example self-contained and use the public checkout as a dependency. Build for `frdm_rw612/rw612/ns`. Provide the build command, the combined image path, and a copyable command for a second MQTT client to subscribe to that exact topic over verified TLS. Test the publisher by receiving at least five consecutive messages from this board and measuring their arrival intervals. Show how to test rejection of an untrusted CA and a TLS-1.2-only peer without relaxing the client. Distinguish build, host, and board evidence.
