# Hybrid TLS MQTT publisher for Zephyr

Use the SharkSSL skills and native cryptography to build a SharkMQTT publisher for Zephyr board `<west-board>`. Connect anonymously to `broker.emqx.io:8883`. Before every MQTT CONNECT, require TLS 1.3 with hybrid ECDHE + ML-KEM, log the negotiated group, and verify the hostname, chain to EMQX’s published CA, and certificate validity against synchronized UTC on that session.

After CONNACK, publish the client ID and sequence number every two seconds to `sharkssl/examples/<board-slug>/status` (QoS 0, non-retained). Reconnect and reverify after drops. Include build and MQTTX Web subscription instructions. Verify five consecutive messages and their timing. Test rejection of an untrusted issuer, a TLS-1.2-only peer, and a classical-only TLS 1.3 peer before any MQTT bytes are sent.
