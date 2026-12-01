"""Print QoS 1 messages from the SharkSSL publisher over verified TLS."""
import argparse

import paho.mqtt.client as mqtt

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("topic", nargs="?", default="sharkssl/example/+",
                    help="topic from the publisher console (default: %(default)s)")
parser.add_argument("--host", default="broker.emqx.io")
parser.add_argument("--port", type=int, default=8883)
parser.add_argument("--ca", help="PEM file for a broker with a private CA")
args = parser.parse_args()


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code.is_failure:
        raise SystemExit(f"Connection refused: {reason_code}")
    client.subscribe(args.topic, qos=1)


def on_subscribe(client, userdata, mid, reason_codes, properties):
    if reason_codes[0].is_failure:
        raise SystemExit(f"Subscription refused: {reason_codes[0]}")
    print(f"Listening on {args.host}:{args.port} for {args.topic}", flush=True)


def on_message(client, userdata, message):
    print(f"{message.topic}: {message.payload.decode(errors='replace')}", flush=True)


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
client.on_connect = on_connect
client.on_subscribe = on_subscribe
client.on_message = on_message
client.tls_set(ca_certs=args.ca)
try:
    client.connect(args.host, args.port)
    client.loop_forever()
except KeyboardInterrupt:
    pass
except OSError as error:
    raise SystemExit(f"Connection failed: {error}")
finally:
    client.disconnect()
