/* Hosted certificate TLS profile. Compile SharkSSL and Mosquitto with these settings. */
#ifndef SHARKSSL_MOSQUITTO_CONFIG_H
#define SHARKSSL_MOSQUITTO_CONFIG_H
#include "SharkSSLOpenSSLConfig.h"
#include <stdlib.h>
#define SHARKSSL_OSSL_TRUST_GETENV getenv
#define SHARKSSL_ENABLE_CERT_VERIFY_HOOK 1
#define SHARKSSL_OSSL_EX_DATA_SLOTS 4
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES 1
#endif
