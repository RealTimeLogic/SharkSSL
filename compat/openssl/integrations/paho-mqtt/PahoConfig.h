/* The hosted OpenSSL adapter settings used by this Paho example. */
#ifndef SHARKSSL_PAHO_EXAMPLE_CONFIG_H
#define SHARKSSL_PAHO_EXAMPLE_CONFIG_H

#include "../../../../build/SharkSSLOpenSSLConfig.h"
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS 1
#define SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST 1

/* Select Paho's SHA-1 declarations for WebSocket framing before its TLS sources
   enable OpenSSL calls. Those calls use SharkSSL's Paho profile. */
#ifdef PAHO_WITH_SSL
#include "SHA1.h"
#define OPENSSL 1
#include "SharkSslOsslPaho.h"
#endif

#endif
