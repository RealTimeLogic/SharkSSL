/*
 * Shared OpenSSL adapter settings for the Windows and Linux examples.
 *
 * This is a maintained build input used by the Makefile and Visual
 * Studio projects.
 *
 * The example builds force-include this header when compiling the OpenSSL
 * adapter, its native SharkSSL core, and the code that calls the adapter. The
 * desktop Paho MQTT configuration also includes it. Sharing these settings
 * keeps the enabled features consistent across those separately compiled files.
 *
 * The settings below enable the adapter components, socket support, and
 * certificate/key handling needed by the supplied examples. For your own
 * application, use this file as a starting point and apply your chosen settings
 * consistently to the adapter, SharkSSL, and application code.
 */
#ifndef SHARKSSL_OPENSSL_HOST_CONFIG_H
#define SHARKSSL_OPENSSL_HOST_CONFIG_H

/* ERR, parameters, memory BIO, EVP cipher/hash, TLS, PEM files, dispatcher BIO, and EVP_PKEY. */
#define SHARKSSL_OSSL_COMPONENTS 0x1FF
#define SHARKSSL_OSSL_ENABLE_SOCKET 1
/* Match the native features enabled by both example build systems. */
#define SHARKSSL_USE_SHA1 1
#define SHARKSSL_ENABLE_CSR_CREATION 1
#define SHARKSSL_ENABLE_CSR_SIGNING 1
#define SHARKSSL_CHECK_DATE 1
#define SHARKSSL_ENABLE_INFO_API 1
#define SHARKSSL_ENABLE_PEM_API 1
#define SHARKSSL_ENABLE_CA_LIST 1
#define SHARKSSL_ENABLE_CERTSTORE_API 1
#define SHARKSSL_ENABLE_CERT_CHAIN 1
#define SHARKSSL_ENABLE_SECURE_RENEGOTIATION 0
#define SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH 0

#endif
