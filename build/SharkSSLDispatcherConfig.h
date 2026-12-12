/*
 * Socket and thread settings for the HTTPS client example that uses SoDisp.
 *
 * This is a maintained build input used by the Makefile and Visual
 * Studio projects.
 *
 * The dispatcher builds force-include this header when compiling the portable
 * Barracuda App Server (BAS) socket, thread, and timer code and the adapter's
 * dispatcher helper. SoDisp reports socket readiness; BaTimer schedules work
 * and timeouts. These components let the example drive TLS asynchronously.
 *
 * Include the shared OpenSSL settings, enable IPv6 and socket write events,
 * and disable BAS services this client does not need. BA_ENABLE_SHARKSSL=0
 * disables BAS's own TLS integration; the client still uses TLS through the
 * separately compiled SharkSSL/OpenSSL adapter library.
 */
#ifndef SHARKSSL_DISPATCHER_CONFIG_H
#define SHARKSSL_DISPATCHER_CONFIG_H
#define SHARKSSL_OSSL_DISPATCHER_ONLY 1
#include "SharkSSLOpenSSLConfig.h"
#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#define BA_FILE_OFFSET_BITS 64
#endif
#define BA_HAVE_SOCKET_WRITE_EVENTS 1
#define BA_ENABLE_IPV6 1
#define BA_ENABLE_SERVER 0
#define BA_ENABLE_SHARKSSL 0
#define BA_ENABLE_UDP 0
#define BA_ENABLE_MDNS 0
#define BA_ENABLE_AUTHENTICATION 0
#define BA_ENABLE_REVERSE_PROXY 0
#define BA_ENABLE_REVERSE_CONNECTION 0
#endif
