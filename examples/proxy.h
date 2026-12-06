/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 SharkSSL Embedded SSL/TLS Stack
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: proxy.h 7051 2026-12-01 21:43:08Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2016 - 2026
 *
 *   This software is copyrighted by and is the sole property of Real
 *   Time Logic LLC.  All rights, title, ownership, or other interests in
 *   the software remain the property of Real Time Logic LLC. This
 *   software may only be used in accordance with the terms and
 *   conditions stipulated in the corresponding license agreement under
 *   which the software has been supplied. Any unauthorized use,
 *   duplication, transmission, distribution, or disclosure of this
 *   software is expressly forbidden.
 *
 *   This Copyright notice may not be removed or modified without prior
 *   written consent of Real Time Logic LLC.
 *
 *   Real Time Logic LLC. reserves the right to modify this software
 *   without notice.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#ifndef _proxy_h
#define _proxy_h

#include "SharkSSL.h"

/** \file proxy.h
 * \ingroup SharkProxy
 * Optional proxy configuration for [SharkMQ](@ref SMQLib), the TLS-enabled [SMQ](https://realtimelogic.com/products/simplemq/) messaging client.
 */

/** \defgroup SharkProxy SharkMQ proxy connections
 * \ingroup SharkExamples
 * Define ENABLE_PROXY when compiling both SharkMQ.c and its callers to
 * include HTTP CONNECT and SOCKS5. Alternatively define only
 * ENABLE_HTTPS_PROXY or ENABLE_SOCKS_PROXY for one protocol. These options
 * are tested for presence; defining one as 0 still enables it. SharkMQ.c
 * includes proxy.ch; do not compile that file separately.
 *
 * Construct SharkMQ first, then initialize a caller-owned Proxy and assign
 * its address to SharkMQ::proxy before SharkMQ_init. Keep the Proxy and its
 * strings alive through all connection attempts; SharkMQ does not free them.
 * A NULL proxy pointer selects a direct connection.
 *
 * HTTP CONNECT establishes a tunnel over plain TCP to the proxy; the HTTPS
 * option name does not enable TLS to the proxy itself. SharkMQ then performs
 * TLS with the broker through the tunnel. Basic/SOCKS credentials are not
 * encrypted on the proxy connection. Use a trusted proxy network.
 *
 * Size the SharkMQ communication buffer for the proxy request, hostname
 * and credentials as well as the broker traffic. SOCKS requires at least
 * 30 plus the larger of hostname length and credential-string length bytes.
 * Proxy errors propagate from SharkMQ_init; a small SOCKS buffer returns -1.
 * @{
 */
#define E_PROXY_AUTH -1000 /**< Authentication required or credentials rejected. */
#define E_PROXY_GENERAL -1001 /**< General proxy failure or unacceptable HTTP reply. */
#define E_PROXY_NOT_ALLOWED -1002 /**< SOCKS connection forbidden by ruleset. */
#define E_PROXY_NETWORK -1003 /**< SOCKS destination network unreachable. */
#define E_PROXY_HOST -1004 /**< SOCKS host unreachable or HTTP 404 response. */
#define E_PROXY_REFUSED -1005 /**< SOCKS connection refused. */
#define E_PROXY_TTL -1006 /**< SOCKS TTL expired. */
#define E_PROXY_COMMAND_NOT_SUP -1007 /**< SOCKS command unsupported. */
#define E_PROXY_ADDRESS_NOT_SUP -1008 /**< SOCKS address type unsupported. */
#define E_PROXY_NOT_COMPATIBLE -1009 /**< Unsupported SOCKS version. */
#define E_PROXY_UNKNOWN -1010 /**< Unknown SOCKS reply or authentication method. */
#define E_PROXY_CLOSED -1011 /**< Transport closed or failed during proxy negotiation. */
#define E_PROXY_CANNOTCONNECT -1012 /**< Proxy resolution or TCP connection failed. */

#ifdef __cplusplus
extern "C" {
#endif

struct Proxy;
/** Opaque internal connection request supplied by SharkMQ. */
struct ProxyArgs;

/** Internal connector selected by Proxy_constructor; applications do not call it.
 * \param o struct Proxy *; required borrowed configuration.
 * \param args struct ProxyArgs *; required temporary request owned by SharkMQ.
 * \return int: 0 after tunnel setup; negative E_PROXY_* or -1 on failure.
 */
typedef int (*ProxyConnect)(struct Proxy* o, struct ProxyArgs* args);

/** Caller-owned proxy settings with borrowed string pointers. */
typedef struct Proxy
{
   ProxyConnect connect; /**< Connector set by the constructor; do not replace it. */
   const char* proxyUserPass; /**< Borrowed NUL-terminated user:password, or NULL. */
   const char* proxyName; /**< Required borrowed NUL-terminated proxy hostname/address. */
   U16 proxyPortNo; /**< Proxy TCP port, 1 through 65535. */
} Proxy;

/** Initialize settings without allocating memory or opening a connection.
 * \param o Proxy *; required caller-owned settings storage.
 * \param proxyName const char *; required NUL-terminated proxy hostname or
 * address. Borrowed for the lifetime of all connections using these settings.
 * \param proxyPortNo U16; proxy TCP port, from 1 through 65535.
 * \param proxyUserPass const char *; optional borrowed NUL-terminated
 * user:password string, or NULL for no credentials. For SOCKS, include the
 * colon and use 1-255 bytes for each component; the caller validates this.
 * \param socks int; 0 for HTTP CONNECT, nonzero for SOCKS5 when both are
 * compiled. Ignored when only one protocol is compiled.
 */
void Proxy_constructor(Proxy* o, const char* proxyName,
                          U16 proxyPortNo, const char* proxyUserPass,
                          int socks);

#ifdef __cplusplus
}
#endif

/** @} */
#endif
