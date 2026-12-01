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
 *   $Id: SharkSslOsslLibevent.h 7039 2026-11-30 20:47:43Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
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

/*
 *   libevent 2.1.12 OpenSSL transport.
 */

#ifndef _SharkSslOsslLibevent_h
#define _SharkSslOsslLibevent_h
#include <openssl/ssl.h>
#if !SHARKSSL_OSSL_HAS_TLS || !SHARKSSL_OSSL_ENABLE_SOCKET
#error The libevent OpenSSL transport requires the hosted socket adapter
#endif
/* Select opaque BIOs in openssl-compat.h. libevent's public header also
   forward declares the OpenSSL struct tag directly. */
#ifndef OPENSSL_VERSION_NUMBER
#define OPENSSL_VERSION_NUMBER 0x1010000fL
#elif OPENSSL_VERSION_NUMBER < 0x10100000L
#error libevent requires the opaque BIO compatibility path
#endif
#define ssl_st SharkSslOsslSsl

/* Only bufferevent_openssl.c tests for a negative result. Keep the normal
   zero-on-failure convention for application code using the public header. */
#ifdef SHARKSSL_OSSL_LIBEVENT_TRANSPORT
#define SharkSslOsslLibevent_renegotiate(ssl) \
   (SharkSslOssl_SSL_renegotiate((ssl)) ? 1 : -1)
#undef SSL_renegotiate
#define SSL_renegotiate SharkSslOsslLibevent_renegotiate
#endif
#endif
