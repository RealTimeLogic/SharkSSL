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
 *   $Id: SharkSslOsslPaho.h 7051 2026-12-01 21:43:08Z wini $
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
 *   Opt-in Eclipse Paho MQTT C profile.
 */

#ifndef _SharkSslOsslPaho_h
#define _SharkSslOsslPaho_h

/* Include only when compiling Paho consumers. Select its modern hostname
   and ALPN paths without advertising an OpenSSL version in the usual headers. */
#ifndef OPENSSL_VERSION_NUMBER
#define OPENSSL_VERSION_NUMBER 0x1010000fL
#elif OPENSSL_VERSION_NUMBER != 0x1010000fL
#error Conflicting OpenSSL version selection for the Paho compatibility profile
#endif
#ifndef OPENSSL_NO_PSK
#define OPENSSL_NO_PSK
#endif
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#if !SHARKSSL_OSSL_ENABLE_TRACE_STUBS || !SHARKSSL_OSSL_ENABLE_SOCKET || \
    !SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS || \
    (!SHARKSSL_OSSL_PSA_CLIENT && (!SHARKSSL_OSSL_HAS_PEM_FILES || !SHARKSSL_OSSL_HAS_EVP_HASH))
#error Select Paho sockets, trace hooks, default trust and the hosted or PSA client profile
#endif

/* The coordinator has no session cache. Paho already falls back to a new
   authenticated handshake when there is no saved session. */
typedef struct SharkSslOsslSession SSL_SESSION;
#define SSL_get1_session SharkSslOsslPaho_get1_session
#define SSL_SESSION_free SharkSslOsslPaho_session_free
#define SSL_set_session SharkSslOsslPaho_set_session
#define SharkSslOsslPaho_get1_session(ssl) ((void)(ssl), (SSL_SESSION*)0)
#define SharkSslOsslPaho_session_free(session) ((void)(session))
/* Evaluate both arguments once, including the session when ssl is NULL. */
#define SharkSslOsslPaho_set_session(ssl, session) \
   ((ssl) != NULL ? (int)((session) == NULL) : ((void)(session), 0))

/* Paho requests an index at startup even with PSK compiled out. OpenSSL
   uses -1 for an unavailable index and NULL for unavailable data. */
#define SSL_get_ex_new_index(l, p, n, d, f) (-1)
#define SSL_CTX_get_ex_data SharkSslOsslPaho_CTX_get_ex_data
#define SharkSslOsslPaho_CTX_get_ex_data(ctx, index) \
   ((void)(ctx), (void)(index), (void*)0)

#endif
