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
 *   $Id: SharkSslOsslExample.h 7050 2026-12-01 19:13:16Z wini $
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

//! [example-interfaces]
/*
 * Shared diagnostic and startup interfaces for the OpenSSL compatibility
 * examples. SharkSslOsslExample.c implements diagnostics; the application
 * supplies startup, with HostStartup.c provided for Windows and Linux.
 *
 * What you learn: keep reporting helpers reusable and platform initialization
 * separate from the TLS exchange. The declarations retain C linkage in C++.
 */

#ifndef SHARKSSL_OSSL_EXAMPLE_H
#define SHARKSSL_OSSL_EXAMPLE_H
#include <stddef.h>
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/ssl.h>
#endif
/* Keep C linkage when an example's main file is compiled as C++ while
   the shared helper implementation is still compiled as C. */
#ifdef __cplusplus
extern "C" {
#endif
/* operation is a borrowed, null-terminated step name. Report it and drain
   this thread's adapter error queue; return 1 for a failure exit status. */
int SharkSslOsslExample_error(const char* operation);
/* name labels size bytes of borrowed data. Hex output handles binary values;
   use it for public results or demonstration inputs, not production keys. */
void SharkSslOsslExample_hex(const char* name, const unsigned char* data, size_t size);

#if SHARKSSL_OSSL_HAS_TLS
/* Borrow two configured contexts and a nonempty, NUL-terminated server name.
   The client must enable SSL_VERIFY_PEER and load its trust anchors; the server
   must load its identity. Initialize entropy and UTC before calling. This
   in-memory example creates/frees its SSL objects but leaves contexts alive.
   Return 0 after a verified exchange and orderly close, or 1 on failure. */
int SharkSslOsslTlsExample_run(SSL_CTX* clientCtx, SSL_CTX* serverCtx,
                            const char* hostname);
#endif

/* TLS only: supply this function and return 1 when ready, or 0 on failure.
   Seed the native random-number generator with unpredictable input so TLS
   keys cannot be guessed. Provide initialized, advancing UTC time through
   the selected port so certificate dates can be checked. Creating an SSL
   context does neither. The prepared release supplies a desktop HostStartup.c;
   a board application provides these services for its own platform. */
int SharkSslOsslExample_startup(void);
#ifdef __cplusplus
}
#endif
#endif
//! [example-interfaces]
