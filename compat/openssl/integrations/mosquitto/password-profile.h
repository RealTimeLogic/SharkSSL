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
 *   $Id: password-profile.h 7075 2026-12-03 03:26:20Z wini $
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

/* Password-file Base64 filters are unavailable in this certificate profile.
   The upstream decoder rejects a missing filter and removes the password entry. */
#include <openssl/bio.h>
#define BIO_f_base64() ((const BIO_METHOD*)0)
#define BIO_FLAGS_BASE64_NO_NL 0x100
static inline void mosq_tls_filter_flags(BIO* b, int flags)
{
   if (b) BIO_set_flags(b, flags);
}
static inline BIO* mosq_tls_filter_push(BIO* filter, BIO* sink)
{
   BIO_free(sink);
   return filter;
}
#undef BIO_set_flags
#define BIO_set_flags mosq_tls_filter_flags
#define BIO_push mosq_tls_filter_push
#define BIO_free_all BIO_free
