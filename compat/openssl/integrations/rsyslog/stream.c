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
 *   $Id: stream.c 7089 2026-12-04 02:51:11Z gianluca $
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

#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include "SharkSslOsslExample.h"

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static int seeded;

static void seed(void)
{
   seeded = SharkSslOsslExample_startup();
}

int Rsyslog_tls_init(void)
{
   return pthread_once(&init_once, seed) == 0 && seeded;
}

SSL_CTX *Rsyslog_new_context(const SSL_METHOD *method)
{
   return Rsyslog_tls_init() ? SSL_CTX_new(method) : NULL;
}

static int reject_policy(int ok, X509_STORE_CTX *store)
{
   (void)ok;
   X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
   return 0;
}

void Rsyslog_reject_context(SSL_CTX *ctx)
{
   SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, reject_policy);
}

SSL *Rsyslog_new_session(SSL_CTX *ctx)
{
   if(ctx && SSL_CTX_get_verify_callback(ctx) != reject_policy)
      return SSL_new(ctx);
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return NULL;
}

void Rsyslog_reject_depth(SSL *ssl, int depth)
{
   (void)depth;
   SSL_set_verify(ssl, SSL_VERIFY_PEER, reject_policy);
}

/* The snapshot does not preserve the full, ordered distinguished name.
   Return an empty name so a DNS allow-list is matched by X509_check_host.
   Never authorize a textual DN reconstructed from partial metadata. */
char *Rsyslog_name(const X509_NAME *name, char *buffer, int size)
{
   (void)name;
   if(!buffer)
      buffer = OPENSSL_malloc(1);
   else if(size <= 0)
      return NULL;
   if(buffer)
      buffer[0] = 0;
   return buffer;
}

