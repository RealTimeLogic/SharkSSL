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
 *   $Id: SharkSslOsslTlsInspect.c 7111 2026-12-06 22:04:33Z wini $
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

#include "SharkSslOsslTls.h"
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#include "SharkSslOsslX509.h"
#include "SharkSslOsslCmsStore.h"
#include "SharkSslCon.h"
#include <openssl/pem.h>

void SSL_set_msg_callback(SSL* ssl, SharkSslOsslMsgCallback cb)
{
   if (ssl)
   {
      ssl->trace.message = cb;
   }
}


void SSL_CTX_set_msg_callback_arg(SSL_CTX* ctx, void* arg)
{
   if (ctx) ctx->messageArg = arg;
}

void SSL_set_msg_callback_arg(SSL* ssl, void* arg)
{
   if (ssl)
   {
      ssl->trace.messageArg = arg;
   }
}


size_t SSL_get_finished(const SSL* ssl, void* data, size_t capacity)
{
   return SharkSslOsslTrace_finished(ssl, data, capacity, 1);
}


size_t SSL_get_peer_finished(const SSL* ssl, void* data, size_t capacity)
{
   return SharkSslOsslTrace_finished(ssl, data, capacity, 0);
}

#if SHARKSSL_SSL_SERVER_CODE || SHARKSSL_ENABLE_SESSION_CACHE || SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH || !SHARKSSL_ENABLE_PROTOCOL_MESSAGE_HOOK || !SHARKSSL_OSSL_ENABLE_CMS_READER
#error Select the client-only protocol inspection profile with native certificate DER and protocol messages
#endif

/* TLS handshake certificate lists use a three-byte length in both versions. */
static size_t size24(const U8* data)
{
   return ((size_t)data[0] << 16) | ((size_t)data[1] << 8) | data[2];
}

static int readCertificates(SSL* ssl, int version, const U8* p, size_t left)
{
   if (version == TLS1_3_VERSION)
   {
      if (!left || p[0] >= left) return 0;
      size_t skip = 1 + p[0];
      p += skip;
      left -= skip;
   }
   if (left < 3 || size24(p) != left - 3) return 0;
   p += 3;
   left -= 3;
   STACK_OF(X509)* chain = sk_X509_new_null();
   if (!chain) return 0;
   while (left)
   {
      if (left < 3) goto invalid;
      size_t length = size24(p);
      left -= 3;
      p += 3;
      if (!length || length > left) goto invalid;
      BIO* bio = BIO_new_mem_buf(p, (int)length);
      X509* cert = bio ? d2i_X509_bio(bio, NULL) : NULL;
      int complete = bio && BIO_pending(bio) == 0;
      BIO_free(bio);
      if (!complete || !cert || !sk_X509_push(chain, cert))
      {
         X509_free(cert);
         goto invalid;
      }
      left -= length;
      p += length;
      if (version == TLS1_3_VERSION)
      {
         if (left < 2) goto invalid;
         size_t skip = 2 + ((size_t)p[0] << 8) + p[1];
         if (skip > left) goto invalid;
         p += skip;
         left -= skip;
      }
   }
   sk_X509_pop_free(ssl->presented, X509_free);
   ssl->presented = chain;
   return 1;
invalid:
   sk_X509_pop_free(chain, X509_free);
   return 0;
}

void SharkSslOsslTls_observeHandshake(SSL* ssl, int version, const U8* data, size_t length)
{
   if (data[0] == SHARKSSL_HANDSHAKETYPE_CERTIFICATE)
   {
      if (!readCertificates(ssl, version, data + 4, length - 4))
         ssl->chainError = 1;
   }
   else if (data[0] == SHARKSSL_HANDSHAKETYPE_SERVER_HELLO && length >= 39)
   {
      unsigned int n = data[38];
      if (n <= sizeof(ssl->sessionId) && n <= length - 39)
      {
         ssl->sessionIdLen = n;
         memcpy(ssl->sessionId, data + 39, n);
      }
   }
}

int SharkSslOsslTls_verifiedChain(SSL* ssl, const SharkSslCertInfo* leaf)
{
   STACK_OF(X509)* chain = sk_X509_new_null();
   if (!chain) return 0;
   for (const SharkSslCertInfo* cert = leaf; cert; cert = cert->parent)
   {
      X509* copy = SharkSslOsslX509_fromCertInfo(cert, cert == leaf);
      if (!copy || !sk_X509_push(chain, copy))
      {
         X509_free(copy);
         sk_X509_pop_free(chain, X509_free);
         return 0;
      }
   }
   sk_X509_pop_free(ssl->verified, X509_free);
   ssl->verified = chain;
   return 1;
}

STACK_OF(X509)* SSL_get_peer_cert_chain(const SSL* ssl)
{
   return ssl && ssl->ready && !ssl->chainError ? ssl->presented : NULL;
}
STACK_OF(X509)* SSL_get0_verified_chain(const SSL* ssl)
{
   return ssl && ssl->ready && !ssl->chainError ? ssl->verified : NULL;
}

/* Metadata from a completed full handshake. This cache-disabled profile
   never issues a resumable handle or exposes the TLS 1.3 legacy session ID. */
struct SharkSslOsslSession
{
   unsigned char id[32];
   unsigned int length;
   long created, timeout;
};

SSL_SESSION* SSL_get1_session(SSL* ssl)
{
   if (!ssl || !ssl->ready) return NULL;
   SSL_SESSION* session = OPENSSL_zalloc(sizeof(*session));
   if (session)
   {
      session->created = ssl->sessionTime;
      session->timeout = ssl->sessionTimeout;
      if (SSL_version(ssl) == TLS1_2_VERSION)
      {
         session->length = ssl->sessionIdLen;
         memcpy(session->id, ssl->sessionId, session->length);
      }
   }
   return session;
}
void SSL_SESSION_free(SSL_SESSION* session)
{
   OPENSSL_free(session);
}
const unsigned char* SSL_SESSION_get_id(const SSL_SESSION* session, unsigned int* length)
{
   if (length) *length = session ? session->length : 0;
   return session ? session->id : NULL;
}
long SSL_SESSION_get_time(const SSL_SESSION* session)
{
   return session ? session->created : 0;
}
long SSL_SESSION_get_timeout(const SSL_SESSION* session)
{
   return session ? session->timeout : 0;
}
int SSL_set_session(SSL* ssl, SSL_SESSION* session)
{
   if (ssl && !ssl->started && !session) return 1;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
int SSL_CTX_set_session_id_context(SSL_CTX* ctx, const unsigned char* id, unsigned int length)
{
   /* The server-only namespace has no effect on a client without a cache. */
   return ctx && length <= 32 && (!length || id);
}
long SSL_CTX_sess_connect(SSL_CTX* ctx)
{
   return ctx ? SHARKSSL_OSSL_ATOMIC_ADD(&ctx->connects, 0) : 0;
}
long SSL_CTX_sess_connect_good(SSL_CTX* ctx)
{
   return ctx ? SHARKSSL_OSSL_ATOMIC_ADD(&ctx->connectsGood, 0) : 0;
}
void SSL_CTX_set_post_handshake_auth(SSL_CTX* ctx, int enabled)
{
   if (ctx) ctx->requirePostAuth = enabled != 0;
}
void SSL_set_post_handshake_auth(SSL* ssl, int enabled)
{
   if (ssl && !ssl->started) ssl->requirePostAuth = enabled != 0;
}
SSL_CTX* SSL_set_SSL_CTX(SSL* ssl, SSL_CTX* ctx)
{
   if (!ssl || !ctx) return NULL;
   if (ssl->ctx == ctx) return ctx;
   /* Changing credentials on an active connection needs native identity
      selection. Make a failed change visible even to callers ignoring NULL. */
   if (ssl->started) goto unavailable;
   SSL* replacement = SSL_new(ctx);
   if (!replacement) goto unavailable;
   if (ssl->native && !replacement->native) SSL_set_connect_state(replacement);
   if ((ssl->native && !replacement->native) || replacement->fatalError)
   {
      SSL_free(replacement);
      goto unavailable;
   }
   SSL_CTX* old = ssl->ctx;
   SharkSslCon* oldCon = ssl->native;
   SharkSsl_Role oldRole = ssl->role;
   ssl->ctx = ctx;
   ssl->native = replacement->native;
   ssl->role = replacement->role;
   replacement->ctx = old;
   replacement->native = oldCon;
   replacement->role = oldRole;
   SSL_free(replacement);
   if (ssl->native && ssl->servername &&
       !SharkSslCon_setSNI(ssl->native, ssl->servername, (U16)strlen(ssl->servername)))
      goto unavailable;
   return ctx;
unavailable:
   ssl->lastError = ssl->fatalError = SSL_ERROR_SSL;
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return NULL;
}
#endif
