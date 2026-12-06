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
 *   $Id: WpaTls.c 7111 2026-12-06 22:04:33Z wini $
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

#include "WpaPrivate.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sys/random.h>

static void releaseSession(SSL_SESSION* session)
{
   if (session && !--session->refs)
   {
      if (session->native)
      {
         SharkSslSession_release(session->native, session->owner->native);
      }
      SSL_CTX_free(session->owner);
      sharkssl_clear(session, sizeof(*session));
      SHARKSSL_OSSL_FREE(session);
   }
}


SharkSslEapState* SharkSslEap_state(SSL* ssl)
{
   if (ssl && !ssl->eap)
   {
      ssl->eap = (SharkSslEapState*)SHARKSSL_OSSL_MALLOC(sizeof(*ssl->eap));
      if (ssl->eap)
      {
         memset(ssl->eap, 0, sizeof(*ssl->eap));
         ssl->eap->quiet = ssl->ctx->quietShutdown;
         ssl->eap->options = ssl->ctx->eapOptions;
      }
   }
   return ssl ? ssl->eap : NULL;
}


SharkSsl* SharkSslEap_owner(SSL* ssl)
{
   return ssl->native->sharkSsl;
}


void SharkSslEap_release(SSL* ssl)
{
   SharkSslEapState* e = ssl->eap;
   if (e)
   {
      if (e->session)
      {
         SSL_CTX_remove_session(ssl->ctx, e->session);
         releaseSession(e->session);
      }
      SharkSslOsslTrace_reset(&ssl->trace);
      sk_X509_pop_free(e->chain, X509_free);
      X509_free(e->localCert);
      X509_STORE_free(e->trust);
      SSL_CTX_free(e->identity);
      SSL_CTX_free(e->active);
      sharkssl_clear(e, sizeof(*e));
      SHARKSSL_OSSL_FREE(e);
   }
}


void SharkSslEap_releaseCtx(SSL_CTX* ctx)
{
   SSL_CTX_flush_sessions(ctx, 0);
   X509_STORE_free(ctx->eapStore);
}


int SSL_CTX_remove_session(SSL_CTX* ctx, SSL_SESSION* session)
{
   SSL_SESSION** link;
   if (!ctx || !session || session->context != ctx)
   {
      return 0;
   }
   for (link = &ctx->sessions; *link; link = &(*link)->next)
   {
      if (*link == session)
      {
         *link = session->next;
         session->next = NULL;
         session->resumable = 0;
         if (ctx->removeSession)
         {
            ctx->removeSession(ctx, session);
         }
         releaseSession(session);
         return 1;
      }
   }
   return 0;
}


void SSL_CTX_flush_sessions(SSL_CTX* ctx, long now)
{
   SSL_SESSION* session = ctx ? ctx->sessions : NULL;
   while (session)
   {
      if (!now || ctx->sessionTimeout <= 0 ||
          (now >= (long)session->created && now - (long)session->created >= ctx->sessionTimeout))
      {
         SSL_CTX_remove_session(ctx, session);
         /* A removal callback can evict another session. */
         session = ctx->sessions;
      }
      else
      {
         session = session->next;
      }
   }
}


void SSL_CTX_sess_set_remove_cb(SSL_CTX* ctx, void (*cb)(SSL_CTX*, SSL_SESSION*))
{
   if (ctx)
   {
      ctx->removeSession = cb;
   }
}


int SSL_SESSION_get_ex_new_index(long argl, void* argp, void* create, void* duplicate, void* release)
{
   static volatile long count;
   long index;
   if (argl || argp || create || duplicate || release)
   {
      return -1;
   }
   index = SHARKSSL_OSSL_ATOMIC_ADD(&count, 1) - 1;
   if (index >= SHARKSSL_OSSL_EX_DATA_SLOTS)
   {
      SHARKSSL_OSSL_ATOMIC_ADD(&count, -1);
      return -1;
   }
   return (int)index;
}


int SSL_SESSION_set_ex_data(SSL_SESSION* session, int index, void* data)
{
   if (!session || index < 0 || index >= SHARKSSL_OSSL_EX_DATA_SLOTS)
   {
      return 0;
   }
   session->data[index] = data;
   return 1;
}


void* SSL_SESSION_get_ex_data(const SSL_SESSION* session, int index)
{
   return session && index >= 0 && index < SHARKSSL_OSSL_EX_DATA_SLOTS ? session->data[index] : NULL;
}


int SSL_session_reused(const SSL* ssl)
{
   return ssl && ssl->native && ssl->ready && SharkSslCon_isResumed(ssl->native);
}


int SharkSslEap_resumedPolicy(SSL* ssl)
{
   return ssl->eap && ssl->eap->session && ssl->eap->session->resumable &&
          SharkSslCon_isResumed(ssl->native);
}


SSL_SESSION* SSL_get_session(SSL* ssl)
{
   SharkSslEapState* e;
   SSL_SESSION* session;
   SharkSslSession* native;
   if (!ssl || !ssl->ready || ssl->fatalError || !(e = ssl->eap) || !e->active)
   {
      return NULL;
   }
   session = e->session;
   if (!session)
   {
      session = (SSL_SESSION*)SHARKSSL_OSSL_MALLOC(sizeof(*session));
      if (!session)
      {
         return NULL;
      }
      memset(session, 0, sizeof(*session));
      session->refs = 2; /* The SSL and the context each hold one reference. */
      session->context = ssl->ctx;
      session->owner = e->active;
      SSL_CTX_up_ref(session->owner);
      session->controls = ssl->controls;
      session->created = baGetUnixTime();
      session->resumable = !(e->options & SSL_OP_NO_TICKET);
      session->next = ssl->ctx->sessions;
      ssl->ctx->sessions = session;
      e->session = session;
   }
   /* A TLS 1.3 ticket may arrive after Finished or replace an earlier ticket. */
   native = session->resumable ? SharkSslCon_acquireSession(ssl->native) : NULL;
   if (native)
   {
      if (session->native)
      {
         SharkSslSession_release(session->native, session->owner->native);
      }
      session->native = native;
   }
   return session;
}


static void discardSession(SSL* ssl)
{
   if (ssl->eap->session)
   {
      SSL_CTX_remove_session(ssl->ctx, ssl->eap->session);
      releaseSession(ssl->eap->session);
      ssl->eap->session = NULL;
   }
}


int SharkSslEap_begin(SSL* ssl)
{
   SharkSslEapState* e = SharkSslEap_state(ssl);
   SharkSslCon* next;
   SSL_CTX* previous = e ? e->active : NULL;
   if (previous)
   {
      SSL_CTX_up_ref(previous);
   }
   if (!e || ssl->role != SharkSsl_Client || !SharkSslEap_credentials(ssl))
   {
      SSL_CTX_free(previous);
      return 0;
   }
   next = SharkSsl_createCon(e->active->native);
   if (!next)
   {
      /* The old native connection still borrows its original coordinator. */
      if (previous && previous != e->active)
      {
         SharkSsl_terminateCon(SharkSslEap_owner(ssl), ssl->native);
         ssl->native = NULL;
      }
      SSL_CTX_free(previous);
      return 0;
   }
   if (ssl->servername && !SharkSslCon_setSNI(next, ssl->servername, (U16)strlen(ssl->servername)))
   {
      SharkSsl_terminateCon(e->active->native, next);
      SharkSsl_terminateCon(SharkSslEap_owner(ssl), ssl->native);
      ssl->native = NULL;
      SSL_CTX_free(previous);
      return 0;
   }
   SharkSsl_terminateCon(SharkSslEap_owner(ssl), ssl->native);
   ssl->native = next;
   SSL_CTX_free(previous);
   next->protocolMessage = SharkSslOsslTrace_protocol;
   next->protocolMessageArg = ssl;
   e->configured = ssl->controls;
   if (e->options & SSL_OP_NO_TLSv1_2)
   {
      if ((e->options & SSL_OP_NO_TLSv1_3) || TLS1_2_VERSION == ssl->controls.maxVersion)
      {
         return 0;
      }
      ssl->controls.minVersion = TLS1_3_VERSION;
   }
   if (e->options & SSL_OP_NO_TLSv1_3)
   {
      if (TLS1_3_VERSION == ssl->controls.minVersion)
      {
         return 0;
      }
      ssl->controls.maxVersion = TLS1_2_VERSION;
   }
   return 1;
}


void SharkSslEap_offerSession(SSL* ssl)
{
   SharkSslEapState* e = ssl->eap;
   SSL_CTX_flush_sessions(ssl->ctx, (long)baGetUnixTime());
   if (e->session && ((e->options & SSL_OP_NO_TICKET) || !e->session->resumable || e->session->owner != e->active ||
                      memcmp(&e->session->controls, &ssl->controls, sizeof(ssl->controls)) ||
                      !SharkSslCon_resumeSession(ssl->native, e->session->native)))
   {
      discardSession(ssl);
   }
}


void SharkSslEap_handshakeDone(SSL* ssl)
{
   if (ssl->eap->session && !SSL_session_reused(ssl))
   {
      /* A rejected ticket followed by a full handshake gets fresh success data. */
      discardSession(ssl);
   }
}


int SharkSslEap_clear(SSL* ssl)
{
   SharkSslEapState* e = ssl->eap;
   if (!e || !ssl->native)
   {
      return 0;
   }
   if (ssl->ready && !ssl->fatalError)
   {
      (void)SSL_get_session(ssl);
   }
   else
   {
      discardSession(ssl);
   }
   SharkSslOsslTrace_reset(&ssl->trace);
   sk_X509_pop_free(e->chain, X509_free);
   e->chain = NULL;
   X509_free(ssl->peerCertificate);
   ssl->peerCertificate = NULL;
   SHARKSSL_OSSL_FREE(ssl->peername);
   ssl->peername = NULL;
   ssl->controls = e->configured;
   ssl->ready = ssl->started = ssl->lastError = ssl->fatalError = 0;
   ssl->shutdown = ssl->closeFlushed = ssl->writeActive = ssl->needInput = 0;
   ssl->outputKind = ssl->policyChecked = ssl->policyRejected = 0;
   ssl->outputOffset = ssl->writeOffset = ssl->writeSize = ssl->recordPlainSize = 0;
   ssl->writeBuffer = NULL;
   ssl->plaintext = NULL;
   ssl->plaintextSize = 0;
   ssl->verifyResult = X509_V_OK;
   return 1;
}


int SSL_set_app_data(SSL* ssl, void* data)
{
   SharkSslEapState* e = SharkSslEap_state(ssl);
   if (e)
   {
      e->appData = data;
   }
   return e != NULL;
}


void* SSL_get_app_data(const SSL* ssl)
{
   return ssl && ssl->eap ? ssl->eap->appData : NULL;
}


int SSL_CTX_set_app_data(SSL_CTX* ctx, void* data)
{
   if (ctx)
   {
      ctx->appData = data;
   }
   return ctx != NULL;
}


void* SSL_CTX_get_app_data(const SSL_CTX* ctx)
{
   return ctx ? ctx->appData : NULL;
}


int SharkSslEap_quiet(const SSL* ssl)
{
   return ssl->eap ? ssl->eap->quiet : ssl->ctx->quietShutdown;
}


void SSL_set_quiet_shutdown(SSL* ssl, int mode)
{
   SharkSslEapState* e = SharkSslEap_state(ssl);
   if (e)
   {
      e->quiet = mode;
   }
}


void SSL_CTX_set_quiet_shutdown(SSL_CTX* ctx, int mode)
{
   if (ctx)
   {
      ctx->quietShutdown = mode;
   }
}


unsigned long SSL_set_options(SSL* ssl, unsigned long options)
{
   SharkSslEapState* e = SharkSslEap_state(ssl);
   if (e)
   {
      if (options & ~(SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2 |
                      SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TICKET))
      {
         ssl->fatalError = SSL_ERROR_SSL;
         ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      }
      e->options |= options;
   }
   return e ? e->options : 0;
}


unsigned long SSL_clear_options(SSL* ssl, unsigned long options)
{
   SharkSslEapState* e = SharkSslEap_state(ssl);
   if (e)
   {
      e->options &= ~options;
   }
   return e ? e->options : 0;
}

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int initialized;

static void seed(void)
{
   U8 bytes[SHARKSSL_SHA256_HASH_LEN + SHARKSSL_SHA256_HASH_LEN / 2];
   size_t offset = 0;
   while (offset < sizeof(bytes))
   {
      ssize_t received = getrandom(bytes + offset, sizeof(bytes) - offset, 0);
      if (received > 0)
      {
         offset += (size_t)received;
      }
      else if ((received >= 0) || (errno != EINTR))
      {
         break;
      }
   }
   initialized = (offset == sizeof(bytes)) && (0 == sharkssl_entropyEx(bytes, sizeof(bytes)));
   sharkssl_clear(bytes, sizeof(bytes));
}


/* Upstream's pre-3.0 backend has no dynamic providers. Initialize the
   statically linked SharkSSL RNG here; context creation checks the result. */
void openssl_load_legacy_provider(void)
{
   (void)pthread_once(&once, seed);
}


SSL_CTX* SharkSslEap_newCtx(const SSL_METHOD* method)
{
   if (pthread_once(&once, seed) || !initialized)
   {
      return NULL;
   }
   return SSL_CTX_new(method);
}


long SSL_CTX_set_session_cache_mode(SSL_CTX* ctx, long mode)
{
   long previous;
   if (!ctx || (mode != SSL_SESS_CACHE_OFF && mode != SSL_SESS_CACHE_SERVER))
   {
      return -1;
   }
   previous = ctx->cacheMode;
   ctx->cacheMode = mode;
   return previous;
}


unsigned long SSL_CTX_set_options(SSL_CTX* ctx, unsigned long options)
{
   if (!ctx)
   {
      return 0;
   }
   if (options & ~(SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_TLSv1_2 |
                   SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TICKET))
   {
      ctx->invalidSettings = 1;
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   ctx->eapOptions |= options;
   return ctx->eapOptions;
}


unsigned long SSL_CTX_clear_options(SSL_CTX* ctx, unsigned long options)
{
   if (!ctx)
   {
      return 0;
   }
   ctx->eapOptions &= ~options;
   return ctx->eapOptions;
}


int SSL_CTX_set_num_tickets(SSL_CTX* ctx, size_t count)
{
   /* This client-only context cannot issue server tickets. */
   return ctx && !count;
}


int SSL_CTX_set_session_id_context(SSL_CTX* ctx, const unsigned char* id, unsigned int len)
{
   (void)ctx;
   (void)id;
   (void)len;
   return 0; /* Server session-ID contexts require a server build. */
}


int SSL_set_session_id_context(SSL* ssl, const unsigned char* id, unsigned int len)
{
   return SSL_CTX_set_session_id_context(ssl ? ssl->ctx : NULL, id, len);
}


int SSL_get_security_level(const SSL* ssl)
{
   (void)ssl;
   /* P-256, AES-GCM and the configured certificate policy meet level 2. */
   return SHARKSSL_EAP_SECURITY_LEVEL;
}


void SSL_set_security_level(SSL* ssl, int level)
{
   if (ssl && level != SHARKSSL_EAP_SECURITY_LEVEL)
   {
      ssl->fatalError = SSL_ERROR_SSL;
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}


static int groupList(const char* names)
{
   return names && (!strcmp(names, "P-256") || !strcmp(names, "prime256v1") || !strcmp(names, "secp256r1"));
}


int SSL_set1_curves_list(SSL* ssl, const char* names)
{
   return ssl && !ssl->started && groupList(names);
}


int SSL_CTX_set1_curves_list(SSL_CTX* ctx, const char* names)
{
   return ctx && groupList(names);
}


char* SSL_get_shared_ciphers(const SSL* ssl, char* buffer, int capacity)
{
   /* OpenSSL only returns a list on the server. */
   (void)ssl;
   (void)buffer;
   (void)capacity;
   return NULL;
}
