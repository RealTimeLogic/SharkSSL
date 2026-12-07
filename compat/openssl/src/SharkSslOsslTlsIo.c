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
 *   $Id: SharkSslOsslTlsIo.c 7115 2026-12-07 11:27:20Z gianluca $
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
 *   TLS BIO adapter.
 */

#include "SharkSslOsslTls.h"
#include <SharkSslEx.h>
#include "SharkSslOsslX509.h"

#if !SHARKSSL_CHECK_DATE || !SHARKSSL_ENABLE_INFO_API
#error The TLS adapter requires dates and certificate information
#endif
#if SHARKSSL_ENABLE_SECURE_RENEGOTIATION || SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH
#error Renegotiation and post-handshake authentication are outside this subset
#endif

enum
{
   SHARKSSL_OSSL_TLS_HANDSHAKE = 1,
   SHARKSSL_OSSL_TLS_APPLICATION,
   SHARKSSL_OSSL_TLS_CLOSE,
   SHARKSSL_OSSL_TLS_ALERT
};

static int failReason(SSL* ssl, int error, int reason)
{
   if (!ssl->fatalError)
   {
      ERR_raise(ERR_LIB_SSL, reason);
   }
   ssl->lastError = ssl->fatalError = error;
   return 0;
}

static int fail(SSL* ssl, int error)
{
   return failReason(ssl, error, SHARKSSL_OSSL_R_TLS_FAILURE);
}

static int validVerify(SharkSsl_Role role, int mode, SSL_verify_cb callback);

#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
static int checkChain(void* arg, const SharkSslCertInfo* leaf, U8 trustedCA);
#endif

#if SHARKSSL_ENABLE_KEYLOG && (!SHARKSSL_PSA_CONSUMER)
void SSL_CTX_set_keylog_callback(SSL_CTX* ctx, SSL_CTX_keylog_cb_func callback)
{
   if (ctx)
   {
      ctx->keyLog = callback;
   }
}


SSL_CTX_keylog_cb_func SSL_CTX_get_keylog_callback(const SSL_CTX* ctx)
{
   return ctx ? ctx->keyLog : NULL;
}


static char* keyLogHex(char* out, const U8* bytes, size_t count)
{
   static const char digits[] = "0123456789abcdef";
   while (count--)
   {
      U8 byte = *bytes++;
      *out++ = digits[byte >> 4];
      *out++ = digits[byte & 15];
   }
   return out;
}


static void keyLogLine(void* arg, const char* label, const U8* random, const U8* secret, U16 len)
{
   SSL* ssl = (SSL*)arg;
   /* The longest supported label, two spaces, random, and at most a SHA-384 secret. */
   char line[sizeof("SERVER_HANDSHAKE_TRAFFIC_SECRET  ") + 2 * (SSL3_RANDOM_SIZE + SHARKSSL_SHA384_HASH_LEN)];
   size_t labelLen = strlen(label);
   char* out;
   if (!ssl->ctx->keyLog || labelLen + 3 + 2 * (SSL3_RANDOM_SIZE + len) > sizeof(line))
   {
      return;
   }
   memcpy(line, label, labelLen);
   line[labelLen] = ' ';
   out = keyLogHex(line + labelLen + 1, random, SSL3_RANDOM_SIZE);
   *out++ = ' ';
   *keyLogHex(out, secret, len) = 0;
   ssl->ctx->keyLog(ssl, line);
   sharkssl_clear(line, sizeof(line));
}
#endif


static int begin(SSL* ssl)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return 0;
   }
   ssl->lastError = ssl->fatalError;
   if (ssl->fatalError)
   {
      return 0;
   }
   if (!ssl->native)
   {
      ssl->lastError = SSL_ERROR_SSL;
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!ssl->rbio || !ssl->wbio)
   {
      return failReason(ssl, SSL_ERROR_SSL, SSL_R_BIO_NOT_SET);
   }
   if (!ssl->started)
   {
#if SHARKSSL_OSSL_ENABLE_EAP
      if (!SharkSslEap_begin(ssl))
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
#endif
      #if SHARKSSL_ENABLE_KEYLOG && (!SHARKSSL_PSA_CONSUMER)
      if (ssl->ctx->keyLog)
      {
         SharkSslCon_setKeyLogCallback(ssl->native, keyLogLine, ssl);
      }
      #endif
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      if (ssl->requirePostAuth)
         return failReason(ssl, SSL_ERROR_SSL, ERR_R_UNSUPPORTED);
      SharkSslOsslTrace_attach(ssl);
      SHARKSSL_OSSL_ATOMIC_ADD(&ssl->ctx->connects, 1);
#endif
      ssl->started = 1;
      if (!validVerify(ssl->role, ssl->verifyMode, NULL))
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
      if ((ssl->verifyMode & SSL_VERIFY_PEER) || ssl->verifyCallback)
      {
         ssl->verifyHook.verify = checkChain;
         ssl->verifyHook.arg = ssl;
         if (!SharkSslCon_setCertVerifyHook(ssl->native, &ssl->verifyHook))
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
      }
#endif
      if (!SharkSslOsslTls_applyControls(ssl) || !SharkSslOsslTls_applyALPN(ssl))
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
#if SHARKSSL_OSSL_ENABLE_EAP
      /* SharkSSL locks the protocol selection once a session is attached. */
      SharkSslEap_offerSession(ssl);
#endif
#if SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH && (SHARKSSL_ENABLE_RSA || SHARKSSL_ENABLE_ECDSA)
      if (ssl->role == SharkSsl_Server && (ssl->verifyMode & SSL_VERIFY_PEER) &&
          !SharkSslCon_requestClientCertEx(ssl->native, NULL, 0))
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
      /* NULL leaves advertised CA names empty. Native verification still uses
         the owning context's trust store; loading trust does not advertise it. */
#endif
   }
   return 1;
}

static int bioFailure(SSL* ssl, BIO* bio, int reading)
{
   if (BIO_should_retry(bio))
   {
      if (BIO_should_read(bio))
      {
         ssl->lastError = SSL_ERROR_WANT_READ;
         return 0;
      }
      if (BIO_should_write(bio))
      {
         ssl->lastError = SSL_ERROR_WANT_WRITE;
         return 0;
      }
   }
   if (reading && BIO_eof(bio))
   {
      return failReason(ssl, SSL_ERROR_SSL, SSL_R_UNEXPECTED_EOF_WHILE_READING);
   }
   return failReason(ssl, SSL_ERROR_SYSCALL, SHARKSSL_OSSL_R_IO_FAILURE);
}

/* Only call handshake getters after the native Handshake result. The native
   input buffer's temporary length is also used for decrypted application data. */
static int flushOutput(SSL* ssl)
{
   while (ssl->outputKind)
   {
      const U8* data;
      size_t length;
      size_t sent = 0;
      int ok;
      int kind = ssl->outputKind;
      if (kind == SHARKSSL_OSSL_TLS_HANDSHAKE)
      {
         length = SharkSslCon_getHandshakeDataLen(ssl->native);
         if (ssl->outputOffset > length)
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
         data = length ? SharkSslCon_getHandshakeData(ssl->native) + ssl->outputOffset : NULL;
         length -= ssl->outputOffset;
      }
      else
      {
         length = SharkSslCon_getEncDataLen(ssl->native);
         if (ssl->outputOffset > length)
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
         data = SharkSslCon_getEncData(ssl->native) + ssl->outputOffset;
         length -= ssl->outputOffset;
      }
      if (length)
      {
         ok = BIO_write_ex(ssl->wbio, data, length, &sent);
         if (sent > length || (!ok && sent) || (ok && !sent))
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
         if (kind == SHARKSSL_OSSL_TLS_HANDSHAKE)
         {
            /* Keep the native flight stationary across partial BIO writes.
               Native TLS 1.2 GCM partial acknowledgments can realign outBuf
               before moving its unread suffix. Acknowledge only a full flight. */
            ssl->outputOffset += sent;
            if (sent == length)
            {
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
               SharkSslOsslTrace_sent(ssl, SharkSslCon_getHandshakeData(ssl->native), ssl->outputOffset);
#endif
               SharkSslCon_setHandshakeDataSent(ssl->native, (U16)ssl->outputOffset);
               ssl->outputOffset = 0;
            }
         }
         else
         {
            ssl->outputOffset += sent;
         }
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
         if (kind != SHARKSSL_OSSL_TLS_HANDSHAKE && sent == length)
         {
            SharkSslOsslTrace_sent(ssl, SharkSslCon_getEncData(ssl->native), ssl->outputOffset);
         }
#endif
         if (!ok)
         {
            return bioFailure(ssl, ssl->wbio, 0);
         }
         continue;
      }
      if (BIO_flush(ssl->wbio) <= 0)
      {
         return bioFailure(ssl, ssl->wbio, 0);
      }
      ssl->outputKind = 0;
      ssl->outputOffset = 0;
      if (kind == SHARKSSL_OSSL_TLS_APPLICATION)
      {
         ssl->writeOffset += ssl->recordPlainSize;
         ssl->recordPlainSize = 0;
      }
      else if (kind == SHARKSSL_OSSL_TLS_CLOSE)
      {
         ssl->closeFlushed = 1;
      }
      else if (kind == SHARKSSL_OSSL_TLS_ALERT)
      {
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
         if (ssl->policyRejected)
         {
            return failReason(ssl, SSL_ERROR_SSL, SSL_R_CERTIFICATE_VERIFY_FAILED);
         }
#endif
         return failReason(ssl, SSL_ERROR_SSL,
            1000 + SharkSslCon_getAlertDescription(ssl->native));
      }
   }
   return 1;
}



int SSL_get_ex_data_X509_STORE_CTX_idx(void)
{
   return 0;
}

void* X509_STORE_CTX_get_ex_data(const X509_STORE_CTX* store, int idx)
{
   return store && idx == SSL_get_ex_data_X509_STORE_CTX_idx() ? store->ssl : NULL;
}

X509* X509_STORE_CTX_get_current_cert(const X509_STORE_CTX* store)
{
   return store->current;
}

int X509_STORE_CTX_get_error_depth(const X509_STORE_CTX* store)
{
   return store->depth;
}

int X509_STORE_CTX_get_error(const X509_STORE_CTX* store)
{
   return store->error;
}

void X509_STORE_CTX_set_error(X509_STORE_CTX* store, int error)
{
   store->error = error;
}

static int dateError(const SharkSslCertInfo* cert, BaTime now)
{
   BaTime from = sharkParseCertTime(cert->timeFrom, cert->timeFromLen);
   BaTime to = sharkParseCertTime(cert->timeTo, cert->timeToLen);
   if (!from)
   {
      return X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD;
   }
   if (!to)
   {
      return X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD;
   }
   if ((U64)from > (U64)now + 86400U)
   {
      return X509_V_ERR_CERT_NOT_YET_VALID;
   }
   return to < now ? X509_V_ERR_CERT_HAS_EXPIRED : X509_V_OK;
}

static int verifyPeer(SSL* ssl, const SharkSslCertInfo* cert, int trustedCA)
{
   const SharkSslCertInfo* iter;
   BaTime now = baGetUnixTime();
   if (!cert)
   {
      return X509_V_ERR_CERT_REJECTED;
   }
   if (!trustedCA)
   {
      return X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
   }
   for (iter = cert; iter; iter = iter->parent)
   {
      int error;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      X509* current = SharkSslOsslX509_fromCertInfo(iter, iter == cert);
      if (!current)
      {
         return X509_V_ERR_OUT_OF_MEM;
      }
      int allowed = SharkSslOsslX509_security(current, ssl->controls.securityLevel, iter == cert, !iter->parent);
      X509_free(current);
      if (!allowed)
      {
         return X509_V_ERR_APPLICATION_VERIFICATION;
      }
#endif
      if (iter != cert && !iter->parent)
      {
         break; /* The final trust anchor is exempt from date checks. */
      }
      error = dateError(iter, now);
      if (error)
      {
         return error;
      }
   }
   return SharkSslOsslX509_checkPeerIdentity(cert, &ssl->verifyParam, &ssl->peername);
}

#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
/* Continuing after an error preserves the diagnostic unless the application
   explicitly changes it. Each subsequent check receives its own preverify_ok. */
static int notifyVerify(X509_STORE_CTX* store, int error)
{
   if (error)
   {
      store->error = error;
   }
   if (store->ssl->verifyCallback(error == X509_V_OK, store))
   {
      return 1;
   }
   if (store->error == X509_V_OK)
   {
      store->error = X509_V_ERR_APPLICATION_VERIFICATION;
   }
   return 0;
}

static int checkChain(void* arg, const SharkSslCertInfo* leaf, U8 trustedCA)
{
   SSL* ssl = (SSL*)arg;
   int accepted;
   ssl->policyChecked = 1;
   if (ssl->verifyCallback)
   {
      const SharkSslCertInfo* cert;
      const SharkSslCertInfo** chain;
      X509_STORE_CTX store = {0};
      store.ssl = ssl;
      BaTime now = baGetUnixTime();
      int count = 0;
      /* SharkSSL links from leaf to issuer. Index the transient chain once
         to notify from the highest issuer to the leaf without recursion. */
      for (cert = leaf; cert; cert = cert->parent)
      {
         count++;
      }
      chain = (const SharkSslCertInfo**)SHARKSSL_OSSL_MALLOC(sizeof(*chain) * count);
      if (!chain)
      {
         ssl->verifyResult = X509_V_ERR_OUT_OF_MEM;
         ssl->policyRejected = 1;
         return 0;
      }
      count = 0;
      for (cert = leaf; cert; cert = cert->parent)
      {
         chain[count++] = cert;
      }
      accepted = 1;
      while (count && accepted)
      {
         store.depth = --count;
         cert = chain[count];
#if SHARKSSL_OSSL_ENABLE_EAP
         store.current = SharkSslEap_verifyCert(ssl, leaf, store.depth);
#else
         store.current = SharkSslOsslX509_fromCertInfo(cert, cert == leaf);
#endif
         if (!store.current)
         {
            store.error = X509_V_ERR_OUT_OF_MEM;
            ssl->policyRejected = 1;
            accepted = 0;
            break;
         }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
         if (!SharkSslOsslX509_security(store.current, ssl->controls.securityLevel, cert == leaf, !cert->parent && trustedCA))
         {
            store.error = X509_V_ERR_APPLICATION_VERIFICATION;
            X509_free(store.current);
            ssl->policyRejected = 1;
            accepted = 0;
            break;
         }
#endif
         if (!cert->parent && !trustedCA)
         {
            accepted = notifyVerify(&store, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
         }
         if (accepted && (cert == leaf || cert->parent || !trustedCA))
         {
            int error = dateError(cert, now);
            if (error)
            {
               accepted = notifyVerify(&store, error);
            }
         }
         if (accepted && cert == leaf)
         {
            int error = SharkSslOsslX509_checkPeerIdentity(cert, &ssl->verifyParam, &ssl->peername);
            if (error)
            {
               accepted = notifyVerify(&store, error);
            }
         }
         if (accepted)
         {
            accepted = notifyVerify(&store, X509_V_OK);
         }
         X509_free(store.current);
      }
      SHARKSSL_OSSL_FREE(chain);
      ssl->verifyResult = store.error;
   }
   else
   {
      ssl->verifyResult = verifyPeer(ssl, leaf, trustedCA);
      accepted = ssl->verifyResult == X509_V_OK;
   }
   if (!accepted && (ssl->verifyMode & SSL_VERIFY_PEER))
   {
      ssl->policyRejected = 1;
   }
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (accepted && trustedCA && !SharkSslOsslTls_verifiedChain(ssl, leaf))
      ssl->chainError = 1;
#endif
   return !ssl->policyRejected;
}
#endif

static int finishHandshake(SSL* ssl)
{
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (ssl->trace.traceError)
   {
      return fail(ssl, SSL_ERROR_SSL);
   }
#endif
   if (!ssl->ready && SharkSslCon_isHandshakeComplete(ssl->native))
   {
      if (!SharkSslOsslTls_checkControls(ssl))
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
      if (ssl->role == SharkSsl_Client || (ssl->verifyMode & SSL_VERIFY_PEER))
      {
         const SharkSslCertInfo* cert = SharkSslCon_getCertInfo(ssl->native);
         if (!cert && ssl->role == SharkSsl_Server && SharkSslCon_receivedEmptyCertificate(ssl->native))
         {
            if (ssl->verifyMode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
            {
               return failReason(ssl, SSL_ERROR_SSL, SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
            }
         }
         else
         {
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
            /* A waived error remains visible on a successful handshake. Do
               not rerun that decision. Still fail closed on lost metadata. */
#if SHARKSSL_OSSL_ENABLE_EAP
            if (cert && !ssl->policyChecked && SharkSslEap_resumedPolicy(ssl))
            {
               /* Reapply the current EAP policy to the authenticated, retained chain. */
               if (!checkChain(ssl, cert, SharkSslCon_trustedCA(ssl->native)))
               {
                  return failReason(ssl, SSL_ERROR_SSL, SSL_R_CERTIFICATE_VERIFY_FAILED);
               }
            }
#endif
            if (cert && ssl->verifyHook.verify && !ssl->policyChecked)
            {
               /* A retained certificate alone cannot stand in for the
                  current certificate policy. */
               ssl->verifyResult = X509_V_ERR_CERT_REJECTED;
               return failReason(ssl, SSL_ERROR_SSL, SSL_R_CERTIFICATE_VERIFY_FAILED);
            }
            if (!cert || !ssl->policyChecked)
#endif
            {
               ssl->verifyResult = verifyPeer(ssl, cert, SharkSslCon_trustedCA(ssl->native));
               if (ssl->verifyMode & SSL_VERIFY_PEER && ssl->verifyResult != X509_V_OK)
               {
                  return failReason(ssl, SSL_ERROR_SSL, SSL_R_CERTIFICATE_VERIFY_FAILED);
               }
            }
         }
      }
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      SHARKSSL_OSSL_ATOMIC_ADD(&ssl->ctx->connectsGood, 1);
      ssl->sessionTime = (long)baGetUnixTime();
#endif
      ssl->ready = 1;
#if SHARKSSL_OSSL_ENABLE_EAP
      SharkSslEap_handshakeDone(ssl);
#endif
   }
   return 1;
}

/* Pump until handshake completion, one plaintext record, close, or BIO retry.
   Cached plaintext and pending ciphertext must outlive their next caller. */
static int pump(SSL* ssl, int handshakeOnly)
{
   for (;;)
   {
      SharkSslCon_RetVal state;
      size_t received = 0;
      if (!flushOutput(ssl) || !finishHandshake(ssl))
      {
         return 0;
      }
      if ((handshakeOnly && ssl->ready) || ssl->plaintextSize)
      {
         return 1;
      }
      if (ssl->shutdown & SSL_RECEIVED_SHUTDOWN)
      {
         ssl->lastError = SSL_ERROR_ZERO_RETURN;
         return 0;
      }
      if (ssl->needInput)
      {
         size_t capacity = SharkSslCon_getBufLen(ssl->native);
         int ok;
         if (!capacity)
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
         ok = SharkSslOsslTls_readInput(ssl, SharkSslCon_getBuf(ssl->native),
                                        capacity, &received);
         if (received > capacity || (!ok && received) || (ok && !received))
         {
            return fail(ssl, SSL_ERROR_SSL);
         }
         if (!ok)
         {
            return bioFailure(ssl, ssl->rbio, 1);
         }
         ssl->needInput = 0;
      }
      state = SharkSslCon_decrypt(ssl->native, (U16)received);
      switch (state)
      {
         case SharkSslCon_NeedMoreData:
            ssl->needInput = 1;
            break;
         case SharkSslCon_Handshake:
            ssl->outputKind = SHARKSSL_OSSL_TLS_HANDSHAKE;
            break;
         case SharkSslCon_Decrypted:
         {
            U8* data;
            if (!finishHandshake(ssl) || !ssl->ready)
            {
               return fail(ssl, SSL_ERROR_SSL);
            }
            ssl->plaintextSize = SharkSslCon_getDecData(ssl->native, &data);
            ssl->plaintext = data;
            break;
         }
         case SharkSslCon_AlertSend:
            ssl->outputKind = SHARKSSL_OSSL_TLS_ALERT;
            break;
         case SharkSslCon_AlertRecv:
            if (SharkSslCon_getAlertDescription(ssl->native) == SHARKSSL_ALERT_CLOSE_NOTIFY)
            {
               ssl->shutdown |= SSL_RECEIVED_SHUTDOWN;
               ssl->lastError = SSL_ERROR_ZERO_RETURN;
               return 0;
            }
            return failReason(ssl, SSL_ERROR_SSL,
               1000 + SharkSslCon_getAlertDescription(ssl->native));
         default:
            return fail(ssl, SSL_ERROR_SSL);
      }
   }
}

static int validVerify(SharkSsl_Role role, int mode, SSL_verify_cb callback)
{
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   (void)callback;
#else
   if (callback)
   {
      return 0;
   }
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (role == SharkSsl_Client)
   {
      mode &= ~SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
   }
#endif
   return (mode == SSL_VERIFY_NONE ||
                       ((role == SharkSsl_Client || role == SharkSsl_Unspecified) && mode == SSL_VERIFY_PEER)
#if SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH && (SHARKSSL_ENABLE_RSA || SHARKSSL_ENABLE_ECDSA)
                       || ((role == SharkSsl_Server || role == SharkSsl_Unspecified) &&
                           (mode == SSL_VERIFY_PEER ||
                            mode == (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)))
#endif
                       );
}

void SSL_CTX_set_verify(SSL_CTX* ctx, int mode, SSL_verify_cb callback)
{
   if (ctx)
   {
      ctx->invalidSettings = !validVerify(ctx->flexible ? SharkSsl_Unspecified : ctx->role, mode, callback);
      ctx->verifyMode = mode;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
      ctx->verifyCallback = callback;
#endif
      if (ctx->invalidSettings)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      }
   }
   else
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
}

void SSL_set_verify(SSL* ssl, int mode, SSL_verify_cb callback)
{
   if (ssl)
   {
      if (ssl->started || !validVerify(ssl->role, mode, callback))
      {
         fail(ssl, SSL_ERROR_SSL);
      }
      else
      {
         ssl->verifyMode = mode;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
         if (callback)
         {
            ssl->verifyCallback = callback;
         }
#endif
      }
   }
   else
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
}

X509_VERIFY_PARAM* SSL_CTX_get0_param(SSL_CTX* ctx)
{
   return ctx ? &ctx->verifyParam : NULL;
}

X509_VERIFY_PARAM* SSL_get0_param(SSL* ssl)
{
   return ssl ? &ssl->verifyParam : NULL;
}

void X509_VERIFY_PARAM_set_hostflags(X509_VERIFY_PARAM* param, unsigned int flags)
{
   if (param)
   {
      param->hostflags = flags;
   }
}

void SSL_set_hostflags(SSL* ssl, unsigned int flags)
{
   if (ssl)
   {
      X509_VERIFY_PARAM_set_hostflags(&ssl->verifyParam, flags);
   }
}

const char* SSL_get0_peername(SSL* ssl)
{
   return (ssl && ssl->ready) ? ssl->peername : NULL;
}

int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM* param, const char* hostname, size_t length)
{
   char* copy = NULL;
   if (!param || length > 254 || (!hostname && length))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (hostname && !length)
   {
      length = strlen(hostname);
   }
   else if (length && !hostname[length - 1])
   {
      --length;
   }
   /* A TLS reference name fits at most 253 bytes and cannot contain a NUL. */
   if (length > 253 || (length && memchr(hostname, 0, length)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (length)
   {
      copy = (char*)SHARKSSL_OSSL_MALLOC(length + 1);
      if (!copy)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      }
      memcpy(copy, hostname, length);
      copy[length] = 0;
   }
   SHARKSSL_OSSL_FREE(param->hostname);
   param->hostname = copy;
   param->numericHostAsIp = 0;
   return 1;
}

int SSL_set1_host(SSL* ssl, const char* hostname)
{
   if (!ssl || ssl->started)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!X509_VERIFY_PARAM_set1_host(&ssl->verifyParam, hostname, 0))
   {
      return 0;
   }
   ssl->verifyParam.numericHostAsIp = 1;
   return 1;
}

int SSL_set_tlsext_host_name(SSL* ssl, const char* hostname)
{
#if SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_SNI
   char* copy = NULL;
   size_t length = hostname ? strlen(hostname) : 0;
   if (!ssl || ssl->started || ssl->role == SharkSsl_Server || length > 64)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (length)
   {
      copy = (char*)SHARKSSL_OSSL_MALLOC(length + 1);
      if (!copy)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      }
      memcpy(copy, hostname, length + 1);
   }
   if (ssl->native && !SharkSslCon_setSNI(ssl->native, copy, (U16)length))
   {
      SHARKSSL_OSSL_FREE(copy);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   SHARKSSL_OSSL_FREE(ssl->servername);
   ssl->servername = copy;
   return 1;
#else
   (void)ssl;
   (void)hostname;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
#endif
}

long SSL_get_verify_result(const SSL* ssl)
{
   return ssl ? ssl->verifyResult : X509_V_ERR_CERT_REJECTED;
}

int SSL_do_handshake(SSL* ssl)
{
   if (!begin(ssl) || ssl->writeActive)
   {
      if (ssl && ssl->writeActive)
      {
         fail(ssl, SSL_ERROR_SSL);
      }
      return -1;
   }
   return pump(ssl, 1) ? 1 : -1;
}

int SSL_connect(SSL* ssl)
{
   if (ssl && ssl->ctx->flexible && !ssl->started && ssl->role != SharkSsl_Client)
   {
      SSL_set_connect_state(ssl);
   }
   if (!ssl || ssl->role != SharkSsl_Client)
   {
      if (ssl)
      {
         fail(ssl, SSL_ERROR_SSL);
      }
      else
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      }
      return -1;
   }
   return SSL_do_handshake(ssl);
}

int SSL_accept(SSL* ssl)
{
   if (ssl && ssl->ctx->flexible && !ssl->started && ssl->role != SharkSsl_Server)
   {
      SSL_set_accept_state(ssl);
   }
   if (!ssl || ssl->role != SharkSsl_Server)
   {
      if (ssl)
      {
         fail(ssl, SSL_ERROR_SSL);
      }
      else
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      }
      return -1;
   }
   return SSL_do_handshake(ssl);
}

static void setRoleLocked(SSL* ssl, SharkSsl_Role role)
{
   SharkSsl* owner;
   SharkSslCon* connection;
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   if (ssl->started || (!ssl->ctx->flexible && ssl->ctx->role != role) ||
       (role == SharkSsl_Server ? !TLS_server_method() : !TLS_client_method()))
   {
      failReason(ssl, SSL_ERROR_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return;
   }
   if (ssl->role == role)
   {
      return;
   }
   owner = SharkSslOsslTls_coordinator(ssl->ctx, role);
   connection = owner ? SharkSsl_createCon(owner) : NULL;
   if (!connection)
   {
      failReason(ssl, SSL_ERROR_SSL, ERR_R_MALLOC_FAILURE);
      return;
   }
#if SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_SNI
   if (role == SharkSsl_Client && ssl->servername &&
       !SharkSslCon_setSNI(connection, ssl->servername, (U16)strlen(ssl->servername)))
   {
      SharkSsl_terminateCon(owner, connection);
      fail(ssl, SSL_ERROR_SSL);
      return;
   }
#endif
   if (ssl->native)
   {
      SharkSsl_terminateCon(SharkSslOsslTls_coordinator(ssl->ctx, ssl->role), ssl->native);
   }
   ssl->role = role;
   ssl->native = connection;
}

static void setInitialRole(SSL* ssl, SharkSsl_Role role)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   SharkSslOsslTls_lock(ssl->ctx);
   setRoleLocked(ssl, role);
   SharkSslOsslTls_unlock(ssl->ctx);
}

void SSL_set_accept_state(SSL* ssl)
{
   setInitialRole(ssl, SharkSsl_Server);
}

void SSL_set_connect_state(SSL* ssl)
{
   setInitialRole(ssl, SharkSsl_Client);
}

int SSL_is_server(const SSL* ssl)
{
   return ssl->role != SharkSsl_Client;
}

static int badLength(SSL* ssl)
{
   if (ssl)
   {
      ssl->lastError = SSL_ERROR_SSL;
   }
   ERR_raise(ERR_LIB_SSL, SSL_R_BAD_LENGTH);
   return -1;
}

static int readRecord(SSL* ssl, void* buffer, size_t size, size_t* readBytes,
                      int handshakeOnly, int peek)
{
   size_t count;
   if (readBytes)
   {
      *readBytes = 0;
   }
   if (!begin(ssl))
   {
      return -1;
   }
   /* A first write can be waiting for handshake input. An event loop may
      drive that handshake with a read before retrying the same write. Keep
      the retry arguments and protect any application record already in flight. */
   if (!readBytes || (!buffer && size) || (ssl->writeActive &&
       (ssl->writeOffset || ssl->recordPlainSize || ssl->outputKind == SHARKSSL_OSSL_TLS_APPLICATION)))
   {
      fail(ssl, SSL_ERROR_SSL);
      return -1;
   }
   if (!pump(ssl, handshakeOnly))
   {
      return ssl->lastError == SSL_ERROR_ZERO_RETURN ? 0 : -1;
   }
   if (!size)
   {
      ssl->lastError = SSL_ERROR_SYSCALL;
      return 0;
   }
   count = size < ssl->plaintextSize ? size : ssl->plaintextSize;
   memcpy(buffer, ssl->plaintext, count);
   if (!peek)
   {
      ssl->plaintext += count;
      ssl->plaintextSize -= count;
   }
   *readBytes = count;
   return 1;
}

int SSL_read_ex(SSL* ssl, void* buffer, size_t size, size_t* readBytes)
{
   return readRecord(ssl, buffer, size, readBytes, size == 0, 0) > 0;
}

int SSL_peek_ex(SSL* ssl, void* buffer, size_t size, size_t* readBytes)
{
   return readRecord(ssl, buffer, size, readBytes, size == 0, 1) > 0;
}

static int readInteger(SSL* ssl, void* buffer, int size, int peek)
{
   size_t count;
   int ret;
   if (size < 0)
   {
      return badLength(ssl);
   }
   /* A zero-length integer read still waits for a record or close_notify.
      If plaintext arrives, leave it pending for the next read. */
   ret = readRecord(ssl, buffer, (size_t)size, &count, 0, peek);
   return ret > 0 ? (int)count : ret;
}

int SSL_read(SSL* ssl, void* buffer, int size)
{
   return readInteger(ssl, buffer, size, 0);
}

int SSL_peek(SSL* ssl, void* buffer, int size)
{
   return readInteger(ssl, buffer, size, 1);
}

int SSL_in_init(const SSL* ssl)
{
   return ssl && !ssl->ready;
}

int SSL_in_before(const SSL* ssl)
{
   return ssl && !ssl->started;
}

int SSL_clear(SSL* ssl)
{
#if SHARKSSL_OSSL_ENABLE_EAP
   if (ssl && (ssl->started || ssl->fatalError))
   {
      return SharkSslEap_clear(ssl);
   }
#endif
   /* Event loops clear a newly configured SSL before choosing its role.
      Reusing a live native connection would also require resetting its
      record keys, buffers and pending alerts. Require a fresh SSL for it. */
   if (!ssl || ssl->started || ssl->fatalError)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   ssl->lastError = SSL_ERROR_NONE;
   return 1;
}

int SSL_renegotiate(SSL* ssl)
{
   (void)ssl;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}

int SSL_get_verify_mode(const SSL* ssl)
{
   return ssl ? ssl->verifyMode : SSL_VERIFY_NONE;
}

int SSL_CTX_get_verify_mode(const SSL_CTX* ctx)
{
   return ctx ? ctx->verifyMode : SSL_VERIFY_NONE;
}

SSL_verify_cb SSL_get_verify_callback(const SSL* ssl)
{
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   return ssl ? ssl->verifyCallback : NULL;
#else
   (void)ssl;
   return NULL;
#endif
}

SSL_verify_cb SSL_CTX_get_verify_callback(const SSL_CTX* ctx)
{
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   return ctx ? ctx->verifyCallback : NULL;
#else
   (void)ctx;
   return NULL;
#endif
}

int SSL_write_ex(SSL* ssl, const void* buffer, size_t size, size_t* written)
{
   if (written)
   {
      *written = 0;
   }
   if (!begin(ssl))
   {
      return 0;
   }
   if (ssl->writeActive && (ssl->writeSize != size ||
       (!(ssl->mode & SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER) && ssl->writeBuffer != buffer)))
   {
      return failReason(ssl, SSL_ERROR_SSL, SSL_R_BAD_WRITE_RETRY);
   }
   if (!written || (!buffer && size) || (ssl->shutdown & SSL_SENT_SHUTDOWN))
   {
      return fail(ssl, SSL_ERROR_SSL);
   }
   if (!ssl->writeActive)
   {
      ssl->writeActive = 1;
      ssl->writeSize = size;
      ssl->writeOffset = 0;
   }
   ssl->writeBuffer = buffer;
   if (!pump(ssl, 1))
   {
      return 0;
   }
   while (ssl->writeOffset < size)
   {
      SharkSslCon_RetVal state;
      size_t count;
      if (!flushOutput(ssl))
      {
         return 0;
      }
      /* Report a partial write only after the corresponding encrypted
         record has reached the BIO, including a retry of its final flush. */
      if (ssl->writeOffset == size ||
          (ssl->writeOffset && (ssl->mode & SSL_MODE_ENABLE_PARTIAL_WRITE)))
      {
         break;
      }
      count = SharkSslCon_getEncBufSize(ssl->native);
      if (!count)
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
      if (count > size - ssl->writeOffset)
      {
         count = size - ssl->writeOffset;
      }
      state = SharkSslCon_encrypt(ssl->native,
                 (U8*)buffer + ssl->writeOffset, (U16)count);
      if (state == SharkSslCon_Handshake)
      {
         ssl->outputKind = SHARKSSL_OSSL_TLS_HANDSHAKE;
      }
      else if (state == SharkSslCon_Encrypted && !SharkSslCon_encryptMore(ssl->native))
      {
         ssl->recordPlainSize = count;
         ssl->outputKind = SHARKSSL_OSSL_TLS_APPLICATION;
      }
      else if (state == SharkSslCon_AlertSend)
      {
         ssl->outputKind = SHARKSSL_OSSL_TLS_ALERT;
      }
      else
      {
         return fail(ssl, SSL_ERROR_SSL);
      }
   }
   ssl->writeActive = 0;
   ssl->writeBuffer = NULL;
   *written = ssl->writeOffset;
   return 1;
}

int SSL_write(SSL* ssl, const void* buffer, int size)
{
   size_t written;
   if (size < 0)
   {
      return badLength(ssl);
   }
   if (!SSL_write_ex(ssl, buffer, (size_t)size, &written))
   {
      return ssl && ssl->lastError == SSL_ERROR_ZERO_RETURN ? 0 : -1;
   }
   if (!written)
   {
      ssl->lastError = SSL_ERROR_SYSCALL;
   }
   return (int)written;
}

int SSL_shutdown(SSL* ssl)
{
   int first;
#if SHARKSSL_OSSL_ENABLE_EAP
   if (ssl && SharkSslEap_quiet(ssl))
   {
      ssl->shutdown = SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN;
      return 1;
   }
#endif
   if (!begin(ssl))
   {
      return -1;
   }
   if (!ssl->ready || ssl->writeActive || ssl->plaintextSize)
   {
      fail(ssl, SSL_ERROR_SSL);
      return -1;
   }
   first = !ssl->closeFlushed;
   if (!flushOutput(ssl))
   {
      return -1;
   }
   if (!(ssl->shutdown & SSL_SENT_SHUTDOWN))
   {
      if (SharkSslCon_close(ssl->native) != SharkSslCon_AlertSend)
      {
         fail(ssl, SSL_ERROR_SSL);
         return -1;
      }
      ssl->shutdown |= SSL_SENT_SHUTDOWN;
      ssl->outputKind = SHARKSSL_OSSL_TLS_CLOSE;
      if (!flushOutput(ssl))
      {
         return -1;
      }
   }
   if (ssl->shutdown & SSL_RECEIVED_SHUTDOWN)
   {
      return 1;
   }
   if (first)
   {
      return 0;
   }
   if (pump(ssl, 0))
   {
      fail(ssl, SSL_ERROR_SSL);
   }
   if (ssl->shutdown & SSL_RECEIVED_SHUTDOWN)
   {
      ssl->lastError = SSL_ERROR_NONE;
      return 1;
   }
   return -1;
}

int SSL_get_shutdown(const SSL* ssl)
{
   return ssl ? ssl->shutdown : 0;
}
#if SHARKSSL_OSSL_ENABLE_COMPAT11
void SSL_set_shutdown(SSL* ssl, int mode)
{
   if (ssl)
   {
      ssl->shutdown = mode & (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
      if (ssl->outputKind != SHARKSSL_OSSL_TLS_CLOSE)
         ssl->closeFlushed = !!(mode & SSL_SENT_SHUTDOWN);
   }
}
void SSL_set_read_ahead(SSL* ssl, int enabled)
{
   if (ssl) ssl->readAhead = enabled != 0;
}
#endif

int SSL_get_error(const SSL* ssl, int result)
{
   return result > 0 ? SSL_ERROR_NONE : ssl ? ssl->lastError : SSL_ERROR_SSL;
}

int SSL_pending(const SSL* ssl)
{
   return ssl ? (int)ssl->plaintextSize : 0;
}

int SSL_is_init_finished(const SSL* ssl)
{
   return ssl ? ssl->ready : 0;
}

int SSL_export_keying_material(SSL* ssl, unsigned char* out, size_t outLen, const char* label, size_t labelLen, const unsigned char* context, size_t contextLen, int useContext)
{
#if SHARKSSL_ENABLE_EXPORTER
   const U8 emptyContext = 0;
   if (!ssl || !out || !outLen || !label || !labelLen ||
       outLen > UINT32_MAX || labelLen > UINT32_MAX ||
       (useContext && (contextLen > UINT32_MAX || (!context && contextLen))))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!ssl->ready || ssl->fatalError || !ssl->native)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_TLS_FAILURE);
   }
   if (!SharkSslCon_exportKeyingMaterial(ssl->native, out, label,
       useContext ? (context ? context : &emptyContext) : NULL,
       (U32)outLen, (U32)labelLen, useContext ? (U32)contextLen : 0))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_TLS_FAILURE);
   }
   return 1;
#else
   (void)ssl;
   (void)out;
   (void)outLen;
   (void)label;
   (void)labelLen;
   (void)context;
   (void)contextLen;
   (void)useContext;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
#endif
}

#if (SHARKSSL_ENABLE_EXPORTER && SHARKSSL_TLS_1_2)
static size_t getTLS12Random(const SSL* ssl, unsigned char* out, size_t outLen, SharkSsl_Role role)
{
   if (!ssl || !ssl->ready || ssl->fatalError || !ssl->native || (outLen && !out))
   {
      return 0;
   }
   return SharkSslCon_getTLS12Random(ssl->native, out,
      (U32)(outLen > SSL3_RANDOM_SIZE ? SSL3_RANDOM_SIZE : outLen), role);
}
#endif

size_t SSL_get_client_random(const SSL* ssl, unsigned char* out, size_t outLen)
{
#if (SHARKSSL_ENABLE_EXPORTER && SHARKSSL_TLS_1_2)
   return getTLS12Random(ssl, out, outLen, SharkSsl_Client);
#else
   (void)ssl;
   (void)out;
   (void)outLen;
   return 0;
#endif
}

size_t SSL_get_server_random(const SSL* ssl, unsigned char* out, size_t outLen)
{
#if (SHARKSSL_ENABLE_EXPORTER && SHARKSSL_TLS_1_2)
   return getTLS12Random(ssl, out, outLen, SharkSsl_Server);
#else
   (void)ssl;
   (void)out;
   (void)outLen;
   return 0;
#endif
}

int SSL_version(const SSL* ssl)
{
   if (ssl && ssl->ready)
   {
      switch (SharkSslCon_getProtocol(ssl->native))
      {
         case SHARKSSL_PROTOCOL_TLS_1_2:
            return TLS1_2_VERSION;
         case SHARKSSL_PROTOCOL_TLS_1_3:
            return TLS1_3_VERSION;
      }
   }
   return 0;
}

const char* SSL_get_version(const SSL* ssl)
{
   switch (SSL_version(ssl))
   {
      case TLS1_2_VERSION:
         return "TLSv1.2";
      case TLS1_3_VERSION:
         return "TLSv1.3";
   }
   return "unknown";
}
