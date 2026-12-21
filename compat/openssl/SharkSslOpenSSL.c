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
 *   $Id: SharkSslOpenSSL.c 7197 2026-12-16 03:17:05Z wini $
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
 * Compile this file once, with the component mask used by the application.
 * The component mask selects the implementation sections below.
 * Build the native SharkSSL library separately with matching settings.
 */
#include <SharkSslOsslConfig.h>
#include <string.h>

#if SHARKSSL_OSSL_HAS_BIO
#include "src/SharkSslOsslBio.h"
#endif

/* Load the BAS port settings before the native configuration defaults. */
#if SHARKSSL_OSSL_HAS_DISPATCHER
#include <SharkSslOsslBioDisp.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <SharkSslOsslDispatcher.h>
#include <BaTimer.h>
#endif
#endif

#if SHARKSSL_OSSL_HAS_ERR
#include "src/SharkSslOsslErr.h"
#include <limits.h>
#endif

#ifndef SHARKSSL_OSSL_DISPATCHER_ONLY

#if SHARKSSL_OSSL_HAS_PARAMS
#include <openssl/params.h>
#endif
#if SHARKSSL_OSSL_HAS_BIO
#include <openssl/buffer.h>
#endif
#if SHARKSSL_OSSL_HAS_BIO || SHARKSSL_OSSL_HAS_EVP_HASH || SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#include <openssl/crypto.h>
#endif
#if SHARKSSL_OSSL_HAS_PEM_FILES || (SHARKSSL_OSSL_HAS_BIO && SHARKSSL_OSSL_ENABLE_FILE_BIO) || \
    SHARKSSL_OSSL_ENABLE_CMS_READER || SHARKSSL_OSSL_ENABLE_COMPAT11 || \
    defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#include <stdio.h>
#endif

/* Ciphers, digests and key derivation */
#if SHARKSSL_OSSL_HAS_EVP_GCM
#include "src/SharkSslOsslGcmStream.h"
#include "src/SharkSslOsslPort.h"
#if SHARKSSL_OSSL_ENABLE_CMAC
#include <openssl/cmac.h>
#endif
#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH
#include "src/SharkSslOsslHash.h"
#include <SharkSSL.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#endif
#if SHARKSSL_OSSL_HAS_EVP_GCM || SHARKSSL_OSSL_HAS_EVP_HASH || SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#include <openssl/evp.h>
#include <openssl/core_names.h>
#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH || SHARKSSL_OSSL_PSA_CLIENT || \
    SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO || SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#include <openssl/rand.h>
#endif

/* Keys, certificates and TLS */
#if SHARKSSL_OSSL_HAS_PKEY
#include <openssl/rsa.h>
#define HAS_RSA_SIGN (SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSA_API && SHARKSSL_ENABLE_RSA_PKCS1)
#define HAS_RSA_PSS (SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSA_API && SHARKSSL_ENABLE_RSASSA_PSS)
#define HAS_EC_SIGN (SHARKSSL_USE_ECC && SHARKSSL_ENABLE_ECDSA && SHARKSSL_ENABLE_ECDSA_API)
#endif
#if SHARKSSL_OSSL_HAS_PKEY || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION || \
    SHARKSSL_OSSL_ENABLE_COMPAT11 || SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#include <openssl/pem.h>
#endif

#if SHARKSSL_OSSL_HAS_TLS
#include "src/SharkSslOsslTls.h"
#include "src/SharkSslOsslX509.h"
#include "src/SharkSslOsslDer.h"
#include <openssl/opensslv.h>
#include <openssl/x509v3.h>
#include <openssl/evp_hash.h>
#include <SharkSslEx.h>
#include <SharkSslASN1.h>
#if SHARKSSL_OSSL_PSA_CLIENT
#include <psa/crypto.h>
#else
#include <SharkSslOsslPem.h>
#endif
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#include "src/SharkSslCon.h"
#endif
#endif
#if SHARKSSL_OSSL_HAS_PKEY || (SHARKSSL_OSSL_HAS_TLS && !SHARKSSL_OSSL_PSA_CLIENT)
#include "src/SharkSslOsslPemKey.h"
#endif
#if (SHARKSSL_OSSL_HAS_PKEY && HAS_RSA_PSS) || (SHARKSSL_OSSL_HAS_TLS && !SHARKSSL_OSSL_PSA_CLIENT)
#include "src/SharkSslCert.h"
#endif

/* Hosted applications */
#if (SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_ENABLE_SOCKET) || \
    defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11 || \
    (SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_ENABLE_SOCKET && !defined(_WIN32))
#include <errno.h>
#endif

#if SHARKSSL_OSSL_ENABLE_CMS || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#include "src/SharkSslOsslCmsStore.h"
#endif
#if SHARKSSL_OSSL_ENABLE_CMS
#include <SharkSslCSR.h>
#include <openssl/cms.h>
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <stdarg.h>
#endif
#if SHARKSSL_OSSL_ENABLE_CMS || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#include <time.h>
#endif
#if SHARKSSL_OSSL_ENABLE_CMS || SHARKSSL_OSSL_ENABLE_COMPAT11
#include <SharkSslCrypto.h>
#include <pthread.h>
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <sys/random.h>
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11 || SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#include <openssl/ssl.h>
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11 || SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO || \
    defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#include <openssl/bn.h>
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#include "src/SharkSslOsslSshRsa.h"
#include "src/SharkSslBigInt.h"
#include "src/psa/SharkSslPSAInternal.h"
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11 || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
#include <openssl/asn1.h>
#include "src/SharkSslOsslPemEncode.h"
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11 || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL) || \
    defined(SHARKSSL_OSSL_RUST_RSA)
#include <openssl/objects.h>
#endif
#if defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL) || defined(SHARKSSL_OSSL_RUST_RSA)
#include <stdint.h>
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#include "src/SharkSslOsslWheel.h"
#include "src/SharkSslEndian.h"
#include "src/SharkSslECC.h"
#include <openssl/bio.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/obj_mac.h>
#include <openssl/dh.h>
#include <openssl/pkcs12.h>
#endif
#endif /* !SHARKSSL_OSSL_DISPATCHER_ONLY */

/* Hosts with a separate BAS platform compile only the dispatcher on the
 * second pass. A shared platform builds everything in a single pass. */
#if SHARKSSL_OSSL_HAS_DISPATCHER
/* ===== transport/SharkSslOsslBioDisp.c ===== */

/*
 *   Optional BAS transport adapter.
 */

typedef struct
{
   SoDispCon* connection;
   SoDispCon_IoInfo info;
   SoDispCon_IoStatus status;
   int eof;
   int failed;
} SharkSslOsslBioDisp;

static int
basDestroy(BIO* bio)
{
   SharkSslOsslBioDisp* state = (SharkSslOsslBioDisp*)BIO_get_data(bio);
   if (state)
   {
      if (BIO_get_shutdown(bio))
      {
         SoDispCon* con = state->connection;
         ThreadMutex* mutex = con->dispatcher ? SoDisp_getMutex(con->dispatcher) : NULL;
         int acquire = mutex && !ThreadMutex_isOwner(mutex);
         if (acquire)
         {
            ThreadMutex_set(mutex);
         }
         SoDispCon_closeCon(con);
         if (acquire)
         {
            ThreadMutex_release(mutex);
         }
      }
      SHARKSSL_OSSL_FREE(state);
   }
   return 1;
}

static int
basResult(BIO* bio, SharkSslOsslBioDisp* state, size_t* transferred, int writing)
{
   switch (state->status)
   {
      case SoDispCon_IoData:
         *transferred = (size_t)state->info.bytes;
         return 1;
      case SoDispCon_IoWouldBlock:
      case SoDispCon_IoInterrupted:
         if (writing)
         {
            BIO_set_retry_write(bio);
         }
         else
         {
            BIO_set_retry_read(bio);
         }
         break;
      case SoDispCon_IoEof:
         state->eof = 1;
         break;
      case SoDispCon_IoError:
      case SoDispCon_IoTimeout:
      case SoDispCon_IoClosed:
         state->failed = 1;
         break;
      default:
         break;
   }
   return 0;
}

static int
basRead(BIO* bio, char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioDisp* state = (SharkSslOsslBioDisp*)BIO_get_data(bio);
   BIO_clear_retry_flags(bio);
   *transferred = 0;
   if (state->failed || !size)
   {
      return 0;
   }
   if (state->eof)
   {
      state->status = SoDispCon_IoEof;
      memset(&state->info, 0, sizeof(state->info));
      return 0;
   }
   state->status = SoDispCon_readSome(state->connection, data, size > INT_MAX ? INT_MAX : (int)size,
                                      &state->info);
   return basResult(bio, state, transferred, 0);
}

static int
basWrite(BIO* bio, const char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioDisp* state = (SharkSslOsslBioDisp*)BIO_get_data(bio);
   BIO_clear_retry_flags(bio);
   *transferred = 0;
   if (!size)
   {
      return 1;
   }
   if (state->failed)
   {
      return 0;
   }
   state->status = SoDispCon_writeSome(state->connection, data,
                                       size > INT_MAX ? INT_MAX : (int)size, &state->info);
   return basResult(bio, state, transferred, 1);
}

static long
basCtrl(BIO* bio, int command, long value, void* ptr)
{
   SharkSslOsslBioDisp* state = (SharkSslOsslBioDisp*)BIO_get_data(bio);
   (void)ptr;
   switch (command)
   {
      case BIO_CTRL_EOF:
         return state->eof;
      case BIO_CTRL_FLUSH:
         return 1;
      case BIO_CTRL_GET_CLOSE:
         return BIO_get_shutdown(bio);
      case BIO_CTRL_SET_CLOSE:
         if (value != BIO_CLOSE && value != BIO_NOCLOSE)
         {
            return 0;
         }
         BIO_set_shutdown(bio, (int)value);
         return 1;
      default:
         return 0;
   }
}

static const BIO_METHOD basMethod = {
   BIO_TYPE_SOURCE_SINK, "BAS stream", 0, basRead, basWrite, basCtrl, NULL, basDestroy, NULL, NULL, NULL};

BIO*
SharkSslOssl_BIO_new_sodisp(SoDispCon* con, int closeFlag)
{
   BIO* bio;
   SharkSslOsslBioDisp* state;
   if (!BA_HAVE_SOCKET_STREAM_IO || !con || (closeFlag != BIO_CLOSE && closeFlag != BIO_NOCLOSE))
   {
      return NULL;
   }
   if (con->dispatcher && SoDisp_getMutex(con->dispatcher) &&
       !ThreadMutex_isOwner(SoDisp_getMutex(con->dispatcher)))
   {
      return NULL;
   }
   if (!SoDispCon_isValid(con) || !SoDispCon_isNonBlocking(con) || SoDispCon_isDGRAM(con) ||
       SoDispCon_isSecure(con) || con->sslData || con->sendTermPtr || con->recTermPtr ||
       con->isSending)
   {
      return NULL;
   }
   bio = BIO_new(&basMethod);
   if (!bio)
   {
      return NULL;
   }
   state = (SharkSslOsslBioDisp*)SHARKSSL_OSSL_MALLOC(sizeof(*state));
   if (!state)
   {
      BIO_free(bio);
      return NULL;
   }
   memset(state, 0, sizeof(*state));
   state->connection = con;
   BIO_set_data(bio, state);
   BIO_set_shutdown(bio, closeFlag);
   BIO_set_init(bio, 1);
   SoDispCon_setStreamIo(con, TRUE);
   return bio;
}

SoDispCon_IoStatus
SharkSslOssl_BIO_sodisp_result(BIO* bio, SoDispCon_IoInfo* info)
{
   SharkSslOsslBioDisp* state;
   if (!bio || bio->method != &basMethod)
   {
      if (info)
      {
         memset(info, 0, sizeof(*info));
      }
      return SoDispCon_IoUnsupported;
   }
   state = (SharkSslOsslBioDisp*)BIO_get_data(bio);
   if (info)
   {
      *info = state->info;
   }
   return state->status;
}

#if SHARKSSL_OSSL_HAS_TLS
/* ===== transport/SharkSslOsslDispatcher.c ===== */

struct SharkSslOsslDispatcher
{
   /* First member lets either SoDisp callback recover its owning helper. */
   SoDispCon connection;
   SoDisp* dispatcher;
   BaTimer* timer;
   size_t timerKey;
   SSL* ssl;
   SharkSslOsslDispatchCallback step;
   SharkSslOsslDispatchDone completed;
   void* userData;
   U32 started;
   U32 timeout;
   SharkSslOsslDispatchResult result;
   SharkSslOsslDispatchResult action;
   int attempted;
   int advancing;
};

/* SoDisp and application timers may already hold this non-recursive mutex.
   Preserve that ownership instead of acquiring it twice. */
static int lock(SharkSslOsslDispatcher* o)
{
   ThreadMutex* mutex = SoDisp_getMutex(o->dispatcher);
   if (ThreadMutex_isOwner(mutex))
   {
      return 0;
   }
   ThreadMutex_set(mutex);
   return 1;
}

static void unlock(SharkSslOsslDispatcher* o, int acquired)
{
   if (acquired)
   {
      ThreadMutex_release(SoDisp_getMutex(o->dispatcher));
   }
}

static void disableEvents(SharkSslOsslDispatcher* o)
{
   if (SoDispCon_recEvActive(&o->connection))
   {
      SoDisp_deactivateRec(o->dispatcher, &o->connection);
   }
   if (SoDispCon_sendEvActive(&o->connection))
   {
      SoDisp_deactivateSend(o->dispatcher, &o->connection);
   }
}

static int expired(SharkSslOsslDispatcher* o)
{
   /* Unsigned subtraction also handles a wrap of the millisecond clock. */
   if ((U32)(baGetMsClock() - o->started) >= o->timeout)
   {
      disableEvents(o);
      o->result = SHARKSSL_OSSL_DISPATCH_TIMEOUT;
      return 1;
   }
   return 0;
}

/* Cancelling removes the callback before application state can be freed.
   BaTimer reclaims its internal node separately; it does not own this helper. */
static void cancelTimer(SharkSslOsslDispatcher* o)
{
   if (o->timerKey)
   {
      BaTimer_cancel(o->timer, o->timerKey);
      o->timerKey = 0;
   }
}

static void finish(SharkSslOsslDispatcher* o)
{
   disableEvents(o);
   cancelTimer(o);
   /* No access to o after this call: completion is allowed to free it. */
   o->completed(o, o->result, o->userData);
}

static BaBool advance(SharkSslOsslDispatcher* o)
{
   SoDispCon* connection = &o->connection;
   unsigned int budget = 16;
   disableEvents(o);
   o->advancing = 1;
   /* Drain buffered TLS work in bounded batches. The shared timer continues
      PENDING work, leaving other connections a chance to run. */
   while (o->result == SHARKSSL_OSSL_DISPATCH_PENDING && !expired(o) && budget)
   {
      --budget;
      o->action = o->step(o->ssl, o->userData);
      if (expired(o))
      {
         break;
      }
      switch (o->action)
      {
         case SHARKSSL_OSSL_DISPATCH_WANT_READ:
            SoDisp_activateRec(o->dispatcher, connection);
            break;
         case SHARKSSL_OSSL_DISPATCH_WANT_WRITE:
            SoDisp_activateSend(o->dispatcher, connection);
            break;
         case SHARKSSL_OSSL_DISPATCH_PENDING:
            continue;
         case SHARKSSL_OSSL_DISPATCH_DONE:
            o->result = SHARKSSL_OSSL_DISPATCH_DONE;
            break;
         default:
            o->result = SHARKSSL_OSSL_DISPATCH_FAILED;
            break;
      }
      break;
   }
   o->advancing = 0;
   if (o->result != SHARKSSL_OSSL_DISPATCH_PENDING)
   {
      finish(o);
      return FALSE;
   }
   return TRUE;
}

static void ready(SoDispCon* connection)
{
   advance((SharkSslOsslDispatcher*)connection);
}

static BaBool tick(void* data)
{
   SharkSslOsslDispatcher* o = (SharkSslOsslDispatcher*)data;
   /* Both callbacks run under the same borrowed mutex. Silent peers need
      deadline checks even while unrelated sockets keep SoDisp_run busy. */
   if (expired(o))
   {
      finish(o);
      return FALSE;
   }
   if (o->action == SHARKSSL_OSSL_DISPATCH_PENDING)
   {
      return advance(o);
   }
   return TRUE;
}

SharkSslOsslDispatcher* SharkSslOsslDispatcher_new(
   struct SoDisp* dispatcher, struct BaTimer* timer, SSL* ssl,
   SharkSslOsslDispatchCallback step, SharkSslOsslDispatchDone completed, void* userData)
{
   SharkSslOsslDispatcher* o;
   if (!dispatcher || !SoDisp_getMutex(dispatcher) || !timer ||
       timer->mutex != SoDisp_getMutex(dispatcher) || !timer->ticklen ||
       timer->ticklen > 0x7FFFFFFFU || !ssl || !step || !completed ||
       !SSL_in_before(ssl) || SSL_get_rbio(ssl) || SSL_get_wbio(ssl))
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   if (!BA_HAVE_SOCKET_STREAM_IO || !BA_HAVE_SOCKET_WRITE_EVENTS)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      return NULL;
   }
   o = (SharkSslOsslDispatcher*)SHARKSSL_OSSL_MALLOC(sizeof(*o));
   if (!o)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(o, 0, sizeof(*o));
   o->dispatcher = dispatcher;
   o->timer = timer;
   SoDispCon_constructor(&o->connection, dispatcher, ready);
   SoDispCon_setDispSendEvent(&o->connection, ready);
   o->ssl = ssl;
   o->step = step;
   o->completed = completed;
   o->userData = userData;
   return o;
}

int SharkSslOsslDispatcher_connect(SharkSslOsslDispatcher* o,
   const char* host, uint16_t port, uint32_t connectTimeoutMs,
   uint32_t exchangeTimeoutMs, int* transportError)
{
   BIO* bio;
   int status, acquired, connected = 0;
   if (transportError)
   {
      *transportError = 0;
   }
   if (!o || !host || !*host || !port ||
       !connectTimeoutMs || connectTimeoutMs > 0x7FFFFFFFU ||
       !exchangeTimeoutMs || exchangeTimeoutMs > 0x7FFFFFFFU)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   acquired = lock(o);
   if (o->attempted)
   {
      unlock(o, acquired);
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   o->attempted = 1;
   status = SoDispCon_connect(&o->connection, host, port, NULL, 0,
                              connectTimeoutMs, FALSE, FALSE, NULL);
   if (!status)
   {
      status = SoDispCon_setNonblocking(&o->connection);
   }
   if (transportError)
   {
      *transportError = status;
   }
   /* SSL owns the BIO; this helper owns the connection. Release the BIO
      before closing the socket, without touching the borrowed dispatcher. */
   bio = status ? NULL : SharkSslOssl_BIO_new_sodisp(&o->connection, BIO_NOCLOSE);
   if (bio)
   {
      SSL_set_bio(o->ssl, bio, bio);
      SoDisp_addConnection(o->dispatcher, &o->connection);
      o->timeout = exchangeTimeoutMs;
      o->started = baGetMsClock();
      /* Schedule only after setup succeeds. Holding the shared mutex keeps
         the timer from using the helper before its event key is stored. */
      o->timerKey = BaTimer_set(o->timer, tick, o, o->timer->ticklen);
      if (o->timerKey)
      {
         /* Start on write readiness or the first timer tick, whichever comes
            first. This also avoids an initially empty dispatcher wait. */
         SoDisp_activateSend(o->dispatcher, &o->connection);
         connected = 1;
      }
      else
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      }
   }
   if (!connected)
   {
      SoDispCon_closeCon(&o->connection);
      o->result = SHARKSSL_OSSL_DISPATCH_FAILED;
   }
   unlock(o, acquired);
   return connected;
}

void SharkSslOsslDispatcher_free(SharkSslOsslDispatcher* o)
{
   if (o)
   {
      int acquired = lock(o);
      if (o->advancing)
      {
         unlock(o, acquired);
         ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return;
      }
      cancelTimer(o);
      SSL_free(o->ssl);
      SoDispCon_closeCon(&o->connection);
      unlock(o, acquired);
      SHARKSSL_OSSL_FREE(o);
   }
}

#endif
#endif

#ifndef SHARKSSL_OSSL_DISPATCHER_ONLY
#if SHARKSSL_OSSL_HAS_PARAMS
/* ===== src/SharkSslOsslParams.c ===== */

/*
 *   Parameter constructors.
 */

OSSL_PARAM
OSSL_PARAM_construct_utf8_string(const char* key, char* data, size_t size)
{
   OSSL_PARAM p = OSSL_PARAM_utf8_string(key, data, size);
   if (data && !size)
   {
      p.data_size = strlen(data);
   }
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_int(const char* key, int* data)
{
   OSSL_PARAM p = OSSL_PARAM_int(key, data);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_size_t(const char* key, size_t* data)
{
   OSSL_PARAM p = OSSL_PARAM_size_t(key, data);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_octet_string(const char* key, void* data, size_t size)
{
   OSSL_PARAM p = OSSL_PARAM_octet_string(key, data, size);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_end(void)
{
   OSSL_PARAM p = OSSL_PARAM_END;
   return p;
}

#endif
#if SHARKSSL_OSSL_HAS_BIO
/* ===== src/SharkSslOsslBio.c ===== */

/*
 *   BIO core, no BAS.
 */

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL

union bio_addr_st
{
   struct sockaddr_storage storage;
};

BIO_ADDR* BIO_ADDR_new(void)
{
   BIO_ADDR* addr = OPENSSL_zalloc(sizeof(*addr));
   if (!addr)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   return addr;
}

void BIO_ADDR_free(BIO_ADDR* addr)
{
   OPENSSL_free(addr);
}
#endif

#if SHARKSSL_OSSL_ENABLE_FILE_BIO

static int fileRead(BIO* bio, char* data, size_t size, size_t* count)
{
   FILE* file = (FILE*)bio->data;
   *count = size ? fread(data, 1, size, file) : 0;
   if (!*count && size && ferror(file))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
      return -1;
   }
   return *count > 0;
}

static int fileDestroy(BIO* bio)
{
   if (bio->data && bio->shutdown)
   {
      fclose((FILE*)bio->data);
   }
   return 1;
}

static int fileWrite(BIO* bio, const char* data, size_t size, size_t* count)
{
   FILE* file = (FILE*)bio->data;
   *count = fwrite(data, 1, size, file);
   if (*count < size && ferror(file))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
   }
   return *count != 0;
}

static int filePuts(BIO* bio, const char* text)
{
   size_t count, size = strlen(text);
   if (size > INT_MAX)
      return -1;
   return fileWrite(bio, text, size, &count) || !size ? (int)count : -1;
}

static long fileCtrl(BIO* bio, int command, long value, void* ptr)
{
   FILE* file = (FILE*)bio->data;
   switch (command)
   {
      case BIO_C_SET_FILENAME:
      {
         FILE* replacement;
         if (!ptr || (value & ~BIO_FP_TEXT) != (BIO_CLOSE | BIO_FP_READ))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         replacement = fopen((const char*)ptr, value & BIO_FP_TEXT ? "r" : "rb");
         if (!replacement)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
         }
         fileDestroy(bio);
         bio->data = replacement;
         bio->shutdown = BIO_CLOSE;
         bio->initialized = 1;
         return 1;
      }
      case BIO_CTRL_EOF: return file && feof(file);
      case BIO_CTRL_RESET: return file ? fseek(file, 0, SEEK_SET) : -1;
      case BIO_CTRL_FLUSH: return file && fflush(file) == 0;
      case BIO_C_FILE_TELL: return file ? ftell(file) : -1;
      case BIO_C_GET_FILE_PTR:
         if (ptr)
         {
            *(FILE**)ptr = file;
         }
         return file != NULL;
      case BIO_CTRL_GET_CLOSE: return bio->shutdown;
      case BIO_CTRL_SET_CLOSE:
         bio->shutdown = (int)value;
         return 1;
      default: return 0;
   }
}

static int fileCreate(BIO* bio)
{
   bio->initialized = 0; /* BIO_read_filename attaches an owned stream. */
   return 1;
}

const BIO_METHOD* BIO_s_file(void)
{
   static const BIO_METHOD method = {
      BIO_TYPE_FILE, "FILE pointer", 0, fileRead, fileWrite, fileCtrl, fileCreate, fileDestroy, filePuts, NULL, NULL};
   return &method;
}

BIO* BIO_new_fp(FILE* file, int flags)
{
   BIO* bio;
   if (!file || (flags & ~(BIO_CLOSE | BIO_FP_TEXT)))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   bio = BIO_new(BIO_s_file());
   if (bio)
   {
      bio->data = file;
      bio->shutdown = flags & BIO_CLOSE;
      bio->initialized = 1;
   }
   return bio;
}

BIO* BIO_new_file(const char* path, const char* mode)
{
   BIO* bio;
   if (!path || !mode || (strcmp(mode, "r") && strcmp(mode, "rb")))
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return NULL;
   }
   bio = BIO_new(BIO_s_file());
   if (bio && BIO_ctrl(bio, BIO_C_SET_FILENAME, BIO_CLOSE | BIO_FP_READ |
                       (mode[1] ? 0 : BIO_FP_TEXT), (void*)path) <= 0)
   {
      BIO_free(bio);
      return NULL;
   }
   return bio;
}
#endif

BIO*
BIO_new(const BIO_METHOD* method)
{
   BIO* bio;
   if (!method)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   bio = (BIO*)SHARKSSL_OSSL_MALLOC(sizeof(*bio));
   if (!bio)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(bio, 0, sizeof(*bio));
   bio->method = method;
   bio->references = 1;
   bio->shutdown = BIO_CLOSE;
   bio->initialized = method->create == NULL;
   if (method->create && method->create(bio) <= 0)
   {
      /* A failing create callback must undo its partial construction. */
      SHARKSSL_OSSL_FREE(bio);
      return NULL;
   }
   return bio;
}

int
BIO_up_ref(BIO* bio)
{
   if (!bio)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&bio->references, 1);
   return 1;
}

int
BIO_free(BIO* bio)
{
   if (!bio)
   {
      return 0;
   }
   if (SHARKSSL_OSSL_ATOMIC_ADD(&bio->references, -1) != 0)
   {
      return 1;
   }
   if (bio->method->destroy)
   {
      bio->method->destroy(bio);
   }
   SHARKSSL_OSSL_FREE(bio);
   return 1;
}

/* Keep the method's nonpositive result for integer I/O. The _ex entry
   points report success separately from the number of bytes transferred. */
static int
readBio(BIO* bio, void* data, size_t size, size_t* transferred)
{
   size_t count = 0;
   int ok;
   if (transferred)
   {
      *transferred = 0;
   }
   if (bio && !bio->method->read && !bio->method->readInt)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -2;
   }
   if (!bio || !bio->initialized || (!data && size))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (bio->method->read)
   {
      ok = bio->method->read(bio, (char*)data, size, &count);
   }
   else
   {
      int length = size > INT_MAX ? INT_MAX : (int)size;
      ok = bio->method->readInt(bio, (char*)data, length);
      if (ok > 0)
      {
         count = (size_t)ok;
      }
   }
   if (count > size)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_INTERNAL_ERROR);
      return -1;
   }
   if (ok <= 0)
   {
      return ok;
   }
   bio->bytesRead += count;
   if (transferred)
   {
      *transferred = count;
   }
   return 1;
}

static int
writeBio(BIO* bio, const void* data, size_t size, size_t* transferred)
{
   size_t count = 0;
   int ok;
   if (transferred)
   {
      *transferred = 0;
   }
   if (bio && !bio->method->write && !bio->method->writeInt)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -2;
   }
   if (!bio || !bio->initialized || (!data && size))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (bio->method->write)
   {
      ok = bio->method->write(bio, (const char*)data, size, &count);
   }
   else
   {
      int length = size > INT_MAX ? INT_MAX : (int)size;
      ok = bio->method->writeInt(bio, (const char*)data, length);
      if (ok > 0)
      {
         count = (size_t)ok;
      }
   }
   if (count > size)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_INTERNAL_ERROR);
      return -1;
   }
   if (ok <= 0)
   {
      return ok;
   }
   bio->bytesWritten += count;
   if (transferred)
   {
      *transferred = count;
   }
   return 1;
}

int
BIO_read(BIO* bio, void* data, int size)
{
   size_t count;
   int ret;
   if (size < 0)
   {
      return 0;
   }
   ret = readBio(bio, data, (size_t)size, &count);
   return ret > 0 ? (int)count : ret;
}

int
BIO_write(BIO* bio, const void* data, int size)
{
   size_t count;
   int ret;
   if (!bio || size <= 0)
   {
      return 0;
   }
   ret = writeBio(bio, data, (size_t)size, &count);
   return ret > 0 ? (int)count : ret;
}

int
BIO_read_ex(BIO* bio, void* data, size_t size, size_t* transferred)
{
   return readBio(bio, data, size, transferred) > 0;
}

int
BIO_write_ex(BIO* bio, const void* data, size_t size, size_t* transferred)
{
   /* The method still sees an empty write and can set retry flags. OpenSSL
      reports the zero-byte request as complete even when the method declines. */
   return writeBio(bio, data, size, transferred) > 0 || (bio && !size);
}

static int printToBio(const char* line, size_t length, void* data)
{
   size_t written;
   while (length)
   {
      if (!BIO_write_ex((BIO*)data, line, length, &written) || !written)
      {
         return 0;
      }
      line += written;
      length -= written;
   }
   return 1;
}

void ERR_print_errors(BIO* bio)
{
   if (bio)
   {
      ERR_print_errors_cb(printToBio, bio);
   }
}

long
BIO_int_ctrl(BIO* bio, int command, long value, int arg)
{
   return BIO_ctrl(bio, command, value, &arg);
}

long
BIO_ctrl(BIO* bio, int command, long value, void* ptr)
{
   if (!bio)
   {
      return -1;
   }
   if (!bio->method->ctrl)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -2;
   }
   return bio->method->ctrl(bio, command, value, ptr);
}

size_t
BIO_ctrl_pending(BIO* bio)
{
   long length = BIO_ctrl(bio, BIO_CTRL_PENDING, 0, NULL);
   return length > 0 ? (size_t)length : 0;
}

size_t
BIO_ctrl_wpending(BIO* bio)
{
   long length = BIO_ctrl(bio, BIO_CTRL_WPENDING, 0, NULL);
   return length > 0 ? (size_t)length : 0;
}

int BIO_gets(BIO* bio, char* text, int size)
{
   int count = 0;
   if (!bio || !text || size <= 0)
   {
      return 0;
   }
   if (BIO_method_type(bio) != BIO_TYPE_MEM
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
       && BIO_method_type(bio) != BIO_TYPE_FILE
#endif
      )
   {
      return -2;
   }
   while (count < size - 1)
   {
      int n = BIO_read(bio, text + count, 1);
      if (n != 1)
      {
         text[count] = 0;
         return count ? count : n;
      }
      if (text[count++] == '\n')
      {
         break;
      }
   }
   text[count] = 0;
   return count;
}

int
BIO_puts(BIO* bio, const char* text)
{
   int n;
   if (!bio || !text)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   if (!bio->method->puts)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -2;
   }
   if (!bio->initialized)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   n = bio->method->puts(bio, text);
   if (n > 0)
   {
      bio->bytesWritten += (unsigned int)n;
   }
   return n;
}

uint64_t
BIO_number_read(BIO* bio)
{
   return bio->bytesRead;
}

uint64_t
BIO_number_written(BIO* bio)
{
   return bio->bytesWritten;
}

int
BIO_method_type(const BIO* bio)
{
   return bio->method->type;
}

const char*
BIO_method_name(const BIO* bio)
{
   return bio->method->name;
}

void
BIO_set_data(BIO* bio, void* data)
{
   bio->data = data;
}

void*
BIO_get_data(BIO* bio)
{
   return bio->data;
}

void
BIO_set_init(BIO* bio, int value)
{
   bio->initialized = value;
}

int
BIO_get_init(BIO* bio)
{
   return bio->initialized;
}

void
BIO_set_shutdown(BIO* bio, int value)
{
   bio->shutdown = value;
}

int
BIO_get_shutdown(BIO* bio)
{
   return bio->shutdown;
}

void
BIO_set_flags(BIO* bio, int flags)
{
   bio->flags |= flags;
}

void
BIO_clear_flags(BIO* bio, int flags)
{
   bio->flags &= ~flags;
}

int
BIO_test_flags(const BIO* bio, int flags)
{
   return bio->flags & flags;
}

int
BIO_get_new_index(void)
{
   static volatile long nextIndex = 128;
   long value = SHARKSSL_OSSL_ATOMIC_ADD(&nextIndex, 1);
   if (value > 255)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -1;
   }
   return (int)value;
}

BIO_METHOD*
BIO_meth_new(int type, const char* name)
{
   BIO_METHOD* method;
   size_t size;
   char* copy;
   if (!name)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   size = strlen(name) + 1;
   if (size > (size_t)-1 - sizeof(*method))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   method = (BIO_METHOD*)SHARKSSL_OSSL_MALLOC(sizeof(*method) + size);
   if (!method)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(method, 0, sizeof(*method));
   copy = (char*)(method + 1);
   memcpy(copy, name, size);
   method->name = copy;
   method->type = type;
   method->dynamic = 1;
   return method;
}

void
BIO_meth_free(BIO_METHOD* method)
{
   if (method && method->dynamic)
   {
      SHARKSSL_OSSL_FREE(method);
   }
}

#define SET_METHOD(name, field, arguments, resultType) \
int name(BIO_METHOD* method, resultType (*callback) arguments) \
{ \
   if (!method || !method->dynamic) \
   { \
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT); \
   } \
   method->field = callback; \
   return 1; \
}

int
BIO_meth_set_read(BIO_METHOD* method, int (*callback)(BIO*, char*, int))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->readInt = callback;
   method->read = NULL;
   return 1;
}

int
BIO_meth_set_read_ex(BIO_METHOD* method, int (*callback)(BIO*, char*, size_t, size_t*))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->read = callback;
   method->readInt = NULL;
   return 1;
}

int
BIO_meth_set_write(BIO_METHOD* method, int (*callback)(BIO*, const char*, int))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->writeInt = callback;
   method->write = NULL;
   return 1;
}

int
BIO_meth_set_write_ex(BIO_METHOD* method, int (*callback)(BIO*, const char*, size_t, size_t*))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->write = callback;
   method->writeInt = NULL;
   return 1;
}

SET_METHOD(BIO_meth_set_puts, puts, (BIO*, const char*), int)
SET_METHOD(BIO_meth_set_ctrl, ctrl, (BIO*, int, long, void*), long)
SET_METHOD(BIO_meth_set_create, create, (BIO*), int)
SET_METHOD(BIO_meth_set_destroy, destroy, (BIO*), int)

/* ===== src/SharkSslOsslBioMem.c ===== */

/*
 *   Memory BIO.
 */

typedef struct
{
   BUF_MEM* buffer;
   /* Writable buffer->data and max track the unread start and space from it. */
   char* base;
   size_t capacity;
   int readOnly;
   int eofReturn;
} SharkSslOsslBioMem;

void*
OPENSSL_malloc(size_t size)
{
   return size ? SHARKSSL_OSSL_MALLOC(size) : NULL;
}

void*
OPENSSL_zalloc(size_t size)
{
   void* data = OPENSSL_malloc(size);
   if (data)
   {
      memset(data, 0, size);
   }
   return data;
}

void
OPENSSL_free(void* data)
{
   if (data)
   {
      SHARKSSL_OSSL_FREE(data);
   }
}

void*
OPENSSL_realloc(void* data, size_t size)
{
   if (!data)
   {
      return OPENSSL_malloc(size);
   }
   if (!size)
   {
      OPENSSL_free(data);
      return NULL;
   }
   return SHARKSSL_OSSL_REALLOC(data, size);
}

void*
OPENSSL_memdup(const void* data, size_t size)
{
   void* copy;
   if (!data || size >= INT_MAX)
   {
      return NULL;
   }
   copy = OPENSSL_malloc(size);
   if (copy)
   {
      memcpy(copy, data, size);
   }
   else
   {
      ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
   }
   return copy;
}

void
OPENSSL_clear_free(void* data, size_t size)
{
   if (data)
   {
      volatile unsigned char* p = (volatile unsigned char*)data;
      while (size--)
      {
         *p++ = 0;
      }
      OPENSSL_free(data);
   }
}

BUF_MEM*
BUF_MEM_new(void)
{
   BUF_MEM* buffer = (BUF_MEM*)SHARKSSL_OSSL_MALLOC(sizeof(*buffer));
   if (buffer)
   {
      memset(buffer, 0, sizeof(*buffer));
   }
   else
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   return buffer;
}

void
BUF_MEM_free(BUF_MEM* buffer)
{
   if (buffer)
   {
      OPENSSL_clear_free(buffer->data, buffer->max);
      SHARKSSL_OSSL_FREE(buffer);
   }
}

static int
memoryCreate(BIO* bio)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)SHARKSSL_OSSL_MALLOC(sizeof(*memory));
   if (!memory)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   memset(memory, 0, sizeof(*memory));
   memory->buffer = BUF_MEM_new();
   if (!memory->buffer)
   {
      SHARKSSL_OSSL_FREE(memory);
      return 0;
   }
   memory->eofReturn = -1;
   BIO_set_data(bio, memory);
   BIO_set_init(bio, 1);
   return 1;
}

static void
compactWritable(SharkSslOsslBioMem* memory)
{
   BUF_MEM* buffer = memory->buffer;
   if (buffer->data != memory->base)
   {
      if (buffer->length)
      {
         memmove(memory->base, buffer->data, buffer->length);
      }
      buffer->data = memory->base;
      buffer->max = memory->capacity;
   }
}

static int
memoryDestroy(BIO* bio)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   if (memory)
   {
      if (BIO_get_shutdown(bio))
      {
         if (memory->buffer->data)
         {
            memory->buffer->data = memory->readOnly ? NULL : memory->base;
            memory->buffer->max = memory->capacity;
         }
         BUF_MEM_free(memory->buffer);
      }
      else if (!memory->readOnly && memory->buffer->data)
      {
         compactWritable(memory);
      }
      SHARKSSL_OSSL_FREE(memory);
   }
   return 1;
}

static int
memoryRead(BIO* bio, char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   BUF_MEM* buffer = memory->buffer;
   size_t count = size < buffer->length ? size : buffer->length;
   BIO_clear_retry_flags(bio);
   if (!buffer->length)
   {
      if (memory->eofReturn)
      {
         BIO_set_retry_read(bio);
      }
      return memory->eofReturn;
   }
   if (!count)
   {
      return 0;
   }
   memcpy(data, buffer->data, count);
   buffer->data += count;
   buffer->length -= count;
   if (!memory->readOnly)
   {
      buffer->max -= count;
      if (!buffer->length)
      {
         compactWritable(memory);
      }
   }
   *transferred = count;
   return 1;
}

static int
memoryWrite(BIO* bio, const char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   BUF_MEM* buffer = memory->buffer;
   size_t length;
   BIO_clear_retry_flags(bio);
   if (memory->readOnly || size > INT_MAX || buffer->length > INT_MAX - size)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (!size)
   {
      return 1;
   }
   length = buffer->length + size;
   if (length > memory->capacity)
   {
      size_t offset = memory->capacity - buffer->max;
      size_t capacity = length;
      char* storage;
      if (capacity < 256)
      {
         capacity = 256;
      }
      else if (capacity <= INT_MAX / 2)
      {
         capacity *= 2;
      }
      storage = (char*)SHARKSSL_OSSL_REALLOC(memory->base, capacity);
      if (!storage)
      {
         ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      memory->base = storage;
      memory->capacity = capacity;
      buffer->data = storage + offset;
      buffer->max = capacity - offset;
   }
   if (length > buffer->max)
   {
      compactWritable(memory);
   }
   memcpy(buffer->data + buffer->length, data, size);
   buffer->length = length;
   *transferred = size;
   return 1;
}

static int
memoryPuts(BIO* bio, const char* text)
{
   size_t count = 0;
   int ok = memoryWrite(bio, text, strlen(text), &count);
   return ok > 0 ? (int)count : ok;
}

static long
memoryCtrl(BIO* bio, int command, long value, void* ptr)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   switch (command)
   {
      case BIO_CTRL_RESET:
         memory->buffer->data = memory->base;
         memory->buffer->max = memory->capacity;
         if (memory->readOnly)
         {
            memory->buffer->length = memory->capacity;
         }
         else
         {
            if (memory->buffer->data)
            {
               memset(memory->buffer->data, 0, memory->buffer->max);
            }
            memory->buffer->length = 0;
         }
         BIO_clear_retry_flags(bio);
         return 1;
      case BIO_CTRL_EOF:
         return memory->buffer->length == 0;
      case BIO_CTRL_INFO:
         if (ptr)
         {
            *(char**)ptr = memory->buffer->data;
         }
         return (long)memory->buffer->length;
      case BIO_CTRL_PENDING:
         return (long)memory->buffer->length;
      case BIO_CTRL_WPENDING:
         return 0;
      case BIO_CTRL_FLUSH:
         return 1;
      case BIO_CTRL_GET_CLOSE:
         return BIO_get_shutdown(bio);
      case BIO_CTRL_SET_CLOSE:
         BIO_set_shutdown(bio, (int)value);
         return 1;
      case BIO_C_SET_BUF_MEM_EOF_RETURN:
         if (value > 0 || value < INT_MIN)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         memory->eofReturn = (int)value;
         return 1;
      case BIO_C_GET_BUF_MEM_PTR:
         if (!ptr)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
         }
         if (!memory->readOnly)
         {
            compactWritable(memory);
         }
         *(BUF_MEM**)ptr = memory->buffer;
         return 1;
      default:
         return 0;
   }
}

const BIO_METHOD*
BIO_s_mem(void)
{
   static const BIO_METHOD method = {
      BIO_TYPE_MEM, "memory", 0, memoryRead, memoryWrite, memoryCtrl, memoryCreate, memoryDestroy, memoryPuts, NULL, NULL};
   return &method;
}

#if SHARKSSL_OSSL_ENABLE_CMS_READER
BIO* BIO_new_mem_buf(const void* data, int64_t length)
#else
BIO* BIO_new_mem_buf(const void* data, int length)
#endif
{
   BIO* bio;
   SharkSslOsslBioMem* memory;
   size_t size;
   if (!data || length < -1)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   if (length >= 0 && (uint64_t)length > SIZE_MAX)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#endif
   size = length < 0 ? strlen((const char*)data) : (size_t)length;
#if !SHARKSSL_OSSL_ENABLE_CMS_READER
   if (size > INT_MAX)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#endif
   bio = BIO_new(BIO_s_mem());
   if (!bio)
   {
      return NULL;
   }
   memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   memory->base = (char*)data;
   memory->capacity = size;
   memory->readOnly = 1;
   memory->eofReturn = 0;
   memory->buffer->data = (char*)data;
   memory->buffer->length = size;
   memory->buffer->max = size;
   return bio;
}

#if SHARKSSL_OSSL_ENABLE_CMS_READER
int BIO_printf(BIO* bio, const char* format, ...)
{
   char local[256];
   char* buffer = local;
   va_list args, copy;
   if (!bio || !format)
   {
      return -1;
   }
   va_start(args, format);
   va_copy(copy, args);
   int n = vsnprintf(local, sizeof(local), format, args);
   va_end(args);
   if (n >= (int)sizeof(local))
   {
      buffer = OPENSSL_malloc((size_t)n + 1);
      if (!buffer || vsnprintf(buffer, (size_t)n + 1, format, copy) != n)
      {
         n = -1;
      }
   }
   va_end(copy);
   if (n > 0)
   {
      n = BIO_write(bio, buffer, n);
   }
   if (buffer != local)
   {
      OPENSSL_free(buffer);
   }
   return n;
}
#endif

#endif

/* Cryptography */
#if SHARKSSL_OSSL_HAS_EVP_GCM
/* ===== src/SharkSslOsslGcmStream.c ===== */

/*
 *   Native streaming GCM.
 */

/* Existing private common-native hooks, also used by SharkSslPSAAead.c.
   Keep these declarations local until a shared public API is accepted. */
void SharkSslAesGcmCtx_encryptBlock(SharkSslAesGcmCtx*, U8[16], U8[16]);
void SharkSslAesGcmCtx_authBlocks(SharkSslAesGcmCtx*, U8[16], const U8*, U32);
void SharkSslAesGcmCtx_cryptBlocks(SharkSslAesGcmCtx*, U8[16], U8[16],
                                const U8*, U8*, U32, SharkSslAesCtx_Type);

void
SharkSslOsslGcmStream_abort(SharkSslOsslGcmStream* ctx)
{
   if (ctx)
   {
      sharkssl_clear(ctx, sizeof(*ctx));
   }
}

static int
gcmFail(SharkSslOsslGcmStream* ctx)
{
   SharkSslOsslGcmStream_abort(ctx);
   return 0;
}

int
SharkSslOsslGcmStream_init(SharkSslOsslGcmStream* ctx, const U8* key, size_t keyLength,
                       const U8 nonce[12], int encrypt)
{
   if (!ctx)
   {
      return 0;
   }
   SharkSslOsslGcmStream_abort(ctx);
   if (!key || !nonce || (encrypt != 0 && encrypt != 1) ||
       !((SHARKSSL_USE_AES_128 && keyLength == 16) ||
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         (SHARKSSL_USE_AES_192 && keyLength == 24) ||
#endif
         (SHARKSSL_USE_AES_256 && keyLength == 32)))
   {
      return 0;
   }
   SharkSslAesGcmCtx_constructor(&ctx->cipher, key, (U8)keyLength);
   memcpy(ctx->counter, nonce, 12);
   ctx->counter[15] = 1;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   ctx->initialLow[3] = 1;
   ctx->tagLength = 16;
#endif
   ctx->encrypt = (U8)encrypt;
   ctx->phase = 1;
   return 1;
}

static void
pad(SharkSslOsslGcmStream* ctx)
{
   if (ctx->used)
   {
      memset(ctx->pending + ctx->used, 0, 16 - ctx->used);
      SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, ctx->pending, 16);
      sharkssl_clear(ctx->pending, 16);
      ctx->used = 0;
   }
}

int
SharkSslOsslGcmStream_aad(SharkSslOsslGcmStream* ctx, const U8* data, size_t size)
{
   if (!ctx || ctx->phase != 1 || (!data && size) ||
       (U64)size > SHARKSSL_OSSL_GCM_STREAM_AAD_MAX - ctx->aadLength)
   {
      return gcmFail(ctx);
   }
   ctx->aadLength += (U64)size;
   while (size)
   {
      if (!ctx->used && size >= 16)
      {
         U32 count = size > 0xfffffff0u ? 0xfffffff0u : (U32)size & ~15u;
         SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, data, count);
         data += count;
         size -= count;
      }
      else
      {
         size_t count = 16u - ctx->used;
         if (count > size)
         {
            count = size;
         }
         memcpy(ctx->pending + ctx->used, data, count);
         ctx->used += (U8)count;
         data += count;
         size -= count;
         if (ctx->used == 16)
         {
            pad(ctx);
         }
      }
   }
   return 1;
}

int
SharkSslOsslGcmStream_update(SharkSslOsslGcmStream* ctx, const U8* input, U8* output, size_t size)
{
   if (!ctx || !ctx->phase || (!input && size) || (!output && size) ||
       (U64)size > SHARKSSL_OSSL_GCM_STREAM_TEXT_MAX - ctx->textLength)
   {
      return gcmFail(ctx);
   }
   if (!size)
   {
      return 1;
   }
   if (ctx->phase == 1)
   {
      pad(ctx);
      ctx->phase = 2;
   }
   ctx->textLength += (U64)size;
   while (size)
   {
      if (!ctx->used && size >= 16)
      {
         U32 count = size > 0xfffffff0u ? 0xfffffff0u : (U32)size & ~15u;
         SharkSslAesGcmCtx_cryptBlocks(&ctx->cipher, ctx->counter, ctx->hash,
                                     input, output, count,
                                     ctx->encrypt ? SharkSslAesCtx_Encrypt : SharkSslAesCtx_Decrypt);
         input += count;
         output += count;
         size -= count;
      }
      else
      {
         U8 value;
         if (!ctx->used)
         {
            unsigned i = 16;
            /* inc32 operates modulo 2^32, including for a hashed IV. */
            while (i > 12 && ++ctx->counter[--i] == 0)
            {
            }
            SharkSslAesGcmCtx_encryptBlock(&ctx->cipher, ctx->counter, ctx->stream);
         }
         value = *input++;
         *output = value ^ ctx->stream[ctx->used];
         ctx->pending[ctx->used++] = ctx->encrypt ? *output : value;
         ++output;
         --size;
         if (ctx->used == 16)
         {
            pad(ctx);
            sharkssl_clear(ctx->stream, 16);
         }
      }
   }
   return 1;
}

static void
putLength(U8* output, U64 bytes)
{
   unsigned i = 8;
   U64 bits = bytes << 3;
   while (i)
   {
      output[--i] = (U8)bits;
      bits >>= 8;
   }
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
int
SharkSslOsslGcmStream_initIV(SharkSslOsslGcmStream* ctx, const U8* key, size_t keyLength,
                             const U8* iv, size_t length, int encrypt)
{
   static const U8 zero[12] = {0};
   U8 block[16] = {0};
   size_t whole;
   if (length == 12)
      return SharkSslOsslGcmStream_init(ctx, key, keyLength, iv, encrypt);
   if (!iv || length < 8 || length > 128 ||
       !SharkSslOsslGcmStream_init(ctx, key, keyLength, zero, encrypt))
      return gcmFail(ctx);

   /* SP 800-38D section 7.1. Hash the padded IV and its bit length into
      J0, leaving the message's own GHASH accumulator at zero. */
   whole = length & ~(size_t)15;
   memset(ctx->counter, 0, 16);
   if (whole)
      SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->counter, iv, (U32)whole);
   if (whole < length)
   {
      memcpy(block, iv + whole, length - whole);
      SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->counter, block, 16);
      memset(block, 0, 16);
   }
   putLength(block + 8, length);
   SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->counter, block, 16);
   memcpy(ctx->initialLow, ctx->counter + 12, 4);
   return 1;
}
#endif

int
SharkSslOsslGcmStream_finish(SharkSslOsslGcmStream* ctx, U8 tag[16], const U8 expected[16])
{
   U8 block[16];
   U8 calculated[16];
   unsigned i;
   int success;
   if (!ctx || !ctx->phase || (ctx->encrypt ? !tag : !expected))
   {
      return gcmFail(ctx);
   }
   pad(ctx);
   putLength(block, ctx->aadLength);
   putLength(block + 8, ctx->textLength);
   SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, block, 16);
   memcpy(block, ctx->counter, 12);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   memcpy(block + 12, ctx->initialLow, 4);
#else
   memset(block + 12, 0, 4);
   block[15] = 1;
#endif
   SharkSslAesGcmCtx_encryptBlock(&ctx->cipher, block, calculated);
   for (i = 0; i < 16; ++i)
   {
      calculated[i] ^= ctx->hash[i];
   }
   if (ctx->encrypt)
   {
      memcpy(tag, calculated, 16);
      success = 1;
   }
   else
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      success = ctx->tagLength >= 4 && ctx->tagLength <= 16 &&
                sharkssl_kmemcmp(calculated, expected, ctx->tagLength) == 0;
#else
      success = sharkssl_kmemcmp(calculated, expected, 16) == 0;
#endif
   }
   sharkssl_clear(block, sizeof(block));
   sharkssl_clear(calculated, sizeof(calculated));
   SharkSslOsslGcmStream_abort(ctx);
   return success;
}

/* ===== src/SharkSslOsslEvpCipher.c ===== */

/*
 *   EVP cipher contexts, streaming and optional AES-CMAC.
 */

#if SHARKSSL_OSSL_ENABLE_CMAC && (!SHARKSSL_ENABLE_AES_CMAC || SHARKSSL_PSA_CONSUMER)
#error The OpenSSL CMAC adapter requires native AES and SHARKSSL_ENABLE_AES_CMAC
#endif

struct SharkSslOsslCipher
{
   volatile long references;
   const char* legacyName; /* Static algorithm descriptors have process lifetime. */
   int keyLength;
   int mode;
   int nid;
};

static int isAead(const EVP_CIPHER* cipher)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (cipher->nid == NID_chacha20_poly1305)
      return 1;
#endif
   return cipher->mode == EVP_CIPH_GCM_MODE;
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
typedef struct
{
   SharkSslOsslChaCha stream;
   SharkSslPoly1305Ctx mac;
   U64 aadLength, textLength;
} ChaChaPoly;

static void chaChaPolyInit(ChaChaPoly* state, const U8* key, const U8* nonce)
{
   /* RFC 8439 section 2.8. Block zero supplies the one-time MAC key.
      The existing incremental ChaCha stream starts the payload at block one. */
   U8 block[64] = {0};
   SharkSslChaChaCtx_constructor(&state->stream.cipher, key, 32);
   SharkSslChaChaCtx_setIV(&state->stream.cipher, nonce);
   SharkSslChaChaCtx_crypt(&state->stream.cipher, block, block, sizeof(block));
   SharkSslPoly1305Ctx_constructor(&state->mac, block);
   sharkssl_clear(block, sizeof(block));
}

static void chaChaPolyPad(ChaChaPoly* state, U64 bytes)
{
   static const U8 zero[16] = {0};
   if (bytes & 15)
      SharkSslPoly1305Ctx_append(&state->mac, zero, 16 - (U32)(bytes & 15));
}

static int chaChaPolyUpdate(ChaChaPoly* state, const U8* in, U8* out, int size, int encrypt)
{
   if (!size)
      return 1;
   if (!in)
      return 0;
   if (!out)
   {
      if (state->textLength || (U64)size > ~(U64)0 - state->aadLength)
         return 0;
      SharkSslPoly1305Ctx_append(&state->mac, in, (U32)size);
      state->aadLength += (U64)size;
      return 1;
   }
   if ((U64)size > (U64)0xffffffffu * 64 - state->textLength)
      return 0;
   if (!state->textLength)
      chaChaPolyPad(state, state->aadLength);
   /* Authenticate ciphertext before overwriting it on in-place decryption. */
   if (!encrypt)
      SharkSslPoly1305Ctx_append(&state->mac, in, (U32)size);
   SharkSslOsslChaCha_crypt(&state->stream, in, out, size);
   if (encrypt)
      SharkSslPoly1305Ctx_append(&state->mac, out, (U32)size);
   state->textLength += (U64)size;
   return 1;
}

static int chaChaPolyFinish(ChaChaPoly* state, U8* tag, int encrypt)
{
   U8 block[16];
   int ok;
   chaChaPolyPad(state, state->textLength ? state->textLength : state->aadLength);
   for (unsigned i = 0; i < 8; ++i)
   {
      block[i] = (U8)(state->aadLength >> (8 * i));
      block[i + 8] = (U8)(state->textLength >> (8 * i));
   }
   SharkSslPoly1305Ctx_append(&state->mac, block, 16);
   SharkSslPoly1305Ctx_finish(&state->mac, block);
   if (encrypt)
      memcpy(tag, block, 16);
   ok = encrypt || sharkssl_kmemcmp(tag, block, 16) == 0;
   sharkssl_clear(block, sizeof(block));
   sharkssl_clear(state, sizeof(*state));
   return ok;
}
#endif

struct SharkSslOsslCipherCtx
{
   EVP_CIPHER* cipher;
   union
   {
      SharkSslOsslGcmStream gcm;
      struct
      {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         union
         {
            SharkSslAesCtx cipher;
            SharkSslOsslDES3 des;
         };
#else
         SharkSslAesCtx cipher;
#endif
         U8 block[SHARKSSL_AES_BLOCK_LEN];
         U8 offset;
      } aes;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      SharkSslOsslXTS xts;
      SharkSslOsslChaCha chacha;
      ChaChaPoly chachaPoly;
      SharkSslOsslRC4 rc4;
#endif
   } stream;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   U8 key[64]; /* AES-256-XTS has two 256-bit keys. */
   U8 originalIv[16];
   int keyLength;
   int ivLength;
   U8 iv[128]; /* The Python GCM API allows IVs from 8 to 128 bytes. */
#else
   U8 key[32];
   U8 iv[SHARKSSL_AES_BLOCK_LEN];
#endif
   U8 tag[16];
   int encrypt;
   int haveKey;
   int haveIv;
   int tagLength; /* Zero until supplied for decryption or finalized for encryption. */
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   int noPadding;
#endif
   int ready;
   int final;
   int failed;
};

static int
nameEqual(const char* a, const char* b)
{
   if (!a)
   {
      return 0;
   }
   while (*a && *b)
   {
      unsigned char c = (unsigned char)*a++;
      unsigned char d = (unsigned char)*b++;
      if (c >= 'a' && c <= 'z')
      {
         c -= 'a' - 'A';
      }
      if (d >= 'a' && d <= 'z')
      {
         d -= 'a' - 'A';
      }
      if (c != d)
      {
         return 0;
      }
   }
   return *a == *b;
}

#define SHARKSSL_OSSL_AES_128_KEY_LEN  16
#define SHARKSSL_OSSL_AES_192_KEY_LEN  24
#define SHARKSSL_OSSL_AES_256_KEY_LEN  32

/* Static descriptors also back fetched ciphers and legacy NID lookups. */
static const EVP_CIPHER ciphers[] =
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   {0, "AES-128-XTS", 32, EVP_CIPH_XTS_MODE, NID_aes_128_xts},
   {0, "AES-256-XTS", 64, EVP_CIPH_XTS_MODE, NID_aes_256_xts},
   {0, "ChaCha20", 32, EVP_CIPH_STREAM_CIPHER, NID_chacha20},
   {0, "ChaCha20-Poly1305", 32, EVP_CIPH_STREAM_CIPHER, NID_chacha20_poly1305},
   {0, "DES-EDE3", 24, EVP_CIPH_ECB_MODE, NID_des_ede3_ecb},
   {0, "DES-EDE3-CBC", 24, EVP_CIPH_CBC_MODE, NID_des_ede3_cbc},
   {0, "DES-EDE3-CFB", 24, EVP_CIPH_CFB_MODE, NID_des_ede3_cfb64},
   {0, "DES-EDE3-CFB8", 24, EVP_CIPH_CFB_MODE, NID_des_ede3_cfb8},
   {0, "DES-EDE3-OFB", 24, EVP_CIPH_OFB_MODE, NID_des_ede3_ofb64},
   {0, "RC4", 16, EVP_CIPH_STREAM_CIPHER, NID_rc4},
   #endif
   #if SHARKSSL_USE_AES_128
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   {0, "AES-128-ECB", 16, EVP_CIPH_ECB_MODE, NID_aes_128_ecb},
   {0, "AES-128-OFB", 16, EVP_CIPH_OFB_MODE, NID_aes_128_ofb128},
   {0, "AES-128-CFB8", 16, EVP_CIPH_CFB_MODE, NID_aes_128_cfb8},
   #endif
   {0, "id-aes128-GCM", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_GCM_MODE, NID_aes_128_gcm},
   {0, "AES-128-CFB", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CFB_MODE, NID_aes_128_cfb128},
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-128-CTR", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_128_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-128-CBC", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_128_cbc},
   #endif
   #endif
   #if SHARKSSL_USE_AES_192
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   {0, "AES-192-ECB", 24, EVP_CIPH_ECB_MODE, NID_aes_192_ecb},
   {0, "AES-192-OFB", 24, EVP_CIPH_OFB_MODE, NID_aes_192_ofb128},
   {0, "AES-192-CFB8", 24, EVP_CIPH_CFB_MODE, NID_aes_192_cfb8},
   {0, "AES-192-CFB", 24, EVP_CIPH_CFB_MODE, NID_aes_192_cfb128},
   {0, "id-aes192-GCM", 24, EVP_CIPH_GCM_MODE, NID_aes_192_gcm},
   #endif
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-192-CTR", SHARKSSL_OSSL_AES_192_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_192_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-192-CBC", SHARKSSL_OSSL_AES_192_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_192_cbc},
   #endif
   #endif
   #if SHARKSSL_USE_AES_256
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   {0, "AES-256-ECB", 32, EVP_CIPH_ECB_MODE, NID_aes_256_ecb},
   {0, "AES-256-OFB", 32, EVP_CIPH_OFB_MODE, NID_aes_256_ofb128},
   {0, "AES-256-CFB8", 32, EVP_CIPH_CFB_MODE, NID_aes_256_cfb8},
   {0, "AES-256-CFB", 32, EVP_CIPH_CFB_MODE, NID_aes_256_cfb128},
   #endif
   {0, "id-aes256-GCM", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_GCM_MODE, NID_aes_256_gcm},
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-256-CTR", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_256_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-256-CBC", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_256_cbc},
   #endif
   #endif
   {0, NULL, 0, 0, NID_undef}
};

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* The Rust crates of the cryptography wheel take the address of every
   cipher constructor they know when they build their cipher registry.
   These descriptors exist for that; initializing a context with one fails
   with ERR_R_UNSUPPORTED. They are not found by name or NID. */
static const EVP_CIPHER wheelUnsupportedCiphers[] =
{
   {0, "id-aes128-CCM", 16, 0x7, NID_undef},
   {0, "id-aes192-CCM", 24, 0x7, NID_undef},
   {0, "id-aes256-CCM", 32, 0x7, NID_undef},
   {0, "AES-128-OCB", 16, 0x10003, NID_undef},
   {0, "AES-192-OCB", 24, 0x10003, NID_undef},
   {0, "AES-256-OCB", 32, 0x10003, NID_undef},
   {0, NULL, 0, 0, NID_undef}
};

const EVP_CIPHER* SharkSslOsslWheel_unsupportedCipher(const char* name)
{
   const EVP_CIPHER* cipher;
   for (cipher = wheelUnsupportedCiphers; cipher->legacyName; ++cipher)
   {
      if (nameEqual(name, cipher->legacyName))
      {
         return cipher;
      }
   }
   return NULL;
}

static int isDES3(int nid)
{
   return nid == NID_des_ede3_ecb || nid == NID_des_ede3_cbc || nid == NID_des_ede3_cfb64 ||
          nid == NID_des_ede3_cfb8 || nid == NID_des_ede3_ofb64;
}

unsigned long EVP_CIPHER_flags(const EVP_CIPHER* cipher)
{
   if (!cipher)
   {
      return 0;
   }
   if (cipher->mode == EVP_CIPH_XTS_MODE)
   {
      return EVP_CIPH_XTS_MODE | EVP_CIPH_CUSTOM_IV | EVP_CIPH_ALWAYS_CALL_INIT | EVP_CIPH_CTRL_INIT | EVP_CIPH_CUSTOM_COPY;
   }
   if (isDES3(cipher->nid))
   {
      return (unsigned long)cipher->mode | EVP_CIPH_RAND_KEY;
   }
   if (cipher->nid == NID_chacha20)
   {
      return EVP_CIPH_CUSTOM_IV | EVP_CIPH_ALWAYS_CALL_INIT;
   }
   if (cipher->nid == NID_rc4)
   {
      return EVP_CIPH_VARIABLE_LENGTH;
   }
   return isAead(cipher) ? EVP_CIPH_FLAG_AEAD_CIPHER : 0;
}

#undef EVP_CIPHER_flags
unsigned long EVP_CIPHER_flags(const EVP_CIPHER* cipher)
{
   unsigned long flags = SharkSslOssl_EVP_CIPHER_flags(cipher);
   if (cipher && (cipher->mode == EVP_CIPH_XTS_MODE || isDES3(cipher->nid)))
   {
      /* EVP_CIPH_FLAG_DEFAULT_ASN1 on the OpenSSL 1.1 binary interface. */
      flags |= 0x1000UL;
   }
   return flags;
}

/* These binary names are also used directly by the upstream Rust crates. */
#define WHEEL_CIPHER(function, nid) const EVP_CIPHER* function(void) { return EVP_get_cipherbynid(nid); }
WHEEL_CIPHER(EVP_aes_128_xts, NID_aes_128_xts)
WHEEL_CIPHER(EVP_aes_256_xts, NID_aes_256_xts)
WHEEL_CIPHER(EVP_chacha20, NID_chacha20)
WHEEL_CIPHER(EVP_chacha20_poly1305, NID_chacha20_poly1305)
WHEEL_CIPHER(EVP_des_ede3_ecb, NID_des_ede3_ecb)
WHEEL_CIPHER(EVP_des_ede3_cbc, NID_des_ede3_cbc)
WHEEL_CIPHER(EVP_des_ede3_cfb64, NID_des_ede3_cfb64)
WHEEL_CIPHER(EVP_des_ede3_cfb8, NID_des_ede3_cfb8)
WHEEL_CIPHER(EVP_des_ede3_ofb, NID_des_ede3_ofb64)
WHEEL_CIPHER(EVP_rc4, NID_rc4)
#undef WHEEL_CIPHER
#endif


const EVP_CIPHER*
EVP_get_cipherbynid(int nid)
{
   const EVP_CIPHER* cipher;
   for (cipher = ciphers; cipher->legacyName; ++cipher)
   {
      if (nid == cipher->nid)
      {
         return cipher;
      }
   }
   return NULL;
}


const EVP_CIPHER*
EVP_aes_128_gcm(void)
{
   return EVP_get_cipherbynid(NID_aes_128_gcm);
}


const EVP_CIPHER*
EVP_aes_256_gcm(void)
{
   return EVP_get_cipherbynid(NID_aes_256_gcm);
}


const EVP_CIPHER*
EVP_aes_128_cfb128(void)
{
   return EVP_get_cipherbynid(NID_aes_128_cfb128);
}


const EVP_CIPHER*
EVP_aes_128_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_128_ctr);
}


const EVP_CIPHER*
EVP_aes_192_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_192_ctr);
}


const EVP_CIPHER*
EVP_aes_256_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_256_ctr);
}


#if SHARKSSL_OSSL_ENABLE_CMAC
const EVP_CIPHER*
EVP_aes_128_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_128_cbc);
}


const EVP_CIPHER*
EVP_aes_192_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_192_cbc);
}


const EVP_CIPHER*
EVP_aes_256_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_256_cbc);
}
#endif


const EVP_CIPHER*
EVP_get_cipherbyname(const char* name)
{
   const EVP_CIPHER* cipher;
   if (nameEqual(name, "AES-128-GCM"))
   {
      return EVP_aes_128_gcm();
   }
   if (nameEqual(name, "AES-256-GCM"))
   {
      return EVP_aes_256_gcm();
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (nameEqual(name, "AES-192-GCM"))
   {
      return EVP_get_cipherbynid(NID_aes_192_gcm);
   }
   if (nameEqual(name, "DES-EDE3-ECB"))
   {
      return EVP_des_ede3_ecb();
   }
   if (nameEqual(name, "DES3"))
   {
      return EVP_des_ede3_cbc();
   }
#endif
   for (cipher = ciphers; cipher->legacyName; ++cipher)
   {
      if (nameEqual(name, cipher->legacyName))
      {
         return cipher;
      }
   }
   return NULL;
}


EVP_CIPHER*
EVP_CIPHER_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_CIPHER* cipher;
   const EVP_CIPHER* algorithm;
   if (library || (properties && *properties))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   algorithm = EVP_get_cipherbyname(name);
   if (!algorithm)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   cipher = (EVP_CIPHER*)SHARKSSL_OSSL_MALLOC(sizeof(*cipher));
   if (cipher)
   {
      cipher->legacyName = NULL;
      cipher->references = 1;
      cipher->keyLength = algorithm->keyLength;
      cipher->mode = algorithm->mode;
      cipher->nid = algorithm->nid;
   }
   if (!cipher)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return cipher;
}

int
EVP_CIPHER_up_ref(EVP_CIPHER* cipher)
{
   if (!cipher)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return cipher->legacyName || SHARKSSL_OSSL_ATOMIC_ADD(&cipher->references, 1) > 1;
}

void
EVP_CIPHER_free(EVP_CIPHER* cipher)
{
   if (cipher && !cipher->legacyName && SHARKSSL_OSSL_ATOMIC_ADD(&cipher->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(cipher);
   }
}

int
EVP_CIPHER_get_nid(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->nid : NID_undef;
}


int
EVP_CIPHER_get_mode(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->mode : 0;
}

int
EVP_CipherInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
               const unsigned char* key, const unsigned char* iv, int enc)
{
   int result;
   if (!cipher)
   {
      return EVP_CipherInit_ex(ctx, NULL, NULL, key, iv, enc);
   }
   /* The caller may have borrowed the fetched descriptor from this context. */
   EVP_CIPHER_up_ref((EVP_CIPHER*)cipher);
   result = EVP_CIPHER_CTX_reset(ctx) && EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc);
   EVP_CIPHER_free((EVP_CIPHER*)cipher);
   return result;
}

int
EVP_EncryptInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, const unsigned char* key,
                const unsigned char* iv)
{
   return EVP_CipherInit(ctx, cipher, key, iv, 1);
}

int
EVP_DecryptInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, const unsigned char* key,
                const unsigned char* iv)
{
   return EVP_CipherInit(ctx, cipher, key, iv, 0);
}

int
EVP_CIPHER_get_key_length(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->keyLength : 0;
}

int
EVP_CIPHER_get_iv_length(const EVP_CIPHER* cipher)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (cipher && (cipher->mode == EVP_CIPH_ECB_MODE || cipher->nid == NID_rc4))
   {
      return 0;
   }
   if (cipher && isDES3(cipher->nid))
   {
      return 8;
   }
#endif
   return cipher ? (isAead(cipher) ? 12 : SHARKSSL_AES_BLOCK_LEN) : 0;
}

int
EVP_CIPHER_get_block_size(const EVP_CIPHER* cipher)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (cipher && (cipher->mode == EVP_CIPH_ECB_MODE || cipher->mode == EVP_CIPH_CBC_MODE))
   {
      return isDES3(cipher->nid) ? 8 : SHARKSSL_AES_BLOCK_LEN;
   }
#endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   if (cipher && (EVP_CIPH_CBC_MODE == cipher->mode))
   {
      return SHARKSSL_AES_BLOCK_LEN;
   }
   #endif
   return cipher ? 1 : 0;
}

const char*
EVP_CIPHER_get0_name(const EVP_CIPHER* cipher)
{
   if (!cipher || cipher->legacyName)
   {
      return cipher ? cipher->legacyName : NULL;
   }
   if (EVP_CIPH_GCM_MODE == cipher->mode)
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (cipher->keyLength == SHARKSSL_OSSL_AES_192_KEY_LEN)
      {
         return "AES-192-GCM";
      }
#endif
      return (SHARKSSL_OSSL_AES_128_KEY_LEN == cipher->keyLength) ? "AES-128-GCM" : "AES-256-GCM";
   }
   return EVP_get_cipherbynid(cipher->nid)->legacyName;
}

EVP_CIPHER_CTX*
EVP_CIPHER_CTX_new(void)
{
   EVP_CIPHER_CTX* ctx = (EVP_CIPHER_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
      ctx->encrypt = -1;
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

int
EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_CIPHER_free(ctx->cipher);
   sharkssl_clear(ctx, sizeof(*ctx));
   ctx->encrypt = -1;
   return 1;
}

int
EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX* dst, const EVP_CIPHER_CTX* src)
{
   if ((!dst) || (!src) || (!src->cipher))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (dst != src)
   {
      /* The native stream state contains no pointers. Retain the one shared descriptor. */
      if (!EVP_CIPHER_up_ref(src->cipher))
      {
         return 0;
      }
      EVP_CIPHER_CTX_reset(dst);
      *dst = *src;
   }
   return 1;
}


void
EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* ctx)
{
   if (ctx)
   {
      EVP_CIPHER_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

const EVP_CIPHER*
EVP_CIPHER_CTX_get0_cipher(const EVP_CIPHER_CTX* ctx)
{
   return ctx ? ctx->cipher : NULL;
}

int
EVP_CIPHER_CTX_get_key_length(const EVP_CIPHER_CTX* ctx)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   return ctx ? ctx->keyLength : 0;
#else
   return EVP_CIPHER_get_key_length(EVP_CIPHER_CTX_get0_cipher(ctx));
#endif
}

int
EVP_CIPHER_CTX_get_iv_length(const EVP_CIPHER_CTX* ctx)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->ivLength)
      return ctx->ivLength;
#endif
   return EVP_CIPHER_get_iv_length(EVP_CIPHER_CTX_get0_cipher(ctx));
}

int
EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX* ctx)
{
   return EVP_CIPHER_get_block_size(EVP_CIPHER_CTX_get0_cipher(ctx));
}

static int
cipherFail(EVP_CIPHER_CTX* ctx)
{
   if (ctx)
   {
      sharkssl_clear(&ctx->stream, sizeof(ctx->stream));
      sharkssl_clear(ctx->key, sizeof(ctx->key));
      sharkssl_clear(ctx->iv, sizeof(ctx->iv));
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      sharkssl_clear(ctx->originalIv, sizeof(ctx->originalIv));
#endif
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
      ctx->haveKey = ctx->haveIv = ctx->tagLength = ctx->ready = 0;
      ctx->failed = 1;
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static size_t
parameterLength(const OSSL_PARAM* p)
{
   if (p->data && p->data_type == OSSL_PARAM_UNSIGNED_INTEGER)
   {
      if (p->data_size == sizeof(size_t))
      {
         size_t n;
         memcpy(&n, p->data, sizeof(n));
         return n;
      }
      if (p->data_size == sizeof(unsigned int))
      {
         unsigned int n;
         memcpy(&n, p->data, sizeof(n));
         return n;
      }
   }
   if (p->data && p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(int))
   {
      int n;
      memcpy(&n, p->data, sizeof(n));
      if (n >= 0)
         return (size_t)n;
   }
   return (size_t)-1;
}

static int validTagLength(const EVP_CIPHER* cipher, size_t length)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (cipher->mode == EVP_CIPH_GCM_MODE)
      return length >= 4 && length <= 16;
#endif
   return isAead(cipher) && length == 16;
}

int
EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   if (!ctx || !ctx->cipher || ctx->failed || ctx->final)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN))
      {
         size_t length = parameterLength(p);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         if (ctx->cipher->mode == EVP_CIPH_GCM_MODE && !ctx->haveIv &&
             length >= 8 && length <= sizeof(ctx->iv))
         {
            ctx->ivLength = (int)length;
            continue;
         }
#endif
         if (length != (size_t)EVP_CIPHER_CTX_get_iv_length(ctx))
         {
            return cipherFail(ctx);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN))
      {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         if (ctx->cipher->nid == NID_rc4)
         {
            size_t length = parameterLength(p);
            if (length == 0 || length > INT_MAX)
            {
               return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_INVALID_KEY_LENGTH);
            }
            ctx->keyLength = (int)length;
            continue;
         }
#endif
         if (parameterLength(p) != (size_t)EVP_CIPHER_CTX_get_key_length(ctx))
         {
            return cipherFail(ctx);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG))
      {
         if (ctx->encrypt || p->data_type != OSSL_PARAM_OCTET_STRING || !p->data ||
             !validTagLength(ctx->cipher, p->data_size))
         {
            return cipherFail(ctx);
         }
         memcpy(ctx->tag, p->data, p->data_size);
         ctx->tagLength = (int)p->data_size;
      }
      else
      {
         return cipherFail(ctx);
      }
   }
   return 1;
}

static int
putParameter(OSSL_PARAM* p, size_t value)
{
   if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER && p->data_size == sizeof(size_t))
   {
      p->return_size = sizeof(size_t);
      if (p->data)
      {
         memcpy(p->data, &value, sizeof(value));
      }
      return 1;
   }
   if ((p->data_type == OSSL_PARAM_INTEGER || p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) &&
       p->data_size == sizeof(int))
   {
      int n = (int)value;
      p->return_size = sizeof(int);
      if (p->data)
      {
         memcpy(p->data, &n, sizeof(n));
      }
      return 1;
   }
   return 0;
}

int
EVP_CIPHER_CTX_get_params(EVP_CIPHER_CTX* ctx, OSSL_PARAM params[])
{
   OSSL_PARAM* p;
   if (!ctx || !ctx->cipher || ctx->failed)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG))
      {
         p->return_size = 16;
         if (!ctx->encrypt || !ctx->final || !ctx->tagLength ||
             p->data_type != OSSL_PARAM_OCTET_STRING || !p->data || !validTagLength(ctx->cipher, p->data_size))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         p->return_size = p->data_size;
         memcpy(p->data, ctx->tag, p->data_size);
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN))
      {
         if (!putParameter(p, (size_t)EVP_CIPHER_CTX_get_iv_length(ctx)))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN))
      {
         if (!putParameter(p, (size_t)EVP_CIPHER_CTX_get_key_length(ctx)))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAGLEN))
      {
         if (!isAead(ctx->cipher) || !putParameter(p, ctx->tagLength ? (size_t)ctx->tagLength : 16))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
static int wheelCipherInit(EVP_CIPHER_CTX* ctx, const U8* key, const U8* iv, int encrypt, const OSSL_PARAM params[])
{
   const EVP_CIPHER* cipher = ctx->cipher;
   int previousDirection = ctx->encrypt;
   ctx->encrypt = encrypt;
   ctx->failed = ctx->final = 0;
   if (!EVP_CIPHER_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (iv)
   {
      memcpy(ctx->originalIv, iv, (size_t)EVP_CIPHER_get_iv_length(cipher));
      ctx->haveIv = 1;
   }
   if (cipher->mode == EVP_CIPH_XTS_MODE)
   {
      int half = cipher->keyLength / 2;
      const U8* selected = key ? key : ctx->key;
      if (encrypt && (key || ctx->haveKey) && !sharkssl_kmemcmp(selected, selected + half, (U32)half))
      {
         ctx->haveKey = ctx->ready = 0;
         sharkssl_clear(ctx->key, sizeof(ctx->key));
         sharkssl_clear(&ctx->stream.xts, sizeof(ctx->stream.xts));
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_XTS_DUPLICATED_KEYS);
      }
      if (key)
      {
         memcpy(ctx->key, key, (size_t)cipher->keyLength);
      }
      if (key || (ctx->haveKey && previousDirection != encrypt))
      {
         SharkSslOsslXTS_setKey(&ctx->stream.xts, ctx->key, (U8)half, encrypt);
      }
   }
   else if (cipher->nid == NID_chacha20)
   {
      if (key)
      {
         memcpy(ctx->key, key, 32);
      }
      if ((key || ctx->haveKey) && (key || iv))
      {
         SharkSslOsslChaCha_init(&ctx->stream.chacha, ctx->key, ctx->originalIv);
      }
   }
   else if (cipher->nid == NID_rc4)
   {
      if (key)
      {
         SharkSslOsslRC4_setKey(&ctx->stream.rc4, key, ctx->keyLength);
      }
   }
   else
   {
      if (key)
      {
         SharkSslOsslDES3_setKey(&ctx->stream.aes.des, key);
      }
      memcpy(ctx->iv, ctx->originalIv, 8);
      memcpy(ctx->stream.aes.block, ctx->iv, 8);
      ctx->stream.aes.offset = 0;
   }
   ctx->haveKey |= key != NULL;
   ctx->ready = ctx->haveKey && (cipher->mode != EVP_CIPH_XTS_MODE || ctx->haveIv);
   return 1;
}
#endif

int
EVP_CipherInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                    const unsigned char* key, const unsigned char* iv,
                    int encrypt, const OSSL_PARAM params[])
{
   int direction;
   int newMessage;
   if (!ctx || (encrypt != -1 && encrypt != 0 && encrypt != 1))
   {
      return cipherFail(ctx);
   }
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (cipher && cipher->nid == NID_undef)
   {
      EVP_CIPHER_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC && !defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
   if (cipher && (EVP_CIPH_CBC_MODE == cipher->mode))
   {
      /* This descriptor selects CMAC. A plain CBC stream is unsupported. */
      EVP_CIPHER_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
   direction = encrypt < 0 ? ctx->encrypt : encrypt;
   if (direction < 0)
   {
      return cipherFail(ctx);
   }
   newMessage = cipher || ctx->ready || ctx->final || ctx->failed ||
                (ctx->encrypt >= 0 && ctx->encrypt != direction);
   if (cipher)
   {
      EVP_CIPHER_up_ref((EVP_CIPHER*)cipher);
      EVP_CIPHER_CTX_reset(ctx);
      ctx->cipher = (EVP_CIPHER*)cipher;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      ctx->keyLength = cipher->keyLength;
#endif
   }
   if (!ctx->cipher)
   {
      return cipherFail(ctx);
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx->cipher->mode == EVP_CIPH_XTS_MODE || ctx->cipher->nid == NID_chacha20 ||
       ctx->cipher->nid == NID_rc4 || isDES3(ctx->cipher->nid))
   {
      return wheelCipherInit(ctx, key, iv, direction, params);
   }
   if (ctx->cipher->mode == EVP_CIPH_ECB_MODE || ctx->cipher->mode == EVP_CIPH_CBC_MODE)
   {
      if (key)
      {
         memcpy(ctx->key, key, (size_t)ctx->cipher->keyLength);
      }
      else if (ctx->haveKey && ctx->encrypt != direction)
      {
         key = ctx->key; /* The native AES decryption key schedule differs. */
      }
   }
#endif
   if (ctx->ready || ctx->final || ctx->failed)
   {
      ctx->haveIv = 0; /* A restarted message requires an explicit fresh IV. */
   }
   if (isAead(ctx->cipher))
   {
      sharkssl_clear(&ctx->stream, sizeof(ctx->stream));
   }
   else
   {
      /* A new IV discards unused stream bytes and keeps the expanded AES key. */
      sharkssl_clear(ctx->stream.aes.block, sizeof(ctx->stream.aes.block));
      ctx->stream.aes.offset = 0;
   }
   if (newMessage)
   {
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
      ctx->tagLength = 0;
   }
   ctx->ready = ctx->final = ctx->failed = 0;
   ctx->encrypt = direction;
   /* Reject unsupported buffer lengths before reading the key or IV. */
   if (!EVP_CIPHER_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (key)
   {
      if (isAead(ctx->cipher))
      {
         memcpy(ctx->key, key, (size_t)ctx->cipher->keyLength);
      }
      else
      {
         /* Expand once, including when a keyed template is copied before its first IV. */
         SharkSslAesCtx_Type type = SharkSslAesCtx_Encrypt;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         if (!direction && (ctx->cipher->mode == EVP_CIPH_ECB_MODE || ctx->cipher->mode == EVP_CIPH_CBC_MODE))
         {
            type = SharkSslAesCtx_Decrypt;
         }
#endif
         SharkSslAesCtx_constructor(&ctx->stream.aes.cipher, type, key, (U8)ctx->cipher->keyLength);
      }
      ctx->haveKey = 1;
   }
   if (iv)
   {
      memcpy(ctx->iv, iv, (size_t)EVP_CIPHER_CTX_get_iv_length(ctx));
      ctx->haveIv = 1;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx->cipher->mode == EVP_CIPH_ECB_MODE)
   {
      ctx->haveIv = 1;
   }
#endif
   if (ctx->haveKey && ctx->haveIv)
   {
      if (!isAead(ctx->cipher))
      {
         if (EVP_CIPH_CFB_MODE == ctx->cipher->mode
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
             || EVP_CIPH_OFB_MODE == ctx->cipher->mode
#endif
            )
         {
            memcpy(ctx->stream.aes.block, ctx->iv, SHARKSSL_AES_BLOCK_LEN);
         }
         ctx->ready = 1;
      }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      else if (ctx->cipher->nid == NID_chacha20_poly1305)
      {
         chaChaPolyInit(&ctx->stream.chachaPoly, ctx->key, ctx->iv);
         ctx->ready = 1;
      }
      else
      {
         ctx->ready = SharkSslOsslGcmStream_initIV(&ctx->stream.gcm, ctx->key,
                         (size_t)ctx->cipher->keyLength, ctx->iv,
                         (size_t)EVP_CIPHER_CTX_get_iv_length(ctx), direction);
      }
#else
      else
      {
         ctx->ready = SharkSslOsslGcmStream_init(&ctx->stream.gcm, ctx->key,
                                      (size_t)ctx->cipher->keyLength, ctx->iv, direction);
      }
#endif
      if (!ctx->ready)
      {
         return cipherFail(ctx);
      }
   }
   return 1;
}

int
EVP_EncryptInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                     const unsigned char* key, const unsigned char* iv, const OSSL_PARAM params[])
{
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, params);
}

int
EVP_DecryptInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                     const unsigned char* key, const unsigned char* iv, const OSSL_PARAM params[])
{
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, 0, params);
}

int
EVP_CipherInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                  const unsigned char* key, const unsigned char* iv, int encrypt)
{
   if (engine)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, encrypt, NULL);
}

int
EVP_EncryptInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                   const unsigned char* key, const unsigned char* iv)
{
   return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 1);
}

int
EVP_DecryptInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                   const unsigned char* key, const unsigned char* iv)
{
   return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 0);
}

int
EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX* ctx, int command, int value, void* data)
{
   OSSL_PARAM params[2];
   params[1] = OSSL_PARAM_construct_end();
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->cipher && isDES3(ctx->cipher->nid) && command == EVP_CTRL_RAND_KEY)
   {
      U8* key = (U8*)data;
      if (!key)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      }
      if (getentropy(key, 24) != 0)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
      }
      for (unsigned i = 0; i < 24; ++i)
      {
         unsigned bits = key[i] & 0xfeU;
         unsigned parity = bits ^ (bits >> 4);
         parity ^= parity >> 2;
         parity ^= parity >> 1;
         key[i] = (U8)(bits | (1U ^ (parity & 1U)));
      }
      return 1;
   }
#endif
   if (ctx && ctx->cipher && !isAead(ctx->cipher))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (command == EVP_CTRL_AEAD_SET_IVLEN)
   {
      params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_IVLEN, &value);
      return EVP_CIPHER_CTX_set_params(ctx, params);
   }
   if (command == EVP_CTRL_AEAD_GET_TAG || command == EVP_CTRL_AEAD_SET_TAG)
   {
      if (!data || !ctx || !ctx->cipher || !validTagLength(ctx->cipher, (size_t)value))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, data, (size_t)value);
      return command == EVP_CTRL_AEAD_GET_TAG ? EVP_CIPHER_CTX_get_params(ctx, params) :
                                                EVP_CIPHER_CTX_set_params(ctx, params);
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX* ctx, int padding)
{
   if (!ctx || !ctx->cipher)
   {
      return 0;
   }
   ctx->noPadding = !padding;
   return 1;
}

static void cipherBlock(EVP_CIPHER_CTX* ctx, U8* block, U8* output)
{
   SharkSslAesCtx* aes = &ctx->stream.aes.cipher;
   if (isDES3(ctx->cipher->nid))
   {
      if (ctx->cipher->mode != EVP_CIPH_CBC_MODE)
      {
         SharkSslOsslDES3_block(&ctx->stream.aes.des, block, output, ctx->encrypt);
      }
      else if (ctx->encrypt)
      {
         for (unsigned i = 0; i < 8; ++i)
         {
            block[i] ^= ctx->iv[i];
         }
         SharkSslOsslDES3_block(&ctx->stream.aes.des, block, output, 1);
         memcpy(ctx->iv, output, 8);
      }
      else
      {
         U8 previous[8];
         memcpy(previous, ctx->iv, 8);
         memcpy(ctx->iv, block, 8);
         SharkSslOsslDES3_block(&ctx->stream.aes.des, block, output, 0);
         for (unsigned i = 0; i < 8; ++i)
         {
            output[i] ^= previous[i];
         }
      }
   }
   else if (ctx->cipher->mode == EVP_CIPH_CBC_MODE)
   {
      if (ctx->encrypt)
      {
         SharkSslAesCtx_cbc_encrypt(aes, ctx->iv, block, output, SHARKSSL_AES_BLOCK_LEN);
      }
      else
      {
         SharkSslAesCtx_cbc_decrypt(aes, ctx->iv, block, output, SHARKSSL_AES_BLOCK_LEN);
      }
   }
   else if (ctx->encrypt)
   {
      SharkSslAesCtx_encrypt(aes, block, output);
   }
   else
   {
      SharkSslAesCtx_decrypt(aes, block, output);
   }
}

static int blockUpdate(EVP_CIPHER_CTX* ctx, const U8* input, U8* output, int size, int* written)
{
   U8* block = ctx->stream.aes.block;
   unsigned used = ctx->stream.aes.offset;
   const int width = EVP_CIPHER_get_block_size(ctx->cipher);
   const int holdLast = !ctx->encrypt && !ctx->noPadding;
   if (size && (!input || !output || (input == output && used) ||
                (unsigned)size + used - holdLast > INT_MAX))
   {
      return cipherFail(ctx);
   }
   while (size)
   {
      int take = width - (int)used;
      if (take > size)
      {
         take = size;
      }
      memcpy(block + used, input, (size_t)take);
      input += take;
      size -= take;
      used += (unsigned)take;
      if ((int)used == width && (size || !holdLast))
      {
         cipherBlock(ctx, block, output);
         output += width;
         *written += width;
         used = 0;
      }
   }
   ctx->stream.aes.offset = (U8)used;
   return 1;
}

static int blockFinal(EVP_CIPHER_CTX* ctx, U8* output, int* written)
{
   U8* block = ctx->stream.aes.block;
   unsigned used = ctx->stream.aes.offset;
   unsigned width = (unsigned)EVP_CIPHER_get_block_size(ctx->cipher);
   if (ctx->noPadding)
   {
      return used == 0;
   }
   if (!output)
   {
      return 0;
   }
   if (ctx->encrypt)
   {
      int pad = (int)(width - used);
      memset(block + used, pad, (size_t)pad);
      cipherBlock(ctx, block, output);
      *written = (int)width;
   }
   else
   {
      unsigned pad, bad, i;
      if (used != width)
      {
         return 0;
      }
      cipherBlock(ctx, block, block);
      pad = block[width - 1];
      bad = pad - 1U >= width;
      /* Examine the complete last block before releasing plaintext. */
      for (i = 0; i < width; ++i)
      {
         unsigned mask = 0U - ((i - pad) >> (sizeof(i) * CHAR_BIT - 1));
         bad |= mask & (block[width - 1 - i] ^ pad);
      }
      if (bad)
      {
         return 0;
      }
      *written = (int)(width - pad);
      memcpy(output, block, (size_t)*written);
   }
   return 1;
}
static void feedbackBlock(EVP_CIPHER_CTX* ctx, U8* in, U8* out)
{
   if (isDES3(ctx->cipher->nid))
   {
      SharkSslOsslDES3_block(&ctx->stream.aes.des, in, out, 1);
   }
   else
   {
      SharkSslAesCtx_encrypt(&ctx->stream.aes.cipher, in, out);
   }
}
#else
#define feedbackBlock(ctx, in, out) SharkSslAesCtx_encrypt(&(ctx)->stream.aes.cipher, in, out)
#endif

static int
cfbUpdate(EVP_CIPHER_CTX* ctx, const U8* input, U8* output, int size)
{
   U8* feedback = ctx->stream.aes.block;
   unsigned offset = ctx->stream.aes.offset;
   unsigned width = SHARKSSL_AES_BLOCK_LEN;
   if (size && (!input || !output))
   {
      return 0;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   width = (unsigned)EVP_CIPHER_get_iv_length(ctx->cipher);
   if (ctx->cipher->nid == NID_aes_128_cfb8 || ctx->cipher->nid == NID_aes_192_cfb8 ||
       ctx->cipher->nid == NID_aes_256_cfb8 || ctx->cipher->nid == NID_des_ede3_cfb8)
   {
      U8 keystream[SHARKSSL_AES_BLOCK_LEN];
      while (size-- > 0)
      {
         U8 value = *input++;
         feedbackBlock(ctx, feedback, keystream);
         *output = value ^ keystream[0];
         memmove(feedback, feedback + 1, width - 1);
         feedback[width - 1] = ctx->encrypt ? *output : value;
         ++output;
      }
      sharkssl_clear(keystream, sizeof(keystream));
      return 1;
   }
#endif
   while (size-- > 0)
   {
      U8 octet = *input++;
      if (!offset)
      {
         feedbackBlock(ctx, feedback, feedback);
      }
      *output = (U8)(octet ^ feedback[offset]);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (ctx->cipher->mode != EVP_CIPH_OFB_MODE)
#endif
      {
         feedback[offset] = ctx->encrypt ? *output : octet;
      }
      ++output;
      offset = (offset + 1) & (width - 1);
   }
   ctx->stream.aes.offset = (U8)offset;
   return 1;
}

#if SHARKSSL_ENABLE_AES_CTR_MODE
static int
ctrUpdate(EVP_CIPHER_CTX* ctx, const U8* input, U8* output, int size)
{
   U8* block = ctx->stream.aes.block;
   unsigned offset = ctx->stream.aes.offset;
   if (size && ((!input) || (!output)))
   {
      return 0;
   }
   while (size)
   {
      unsigned i, count = SHARKSSL_AES_BLOCK_LEN - offset;
      if (0 == offset)
      {
         /* EVP encrypts the current counter, then increments it in big-endian order. */
         SharkSslAesCtx_encrypt(&ctx->stream.aes.cipher, ctx->iv, block);
         for (i = SHARKSSL_AES_BLOCK_LEN; i; --i)
         {
            if (++ctx->iv[i - 1])
            {
               break;
            }
         }
      }
      if ((unsigned)size < count)
      {
         count = (unsigned)size;
      }
      for (i = 0; i < count; ++i)
      {
         *output++ = *input++ ^ block[offset + i];
      }
      size -= (int)count;
      offset = (offset + count) & (SHARKSSL_AES_BLOCK_LEN - 1);
   }
   ctx->stream.aes.offset = (U8)offset;
   return 1;
}
#endif


int
EVP_CipherUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                  const unsigned char* input, int size)
{
   int ok;
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !written || !ctx->ready || ctx->final || ctx->failed || size < 0)
   {
      return cipherFail(ctx);
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx->cipher->mode == EVP_CIPH_ECB_MODE || ctx->cipher->mode == EVP_CIPH_CBC_MODE)
   {
      return blockUpdate(ctx, input, output, size, written);
   }
   if (ctx->cipher->nid == NID_chacha20_poly1305)
   {
      if (!chaChaPolyUpdate(&ctx->stream.chachaPoly, input, output, size, ctx->encrypt))
         return cipherFail(ctx);
      *written = size;
      return 1;
   }
   if (ctx->cipher->mode == EVP_CIPH_XTS_MODE || ctx->cipher->mode == EVP_CIPH_STREAM_CIPHER)
   {
      if (size && (!input || !output))
      {
         return cipherFail(ctx);
      }
      if (ctx->cipher->mode == EVP_CIPH_XTS_MODE && size)
      {
         if (size < 16)
         {
            return 0;
         }
         if (size > (16 << 20))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_XTS_DATA_UNIT_IS_TOO_LARGE);
         }
         SharkSslOsslXTS_crypt(&ctx->stream.xts, ctx->originalIv, input, output, size, ctx->encrypt);
      }
      else if (ctx->cipher->nid == NID_chacha20)
      {
         SharkSslOsslChaCha_crypt(&ctx->stream.chacha, input, output, size);
      }
      else if (ctx->cipher->nid == NID_rc4)
      {
         SharkSslOsslRC4_crypt(&ctx->stream.rc4, input, output, size);
      }
      *written = size;
      return 1;
   }
#endif
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   if (EVP_CIPH_CTR_MODE == ctx->cipher->mode)
   {
      ok = ctrUpdate(ctx, input, output, size);
   }
   else
   #endif
   if (EVP_CIPH_CFB_MODE == ctx->cipher->mode
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
       || EVP_CIPH_OFB_MODE == ctx->cipher->mode
#endif
      )
   {
      ok = cfbUpdate(ctx, input, output, size);
   }
   else
   {
      ok = output ? SharkSslOsslGcmStream_update(&ctx->stream.gcm, input, output, (size_t)size) :
                    SharkSslOsslGcmStream_aad(&ctx->stream.gcm, input, (size_t)size);
   }
   if (!ok)
   {
      return cipherFail(ctx);
   }
   *written = size;
   return 1;
}

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
static int setCipherKeyLength(EVP_CIPHER_CTX* ctx, int bytes, int legacy)
{
   const EVP_CIPHER* cipher = ctx ? ctx->cipher : NULL;
   if (cipher && bytes > 0 && (bytes == cipher->keyLength || cipher->nid == NID_rc4))
   {
      ctx->keyLength = bytes;
      return 1;
   }
   /* In OpenSSL 3 the provider controls how the unsupported length is reported. */
   if (!legacy && cipher && cipher->mode == EVP_CIPH_XTS_MODE)
   {
      return 0;
   }
   if (!legacy && cipher && cipher->nid == NID_chacha20)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_INVALID_KEY_LENGTH);
}
#endif

int EVP_CIPHER_CTX_set_key_length(EVP_CIPHER_CTX* ctx, int bytes)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   return setCipherKeyLength(ctx, bytes, 0);
#else
   return ctx && ctx->cipher && bytes == ctx->cipher->keyLength;
#endif
}
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#undef EVP_CIPHER_CTX_set_key_length
int EVP_CIPHER_CTX_set_key_length(EVP_CIPHER_CTX* ctx, int bytes)
{
   return setCipherKeyLength(ctx, bytes, 1);
}
#endif


int EVP_CIPHER_CTX_get_iv(const EVP_CIPHER_CTX* ctx, unsigned char* iv, size_t len)
{
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || !ctx->haveIv ||
       ctx->stream.aes.offset || !iv || len != SHARKSSL_AES_BLOCK_LEN)
   {
      return 0;
   }
   memcpy(iv, ctx->iv, len);
   return 1;
}


int EVP_CIPHER_CTX_set_iv(EVP_CIPHER_CTX* ctx, const unsigned char* iv, size_t len)
{
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || !iv || len != SHARKSSL_AES_BLOCK_LEN)
   {
      return 0;
   }
   return EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, -1);
}


int EVP_Cipher(EVP_CIPHER_CTX* ctx, unsigned char* out, const unsigned char* in, unsigned int size)
{
   int count;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->cipher && (isDES3(ctx->cipher->nid) || ctx->cipher->mode == EVP_CIPH_XTS_MODE ||
                              ctx->cipher->mode == EVP_CIPH_STREAM_CIPHER))
   {
      if (!ctx->ready || size > INT_MAX || (size && (!in || !out)))
      {
         return -1;
      }
      if (EVP_CIPHER_get_block_size(ctx->cipher) == 8)
      {
         U8 block[8];
         if (size % sizeof(block))
         {
            return -1;
         }
         for (unsigned i = 0; i < size; i += sizeof(block))
         {
            memcpy(block, in + i, sizeof(block));
            cipherBlock(ctx, block, out + i);
         }
         sharkssl_clear(block, sizeof(block));
         return (int)size;
      }
      return EVP_CipherUpdate(ctx, out, &count, in, (int)size) ? count : -1;
   }
#endif
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || size > INT_MAX ||
       !EVP_CipherUpdate(ctx, out, &count, in, (int)size))
   {
      return -1;
   }
   return count;
}
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#undef EVP_Cipher
/* The OpenSSL 1.1 entry point returns the cipher method's success flag. */
int EVP_Cipher(EVP_CIPHER_CTX* ctx, unsigned char* out, const unsigned char* in, unsigned int size)
{
   if (ctx && ctx->cipher && ctx->cipher->mode == EVP_CIPH_XTS_MODE && size < 16)
   {
      return 0;
   }
   return SharkSslOssl_EVP_Cipher(ctx, out, in, size) >= 0;
}
#endif
#endif


int
EVP_EncryptUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                   const unsigned char* input, int size)
{
   if (!ctx || ctx->encrypt != 1)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherUpdate(ctx, output, written, input, size);
}

int
EVP_DecryptUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                   const unsigned char* input, int size)
{
   if (!ctx || ctx->encrypt != 0)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherUpdate(ctx, output, written, input, size);
}

int
EVP_CipherFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   int ok;
   (void)output; /* Stream modes emit the payload during Update. */
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !written || !ctx->ready || ctx->final || ctx->failed ||
       (isAead(ctx->cipher) && !ctx->encrypt && !ctx->tagLength))
   {
      return cipherFail(ctx);
   }
   if (!isAead(ctx->cipher))
   {
      ok = 1;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (ctx->cipher->mode == EVP_CIPH_ECB_MODE || ctx->cipher->mode == EVP_CIPH_CBC_MODE)
      {
         ok = blockFinal(ctx, output, written);
      }
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (ctx->cipher->mode != EVP_CIPH_XTS_MODE && ctx->cipher->mode != EVP_CIPH_STREAM_CIPHER)
#endif
      {
         sharkssl_clear(ctx->stream.aes.block, sizeof(ctx->stream.aes.block));
      }
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   else if (ctx->cipher->nid == NID_chacha20_poly1305)
   {
      ok = chaChaPolyFinish(&ctx->stream.chachaPoly, ctx->tag, ctx->encrypt);
   }
#endif
   else
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (!ctx->encrypt)
         ctx->stream.gcm.tagLength = (U8)ctx->tagLength;
#endif
      ok = SharkSslOsslGcmStream_finish(&ctx->stream.gcm, ctx->tag, ctx->tag);
   }
   ctx->ready = 0;
   ctx->final = 1;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx->cipher->mode != EVP_CIPH_XTS_MODE)
#endif
   {
      ctx->haveIv = 0;
   }
   ctx->tagLength = ok && ctx->encrypt && isAead(ctx->cipher) ? 16 : 0;
   if (!ctx->encrypt)
   {
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (isAead(ctx->cipher))
      {
         /* EVP signals a tag mismatch with an empty error queue. */
         return ok;
      }
#endif
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (!ok && (ctx->cipher->mode == EVP_CIPH_ECB_MODE || ctx->cipher->mode == EVP_CIPH_CBC_MODE))
   {
      int reason = ctx->noPadding ? EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH : EVP_R_WRONG_FINAL_BLOCK_LENGTH;
      if (!ctx->encrypt && !ctx->noPadding && ctx->stream.aes.offset == EVP_CIPHER_get_block_size(ctx->cipher))
      {
         reason = EVP_R_BAD_DECRYPT;
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, reason);
   }
#endif
   return ok ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
}

int
EVP_EncryptFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   if (!ctx || ctx->encrypt != 1)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherFinal_ex(ctx, output, written);
}

int
EVP_DecryptFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   if (!ctx || ctx->encrypt != 0)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherFinal_ex(ctx, output, written);
}


#if SHARKSSL_OSSL_ENABLE_CMAC
struct SharkSslOsslCmacCtx
{
   SharkSslAesCmacCtx cmac;
   U8 keyLen;
   U8 keyed;
};


CMAC_CTX*
CMAC_CTX_new(void)
{
   CMAC_CTX* ctx = (CMAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}


void
CMAC_CTX_cleanup(CMAC_CTX* ctx)
{
   if (ctx)
   {
      sharkssl_clear(ctx, (U32)sizeof(*ctx));
   }
}


void
CMAC_CTX_free(CMAC_CTX* ctx)
{
   if (ctx)
   {
      CMAC_CTX_cleanup(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}


int
CMAC_CTX_copy(CMAC_CTX* dst, const CMAC_CTX* src)
{
   if ((!dst) || (!src) || (!src->keyed))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *dst = *src;
   return 1;
}


int
CMAC_Init(CMAC_CTX* ctx, const void* key, size_t keyLen, const EVP_CIPHER* cipher, ENGINE* engine)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (engine || (cipher && (cipher->mode != EVP_CIPH_CBC_MODE
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
                             || isDES3(cipher->nid)
#endif
                            )))
   {
      CMAC_CTX_cleanup(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (cipher)
   {
      CMAC_CTX_cleanup(ctx);
      ctx->keyLen = (U8)cipher->keyLength;
   }
   if ((!ctx->keyLen) || (keyLen != (size_t)(key ? ctx->keyLen : 0)))
   {
      CMAC_CTX_cleanup(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (key)
   {
      if (SharkSslAesCmacCtx_constructor(&ctx->cmac, (const U8*)key, (U8)keyLen))
      {
         CMAC_CTX_cleanup(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ctx->keyed = 1;
   }
   else if (!cipher)
   {
      if (!ctx->keyed)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      /* Restart with the existing key schedule and a fresh zero chain. */
      memset(ctx->cmac.chain, 0, sizeof(ctx->cmac.chain));
      sharkssl_clear(ctx->cmac.pending, sizeof(ctx->cmac.pending));
      ctx->cmac.pendingLen = 0;
   }
   return 1;
}


int
CMAC_Update(CMAC_CTX* ctx, const void* data, size_t len)
{
   if ((!ctx) || (!ctx->keyed) || (len && (!data)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   SharkSslAesCmacCtx_append(&ctx->cmac, (const U8*)data, len);
   return 1;
}


int
CMAC_Final(CMAC_CTX* ctx, unsigned char* mac, size_t* macLen)
{
   if ((!ctx) || (!ctx->keyed) || (!macLen))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *macLen = SHARKSSL_AES_BLOCK_LEN;
   if (mac)
   {
      SharkSslAesCmacCtx_finish(&ctx->cmac, mac);
   }
   return 1;
}
#endif

#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH
/* ===== src/SharkSslOsslHash.c ===== */

/*
 *   Private native hash adapter.
 */

void
SharkSslOsslHash_clear(void* data, size_t size)
{
   U8* p = (U8*)data;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      sharkssl_clear(p, count);
      p += count;
      size -= count;
   }
}

int
CRYPTO_memcmp(const void* left, const void* right, size_t size)
{
   /* The native sharkssl_kmemcmp symbol is optional in hash-only builds.
      Volatile reads keep every byte observable, including after a mismatch. */
   const volatile U8* a = (const volatile U8*)left;
   const volatile U8* b = (const volatile U8*)right;
   U8 difference = 0;
   size_t i;
   for (i = 0; i < size; ++i)
   {
      difference |= a[i] ^ b[i];
   }
   return difference;
}

void
OPENSSL_cleanse(void* data, size_t size)
{
   SharkSslOsslHash_clear(data, size);
}

int
SharkSslOsslHash_name(const char* a, const char* b)
{
   if (!a || !b)
   {
      return 0;
   }
   while (*a && *b)
   {
      unsigned char c = (unsigned char)*a++;
      unsigned char d = (unsigned char)*b++;
      if (c >= 'a' && c <= 'z')
      {
         c -= 'a' - 'A';
      }
      if (d >= 'a' && d <= 'z')
      {
         d -= 'a' - 'A';
      }
      if (c != d)
      {
         return 0;
      }
   }
   return *a == *b;
}

int
SharkSslOsslHash_paramString(const OSSL_PARAM* p, char* out, size_t capacity)
{
   size_t size;
   if (!p || p->data_type != OSSL_PARAM_UTF8_STRING || !p->data)
   {
      return 0;
   }
   size = p->data_size;
   if (size && ((const char*)p->data)[size - 1] == 0)
   {
      --size;
   }
   if (size >= capacity || memchr(p->data, 0, size))
   {
      return 0;
   }
   memcpy(out, p->data, size);
   out[size] = 0;
   return 1;
}

int
SharkSslOsslHash_id(const char* name)
{
#if SHARKSSL_OSSL_ENABLE_SHA1
   if (SharkSslOsslHash_name(name, "SHA1") || SharkSslOsslHash_name(name, "SHA-1"))
   {
      return SHARKSSL_HASHID_SHA1;
   }
#endif
#if SHARKSSL_USE_SHA_256
   if (SharkSslOsslHash_name(name, "SHA256") || SharkSslOsslHash_name(name, "SHA-256") || SharkSslOsslHash_name(name, "SHA2-256"))
   {
      return SHARKSSL_HASHID_SHA256;
   }
#endif
#if SHARKSSL_USE_SHA_384
   if (SharkSslOsslHash_name(name, "SHA384") || SharkSslOsslHash_name(name, "SHA-384") || SharkSslOsslHash_name(name, "SHA2-384"))
   {
      return SHARKSSL_HASHID_SHA384;
   }
#endif
#if SHARKSSL_USE_SHA_512
   if (SharkSslOsslHash_name(name, "SHA512") || SharkSslOsslHash_name(name, "SHA-512") || SharkSslOsslHash_name(name, "SHA2-512"))
   {
      return SHARKSSL_HASHID_SHA512;
   }
#endif
   return 0;
}

size_t
SharkSslOsslHash_size(int id)
{
   switch (id)
   {
#if SHARKSSL_OSSL_ENABLE_MD5
      case SHARKSSL_HASHID_MD5:
         return SHARKSSL_MD5_HASH_LEN;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
      case SHARKSSL_HASHID_SHA1:
         return 20;
#endif
#if SHARKSSL_USE_SHA_256
      case SHARKSSL_HASHID_SHA256:
         return 32;
#endif
#if SHARKSSL_USE_SHA_384
      case SHARKSSL_HASHID_SHA384:
         return 48;
#endif
#if SHARKSSL_USE_SHA_512
      case SHARKSSL_HASHID_SHA512:
         return 64;
#endif
      default:
         return 0;
   }
}

size_t
SharkSslOsslHash_block(int id)
{
   size_t size = SharkSslOsslHash_size(id);
   return size ? (size <= 32 ? 64 : 128) : 0;
}

int
SharkSslOsslHash_init(SharkSslOsslHash* hash, int id)
{
   int rc = -1;
   SharkSslOsslHash_clear(hash, sizeof(*hash));
   switch (id)
   {
#if SHARKSSL_OSSL_ENABLE_MD5
      case SHARKSSL_HASHID_MD5:
         SharkSslMd5Ctx_constructor(&hash->native.md5);
         rc = 0;
         break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
      case SHARKSSL_HASHID_SHA1:
         rc = SharkSslSha1Ctx_constructor(&hash->native.sha1);
         break;
#endif
#if SHARKSSL_USE_SHA_256
      case SHARKSSL_HASHID_SHA256:
         rc = SharkSslSha256Ctx_constructor(&hash->native.sha256);
         break;
#endif
#if SHARKSSL_USE_SHA_384
      case SHARKSSL_HASHID_SHA384:
         rc = SharkSslSha384Ctx_constructor(&hash->native.sha384);
         break;
#endif
#if SHARKSSL_USE_SHA_512
      case SHARKSSL_HASHID_SHA512:
         rc = SharkSslSha512Ctx_constructor(&hash->native.sha512);
         break;
#endif
      default:
         break;
   }
   if (rc)
   {
      SharkSslOsslHash_clear(hash, sizeof(*hash));
      return 0;
   }
   hash->id = id;
   return 1;
}

int
SharkSslOsslHash_update(SharkSslOsslHash* hash, const void* data, size_t size)
{
   const U8* p = (const U8*)data;
   if (!hash->id || (!data && size) || (U64)size > SHARKSSL_OSSL_HASH_MAX - hash->length)
   {
      SharkSslOsslHash_clear(hash, sizeof(*hash));
      return 0;
   }
   hash->length += (U64)size;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      int rc = -1;
      switch (hash->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5:
            SharkSslMd5Ctx_append(&hash->native.md5, p, count);
            rc = 0;
            break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
         case SHARKSSL_HASHID_SHA1:
            rc = SharkSslSha1Ctx_append(&hash->native.sha1, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_256
         case SHARKSSL_HASHID_SHA256:
            rc = SharkSslSha256Ctx_append(&hash->native.sha256, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_384
         case SHARKSSL_HASHID_SHA384:
            rc = SharkSslSha384Ctx_append(&hash->native.sha384, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_512
         case SHARKSSL_HASHID_SHA512:
            rc = SharkSslSha512Ctx_append(&hash->native.sha512, p, count);
            break;
#endif
         default:
            break;
      }
      if (rc)
      {
         SharkSslOsslHash_clear(hash, sizeof(*hash));
         return 0;
      }
      p += count;
      size -= count;
   }
   return 1;
}

int
SharkSslOsslHash_final(SharkSslOsslHash* hash, U8* output)
{
   U8 digest[64];
   size_t size = SharkSslOsslHash_size(hash->id);
   int rc = -1;
   if (output)
   {
      switch (hash->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5:
            SharkSslMd5Ctx_finish(&hash->native.md5, digest);
            rc = 0;
            break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
         case SHARKSSL_HASHID_SHA1:
            rc = SharkSslSha1Ctx_finish(&hash->native.sha1, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_256
         case SHARKSSL_HASHID_SHA256:
            rc = SharkSslSha256Ctx_finish(&hash->native.sha256, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_384
         case SHARKSSL_HASHID_SHA384:
            rc = SharkSslSha384Ctx_finish(&hash->native.sha384, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_512
         case SHARKSSL_HASHID_SHA512:
            rc = SharkSslSha512Ctx_finish(&hash->native.sha512, digest);
            break;
#endif
         default:
            break;
      }
      if (!rc)
      {
         memcpy(output, digest, size);
      }
   }
   SharkSslOsslHash_clear(digest, sizeof(digest));
   SharkSslOsslHash_clear(hash, sizeof(*hash));
   return rc == 0;
}

int
SharkSslOsslHmac_init(SharkSslOsslHmac* hmac, int id, const U8* key, size_t size)
{
   U8 normalized[64] = {0};
   SharkSslOsslHash hash;
   int ok = 0;
   size_t block = SharkSslOsslHash_block(id);
   SharkSslOsslHash_clear(hmac, sizeof(*hmac));
#if SHARKSSL_OSSL_ENABLE_MD5
   if (SHARKSSL_HASHID_MD5 == id)
   {
      return 0;
   }
#endif
   if (!block || (!key && size))
   {
      return 0;
   }
   if (size > block)
   {
      if (!SharkSslOsslHash_init(&hash, id) || !SharkSslOsslHash_update(&hash, key, size) || !SharkSslOsslHash_final(&hash, normalized))
      {
         SharkSslOsslHash_clear(&hash, sizeof(hash));
         SharkSslOsslHash_clear(normalized, sizeof(normalized));
         return 0;
      }
      key = normalized;
      size = SharkSslOsslHash_size(id);
   }
   if (!key)
   {
      key = normalized; /* Native zero-byte memcpy still receives a valid pointer. */
   }
   if (!SharkSslHMACCtx_constructor(&hmac->native, (U8)id, key, (U16)size))
   {
      hmac->id = id;
      hmac->length = block;
      ok = 1;
   }
   else
   {
      SharkSslOsslHash_clear(hmac, sizeof(*hmac));
   }
   SharkSslOsslHash_clear(normalized, sizeof(normalized));
   return ok;
}

int
SharkSslOsslHmac_update(SharkSslOsslHmac* hmac, const U8* input, size_t size)
{
   if (!hmac->id || (!input && size) || (U64)size > SHARKSSL_OSSL_HASH_MAX - hmac->length)
   {
      SharkSslOsslHash_clear(hmac, sizeof(*hmac));
      return 0;
   }
   hmac->length += (U64)size;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      if (SharkSslHMACCtx_append(&hmac->native, input, count))
      {
         SharkSslOsslHash_clear(hmac, sizeof(*hmac));
         return 0;
      }
      input += count;
      size -= count;
   }
   return 1;
}

int
SharkSslOsslHmac_final(SharkSslOsslHmac* hmac, U8* output)
{
   U8 digest[64];
   int ok = output && hmac->id && !SharkSslHMACCtx_finish(&hmac->native, digest);
   if (ok)
   {
      memcpy(output, digest, SharkSslOsslHash_size(hmac->id));
   }
   SharkSslOsslHash_clear(digest, sizeof(digest));
   SharkSslOsslHash_clear(hmac, sizeof(*hmac));
   return ok;
}

void
SharkSslOsslBlob_free(SharkSslOsslBlob* blob)
{
   if (blob->data)
   {
      SharkSslOsslHash_clear(blob->data, blob->size);
      SHARKSSL_OSSL_FREE(blob->data);
   }
   memset(blob, 0, sizeof(*blob));
}

int
SharkSslOsslBlob_set(SharkSslOsslBlob* blob, const void* data, size_t size)
{
   U8* copy = NULL;
   if (size)
   {
      if (!data)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
      if (!copy)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      }
      memcpy(copy, data, size);
   }
   SharkSslOsslBlob_free(blob);
   blob->data = copy;
   blob->size = size;
   blob->present = 1;
   return 1;
}

/* ===== src/SharkSslOsslEvpHash.c ===== */

/*
 *   Modern SHA-2 and HMAC wrappers.
 */

struct SharkSslOsslMac
{
   volatile long references;
};
struct SharkSslOsslHmacCtx
{
   EVP_MD* md;
   /* The keyed initial state lets OpenSSL callers restart without holding
      the original key. Both native states contain only inline storage. */
   SharkSslOsslHmac initial;
   SharkSslOsslHmac current;
};
struct SharkSslOsslMacCtx
{
   EVP_MAC* mac;
   SharkSslOsslBlob key;
   SharkSslOsslHmac hmac;
   int id;
   int keyPending;
};

#if SHARKSSL_OSSL_ENABLE_MD5
/* addr2refid requests this descriptor directly. Keep MD5 out of the
 * algorithm-name registry used to configure NTP packet authentication. */
const EVP_MD*
EVP_md5(void)
{
   static const EVP_MD descriptor = {0, "MD5", SHARKSSL_HASHID_MD5};
   return &descriptor;
}
#endif

const EVP_MD*
EVP_sha1(void)
{
#if SHARKSSL_OSSL_ENABLE_SHA1
   static const EVP_MD descriptor = {0, "SHA1", SHARKSSL_HASHID_SHA1};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha256(void)
{
#if SHARKSSL_USE_SHA_256
   static const EVP_MD descriptor = {0, "SHA256", SHARKSSL_HASHID_SHA256};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha384(void)
{
#if SHARKSSL_USE_SHA_384
   static const EVP_MD descriptor = {0, "SHA384", SHARKSSL_HASHID_SHA384};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha512(void)
{
#if SHARKSSL_USE_SHA_512
   static const EVP_MD descriptor = {0, "SHA512", SHARKSSL_HASHID_SHA512};
   return &descriptor;
#else
   return NULL;
#endif
}

EVP_MD*
EVP_MD_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_MD* md;
   int id = SharkSslOsslHash_id(name);
   if (library || (properties && *properties) || !id)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   md = (EVP_MD*)SHARKSSL_OSSL_MALLOC(sizeof(*md));
   if (md)
   {
      md->legacyName = NULL;
      md->references = 1;
      md->id = id;
   }
   if (!md)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return md;
}

int
EVP_MD_up_ref(EVP_MD* md)
{
   if (!md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return md->legacyName || SHARKSSL_OSSL_ATOMIC_ADD(&md->references, 1) > 1;
}

void
EVP_MD_free(EVP_MD* md)
{
   if (md && !md->legacyName && SHARKSSL_OSSL_ATOMIC_ADD(&md->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(md);
   }
}

const EVP_MD*
EVP_get_digestbynid(int nid)
{
   switch (nid)
   {
      case NID_sha1: return EVP_sha1();
      case NID_sha256: return EVP_sha256();
      case NID_sha384: return EVP_sha384();
      case NID_sha512: return EVP_sha512();
      default: return NULL;
   }
}

int
EVP_MD_get_type(const EVP_MD* md)
{
   if (md)
   {
      switch (md->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5: return NID_md5;
#endif
         case SHARKSSL_HASHID_SHA1: return NID_sha1;
         case SHARKSSL_HASHID_SHA256: return NID_sha256;
         case SHARKSSL_HASHID_SHA384: return NID_sha384;
         case SHARKSSL_HASHID_SHA512: return NID_sha512;
      }
   }
   return NID_undef;
}

int
EVP_MD_get_size(const EVP_MD* md)
{
   return md ? (int)SharkSslOsslHash_size(md->id) : 0;
}

int
EVP_MD_get_block_size(const EVP_MD* md)
{
   return md ? (int)SharkSslOsslHash_block(md->id) : 0;
}

const char*
EVP_MD_get0_name(const EVP_MD* md)
{
   if (md && md->legacyName)
   {
      return md->legacyName;
   }
   if (md && md->id == SHARKSSL_HASHID_SHA1)
   {
      return "SHA1";
   }
   return md ? (md->id == SHARKSSL_HASHID_SHA256 ? "SHA2-256" :
                md->id == SHARKSSL_HASHID_SHA384 ? "SHA2-384" : "SHA2-512") : NULL;
}

EVP_MD_CTX*
EVP_MD_CTX_new(void)
{
   EVP_MD_CTX* ctx = (EVP_MD_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

int
EVP_MD_CTX_reset(EVP_MD_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_MD_free(ctx->md);
#if SHARKSSL_OSSL_HAS_PKEY
   EVP_PKEY_free(ctx->operation.key);
#endif
   SharkSslOsslHash_clear(ctx, sizeof(*ctx));
   return 1;
}

void
EVP_MD_CTX_free(EVP_MD_CTX* ctx)
{
   if (ctx)
   {
      EVP_MD_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
EVP_MD_CTX_copy_ex(EVP_MD_CTX* target, const EVP_MD_CTX* source)
{
   if (!target || !source || (!source->hash.id
                              #if (SHARKSSL_OSSL_HAS_PKEY && SHARKSSL_ENABLE_MLDSA_CERT)
                              && !(source->operation.key && !source->md)
                              #endif
                             ))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (target != source)
   {
      if (source->md)
         EVP_MD_up_ref(source->md);
#if SHARKSSL_OSSL_HAS_PKEY
      if (source->operation.key)
      {
         EVP_PKEY_up_ref(source->operation.key);
      }
#endif
      EVP_MD_CTX_reset(target);
      *target = *source; /* Native-only contexts contain no provider handles. */
   }
   return 1;
}

const EVP_MD*
EVP_MD_CTX_get0_md(const EVP_MD_CTX* ctx)
{
   return ctx ? ctx->md : NULL;
}

int
EVP_DigestInit_ex2(EVP_MD_CTX* ctx, const EVP_MD* md, const OSSL_PARAM params[])
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if SHARKSSL_OSSL_HAS_PKEY
   EVP_PKEY_free(ctx->operation.key);
   ctx->operation.key = NULL;
#endif
   SharkSslOsslHash_clear(&ctx->hash, sizeof(ctx->hash));
   if (params && params->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (md)
   {
      EVP_MD_up_ref((EVP_MD*)md);
      EVP_MD_free(ctx->md);
      ctx->md = (EVP_MD*)md;
   }
   return ctx->md && SharkSslOsslHash_init(&ctx->hash, ctx->md->id) ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int
EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   return ctx && SharkSslOsslHash_update(&ctx->hash, data, size) ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int
EVP_DigestFinal_ex(EVP_MD_CTX* ctx, unsigned char* output, unsigned int* size)
{
   unsigned int expected = ctx ? (unsigned int)SharkSslOsslHash_size(ctx->hash.id) : 0;
   if (size)
   {
      *size = 0;
   }
   if (!ctx || !SharkSslOsslHash_final(&ctx->hash, output))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = expected;
   }
   return 1;
}

const EVP_MD*
EVP_get_digestbyname(const char* name)
{
   switch (SharkSslOsslHash_id(name))
   {
      case SHARKSSL_HASHID_SHA1:
         return EVP_sha1();
      case SHARKSSL_HASHID_SHA256:
         return EVP_sha256();
      case SHARKSSL_HASHID_SHA384:
         return EVP_sha384();
      case SHARKSSL_HASHID_SHA512:
         return EVP_sha512();
      default:
         return NULL;
   }
}

int
EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* md, ENGINE* engine)
{
   if (engine)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   return EVP_DigestInit_ex2(ctx, md, NULL);
}

int
EVP_DigestInit(EVP_MD_CTX* ctx, const EVP_MD* md)
{
   return EVP_MD_CTX_reset(ctx) && EVP_DigestInit_ex2(ctx, md, NULL);
}

int
EVP_DigestFinal(EVP_MD_CTX* ctx, unsigned char* output, unsigned int* size)
{
   int ok = EVP_DigestFinal_ex(ctx, output, size);
   EVP_MD_CTX_reset(ctx);
   return ok;
}

int
EVP_Digest(const void* data, size_t len, unsigned char* output, unsigned int* size,
           const EVP_MD* md, ENGINE* engine)
{
   SharkSslOsslHash hash;
   if (engine || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (!SharkSslOsslHash_init(&hash, md->id) ||
       !SharkSslOsslHash_update(&hash, data, len) || !SharkSslOsslHash_final(&hash, output))
   {
      SharkSslOsslHash_clear(&hash, sizeof(hash));
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = (unsigned int)SharkSslOsslHash_size(md->id);
   }
   return 1;
}

int
EVP_Q_digest(OSSL_LIB_CTX* libctx, const char* name, const char* properties,
             const void* data, size_t len, unsigned char* output, size_t* size)
{
   unsigned int n = 0;
   int ok;
   if (libctx || (properties && *properties))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ok = EVP_Digest(data, len, output, &n, EVP_get_digestbyname(name), NULL);
   if (size)
   {
      *size = n;
   }
   return ok;
}

HMAC_CTX*
HMAC_CTX_new(void)
{
   HMAC_CTX* ctx = (HMAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

int
HMAC_CTX_reset(HMAC_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   EVP_MD_free(ctx->md);
   SharkSslOsslHash_clear(ctx, sizeof(*ctx));
   return 1;
}

void
HMAC_CTX_free(HMAC_CTX* ctx)
{
   if (ctx)
   {
      HMAC_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
HMAC_CTX_copy(HMAC_CTX* target, HMAC_CTX* source)
{
   if (!source || !target || !source->md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (target != source)
   {
      EVP_MD_up_ref(source->md);
      HMAC_CTX_reset(target);
      *target = *source;
   }
   return 1;
}

const EVP_MD*
HMAC_CTX_get_md(const HMAC_CTX* ctx)
{
   return ctx ? ctx->md : NULL;
}

size_t
HMAC_size(const HMAC_CTX* ctx)
{
   return (size_t)EVP_MD_get_size(HMAC_CTX_get_md(ctx));
}

int
HMAC_Init_ex(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md, ENGINE* engine)
{
   if (!ctx || engine || (!ctx->md && !md) || (key && len < 0) ||
       (!key && (!ctx->md || (md && md != ctx->md))))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (key)
   {
      md = md ? md : ctx->md;
      if (!SharkSslOsslHmac_init(&ctx->initial, md->id, (const U8*)key, (size_t)len))
      {
         HMAC_CTX_reset(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      EVP_MD_up_ref((EVP_MD*)md);
      EVP_MD_free(ctx->md);
      ctx->md = (EVP_MD*)md;
   }
   ctx->current = ctx->initial;
   return 1;
}

int
HMAC_Init(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md)
{
   int result;
   if (!key || !md)
   {
      return HMAC_Init_ex(ctx, key, len, md, NULL);
   }
   /* md may be borrowed from this context and released by reset. */
   EVP_MD_up_ref((EVP_MD*)md);
   result = HMAC_CTX_reset(ctx) && HMAC_Init_ex(ctx, key, len, md, NULL);
   EVP_MD_free((EVP_MD*)md);
   return result;
}

int
HMAC_Update(HMAC_CTX* ctx, const unsigned char* data, size_t size)
{
   if (!ctx || !SharkSslOsslHmac_update(&ctx->current, data, size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
HMAC_Final(HMAC_CTX* ctx, unsigned char* output, unsigned int* size)
{
   if (!ctx || !SharkSslOsslHmac_final(&ctx->current, output))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = (unsigned int)HMAC_size(ctx);
   }
   return 1;
}

unsigned char*
HMAC(const EVP_MD* md, const void* key, int keyLen, const unsigned char* data,
     size_t len, unsigned char* output, unsigned int* size)
{
   static unsigned char sharedOutput[EVP_MAX_MD_SIZE];
   SharkSslOsslHmac hmac;
   if (!output)
   {
      output = sharedOutput; /* The OpenSSL NULL-output convention is non-reentrant. */
   }
   if (!md || keyLen < 0 || !SharkSslOsslHmac_init(&hmac, md->id, (const U8*)key, (size_t)keyLen) ||
       !SharkSslOsslHmac_update(&hmac, data, len) || !SharkSslOsslHmac_final(&hmac, output))
   {
      SharkSslOsslHash_clear(&hmac, sizeof(hmac));
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   if (size)
   {
      *size = (unsigned int)SharkSslOsslHash_size(md->id);
   }
   return output;
}

EVP_MAC*
EVP_MAC_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_MAC* mac;
   if (library || (properties && *properties) || !SharkSslOsslHash_name(name, "HMAC"))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   mac = (EVP_MAC*)SHARKSSL_OSSL_MALLOC(sizeof(*mac));
   if (mac)
   {
      mac->references = 1;
   }
   if (!mac)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return mac;
}

int
EVP_MAC_up_ref(EVP_MAC* mac)
{
   return mac ? SHARKSSL_OSSL_ATOMIC_ADD(&mac->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
}

void
EVP_MAC_free(EVP_MAC* mac)
{
   if (mac && SHARKSSL_OSSL_ATOMIC_ADD(&mac->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(mac);
   }
}

const char*
EVP_MAC_get0_name(const EVP_MAC* mac)
{
   return mac ? "HMAC" : NULL;
}

EVP_MAC_CTX*
EVP_MAC_CTX_new(EVP_MAC* mac)
{
   EVP_MAC_CTX* ctx;
   if (!mac)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   ctx = (EVP_MAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
      EVP_MAC_up_ref(mac);
      ctx->mac = mac;
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

void
EVP_MAC_CTX_free(EVP_MAC_CTX* ctx)
{
   if (ctx)
   {
      EVP_MAC_free(ctx->mac);
      SharkSslOsslBlob_free(&ctx->key);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

EVP_MAC_CTX*
EVP_MAC_CTX_dup(const EVP_MAC_CTX* source)
{
   EVP_MAC_CTX* target;
   if (!source)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   target = EVP_MAC_CTX_new(source->mac);
   if (target)
   {
      if (source->key.present && !SharkSslOsslBlob_set(&target->key, source->key.data, source->key.size))
      {
         EVP_MAC_CTX_free(target);
         return NULL;
      }
      target->hmac = source->hmac;
      target->id = source->id;
      target->keyPending = source->keyPending;
   }
   return target;
}

static int
macFail(EVP_MAC_CTX* ctx, int reason)
{
   if (ctx)
   {
      SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
      SharkSslOsslBlob_free(&ctx->key);
      ctx->keyPending = 0;
   }
   if (reason)
   {
      ERR_raise(ERR_LIB_EVP, reason);
   }
   return 0;
}

int
EVP_MAC_CTX_set_params(EVP_MAC_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      char text[32];
      if (!strcmp(p->key, OSSL_MAC_PARAM_DIGEST))
      {
         int id;
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || !(id = SharkSslOsslHash_id(text)))
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->id = id;
         SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
      }
      else if (!strcmp(p->key, OSSL_MAC_PARAM_KEY))
      {
         if (p->data_type != OSSL_PARAM_OCTET_STRING)
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         if (!SharkSslOsslBlob_set(&ctx->key, p->data, p->data_size))
         {
            return macFail(ctx, 0);
         }
         SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
         ctx->keyPending = 1;
      }
      else if (!strcmp(p->key, OSSL_MAC_PARAM_PROPERTIES))
      {
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || *text)
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

size_t
EVP_MAC_CTX_get_mac_size(EVP_MAC_CTX* ctx)
{
   return ctx ? SharkSslOsslHash_size(ctx->id) : 0;
}

size_t
EVP_MAC_CTX_get_block_size(EVP_MAC_CTX* ctx)
{
   return ctx ? SharkSslOsslHash_block(ctx->id) : 0;
}

int
EVP_MAC_init(EVP_MAC_CTX* ctx, const unsigned char* key, size_t size, const OSSL_PARAM params[])
{
   if (!ctx || (!key && size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!EVP_MAC_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (key)
   {
      if (!SharkSslOsslBlob_set(&ctx->key, key, size))
      {
         return macFail(ctx, 0);
      }
      ctx->keyPending = 1;
   }
   if (!ctx->keyPending || !ctx->key.present || !SharkSslOsslHmac_init(&ctx->hmac, ctx->id, ctx->key.data, ctx->key.size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->keyPending = 0;
   return 1;
}

int
EVP_MAC_update(EVP_MAC_CTX* ctx, const unsigned char* input, size_t size)
{
   if (!ctx || !SharkSslOsslHmac_update(&ctx->hmac, input, size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
EVP_MAC_final(EVP_MAC_CTX* ctx, unsigned char* output, size_t* written, size_t capacity)
{
   size_t size = ctx ? SharkSslOsslHash_size(ctx->id) : 0;
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !ctx->hmac.id)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!output)
   {
      if (written)
      {
         *written = size;
      }
      return 1;
   }
   if (capacity < size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT); /* Leave the operation active so the caller can retry. */
   }
   if (!SharkSslOsslHmac_final(&ctx->hmac, output))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (written)
   {
      *written = size;
   }
   return 1;
}

/* ===== src/SharkSslOsslEvpKdf.c ===== */

/*
 *   Native key derivation adapters.
 */

struct SharkSslOsslKdf
{
   volatile long references;
};
struct SharkSslOsslKdfCtx
{
   EVP_KDF* kdf;
   SharkSslOsslBlob key;
   SharkSslOsslBlob salt;
   U8 info[1024];
   size_t infoSize;
   int id;
   int mode;
};

EVP_KDF*
EVP_KDF_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_KDF* kdf;
   if (library || (properties && *properties) || !SharkSslOsslHash_name(name, "HKDF"))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   kdf = (EVP_KDF*)SHARKSSL_OSSL_MALLOC(sizeof(*kdf));
   if (kdf)
   {
      kdf->references = 1;
   }
   if (!kdf)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return kdf;
}

int
EVP_KDF_up_ref(EVP_KDF* kdf)
{
   return kdf ? SHARKSSL_OSSL_ATOMIC_ADD(&kdf->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
}

void
EVP_KDF_free(EVP_KDF* kdf)
{
   if (kdf && SHARKSSL_OSSL_ATOMIC_ADD(&kdf->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(kdf);
   }
}

const char*
EVP_KDF_get0_name(const EVP_KDF* kdf)
{
   return kdf ? "HKDF" : NULL;
}

static EVP_KDF_CTX*
newKdfCtx(void)
{
   EVP_KDF_CTX* ctx = (EVP_KDF_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

EVP_KDF_CTX*
EVP_KDF_CTX_new(EVP_KDF* kdf)
{
   EVP_KDF_CTX* ctx;
   if (!kdf)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   ctx = newKdfCtx();
   if (ctx)
   {
      EVP_KDF_up_ref(kdf);
      ctx->kdf = kdf;
   }
   return ctx;
}

void
EVP_KDF_CTX_reset(EVP_KDF_CTX* ctx)
{
   if (ctx)
   {
      EVP_KDF* kdf = ctx->kdf;
      SharkSslOsslBlob_free(&ctx->key);
      SharkSslOsslBlob_free(&ctx->salt);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      ctx->kdf = kdf;
   }
}

void
EVP_KDF_CTX_free(EVP_KDF_CTX* ctx)
{
   if (ctx)
   {
      EVP_KDF_CTX_reset(ctx);
      EVP_KDF_free(ctx->kdf);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

size_t
EVP_KDF_CTX_get_kdf_size(EVP_KDF_CTX* ctx)
{
   return ctx ? (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY ? SharkSslOsslHash_size(ctx->id) : (size_t)-1) : 0;
}

static int
kdfFail(EVP_KDF_CTX* ctx, int reason)
{
   EVP_KDF_CTX_reset(ctx);
   if (reason)
   {
      ERR_raise(ERR_LIB_EVP, reason);
   }
   return 0;
}

static int
appendInfo(EVP_KDF_CTX* ctx, const void* info, size_t size)
{
   if ((!info && size) || size > sizeof(ctx->info) - ctx->infoSize)
   {
      return 0;
   }
   if (size)
   {
      memcpy(ctx->info + ctx->infoSize, info, size);
      ctx->infoSize += size;
   }
   return 1;
}

int
EVP_KDF_CTX_set_params(EVP_KDF_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   int haveInfo = 0;
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      char text[32];
      if (!strcmp(p->key, OSSL_KDF_PARAM_DIGEST))
      {
         int id;
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || !(id = SharkSslOsslHash_id(text)))
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->id = id;
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_KEY) || !strcmp(p->key, OSSL_KDF_PARAM_SALT))
      {
         SharkSslOsslBlob* blob = !strcmp(p->key, OSSL_KDF_PARAM_KEY) ? &ctx->key : &ctx->salt;
         if (p->data_type != OSSL_PARAM_OCTET_STRING)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         if (!SharkSslOsslBlob_set(blob, p->data, p->data_size))
         {
            return kdfFail(ctx, 0);
         }
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_INFO))
      {
         if (!haveInfo)
         {
            SharkSslOsslHash_clear(ctx->info, sizeof(ctx->info));
            ctx->infoSize = 0;
            haveInfo = 1;
         }
         if (p->data_type != OSSL_PARAM_OCTET_STRING || !appendInfo(ctx, p->data, p->data_size))
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_MODE))
      {
         int mode = -1;
         if (p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(int) && p->data)
         {
            memcpy(&mode, p->data, sizeof(mode));
         }
         else if (SharkSslOsslHash_paramString(p, text, sizeof(text)))
         {
            if (SharkSslOsslHash_name(text, "EXTRACT_AND_EXPAND"))
            {
               mode = 0;
            }
            else if (SharkSslOsslHash_name(text, "EXTRACT_ONLY"))
            {
               mode = 1;
            }
            else if (SharkSslOsslHash_name(text, "EXPAND_ONLY"))
            {
               mode = 2;
            }
         }
         if (mode < 0 || mode > 2)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->mode = mode;
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_PROPERTIES))
      {
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || *text)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

int
EVP_KDF_derive(EVP_KDF_CTX* ctx, unsigned char* output, size_t size, const OSSL_PARAM params[])
{
   SharkSslOsslHmac hmac;
   U8 prk[64], block[64];
   const U8* key;
   size_t keySize, hashSize, offset = 0, previous = 0;
   unsigned index = 1;
   int ok = 0;
   if (!EVP_KDF_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (!ctx->id || !ctx->key.present || !output || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   hashSize = SharkSslOsslHash_size(ctx->id);
   if ((ctx->mode == 1 && size != hashSize) || (ctx->mode != 1 && size > 255 * hashSize))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   memset(&hmac, 0, sizeof(hmac));
   memset(prk, 0, sizeof(prk));
   memset(block, 0, sizeof(block));
   key = ctx->key.data;
   keySize = ctx->key.size;
   if (ctx->mode != 2)
   {
      if (!SharkSslOsslHmac_init(&hmac, ctx->id, ctx->salt.data, ctx->salt.size) ||
          !SharkSslOsslHmac_update(&hmac, key, keySize) || !SharkSslOsslHmac_final(&hmac, prk))
      {
         goto done;
      }
      key = prk;
      keySize = hashSize;
      if (ctx->mode == 1)
      {
         memcpy(output, prk, hashSize);
         ok = 1;
         goto done;
      }
   }
   while (offset < size)
   {
      U8 counter = (U8)index++;
      size_t take = size - offset;
      if (!SharkSslOsslHmac_init(&hmac, ctx->id, key, keySize) ||
          !SharkSslOsslHmac_update(&hmac, block, previous) ||
          !SharkSslOsslHmac_update(&hmac, ctx->info, ctx->infoSize) ||
          !SharkSslOsslHmac_update(&hmac, &counter, 1) || !SharkSslOsslHmac_final(&hmac, block))
      {
         goto done;
      }
      if (take > hashSize)
      {
         take = hashSize;
      }
      memcpy(output + offset, block, take);
      offset += take;
      previous = hashSize;
   }
   ok = 1;
done:
   if (!ok)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
      SharkSslOsslHash_clear(output, size);
      EVP_KDF_CTX_reset(ctx);
   }
   SharkSslOsslHash_clear(&hmac, sizeof(hmac));
   SharkSslOsslHash_clear(prk, sizeof(prk));
   SharkSslOsslHash_clear(block, sizeof(block));
   return ok;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new_id(int id, ENGINE* engine)
{
   EVP_PKEY_CTX* ctx;
   if (engine || (id != EVP_PKEY_HKDF
       #if SHARKSSL_OSSL_ENABLE_X25519
       && id != EVP_PKEY_X25519
       #endif
       ))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   ctx = (EVP_PKEY_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ctx, 0, sizeof(*ctx));
   ctx->owned = 1;
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (id == EVP_PKEY_X25519)
   {
      ctx->x25519 = X25519_SELECTED;
   }
   #endif
   return ctx;
}

void
EVP_PKEY_CTX_free(EVP_PKEY_CTX* ctx)
{
   if (ctx && ctx->owned)
   {
#if SHARKSSL_OSSL_HAS_PKEY
      EVP_PKEY_free(ctx->key);
      #if SHARKSSL_OSSL_ENABLE_X25519 || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
      EVP_PKEY_free(ctx->peer);
      #endif
#endif
      #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      OPENSSL_clear_free(ctx->label, ctx->labelLength);
      #endif
      EVP_KDF_CTX_free(ctx->hkdf);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
EVP_PKEY_derive_init(EVP_PKEY_CTX* ctx)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->owned && EVP_PKEY_base_id(ctx->key) == EVP_PKEY_EC)
   {
      ctx->signing = SHARKSSL_OSSL_EC_DERIVE;
      return 1;
   }
   #endif
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      if (!ctx->owned || !ctx->key)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      }
      EVP_PKEY_free(ctx->peer);
      ctx->peer = NULL;
      ctx->x25519 = X25519_DERIVE;
      return 1;
   }
   #endif
   if (!ctx || !ctx->owned || ctx->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (ctx->hkdf)
   {
      EVP_KDF_CTX_reset(ctx->hkdf);
   }
   else
   {
      ctx->hkdf = newKdfCtx();
   }
   return ctx->hkdf != NULL;
}

int
EVP_PKEY_CTX_set_hkdf_mode(EVP_PKEY_CTX* ctx, int mode)
{
   if (!ctx || !ctx->hkdf || mode < EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND ||
       mode > EVP_KDF_HKDF_MODE_EXPAND_ONLY)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->hkdf->mode = mode;
   return 1;
}

int
EVP_PKEY_CTX_set_hkdf_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   if (!ctx || !ctx->hkdf || !md || !SharkSslOsslHash_size(md->id))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->hkdf->id = md->id;
   return 1;
}

int
EVP_PKEY_CTX_set1_hkdf_key(EVP_PKEY_CTX* ctx, const unsigned char* key, int size)
{
   if (!ctx || !ctx->hkdf || size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslBlob_set(&ctx->hkdf->key, key, (size_t)size);
}

int
EVP_PKEY_CTX_set1_hkdf_salt(EVP_PKEY_CTX* ctx, const unsigned char* salt, int size)
{
   if (!ctx || !ctx->hkdf || size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslBlob_set(&ctx->hkdf->salt, salt, (size_t)size);
}

int
EVP_PKEY_CTX_add1_hkdf_info(EVP_PKEY_CTX* ctx, const unsigned char* info, int size)
{
   if (!ctx || !ctx->hkdf || size < 0 || !appendInfo(ctx->hkdf, info, (size_t)size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
EVP_PKEY_derive(EVP_PKEY_CTX* ctx, unsigned char* output, size_t* size)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && EVP_PKEY_base_id(ctx->key) == EVP_PKEY_EC)
   {
      if (ctx->signing != SHARKSSL_OSSL_EC_DERIVE)
      {
         ERR_raise(ERR_LIB_EVP, EVP_R_OPERATON_NOT_INITIALIZED);
         return -1;
      }
      return SharkSslOsslWheelEc_derive(ctx, output, size);
   }
   #endif
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      return SharkSslOsslX25519_derive(ctx, output, size);
   }
   #endif
   if (!ctx || !ctx->hkdf || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!output)
   {
      *size = EVP_KDF_CTX_get_kdf_size(ctx->hkdf);
      if (!*size)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      return 1;
   }
   return EVP_KDF_derive(ctx->hkdf, output, *size, NULL);
}

int
PKCS5_PBKDF2_HMAC(const char* password, int passwordLen,
                  const unsigned char* salt, int saltLen, int iterations,
                  const EVP_MD* md, int size, unsigned char* output)
{
#if SHARKSSL_ENABLE_PEM_API && SHARKSSL_ENABLE_ENCRYPTED_PKCS8_SUPPORT
   size_t length;
   if (!md || !output || size <= 0 || size > 65535 || iterations < 1 ||
       saltLen < 0 || (!salt && saltLen) || passwordLen < -1)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   /* OpenSSL treats a NULL password as empty, including with length -1. */
   if (!password)
   {
      password = "";
      passwordLen = 0;
   }
   length = passwordLen == -1 ? strlen(password) : (size_t)passwordLen;
   if (length > 65535)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (sharkssl_PEM_PBKDF2Ex(output, password, salt ? (const char*)salt : "",
                             (U32)saltLen, (U32)iterations, (U16)length, (U16)size,
                             (U8)md->id))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
   }
   return 1;
#else
   (void)password;
   (void)passwordLen;
   (void)salt;
   (void)saltLen;
   (void)iterations;
   (void)md;
   (void)size;
   (void)output;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
}

/* ===== src/SharkSslOsslRand.c ===== */

/*
 *   Native RNG compatibility wrapper.
 */

int
RAND_bytes_ex(OSSL_LIB_CTX* library, unsigned char* output, size_t size, unsigned int strength)
{
   U8 tail[4];
   size_t offset = 0;
   if (library || strength > 256 || (!output && size))
   {
      ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   /* Native seeding/reseeding is application-owned. Never manufacture entropy
      or treat uninitialized output as success. Generate only multiples of 4. */
   while (size - offset >= 4)
   {
      size_t count = size - offset;
      if (count > 65532)
      {
         count = 65532;
      }
      count &= ~(size_t)3;
      if (sharkssl_rng(output + offset, (U16)count))
      {
         SharkSslOsslHash_clear(output, size);
         ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
         return 0;
      }
      offset += count;
   }
   if (offset < size)
   {
      int rc = sharkssl_rng(tail, sizeof(tail));
      if (!rc)
      {
         memcpy(output + offset, tail, size - offset);
      }
      SharkSslOsslHash_clear(tail, sizeof(tail));
      if (rc)
      {
         SharkSslOsslHash_clear(output, size);
         ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
         return 0;
      }
   }
   return 1;
}

int
RAND_bytes(unsigned char* output, int size)
{
   if (size < 0)
   {
      ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   return RAND_bytes_ex(NULL, output, (size_t)size, 0);
}

#endif
#if SHARKSSL_OSSL_HAS_PKEY
/* ===== src/SharkSslOsslPkey.c ===== */

/*
 *   Native PEM keys and message signatures.
 */

#if !SHARKSSL_ENABLE_PEM_API
#error The PKEY component requires the native PEM API
#endif
#if !HAS_RSA_SIGN && !HAS_RSA_PSS && !HAS_EC_SIGN && !SHARKSSL_ENABLE_MLDSA_CERT
#error Select a native signature API
#endif

#if SHARKSSL_ENABLE_MLDSA_CERT
static const struct MldsaAlgorithm
{
   const char* name;
   const char* shortName;
   const char* idName;
   const char* oid;
   U16 publicSize;
   U16 signatureSize;
} mldsaAlgorithms[] = {
   {"ML-DSA-44", "MLDSA44", "id-ml-dsa-44", "2.16.840.1.101.3.4.3.17", SHARKSSL_MLDSA44_PUBLIC_KEY_LEN, SHARKSSL_MLDSA44_SIGNATURE_LEN
   },
   {"ML-DSA-65", "MLDSA65", "id-ml-dsa-65", "2.16.840.1.101.3.4.3.18", SHARKSSL_MLDSA65_PUBLIC_KEY_LEN, SHARKSSL_MLDSA65_SIGNATURE_LEN
   },
   {"ML-DSA-87", "MLDSA87", "id-ml-dsa-87", "2.16.840.1.101.3.4.3.19", SHARKSSL_MLDSA87_PUBLIC_KEY_LEN, SHARKSSL_MLDSA87_SIGNATURE_LEN
   }
};
#endif

struct SharkSslOsslPkey
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   EC_KEY* ec;
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   RSA* rsa;
   unsigned long rsaRevision;
#endif
   volatile long references;
   SharkSslKey native;
   U16 nativeSize;
   U16 signatureSize;
   int type;
   U8 isPrivate;
#if SHARKSSL_ENABLE_MLDSA_CERT
   const struct MldsaAlgorithm* mldsa;
   U16 privateLen;
   U8 *publicKey, *privateKey; /* Borrowed from native for this key's lifetime. */
#endif
};

#if SHARKSSL_OSSL_ENABLE_X25519
#if !SHARKSSL_USE_ECC || !SHARKSSL_ECC_USE_CURVE25519 || !SHARKSSL_ENABLE_X25519_API
#error The X25519 adapter requires the native X25519 API
#endif
typedef struct
{
   EVP_PKEY base;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   /* Preserve the input bits masked off for scalar multiplication. */
   U8 originalBits;
#endif
   U8 scalar[SHARKSSL_X25519_KEY_LEN]; /* Native private-key byte order. */
   U8 publicKey[SHARKSSL_X25519_KEY_LEN];
} X25519Key;


static X25519Key* newX25519Key(void)
{
   X25519Key* key = (X25519Key*)SHARKSSL_OSSL_MALLOC(sizeof(*key));
   if (!key)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(key, 0, sizeof(*key));
   key->base.references = 1;
   key->base.type = EVP_PKEY_X25519;
   key->base.signatureSize = SHARKSSL_X25519_KEY_LEN; /* EVP_PKEY_size */
   return key;
}


static EVP_PKEY* importX25519(int type, ENGINE* engine, const U8* raw, size_t size, int privateKey)
{
   static const U8 basepoint[SHARKSSL_X25519_KEY_LEN] = {9};
   X25519Key* key;
   if (type != EVP_PKEY_X25519 || engine || !raw || size != SHARKSSL_X25519_KEY_LEN)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   key = newX25519Key();
   if (!key)
   {
      return NULL;
   }
   if (privateKey)
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      key->originalBits = (raw[0] & 7) | (raw[size - 1] & 0xc0);
#endif
      /* RFC 7748 decodeScalar25519, converting directly to native order. */
      for (size_t i = 0; i < size; i++)
      {
         key->scalar[size - 1 - i] = raw[i];
      }
      key->scalar[0] = (key->scalar[0] & 0x7f) | 0x40;
      key->scalar[size - 1] &= 0xf8;
      if (sharkssl_X25519_sharedSecret(key->scalar, basepoint, key->publicKey))
      {
         EVP_PKEY_free(&key->base);
         ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return NULL;
      }
      key->base.isPrivate = 1;
   }
   else
   {
      memcpy(key->publicKey, raw, size);
   }
   return &key->base;
}


EVP_PKEY* EVP_PKEY_new_raw_private_key(int type, ENGINE* engine, const U8* raw, size_t size)
{
   return importX25519(type, engine, raw, size, 1);
}


EVP_PKEY* EVP_PKEY_new_raw_public_key(int type, ENGINE* engine, const U8* raw, size_t size)
{
   return importX25519(type, engine, raw, size, 0);
}


int EVP_PKEY_get_raw_public_key(const EVP_PKEY* key, U8* out, size_t* size)
{
   if (!key || key->type != EVP_PKEY_X25519 || !size || (out && *size < SHARKSSL_X25519_KEY_LEN))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (out)
   {
      memcpy(out, ((const X25519Key*)key)->publicKey, SHARKSSL_X25519_KEY_LEN);
   }
   *size = SHARKSSL_X25519_KEY_LEN;
   return 1;
}


int EVP_PKEY_keygen_init(EVP_PKEY_CTX* ctx)
{
   if (!ctx || !ctx->x25519 || !ctx->owned || ctx->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->x25519 = X25519_KEYGEN;
   return 1;
}


int EVP_PKEY_keygen(EVP_PKEY_CTX* ctx, EVP_PKEY** out)
{
   X25519Key* key;
   if (!ctx || ctx->x25519 != X25519_KEYGEN || !out)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   key = newX25519Key();
   if (!key)
   {
      return 0;
   }
   if (sharkssl_X25519_createKeyPair(key->scalar, key->publicKey))
   {
      EVP_PKEY_free(&key->base);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_RNG_FAILURE);
   }
   key->base.isPrivate = 1;
   EVP_PKEY_free(*out);
   *out = &key->base;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   key->originalBits = (key->scalar[31] & 7) | (key->scalar[0] & 0xc0);
#endif
   return 1;
}


int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX* ctx, EVP_PKEY* peer)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->key && ctx->key->ec)
   {
      if (ctx->signing != SHARKSSL_OSSL_EC_DERIVE)
      {
         ERR_raise(ERR_LIB_EVP, EVP_R_OPERATON_NOT_INITIALIZED);
         return -1;
      }
      if (!peer || peer->type != EVP_PKEY_EC)
      {
         ERR_raise(ERR_LIB_EVP, EVP_R_DIFFERENT_KEY_TYPES);
         return -1;
      }
      const EC_GROUP* group = EC_KEY_get0_group(ctx->key->ec);
      const EC_GROUP* other = EC_KEY_get0_group(peer->ec);
      if (other && EC_GROUP_get_curve_name(group) != EC_GROUP_get_curve_name(other))
      {
         ERR_raise(ERR_LIB_EVP, EVP_R_DIFFERENT_PARAMETERS);
         return -1;
      }
   }
   else
   #endif
   if (!ctx || ctx->x25519 != X25519_DERIVE || !peer || peer->type != EVP_PKEY_X25519)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_PKEY_up_ref(peer);
   EVP_PKEY_free(ctx->peer);
   ctx->peer = peer;
   return 1;
}


int SharkSslOsslX25519_derive(EVP_PKEY_CTX* ctx, U8* out, size_t* size)
{
   U8 secret[SHARKSSL_X25519_KEY_LEN];
   if (ctx->x25519 != X25519_DERIVE || !ctx->key || !ctx->key->isPrivate ||
       !ctx->peer || !size || (out && *size < sizeof(secret)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (out)
   {
      int rc = sharkssl_X25519_sharedSecret(((X25519Key*)ctx->key)->scalar,
                                            ((X25519Key*)ctx->peer)->publicKey, secret);
      if (!rc)
      {
         memcpy(out, secret, sizeof(secret));
      }
      sharkssl_clear(secret, sizeof(secret));
      if (rc)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   *size = sizeof(secret);
   return 1;
}
#endif


#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
int SharkSslOsslWheelEc_derive(EVP_PKEY_CTX* ctx, U8* out, size_t* size)
{
   return SharkSslOsslWheelEc_secret(ctx->key ? ctx->key->ec : NULL, ctx->peer ? ctx->peer->ec : NULL, out, size);
}
#endif


#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_COMPAT11
SharkSslCert SharkSslOssl_privateKey(const EVP_PKEY* key)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key && key->ec)
   {
      return EC_KEY_get0_private_key(key->ec) ? key->native : NULL;
   }
   #endif
   return key && key->isPrivate ? (SharkSslCert)key->native : NULL;
}
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* Native vector of an RSA key that still matches its RSA object, with the
   modulus width, for the wheel's RSA encryption. */
SharkSslKey SharkSslOsslWheel_rsaNative(const EVP_PKEY* key, int privateKey, U16* modulusLength)
{
   if (!key || key->type != EVP_PKEY_RSA || !key->native || key->ec ||
       (privateKey && !key->isPrivate) || (key->rsa && key->rsaRevision != key->rsa->revision))
   {
      return NULL;
   }
   *modulusLength = key->signatureSize;
   return key->native;
}
#endif

int
EVP_PKEY_up_ref(EVP_PKEY* key)
{
   if (!key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return SHARKSSL_OSSL_ATOMIC_ADD(&key->references, 1) > 1;
}

void
EVP_PKEY_free(EVP_PKEY* key)
{
   if (key && SHARKSSL_OSSL_ATOMIC_ADD(&key->references, -1) == 0)
   {
      #if SHARKSSL_OSSL_ENABLE_X25519
      if (key->type == EVP_PKEY_X25519)
      {
         sharkssl_clear((U8*)key + sizeof(*key), sizeof(X25519Key) - sizeof(*key));
      }
      #endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
      RSA_free(key->rsa);
#endif
      #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (key->ec)
      {
         EC_KEY_free(key->ec);
         key->native = NULL; /* Stored inside EC_KEY. */
      }
      #endif
      if (key->native)
      {
         sharkssl_clear(key->native, key->nativeSize);
         baFree(key->native);
      }
      SHARKSSL_OSSL_FREE(key);
   }
}

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#if SHARKSSL_USE_ECC
static const U8* curveOid(U16 id, int* length)
{
   static const struct { U16 id; const U8* oid; int length; } curves[] = {
   #if SHARKSSL_ECC_USE_SECP256R1
      {SHARKSSL_EC_CURVE_ID_SECP256R1, sharkssl_oid_prime256v1, sizeof(sharkssl_oid_prime256v1)},
   #endif
   #if SHARKSSL_ECC_USE_SECP384R1
      {SHARKSSL_EC_CURVE_ID_SECP384R1, sharkssl_oid_secp384r1, sizeof(sharkssl_oid_secp384r1)},
   #endif
   #if SHARKSSL_ECC_USE_SECP521R1
      {SHARKSSL_EC_CURVE_ID_SECP521R1, sharkssl_oid_secp521r1, sizeof(sharkssl_oid_secp521r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP256R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP256R1, sharkssl_oid_brainpoolP256r1, sizeof(sharkssl_oid_brainpoolP256r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP384R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP384R1, sharkssl_oid_brainpoolP384r1, sizeof(sharkssl_oid_brainpoolP384r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP512R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP512R1, sharkssl_oid_brainpoolP512r1, sizeof(sharkssl_oid_brainpoolP512r1)},
   #endif
      {0, NULL, 0}
   };
   for (size_t i = 0; curves[i].oid; ++i)
   {
      if (curves[i].id == id)
      {
         *length = curves[i].length;
         return curves[i].oid;
      }
   }
   return NULL;
}
#endif

/* PKCS#1 and SEC1 encode the public components only, even for private keys.
   SubjectPublicKeyInfo adds the algorithm and a zero-unused-bits BIT STRING. */
static int encodePublicKey(const EVP_PKEY* key, unsigned char** out, int spki)
{
   static const U8 zero = 0, point = 4, derNull[] = {5, 0};
#if SHARKSSL_OSSL_ENABLE_X25519
   static const U8 x25519Oid[] = {0x2b, 0x65, 0x6e};
#endif
   const U8 *oid = NULL, *curve = NULL;
   int oidLen = 0, curveLen = 0;
   U8 *first = NULL, *second = NULL;
   U16 firstLen = 0, secondLen = 0;
   if (!key)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
#if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519 && spki)
   {
      first = ((X25519Key*)key)->publicKey;
      firstLen = SHARKSSL_X25519_KEY_LEN;
      oid = x25519Oid;
      oidLen = sizeof(x25519Oid);
   }
   else
#endif
   if (key->native && (key->type == EVP_PKEY_RSA || key->type == EVP_PKEY_EC) &&
       SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &first, &firstLen, &second, &secondLen))
   {
      if (key->type == EVP_PKEY_RSA)
      {
         oid = sharkssl_oid_rsaEncryption;
         oidLen = sizeof(sharkssl_oid_rsaEncryption);
      }
      else
      {
         #if SHARKSSL_USE_ECC
         oid = sharkssl_oid_ecPublicKey;
         oidLen = sizeof(sharkssl_oid_ecPublicKey);
         if (spki)
         {
            SharkSslCertKey native;
            SharkSslCertKey_setFromSharkSslCert(&native, key->native);
            curve = curveOid(SHARKSSL_MODLEN_GET_EC_OID(native.modLen), &curveLen);
            if (!curve)
            {
               oid = NULL;
            }
         }
         #endif
      }
   }
   if (!oid)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -1;
   }
   int capacity = firstLen + secondLen + 64;
   U8* buffer = OPENSSL_malloc(capacity);
   if (!buffer)
   {
      return -1;
   }
   SharkSslASN1Create der;
   SharkSslASN1Create_constructor(&der, buffer, capacity);
   int rc;
   if (key->type == EVP_PKEY_RSA)
   {
      rc = SharkSslASN1Create_int(&der, second, secondLen) || SharkSslASN1Create_int(&der, first, firstLen) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_sequence(&der);
   }
   else if (key->type == EVP_PKEY_EC)
   {
      rc = SharkSslASN1Create_raw(&der, second, secondLen) || SharkSslASN1Create_raw(&der, first, firstLen) ||
           SharkSslASN1Create_raw(&der, &point, 1);
   }
   else
   {
      rc = SharkSslASN1Create_raw(&der, first, firstLen);
   }
   if (!rc && spki)
   {
      rc = SharkSslASN1Create_raw(&der, &zero, 1) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_bitString(&der);
      U8* end = der.ptr;
      rc = rc || (curve && SharkSslASN1Create_oid(&der, curve, curveLen)) ||
           (key->type == EVP_PKEY_RSA && SharkSslASN1Create_raw(&der, derNull, sizeof(derNull))) ||
           SharkSslASN1Create_oid(&der, oid, oidLen) ||
           SharkSslASN1Create_length(&der, (int)(end - der.ptr)) || SharkSslASN1Create_sequence(&der) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_sequence(&der);
   }
   if (rc)
   {
      OPENSSL_free(buffer);
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   int length = (int)SharkSslASN1Create_getLen(&der);
   if (length > 0 && out)
   {
      if (*out)
      {
         memcpy(*out, der.ptr, length);
         *out += length;
      }
      else
      {
         memmove(buffer, der.ptr, length);
         *out = buffer;
         buffer = NULL;
      }
   }
   OPENSSL_free(buffer);
   return length;
}

int i2d_PUBKEY(const EVP_PKEY* key, unsigned char** out)
{
   return encodePublicKey(key, out, 1);
}

int i2d_PublicKey(const EVP_PKEY* key, unsigned char** out)
{
   return encodePublicKey(key, out, 0);
}

EVP_PKEY* EVP_PKEY_new(void)
{
   EVP_PKEY* key = OPENSSL_zalloc(sizeof(*key));
   if (key)
   {
      key->references = 1;
   }
   return key;
}


RSA* EVP_PKEY_get0_RSA(const EVP_PKEY* key)
{
   return key && key->type == EVP_PKEY_RSA ? key->rsa : NULL;
}


RSA* EVP_PKEY_get1_RSA(EVP_PKEY* key)
{
   RSA* rsa = EVP_PKEY_get0_RSA(key);
   if (rsa)
   {
      SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, 1);
   }
   return rsa;
}


int EVP_PKEY_set1_RSA(EVP_PKEY* key, RSA* rsa)
{
   U16 size = 0;
   if (!key || !rsa || (key->type && key->type != EVP_PKEY_RSA
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
                        && !key->ec
#endif
                       ))
   {
      return 0;
   }
   if (key->native && key->rsa == rsa && key->rsaRevision == rsa->revision)
   {
      return 1;
   }
   SharkSslKey native = SharkSslOsslRsa_native(rsa, &size);
   if (!native)
   {
      return 0; /* Preserve the specific conversion error. */
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, 1);
   RSA_free(key->rsa);
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key->ec)
   {
      EC_KEY_free(key->ec);
      key->ec = NULL;
      key->native = NULL;
   }
   #endif
   if (key->native)
   {
      sharkssl_clear(key->native, key->nativeSize);
      baFree(key->native);
   }
   key->type = EVP_PKEY_RSA;
   key->native = native;
   key->nativeSize = size;
   key->isPrivate = rsa->field[SSH_RSA_D] != NULL;
   key->signatureSize = (U16)BN_num_bytes(rsa->field[SSH_RSA_N]);
   key->rsa = rsa;
   key->rsaRevision = rsa->revision;
   return 1;
}


#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
EC_KEY* EVP_PKEY_get1_EC_KEY(EVP_PKEY* key)
{
   if (key && key->ec && EC_KEY_up_ref(key->ec))
   {
      return key->ec;
   }
   ERR_raise(ERR_LIB_EVP, EVP_R_EXPECTING_A_EC_KEY);
   return NULL;
}


int EVP_PKEY_set1_EC_KEY(EVP_PKEY* key, EC_KEY* ec)
{
   if (!key || !EC_KEY_up_ref(ec))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (key->ec)
   {
      EC_KEY_free(key->ec);
   }
   else if (key->native)
   {
      sharkssl_clear(key->native, key->nativeSize);
      baFree(key->native);
   }
   RSA_free(key->rsa);
   key->rsa = NULL;
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519)
   {
      sharkssl_clear((U8*)key + sizeof(*key), sizeof(X25519Key) - sizeof(*key));
   }
   #endif
   key->ec = ec;
   key->native = SharkSslOsslWheelEc_native(ec);
   key->nativeSize = 0; /* The EC_KEY owns its native image. */
   key->type = EVP_PKEY_EC;
   key->isPrivate = EC_KEY_get0_private_key(ec) != NULL;
   key->signatureSize = (U16)EVP_PKEY_get_size(key);
   return 1;
}
#endif


int EVP_PKEY_cmp(const EVP_PKEY* a, const EVP_PKEY* b)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (a && b && a->type == EVP_PKEY_X25519 && b->type == EVP_PKEY_X25519)
   {
      return !memcmp(((const X25519Key*)a)->publicKey, ((const X25519Key*)b)->publicKey, 32);
   }
   if (a && b && a->ec && b->ec)
   {
      const EC_GROUP* group = EC_KEY_get0_group(a->ec);
      if (!group || EC_GROUP_get_curve_name(group) != EC_GROUP_get_curve_name(EC_KEY_get0_group(b->ec)))
      {
         return 0;
      }
      int rc = EC_POINT_cmp(group, EC_KEY_get0_public_key(a->ec), EC_KEY_get0_public_key(b->ec), NULL);
      return rc < 0 ? -2 : !rc;
   }
   #endif
   RSA* x = EVP_PKEY_get0_RSA(a);
   RSA* y = EVP_PKEY_get0_RSA(b);
   if (!x || !y)
   {
      return -1;
   }
   return !BN_cmp(x->field[SSH_RSA_N], y->field[SSH_RSA_N]) &&
          !BN_cmp(x->field[SSH_RSA_E], y->field[SSH_RSA_E]);
}
#endif


int
EVP_PKEY_get_size(const EVP_PKEY* key)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key && key->ec)
   {
      int bits = EC_GROUP_get_degree(EC_KEY_get0_group(key->ec));
      return bits ? bits / 4 + 8 : 0;
   }
   #endif
   return key ? key->signatureSize : 0;
}

int
EVP_PKEY_get_id(const EVP_PKEY* key)
{
   return key ? key->type : 0;
}

int
EVP_PKEY_get_base_id(const EVP_PKEY* key)
{
   return key && key->type > 0 ? key->type : NID_undef;
}

int
EVP_PKEY_get_bits(const EVP_PKEY* key)
{
   U8 *value, top;
   U16 width;
   int bits;
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key && key->ec)
   {
      return EC_GROUP_get_degree(EC_KEY_get0_group(key->ec));
   }
   #endif
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return 253;
   }
   #endif
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa)
      return key->mldsa->publicSize * 8;
#endif
   if (!key || !SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &value, &width, NULL, NULL))
   {
      return 0;
   }
   if (key->type == EVP_PKEY_EC)
   {
      /* P-521 is the only supported named curve with a partial octet. */
      return width == 66 ? 521 : width * 8;
   }
   while (width && !*value)
   {
      ++value;
      --width;
   }
   if (!width)
   {
      return 0;
   }
   bits = (width - 1) * 8;
   for (top = *value; top; top >>= 1)
   {
      ++bits;
   }
   return bits;
}

const char*
EVP_PKEY_get0_type_name(const EVP_PKEY* key)
{
   if (!key)
   {
      return NULL;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key->mldsa)
      return key->mldsa->name;
#endif
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519)
   {
      return "X25519";
   }
   #endif
   return key->type == EVP_PKEY_RSA ? "RSA" : "EC";
}

int
EVP_PKEY_is_a(const EVP_PKEY* key, const char* name)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return SharkSslOsslHash_name(name, "X25519") || (name && !strcmp(name, "1.3.101.110"));
   }
   #endif
   if (!key || !name)
   {
      return 0;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key->mldsa)
   {
      return SharkSslOsslHash_name(name, key->mldsa->name) ||
             SharkSslOsslHash_name(name, key->mldsa->shortName) ||
             SharkSslOsslHash_name(name, key->mldsa->idName) || !strcmp(name, key->mldsa->oid);
   }
#endif
   if (key->type == EVP_PKEY_RSA)
   {
      return SharkSslOsslHash_name(name, "RSA") || SharkSslOsslHash_name(name, "rsaEncryption") ||
             !strcmp(name, "1.2.840.113549.1.1.1") || !strcmp(name, "2.5.8.1.1");
   }
   return SharkSslOsslHash_name(name, "EC") || SharkSslOsslHash_name(name, "id-ecPublicKey") ||
          !strcmp(name, "1.2.840.10045.2.1");
}

int
EVP_PKEY_get_default_digest_nid(EVP_PKEY* key, int* nid)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return 0;
   }
   #endif
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa && nid)
   {
      return 0; /* OpenSSL 3.5 has no digest NID for pure ML-DSA. */
   }
#endif
   if (!key || !nid || !EVP_sha256())
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   *nid = NID_sha256;
   return 1;
}

/* The native PEM API takes a NUL-terminated string. Find one complete
   envelope in the unread memory BIO without consuming a following key. */
static int
pemFrame(const char* input, size_t available, int privateKey,
         size_t* start, size_t* end)
{
   static const char* const labels[] = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PUBLIC KEY"};
   size_t pos = 0, labelSize = 0;
   const char* label = NULL;
   while (pos < available)
   {
      const char* line = input + pos;
      const char* newline = (const char*)memchr(line, '\n', available - pos);
      size_t length = newline ? (size_t)(newline - line) : available - pos;
      size_t next = pos + length + (newline != NULL);
      if (length && line[length - 1] == '\r')
      {
         --length;
      }
      if (memchr(line, 0, length))
      {
         return 0;
      }
      if (label)
      {
         if (length == labelSize + 14 && !memcmp(line, "-----END ", 9) &&
             !memcmp(line + 9, label, labelSize) && !memcmp(line + 9 + labelSize, "-----", 5))
         {
            *end = next;
            return 1;
         }
         /* Legacy encrypted PEM carries colon-delimited headers. */
         if (memchr(line, ':', length) || (length >= 5 && !memcmp(line, "-----", 5)))
         {
            return 0;
         }
      }
      else if (length >= 16 && !memcmp(line, "-----BEGIN ", 11))
      {
         unsigned i;
         for (i = privateKey ? 0 : 4; i < (privateKey ? 4U : 5U); ++i)
         {
            labelSize = strlen(labels[i]);
            if (length == labelSize + 16 && !memcmp(line + 11, labels[i], labelSize) &&
                !memcmp(line + 11 + labelSize, "-----", 5))
            {
               label = labels[i];
               *start = pos;
               break;
            }
         }
      }
      pos = next;
   }
   return 0;
}

static EVP_PKEY*
readKey(BIO* bio, EVP_PKEY** out, int privateKey, pem_password_cb* cb, void* arg)
{
   SharkSslCert native = NULL;
   EVP_PKEY* key;
   char* data = NULL;
   char* pem;
   char discard[128];
   size_t start = 0, end = 0, remaining;
   long available;
   int result;
   U16 width = 0;
   U8 type = 0;
   if (!bio || BIO_method_type(bio) != BIO_TYPE_MEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return NULL;
   }
   available = BIO_get_mem_data(bio, &data);
   if (available <= 0 || !data ||
       !pemFrame(data, (size_t)available > 65536U ? 65536U : (size_t)available,
                 privateKey, &start, &end))
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   key = (EVP_PKEY*)SHARKSSL_OSSL_MALLOC(sizeof(*key));
   pem = (char*)SHARKSSL_OSSL_MALLOC(end - start + 1);
   if (!key || !pem)
   {
      SHARKSSL_OSSL_FREE(key);
      SHARKSSL_OSSL_FREE(pem);
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memcpy(pem, data + start, end - start);
   pem[end - start] = 0;
   result = SharkSslOsslPem_readKey(pem, cb, arg, &native);
   memset(key, 0, sizeof(*key));
   key->references = 1;
   key->native = (SharkSslKey)native;
   if (native && result >= 0)
   {
      key->nativeSize = SharkSslKey_vectSize_keyInfo(key->native, &type, &key->isPrivate,
                                                    NULL, &width, NULL, NULL);
   }
   if (key->nativeSize && width && privateKey == key->isPrivate &&
       result == (privateKey ? SHARKSSL_PEM_OK : SHARKSSL_PEM_OK_PUBLIC))
   {
#if HAS_RSA_SIGN || HAS_RSA_PSS
      if (type == SHARKSSL_KEYTYPE_RSA)
      {
         key->type = EVP_PKEY_RSA;
         key->signatureSize = width;
      }
#endif
#if SHARKSSL_ENABLE_MLDSA_CERT
      if (type == SHARKSSL_KEYTYPE_MLDSA)
      {
         size_t i;
         for (i = 0; i < sizeof(mldsaAlgorithms)/sizeof(mldsaAlgorithms[0]); ++i)
         {
            if (width == mldsaAlgorithms[i].publicSize)
            {
               key->mldsa = &mldsaAlgorithms[i];
               key->type = -1; /* Provider-only key in OpenSSL 3.5. */
               key->signatureSize = key->mldsa->signatureSize;
               SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &key->publicKey, NULL, &key->privateKey, &key->privateLen);
               break;
            }
         }
      }
#endif
#if HAS_EC_SIGN
      if (type == SHARKSSL_KEYTYPE_EC && width <= 66)
      {
         /* Two positive DER INTEGERs including optional leading zeros,
            enclosed in a SEQUENCE with a one- or two-byte length. */
         unsigned content = 2U * (width + 3U);
         key->type = EVP_PKEY_EC;
         key->signatureSize = (U16)(content + (content < 128 ? 2 : 3));
         #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         EC_KEY* ec = SharkSslOsslWheelEc_fromNative(key->native);
         if (!ec || !EVP_PKEY_set1_EC_KEY(key, ec))
         {
            key->type = 0;
         }
         EC_KEY_free(ec);
         #endif
      }
#endif
   }
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (privateKey && key->type == EVP_PKEY_RSA)
   {
      RSA* rsa = SharkSslOsslRsa_readPem(pem);
      if (!rsa || !EVP_PKEY_set1_RSA(key, rsa))
      {
         key->type = 0;
      }
      RSA_free(rsa);
   }
#endif
   SharkSslOsslHash_clear(pem, end - start);
   SHARKSSL_OSSL_FREE(pem);
   if (!key->type)
   {
      EVP_PKEY_free(key);
      ERR_raise(ERR_LIB_PEM, result == SHARKSSL_PEM_ALLOCATION_ERROR ? ERR_R_MALLOC_FAILURE : ERR_R_UNSUPPORTED);
      return NULL;
   }
   remaining = end;
   while (remaining)
   {
      int part = remaining > sizeof(discard) ? (int)sizeof(discard) : (int)remaining;
      if (BIO_read(bio, discard, part) != part)
      {
         SharkSslOsslHash_clear(discard, sizeof(discard));
         EVP_PKEY_free(key);
         ERR_raise(ERR_LIB_PEM, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      remaining -= (size_t)part;
   }
   SharkSslOsslHash_clear(discard, sizeof(discard));
   if (out)
   {
      EVP_PKEY_free(*out);
      *out = key;
   }
   return key;
}

static EVP_PKEY*
readPrivateKey(BIO* bio, EVP_PKEY** out, pem_password_cb* cb, void* arg)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   EVP_PKEY* key;
   if (SharkSslOsslWheel_readEncryptedKey(bio, out, cb, arg, &key))
   {
      return key;
   }
#endif
   return readKey(bio, out, 1, cb, arg);
}

EVP_PKEY*
PEM_read_bio_PrivateKey(BIO* bio, EVP_PKEY** out, pem_password_cb* cb, void* arg)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (bio && BIO_method_type(bio) == BIO_TYPE_FILE)
   {
      extern BIO* SharkSslOsslPem11_frame(BIO*);
      BIO* frame = SharkSslOsslPem11_frame(bio);
      EVP_PKEY* key = frame ? readPrivateKey(frame, out, cb, arg) : NULL;
      BIO_free(frame);
      return key;
   }
#endif
   return readPrivateKey(bio, out, cb, arg);
}

#if SHARKSSL_OSSL_ENABLE_FILE_BIO
/* File streams may be nonseekable. Buffer at most the same 64 KiB window
   as the memory reader, stopping exactly after one public-key envelope. */
static EVP_PKEY* readFilePublicKey(BIO* file, EVP_PKEY** out)
{
   static const char begin[] = "-----BEGIN PUBLIC KEY-----";
   static const char end[] = "-----END PUBLIC KEY-----";
   BIO* memory = BIO_new(BIO_s_mem());
   EVP_PKEY* key = NULL;
   size_t used = 0, line = 0;
   int inside = 0;
   if (!memory)
   {
      return NULL;
   }
   for (;;)
   {
      char ch;
      char* data;
      size_t length;
      int n = BIO_read(file, &ch, 1);
      if (n < 0)
      {
         break;
      }
      if (n)
      {
         if (used == 65536U || !ch)
         {
            ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
            break;
         }
         if (BIO_write(memory, &ch, 1) != 1)
         {
            break;
         }
         ++used;
         if (ch != '\n')
         {
            continue;
         }
      }
      length = used - line - (n != 0);
      if (BIO_get_mem_data(memory, &data) > 0)
      {
         if (length && data[line + length - 1] == '\r')
         {
            --length;
         }
         if (!inside && length == sizeof(begin) - 1 && !memcmp(data + line, begin, length))
         {
            inside = 1;
         }
         else if (inside && length == sizeof(end) - 1 && !memcmp(data + line, end, length))
         {
            key = readKey(memory, out, 0, NULL, NULL);
            break;
         }
      }
      if (!n)
      {
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         break;
      }
      line = used;
   }
   BIO_free(memory);
   return key;
}
#endif

EVP_PKEY*
PEM_read_bio_PUBKEY(BIO* bio, EVP_PKEY** out, pem_password_cb* cb, void* arg)
{
   (void)cb;
   (void)arg;
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
   if (bio && BIO_method_type(bio) == BIO_TYPE_FILE)
   {
      return readFilePublicKey(bio, out);
   }
#endif
   return readKey(bio, out, 0, NULL, NULL);
}

static void
defaultRsaControls(EVP_PKEY_CTX* ctx)
{
   ctx->padding = RSA_PKCS1_PADDING;
   ctx->saltLen = RSA_PSS_SALTLEN_AUTO;
   ctx->mgf = NULL;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new(EVP_PKEY* key, ENGINE* engine)
{
   EVP_PKEY_CTX* ctx;
   if (!key || engine)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   ctx = (EVP_PKEY_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ctx, 0, sizeof(*ctx));
   EVP_PKEY_up_ref(key);
   ctx->key = key;
   ctx->owned = 1;
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519)
   {
      ctx->x25519 = X25519_SELECTED;
   }
   #endif
   ctx->signing = -1;
   return ctx;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX* library, EVP_PKEY* key, const char* properties)
{
   if (library || (properties && *properties))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   return EVP_PKEY_CTX_new(key, NULL);
}

EVP_PKEY*
EVP_PKEY_CTX_get0_pkey(EVP_PKEY_CTX* ctx)
{
   return ctx ? ctx->key : NULL;
}

EVP_PKEY_CTX*
EVP_MD_CTX_get_pkey_ctx(const EVP_MD_CTX* ctx)
{
   return ctx && ctx->operation.key ? (EVP_PKEY_CTX*)&ctx->operation : NULL;
}

static int
canSign(const EVP_PKEY* key)
{
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key && key->ec)
   {
      return EC_KEY_get0_private_key(key->ec) && key->native[0];
   }
   #endif
   return key && key->isPrivate && !(SHARKSSL_ECDSA_ONLY_VERIFY && key->type == EVP_PKEY_EC);
}

static int
initPrehashed(EVP_PKEY_CTX* ctx, int signing)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->key && ctx->key->mldsa)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
   if (!ctx || !ctx->owned || !ctx->key || (signing && !canSign(ctx->key)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->signing = signing;
   ctx->md = NULL;
   defaultRsaControls(ctx);
   return 1;
}

int
EVP_PKEY_sign_init(EVP_PKEY_CTX* ctx)
{
   return initPrehashed(ctx, 1);
}

int
EVP_PKEY_verify_init(EVP_PKEY_CTX* ctx)
{
   return initPrehashed(ctx, 0);
}

int
EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   const EVP_MD* canonical = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!ctx || !ctx->key || ctx->signing < 0 || !canonical ||
       (!ctx->owned && ctx->md != canonical))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->md = canonical;
   return 1;
}

int
EVP_PKEY_CTX_get_signature_md(EVP_PKEY_CTX* ctx, const EVP_MD** md)
{
   if (!ctx || !ctx->key || ctx->signing < 0 || !ctx->md || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *md = ctx->md;
   return 1;
}

static int
digestKeyInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
              ENGINE* engine, EVP_PKEY* key, int signing)
{
   int reuse = key == NULL;
   if (out)
   {
      *out = NULL;
   }
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (!key)
   {
      key = ctx->operation.key;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa)
   {
      if (engine || md || (signing && !canSign(key)))
      {
         EVP_MD_CTX_reset(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      }
      EVP_PKEY_up_ref(key);
      EVP_MD_CTX_reset(ctx);
      ctx->operation.key = key;
      ctx->operation.signing = signing;
      if (out)
         *out = &ctx->operation;
      return 1;
   }
#endif
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      EVP_MD_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
   if (!md)
   {
      md = ctx->operation.key && key == ctx->operation.key ? ctx->md : EVP_sha256();
   }
   if (engine || !key || !md || (signing && !canSign(key)) ||
       (key->type == EVP_PKEY_RSA && key->signatureSize < EVP_MD_get_size(md) + 30))
   {
      EVP_MD_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   /* Digest initialization releases the previous operation. The caller can
      reuse that same key, including one held only by this context. */
   EVP_PKEY_up_ref(key);
   if (!EVP_DigestInit_ex(ctx, md, NULL))
   {
      EVP_PKEY_free(key);
      return 0;
   }
   ctx->operation.key = key;
   ctx->operation.signing = signing;
   ctx->operation.md = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!reuse)
   {
      defaultRsaControls(&ctx->operation);
   }
   if (out)
   {
      *out = &ctx->operation;
   }
   return 1;
}

static int
isRsa(const EVP_PKEY_CTX* ctx)
{
   return ctx && ctx->key && ctx->signing >= 0 && ctx->key->type == EVP_PKEY_RSA;
}

static int
isPss(const EVP_PKEY_CTX* ctx)
{
   return isRsa(ctx) && ctx->padding == RSA_PKCS1_PSS_PADDING;
}

int
EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX* ctx, int padding)
{
   if (!isRsa(ctx) || (!(HAS_RSA_SIGN && padding == RSA_PKCS1_PADDING) &&
                       !(HAS_RSA_PSS && padding == RSA_PKCS1_PSS_PADDING)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->padding = padding;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_padding(EVP_PKEY_CTX* ctx, int* padding)
{
   if (!isRsa(ctx) || !padding)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *padding = ctx->padding;
   return 1;
}

int
EVP_PKEY_CTX_set_rsa_pss_saltlen(EVP_PKEY_CTX* ctx, int saltLen)
{
   if (!isPss(ctx) || saltLen < RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->saltLen = saltLen;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_pss_saltlen(EVP_PKEY_CTX* ctx, int* saltLen)
{
   if (!isPss(ctx) || !saltLen)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *saltLen = ctx->saltLen;
   return 1;
}

int
EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   const EVP_MD* canonical = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!isPss(ctx) || !canonical)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->mgf = canonical;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_mgf1_md(EVP_PKEY_CTX* ctx, const EVP_MD** md)
{
   if (!isPss(ctx) || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *md = ctx->mgf ? ctx->mgf : ctx->md;
   return *md ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
}

int
EVP_DigestSignInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
                   ENGINE* engine, EVP_PKEY* key)
{
   return digestKeyInit(ctx, out, md, engine, key, 1);
}

int
EVP_DigestVerifyInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
                     ENGINE* engine, EVP_PKEY* key)
{
   return digestKeyInit(ctx, out, md, engine, key, 0);
}

int
EVP_DigestSignUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   if (!ctx || !ctx->operation.key || !ctx->operation.signing)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return EVP_DigestUpdate(ctx, data, size);
}

int
EVP_DigestVerifyUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   if (!ctx || !ctx->operation.key || ctx->operation.signing)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return EVP_DigestUpdate(ctx, data, size);
}

static int
snapshotDigest(const EVP_MD_CTX* ctx, const U8* data, size_t size, U8* digest)
{
   SharkSslOsslHash snapshot = ctx->hash;
   if (!SharkSslOsslHash_update(&snapshot, data, size))
   {
      SharkSslOsslHash_clear(&snapshot, sizeof(snapshot));
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslHash_final(&snapshot, digest);
}

#if HAS_RSA_PSS
static int
rsaPss(EVP_PKEY_CTX* ctx, U8* sig, U16 size, const U8* digest)
{
   SharkSslCertKey key;
   SharkSslSignParam param;
   U8 mgf = (U8)(ctx->mgf ? ctx->mgf->id : ctx->md->id);
   if (!SharkSslCertKey_setFromSharkSslCert(&key, ctx->key->native))
   {
      return -1;
   }
   param.pCertKey = &key;
   param.signature.signatureAlgo = SHARKSSL_SIGNATUREALGORITHM_RSA_PSS;
   param.signature.hashAlgo = (U8)ctx->md->id;
   memcpy(param.signature.hash, digest, SharkSslOsslHash_size(ctx->md->id));
   param.signature.signature = sig;
   param.signature.signLen = size;
   if (ctx->signing)
   {
      return SharkSslSignParam_signPSS(&param, mgf, ctx->saltLen);
   }
   return SharkSslSignParam_verifyPSS(&param, mgf, ctx->saltLen);
}
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* EVP's raw EC operations take digest bytes without a digest identifier.
   Both supported group orders have a whole-byte bit length. Pass their
   leftmost bits to the existing native ECDSA API, padding short digests
   on the left so that the integer being signed remains the same. */
static const EVP_MD* ecPrehash(const EVP_PKEY_CTX* ctx, const U8** digest, size_t* len, U8 padded[48])
{
   size_t width = (size_t)EVP_PKEY_get_bits(ctx->key) / 8;
   if ((width != 32 && width != 48) || (!*digest && *len))
   {
      return NULL;
   }
   if (*len < width)
   {
      memset(padded, 0, width - *len);
      if (*len)
      {
         memcpy(padded + width - *len, *digest, *len);
      }
      *digest = padded;
   }
   *len = width;
   return width == 32 ? EVP_sha256() : EVP_sha384();
}
#endif


int
EVP_PKEY_sign(EVP_PKEY_CTX* ctx, unsigned char* sig, size_t* size,
               const unsigned char* digest, size_t len)
{
   EVP_PKEY* key;
   U16 actual;
   int result = -1;
   if (!ctx || !ctx->key || ctx->signing != 1 || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   key = ctx->key;
   const EVP_MD* md = ctx->md;
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (key->rsa && key->rsaRevision!=key->rsa->revision)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP,SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#endif
   actual = key->signatureSize;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (key->ec)
   {
      actual = (U16)EVP_PKEY_get_size(key);
   }
#endif
   if (!sig)
   {
      *size = actual;
      return 1;
   }
   if (*size < actual)
   {
      #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      if (key->ec)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_BUFFER_TOO_SMALL);
      }
      #endif
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   U8 padded[48];
   if (key->ec)
   {
      md = ecPrehash(ctx, &digest, &len, padded);
      if (!md || !canSign(key))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_PRIVATE_KEY);
      }
      if (!SharkSslOsslWheel_reseed())
      {
         return 0;
      }
   }
#endif
   if (!md || !digest || len != SharkSslOsslHash_size(md->id) ||
       (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING && actual < len + 30))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if HAS_RSA_PSS
   if (isPss(ctx))
   {
      result = rsaPss(ctx, sig, actual, digest);
   }
#endif
#if HAS_RSA_SIGN
   if (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING)
   {
      result = sharkssl_RSA_PKCS1V1_5_sign_hash(key->native, sig, &actual, digest, (U8)ctx->md->id);
   }
#endif
#if HAS_EC_SIGN && !SHARKSSL_ECDSA_ONLY_VERIFY
   if (key->type == EVP_PKEY_EC)
   {
      result = sharkssl_ECDSA_sign_hash(key->native, sig, &actual, digest, (U8)md->id);
   }
#endif
   if (result != 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
   }
   *size = actual;
   return 1;
}

int
EVP_DigestSign(EVP_MD_CTX* ctx, unsigned char* sig, size_t* size,
               const unsigned char* data, size_t len)
{
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
#if SHARKSSL_ENABLE_MLDSA_SIGN
   EVP_PKEY* key = ctx ? ctx->operation.key : NULL;
   if (key && key->mldsa && ctx->operation.signing && size)
   {
      if (sig)
      {
         if (*size < key->signatureSize || (!data && len))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         result = sharkssl_mldsa_sign_private(sig, *size, key->privateKey, key->privateLen, key->publicKey,
                                             key->mldsa->publicSize, data, len, NULL, 0);
         if (result)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, result == SHARKSSL_MLDSA_NO_MEMORY ?
                                      ERR_R_MALLOC_FAILURE : ERR_R_INTERNAL_ERROR);
         }
      }
      *size = key->signatureSize;
      return 1;
   }
#endif
   if (!ctx || !ctx->operation.key || !ctx->operation.signing || !ctx->hash.id || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!sig)
   {
      *size = ctx->operation.key->signatureSize;
      return 1;
   }
   if (!snapshotDigest(ctx, data, len, digest))
   {
      return 0;
   }
   result = EVP_PKEY_sign(&ctx->operation, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_DigestSignFinal(EVP_MD_CTX* ctx, unsigned char* sig, size_t* size)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->operation.key && ctx->operation.key->mldsa)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
   return EVP_DigestSign(ctx, sig, size, NULL, 0);
}

#if HAS_EC_SIGN && !defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
/* EVP accepts DER-encoded ECDSA signatures. The native ASN.1 reader also
   supports BER. Enforce the DER envelope here, independently of its build
   settings, then let the native verifier check both scalar values. */
static int
isEcdsaDer(const U8* sig, size_t size)
{
   size_t pos = 2;
   unsigned i;
   if (size < 8 || sig[0] != 0x30)
   {
      return 0;
   }
   if (sig[1] == 0x81)
   {
      if (sig[2] < 128 || sig[2] != size - 3)
      {
         return 0;
      }
      ++pos;
   }
   else if (sig[1] >= 128 || sig[1] != size - 2)
   {
      return 0;
   }
   for (i = 0; i < 2; ++i)
   {
      size_t count;
      if (size - pos < 3 || sig[pos++] != 0x02)
      {
         return 0;
      }
      count = sig[pos++];
      if (!count || count >= 128 || count > size - pos || (sig[pos] & 0x80) ||
          (!sig[pos] && (count == 1 || !(sig[pos + 1] & 0x80))))
      {
         return 0;
      }
      pos += count;
   }
   return pos == size;
}
#endif

int
EVP_PKEY_verify(EVP_PKEY_CTX* ctx, const unsigned char* sig, size_t size,
                 const unsigned char* digest, size_t len)
{
   EVP_PKEY* key;
   U8* copy;
   int result = -1;
   if (!ctx || !ctx->key || ctx->signing != 0 || !sig)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   key = ctx->key;
   const EVP_MD* md = ctx->md;
   size_t maxSize = key->signatureSize;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   U8 padded[48];
   if (key->ec)
   {
      const EC_POINT* point = EC_KEY_get0_public_key(key->ec);
      if (!point || EC_POINT_is_at_infinity(EC_KEY_get0_group(key->ec), point))
      {
         ERR_raise(ERR_LIB_EC, EC_R_INVALID_KEY);
         return -1;
      }
      md = ecPrehash(ctx, &digest, &len, padded);
      maxSize = (size_t)EVP_PKEY_get_size(key);
      int valid = SharkSslOsslWheelEc_checkSignature(key->ec, sig, size);
      if (valid <= 0)
      {
         return valid;
      }
   }
#endif
   if (!md || !digest || len != SharkSslOsslHash_size(md->id))
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (key->rsa && key->rsaRevision!=key->rsa->revision)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP,SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#endif
   if (!size || size > maxSize || (key->type == EVP_PKEY_RSA && size != key->signatureSize))
   {
      return 0;
   }
#if HAS_EC_SIGN && !defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
   if (key->type == EVP_PKEY_EC && !isEcdsaDer(sig, size))
   {
      return 0;
   }
#endif
   /* Native RSA verification decrypts the signature in place. Keep caller
      storage const for both algorithms and bound the allocation by the key. */
   copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
   if (!copy)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return -1;
   }
   memcpy(copy, sig, size);
#if HAS_RSA_PSS
   if (isPss(ctx))
   {
      result = rsaPss(ctx, copy, (U16)size, digest);
   }
#endif
#if HAS_RSA_SIGN
   if (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING)
   {
      result = sharkssl_RSA_PKCS1V1_5_verify_hash(key->native, copy, (U16)size, digest, (U8)ctx->md->id);
   }
#endif
#if HAS_EC_SIGN
   if (key->type == EVP_PKEY_EC)
   {
      result = sharkssl_ECDSA_verify_hash(key->native, copy, (U16)size, digest, (U8)md->id);
   }
#endif
   SHARKSSL_OSSL_FREE(copy);
   return result == 0;
}

int
EVP_DigestVerify(EVP_MD_CTX* ctx, const unsigned char* sig, size_t size,
                 const unsigned char* data, size_t len)
{
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
#if SHARKSSL_ENABLE_MLDSA_CERT
   EVP_PKEY* key = ctx ? ctx->operation.key : NULL;
   if (key && key->mldsa && !ctx->operation.signing && sig && (data || !len))
   {
      result = sharkssl_mldsa_verify(key->publicKey, key->mldsa->publicSize, sig, size, data, len, NULL, 0);
      if (result == SHARKSSL_MLDSA_NO_MEMORY)
      {
         ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      return result == 0;
   }
#endif
   if (!ctx || !ctx->operation.key || ctx->operation.signing || !ctx->hash.id || !sig)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (!snapshotDigest(ctx, data, len, digest))
   {
      return -1;
   }
   result = EVP_PKEY_verify(&ctx->operation, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_DigestVerifyFinal(EVP_MD_CTX* ctx, const unsigned char* sig, size_t size)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->operation.key && ctx->operation.key->mldsa)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -1;
   }
#endif
   return EVP_DigestVerify(ctx, sig, size, NULL, 0);
}

/* Classic EVP chooses the key at Final. Borrow it for this call and hash a
   snapshot so that a caller can sign another prefix of the same message. */
static int
classicDigest(EVP_MD_CTX* ctx, EVP_PKEY* key, int signing, OSSL_LIB_CTX* library,
              const char* properties, EVP_PKEY_CTX* op, U8* digest)
{
   if (!ctx || !ctx->hash.id || !key || (signing && !canSign(key)) ||
       library || (properties && *properties))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   op->key = key;
   op->signing = signing;
   op->md = ctx->md;
   defaultRsaControls(op);
   return snapshotDigest(ctx, NULL, 0, digest);
}

int
EVP_SignFinal_ex(EVP_MD_CTX* ctx, unsigned char* sig, unsigned int* size, EVP_PKEY* key,
                 OSSL_LIB_CTX* library, const char* properties)
{
   EVP_PKEY_CTX op = {0};
   U8 digest[EVP_MAX_MD_SIZE];
   size_t actual;
   int result;
   if (!size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   *size = 0;
   if (!classicDigest(ctx, key, 1, library, properties, &op, digest))
   {
      return 0;
   }
   /* Classic EVP requires EVP_PKEY_size(key) writable bytes. The length
      argument is output only, unlike the capacity passed to EVP_PKEY_sign. */
   actual = key->signatureSize;
   result = EVP_PKEY_sign(&op, sig, &actual, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   if (result == 1)
   {
      *size = (unsigned int)actual;
   }
   return result;
}

int
EVP_SignFinal(EVP_MD_CTX* ctx, unsigned char* sig, unsigned int* size, EVP_PKEY* key)
{
   return EVP_SignFinal_ex(ctx, sig, size, key, NULL, NULL);
}

int
EVP_VerifyFinal_ex(EVP_MD_CTX* ctx, const unsigned char* sig, unsigned int size,
                   EVP_PKEY* key, OSSL_LIB_CTX* library, const char* properties)
{
   EVP_PKEY_CTX op = {0};
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
   if (!classicDigest(ctx, key, 0, library, properties, &op, digest))
   {
      return -1;
   }
   result = EVP_PKEY_verify(&op, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_VerifyFinal(EVP_MD_CTX* ctx, const unsigned char* sig, unsigned int size, EVP_PKEY* key)
{
   return EVP_VerifyFinal_ex(ctx, sig, size, key, NULL, NULL);
}

#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
/* ===== src/SharkSslOsslSshBn.c ===== */

#define SSH_BN_MAX_BYTES 2048
struct SharkSslOsslBnCtx
{
   int reserved;
};

BIGNUM* BN_new(void)
{
   return OPENSSL_zalloc(sizeof(BIGNUM));
}


void BN_clear_free(BIGNUM* value)
{
   if (value)
   {
      OPENSSL_clear_free((void*)value->data, (size_t)value->length);
      OPENSSL_clear_free(value, sizeof(*value));
   }
}


static void replaceBytes(BIGNUM* value, unsigned char* bytes, int length)
{
   OPENSSL_clear_free((void*)value->data, (size_t)value->length);
   value->data = bytes;
   value->length = length;
}


BIGNUM* BN_bin2bn(const unsigned char* bytes, int length, BIGNUM* out)
{
   if (length < 0 || length > SSH_BN_MAX_BYTES || (!bytes && length))
   {
      return NULL;
   }
   while (length && *bytes == 0)
   {
      bytes++;
      length--;
   }
   unsigned char* copy = length ? OPENSSL_memdup(bytes, (size_t)length) : NULL;
   if (length && !copy)
   {
      return NULL;
   }
   if (!out)
   {
      out = BN_new();
   }
   if (!out)
   {
      OPENSSL_clear_free(copy, (size_t)length);
      return NULL;
   }
   replaceBytes(out, copy, length);
   return out;
}


BIGNUM* BN_copy(BIGNUM* out, const BIGNUM* value)
{
   return out && value ? BN_bin2bn(value->data, value->length, out) : NULL;
}


BIGNUM* BN_dup(const BIGNUM* v)
{
   return v ? BN_bin2bn(v->data, v->length, NULL) : NULL;
}


const BIGNUM* BN_value_one(void)
{
   static const unsigned char byte = 1;
   /* Read-only: the OpenSSL-compatible layout of the wheel profile has a
      writable data pointer. */
   static const BIGNUM one = {.data = (unsigned char*)&byte, .length = 1};
   return &one;
}


int BN_set_word(BIGNUM* v, unsigned long word)
{
   unsigned char bytes[sizeof(word)];
   for (size_t i = sizeof(word); i > 0; --i)
   {
      bytes[i - 1] = (unsigned char)word;
      word >>= 8;
   }
   return v && BN_bin2bn(bytes, (int)sizeof(bytes), v);
}


int BN_num_bits(const BIGNUM* v)
{
   for (int i = 0; v && i < v->length; ++i)
   {
      unsigned byte = v->data[i];
      if (byte)
      {
         int bits = (v->length - i - 1) * 8;
         while (byte)
         {
            bits++;
            byte >>= 1;
         }
         return bits;
      }
   }
   return 0;
}


int BN_bn2bin(const BIGNUM* v, unsigned char* out)
{
   int n = BN_num_bytes(v);
   if (n && out)
   {
      memcpy(out, v->data + v->length - n, (size_t)n);
   }
   return n;
}


int BN_cmp(const BIGNUM* a, const BIGNUM* b)
{
   int an = BN_num_bytes(a), bn = BN_num_bytes(b);
   if (an != bn)
   {
      return an > bn ? 1 : -1;
   }
   int order = an ? memcmp(a->data + a->length - an, b->data + b->length - bn, (size_t)an) : 0;
   return (order > 0) - (order < 0);
}


int BN_is_bit_set(const BIGNUM* v, int bit)
{
   return v && bit >= 0 && bit / 8 < v->length && (v->data[v->length - 1 - bit / 8] & (1u << (bit % 8)));
}


BN_CTX* BN_CTX_new(void)
{
   return OPENSSL_zalloc(sizeof(BN_CTX));
}
void BN_CTX_free(BN_CTX* ctx)
{
   OPENSSL_free(ctx);
}
void BN_set_flags(BIGNUM* v, int flags)
{
   if (v)
   {
      v->type |= (unsigned char)(flags & BN_FLG_CONSTTIME);
   }
}


int BN_sub(BIGNUM* out, const BIGNUM* a, const BIGNUM* b)
{
   if (!out || !a || !b)
   {
      return 0;
   }
   int n = a->length > b->length ? a->length : b->length;
   unsigned char* bytes = n ? OPENSSL_malloc((size_t)n) : NULL;
   if (n && !bytes)
   {
      return 0;
   }
   unsigned borrow = 0;
   for (int i = 0; i < n; i++)
   {
      unsigned x = i < a->length ? a->data[a->length - 1 - i] : 0;
      unsigned y = i < b->length ? b->data[b->length - 1 - i] : 0;
      bytes[n - 1 - i] = (unsigned char)(x - y - borrow);
      borrow = x < y + borrow;
   }
   if (borrow)
   {
      OPENSSL_clear_free(bytes, (size_t)n);
      return 0;
   }
   replaceBytes(out, bytes, n);
   return 1;
}


static void loadWords(SharkSslBigInt* n, SharkSslBigIntWord* words, int width, const BIGNUM* value)
{
   SharkSslBigInt_constructor_w(n, (U16)width, words);
   for (int i = 0; i < value->length; i++)
   {
      words[width - 1 - i / SHARKSSL__M] |= (SharkSslBigIntWord)value->data[value->length - 1 - i]
                                            << ((i % SHARKSSL__M) * 8);
   }
}


int BN_mod(BIGNUM* out, const BIGNUM* value, const BIGNUM* mod, BN_CTX* ctx)
{
   if (!out || !value || !mod || !ctx || !mod->length)
   {
      return 0;
   }
   unsigned nonzero = 0;
   for (int i = 0; i < mod->length; i++)
   {
      nonzero |= mod->data[i];
   }
   if (!nonzero)
   {
      return 0;
   }
   int m = (mod->length + SHARKSSL__M - 1) / SHARKSSL__M;
   int n = (value->length + SHARKSSL__M - 1) / SHARKSSL__M;
   /* The SSH private exponent uses the full two-prime modulus width. */
   int minimum = (value->type & BN_FLG_CONSTTIME) ? 2 * m : m;
   if (n < minimum)
   {
      n = minimum;
   }
   size_t size = (size_t)(n + 3 * m + 2) * sizeof(SharkSslBigIntWord);
   SharkSslBigIntWord* work = OPENSSL_zalloc(size);
   unsigned char* bytes = OPENSSL_malloc((size_t)mod->length);
   if (!work || !bytes)
   {
      OPENSSL_free(work);
      OPENSSL_free(bytes);
      return 0;
   }
   SharkSslBigInt dividend, divisor;
   loadWords(&dividend, work, n, value);
   loadWords(&divisor, work + n, m, mod);
   SharkSslBigInt_moduloRSACT(&dividend, &divisor, work + n + m, work + n + 2 * m + 1);
   for (int i = 0; i < mod->length; i++)
   {
      bytes[mod->length - 1 - i] = (unsigned char)(work[n - 1 - i / SHARKSSL__M] >> ((i % SHARKSSL__M) * 8));
   }
   OPENSSL_clear_free(work, size);
   replaceBytes(out, bytes, mod->length);
   return 1;
}


static int hexDigit(char c)
{
   if (c >= '0' && c <= '9')
   {
      return c - '0';
   }
   if (c >= 'a' && c <= 'f')
   {
      return c - 'a' + 10;
   }
   if (c >= 'A' && c <= 'F')
   {
      return c - 'A' + 10;
   }
   return -1;
}


int BN_hex2bn(BIGNUM** out, const char* text)
{
   int digits = 0;
   while (text && digits < 2 * SSH_BN_MAX_BYTES && hexDigit(text[digits]) >= 0)
   {
      digits++;
   }
   if (!digits || hexDigit(text[digits]) >= 0)
   {
      return 0;
   }
   if (!out)
   {
      return digits;
   }
   int size = (digits + 1) / 2;
   unsigned char* bytes = OPENSSL_zalloc((size_t)size);
   if (!bytes)
   {
      return 0;
   }
   for (int i = 0; i < digits; i++)
   {
      int pos = i + (digits & 1);
      bytes[pos / 2] |= (unsigned char)(hexDigit(text[i]) << ((pos & 1) ? 0 : 4));
   }
   BIGNUM* v = BN_bin2bn(bytes, size, *out);
   OPENSSL_clear_free(bytes, (size_t)size);
   if (!v)
   {
      return 0;
   }
   *out = v;
   return digits;
}

/* ===== src/SharkSslOsslSshRsa.c ===== */

enum
{
   SSH_RSA_EXPONENT_BYTES = 4,
   SSH_RSA_VECTOR_HEADER = 8 + SSH_RSA_EXPONENT_BYTES
};

RSA* RSA_new(void)
{
   RSA* rsa = OPENSSL_zalloc(sizeof(*rsa));
   if (rsa)
   {
      rsa->references = 1;
   }
   return rsa;
}


void RSA_free(RSA* rsa)
{
   if (rsa && SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, -1) == 0)
   {
      for (int i = 0; i < SSH_RSA_COMPONENTS; i++)
      {
         BN_clear_free(rsa->field[i]);
      }
      OPENSSL_clear_free(rsa, sizeof(*rsa));
   }
}


static void replace(RSA* rsa, int index, BIGNUM* value)
{
   if (value && value != rsa->field[index])
   {
      BN_clear_free(rsa->field[index]);
      rsa->field[index] = value;
      rsa->revision++;
   }
}


int RSA_set0_key(RSA* rsa, BIGNUM* n, BIGNUM* e, BIGNUM* d)
{
   if (!rsa || (!n && !rsa->field[SSH_RSA_N]) || (!e && !rsa->field[SSH_RSA_E]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_N, n);
   replace(rsa, SSH_RSA_E, e);
   replace(rsa, SSH_RSA_D, d);
   return 1;
}


int RSA_set0_factors(RSA* rsa, BIGNUM* p, BIGNUM* q)
{
   if (!rsa || (!p && !rsa->field[SSH_RSA_P]) || (!q && !rsa->field[SSH_RSA_Q]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_P, p);
   replace(rsa, SSH_RSA_Q, q);
   return 1;
}


int RSA_set0_crt_params(RSA* rsa, BIGNUM* dp, BIGNUM* dq, BIGNUM* iq)
{
   if (!rsa || (!dp && !rsa->field[SSH_RSA_DP]) || (!dq && !rsa->field[SSH_RSA_DQ]) ||
       (!iq && !rsa->field[SSH_RSA_QINV]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_DP, dp);
   replace(rsa, SSH_RSA_DQ, dq);
   replace(rsa, SSH_RSA_QINV, iq);
   return 1;
}


void RSA_get0_key(const RSA* rsa, const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
{
   if (n)
   {
      *n = rsa ? rsa->field[SSH_RSA_N] : NULL;
   }
   if (e)
   {
      *e = rsa ? rsa->field[SSH_RSA_E] : NULL;
   }
   if (d)
   {
      *d = rsa ? rsa->field[SSH_RSA_D] : NULL;
   }
}


void RSA_get0_factors(const RSA* rsa, const BIGNUM** p, const BIGNUM** q)
{
   if (p)
   {
      *p = rsa ? rsa->field[SSH_RSA_P] : NULL;
   }
   if (q)
   {
      *q = rsa ? rsa->field[SSH_RSA_Q] : NULL;
   }
}


void RSA_get0_crt_params(const RSA* rsa, const BIGNUM** dp, const BIGNUM** dq, const BIGNUM** iq)
{
   if (dp)
   {
      *dp = rsa ? rsa->field[SSH_RSA_DP] : NULL;
   }
   if (dq)
   {
      *dq = rsa ? rsa->field[SSH_RSA_DQ] : NULL;
   }
   if (iq)
   {
      *iq = rsa ? rsa->field[SSH_RSA_QINV] : NULL;
   }
}


int RSA_blinding_on(RSA* rsa, BN_CTX* ctx)
{
   (void)ctx;
   /* The native private operation blinds every operation with the public exponent. */
   return rsa && rsa->field[SSH_RSA_E] && BN_num_bits(rsa->field[SSH_RSA_E]) > 1 && RAND_status();
}


static int componentWidth(int index, int modulus)
{
   if (index == SSH_RSA_E)
   {
      return SSH_RSA_EXPONENT_BYTES;
   }
   return index == SSH_RSA_N || index == SSH_RSA_D ? modulus : modulus / 2;
}


/* Validate the complete PKCS#1 tuple before building the native CRT vector.
   The native representation deliberately omits d. OpenSSH needs d again
   when it shields and unshields a key, so RSA retains its owned components. */
SharkSslKey SharkSslOsslRsa_native(const RSA* rsa, U16* size)
{
   const int priv = rsa && rsa->field[SSH_RSA_D] != NULL;
   const int count = priv ? SSH_RSA_COMPONENTS : 2;
   int width = rsa && rsa->field[SSH_RSA_N] ? BN_num_bytes(rsa->field[SSH_RSA_N]) : 0;
   if (!width || !size)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   if (width != SHARKSSL_PSA_RSA_MIN_MODULUS_LENGTH && width != SHARKSSL_PSA_RSA_MAX_MODULUS_LENGTH &&
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
       !(priv && width == SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES) &&
#endif
       (priv || width != SHARKSSL_PSA_RSA_PUBLIC_MAX_MODULUS_LENGTH))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   size_t capacity = 32;
   for (int i = 0; i < count; i++)
   {
      const BIGNUM* v = rsa->field[i];
      if (!v || !v->length || v->length > componentWidth(i, width))
      {
         ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return NULL;
      }
      capacity += (size_t)v->length + 5;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (priv && width == SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES)
   {
      if (!SharkSslOsslWheel_validateRsa4096(rsa))
      {
         ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return NULL;
      }
   }
   else
#endif
   {
      static const U8 zero = 0;
      size_t bits = 0;
      U8* der = OPENSSL_malloc(capacity);
      if (!der)
      {
         ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      SharkSslASN1Create seq;
      SharkSslASN1Create_constructor(&seq, der, (int)capacity);
      int ok = 1;
      for (int i = count - 1; i >= 0 && ok; --i)
      {
         const BIGNUM* v = rsa->field[i];
         ok = !SharkSslASN1Create_int(&seq, v->data, v->length);
      }
      if (priv && ok)
      {
         ok = !SharkSslASN1Create_int(&seq, &zero, 1);
      }
      psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
      attributes.type = priv ? PSA_KEY_TYPE_RSA_KEY_PAIR : PSA_KEY_TYPE_RSA_PUBLIC_KEY;
      ok = ok && !SharkSslASN1Create_length(&seq, SharkSslASN1Create_getLen(&seq)) &&
           !SharkSslASN1Create_sequence(&seq);
      ok = ok && sharkssl_psa_RSA_validate(seq.ptr, &bits, &attributes,
                                           (size_t)SharkSslASN1Create_getLen(&seq)) == PSA_SUCCESS;
      OPENSSL_clear_free(der, capacity);
      if (!ok)
      {
         ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return NULL;
      }
   }
   *size = (U16)(SSH_RSA_VECTOR_HEADER + width + (priv ? (SSH_RSA_COMPONENTS - SSH_RSA_P) * (width / 2) : 0));
   U8* key = baMalloc(*size);
   if (!key)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(key, 0, *size);
   key[0] = 0x30;
   key[1] = 0x82;
   key[4] = priv ? 0 : SHARKSSL_EXPLEN_PUBLIC_KEY;
   key[5] = SSH_RSA_EXPONENT_BYTES;
   key[6] = (U8)(width >> 8);
   key[7] = (U8)width;
   memcpy(key + SSH_RSA_VECTOR_HEADER - rsa->field[SSH_RSA_E]->length, rsa->field[SSH_RSA_E]->data,
          (size_t)rsa->field[SSH_RSA_E]->length);
   memcpy(key + SSH_RSA_VECTOR_HEADER, rsa->field[SSH_RSA_N]->data, (size_t)width);
   U8* end = key + SSH_RSA_VECTOR_HEADER + width;
   for (int i = SSH_RSA_P; priv && i < SSH_RSA_COMPONENTS; i++)
   {
      end += width / 2;
      memcpy(end - rsa->field[i]->length, rsa->field[i]->data, (size_t)rsa->field[i]->length);
   }
   return key;
}


RSA* SharkSslOsslRsa_readPem(const char* pem)
{
   BIO* bio = BIO_new_mem_buf(pem, -1);
   char *name = NULL, *header = NULL;
   U8* der = NULL;
   long length = 0;
   RSA* rsa = NULL;
   if (!PEM_read_bio(bio, &name, &header, &der, &length))
   {
      goto done;
   }
   DerView data = {der, (size_t)length}, seq, version;
   if (!takeElement(&data, 0x30, &seq) || data.len || !takeElement(&seq, 2, &version) || version.len != 1 ||
       version.data[0])
   {
      goto done;
   }
   if (!strcmp(name, "PRIVATE KEY"))
   {
      DerView alg, oid, param, inner;
      if (!takeElement(&seq, 0x30, &alg) || !takeElement(&alg, 6, &oid) ||
          oid.len != sizeof(sharkssl_oid_rsaEncryption) ||
          memcmp(oid.data, sharkssl_oid_rsaEncryption, oid.len) ||
          (alg.len && (!takeElement(&alg, 5, &param) || param.len || alg.len)) ||
          !takeElement(&seq, 4, &inner) || seq.len || !takeElement(&inner, 0x30, &seq) || inner.len ||
          !takeElement(&seq, 2, &version) || version.len != 1 || version.data[0])
      {
         goto done;
      }
   }
   else if (strcmp(name, "RSA PRIVATE KEY"))
   {
      goto done;
   }
   rsa = RSA_new();
   for (int i = 0; rsa && i < SSH_RSA_COMPONENTS; i++)
   {
      DerView integer;
      if (!takeElement(&seq, 2, &integer) || !integer.len ||
          integer.len > SHARKSSL_PSA_RSA_PUBLIC_MAX_MODULUS_LENGTH + 1 || (integer.data[0] & 0x80))
      {
         goto invalid;
      }
      if (integer.len > 1 && !integer.data[0])
      {
         if (!(integer.data[1] & 0x80))
         {
            goto invalid;
         }
         integer.data++;
         integer.len--;
      }
      rsa->field[i] = BN_bin2bn(integer.data, (int)integer.len, NULL);
      if (!rsa->field[i])
      {
         goto invalid;
      }
   }
   if (!seq.len)
   {
      goto done;
   }
invalid:
   RSA_free(rsa);
   rsa = NULL;
done:
   BIO_free(bio);
   OPENSSL_free(name);
   OPENSSL_free(header);
   OPENSSL_clear_free(der, (size_t)length);
   return rsa;
}

#endif
#if SHARKSSL_OSSL_ENABLE_CMS
/* ===== src/SharkSslOsslCms.c ===== */

/* All views borrow the DER passed to parse. The signer is selected by
   issuer and serial, independently of the order of the certificate bag. */
typedef struct
{
   SharkSslCertDER certs[SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1];
   U16 count;
   U16 signer;
   DerView attrs;
   DerView digest;
   DerView signingTime;
   int signingTimeIndex;
   DerView signature;
} SharkSslOsslSignedData;

static const U8 dataOid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1};
static const U8 attributePrefix[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9};

static int same(DerView view, const U8* bytes, size_t length)
{
   return view.len == length && !memcmp(view.data, bytes, length);
}

static int readOid(DerView* input, const U8* bytes, size_t length)
{
   DerView value;
   return takeElement(input, 6, &value) && same(value, bytes, length);
}

/* AlgorithmIdentifier with absent parameters or a DER NULL. */
static int algorithm(DerView* input, const U8* oid, size_t length)
{
   DerView seq, param;
   return takeElement(input, 0x30, &seq) && readOid(&seq, oid, length) &&
          (!seq.len || (takeElement(&seq, 5, &param) && !param.len && !seq.len));
}

static int versionOne(DerView* input)
{
   DerView value;
   return takeElement(input, 2, &value) && value.len == 1 && value.data[0] == 1;
}

static int attributes(SharkSslOsslSignedData* cms, DerView* input, size_t digestSize, int smime)
{
   DerView list, previous = {NULL, 0};
   unsigned seen = 0;
   int index = 0;
   cms->attrs.data = input->data;
   if (!takeElement(input, 0xa0, &list))
   {
      return 0;
   }
   cms->attrs.len = (size_t)(input->data - cms->attrs.data);
   while (list.len)
   {
      DerView encoded = list, seq, oid, values, value;
      if (!takeElement(&list, 0x30, &seq) || !takeElement(&seq, 6, &oid) ||
          oid.len != sizeof(attributePrefix) + 1 ||
          memcmp(oid.data, attributePrefix, sizeof(attributePrefix)) || !takeElement(&seq, 0x31, &values) ||
          !values.len || seq.len)
      {
         return 0;
      }
      encoded.len -= list.len;
      if (previous.len)
      {
         size_t common = previous.len < encoded.len ? previous.len : encoded.len;
         int order = memcmp(previous.data, encoded.data, common);
         if (order > 0 || (!order && previous.len >= encoded.len))
         {
            return 0;
         }
      }
      previous = encoded;
      unsigned type = oid.data[sizeof(attributePrefix)];
      if (type == 3 && !(seen & 1) && readOid(&values, dataOid, sizeof(dataOid)))
      {
         seen |= 1;
      }
      else if (type == 4 && !(seen & 2) && takeElement(&values, 4, &cms->digest) && cms->digest.len == digestSize)
      {
         seen |= 2;
      }
      else if (type == 5 && !(seen & 4))
      {
         /* The signed time is metadata. Trust validation uses the local clock. */
         U8 tag = values.data[0];
         if ((tag != 0x17 && tag != 0x18) || !takeElement(&values, tag, &value) ||
             value.len != (tag == 0x17 ? 13u : 15u) || value.data[value.len - 1] != 'Z')
         {
            return 0;
         }
         for (size_t i = 0; i + 1 < value.len; i++)
         {
            if (value.data[i] < '0' || value.data[i] > '9')
            {
               return 0;
            }
         }
         cms->signingTime = value;
         cms->signingTimeIndex = index;
         seen |= 4;
      }
      else if (smime && type == 15 && !(seen & 8) && takeElement(&values, 0x30, &value))
      {
         /* Signed S/MIME capabilities are metadata, never algorithm policy. */
         seen |= 8;
      }
      else
      {
         return 0;
      }
      index++;
      if (values.len)
      {
         return 0;
      }
   }
   return (seen & 3) == 3;
}

static int parseSignedData(SharkSslOsslSignedData* cms, const U8* der, size_t length)
{
   DerView input = {der, length}, outer, explicitContent, sd, digs, content, bag, signers;
   DerView si, sid, issuer, serial, name;
   memset(cms, 0, sizeof(*cms));
   if (!der || !takeElement(&input, 0x30, &outer) || input.len ||
       !readOid(&outer, sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)) ||
       !takeElement(&outer, 0xa0, &explicitContent) || outer.len ||
       !takeElement(&explicitContent, 0x30, &sd) || explicitContent.len || !versionOne(&sd) ||
       !takeElement(&sd, 0x31, &digs) ||
       !algorithm(&digs, sharkssl_oid_sha256, sizeof(sharkssl_oid_sha256)) || digs.len ||
       !takeElement(&sd, 0x30, &content) || !readOid(&content, dataOid, sizeof(dataOid)) || content.len ||
       !takeElement(&sd, 0xa0, &bag) || !takeElement(&sd, 0x31, &signers) || sd.len ||
       !takeElement(&signers, 0x30, &si) || signers.len || !versionOne(&si) || !takeElement(&si, 0x30, &sid))
   {
      return 0;
   }
   issuer = sid;
   if (!takeElement(&sid, 0x30, &name) || !name.len)
   {
      return 0;
   }
   issuer.len -= sid.len;
   if (!takeElement(&sid, 2, &serial) || sid.len || !serial.len || serial.data[0] & 0x80 ||
       !algorithm(&si, sharkssl_oid_sha256, sizeof(sharkssl_oid_sha256)) || !attributes(cms, &si, 32, 0) ||
       !algorithm(&si, sharkssl_oid_rsaEncryption, sizeof(sharkssl_oid_rsaEncryption)) ||
       !takeElement(&si, 4, &cms->signature) || !cms->signature.len || cms->signature.len > 65535 || si.len)
   {
      return 0;
   }
   if (serial.len > 1 && !serial.data[0])
   {
      if (!(serial.data[1] & 0x80))
      {
         return 0;
      }
      serial.data++;
      serial.len--;
   }
   int found = 0;
   while (bag.len)
   {
      DerView cert = bag, body;
      SharkSslCertInfo info;
      if (cms->count == sizeof(cms->certs) / sizeof(cms->certs[0]) || !takeElement(&bag, 0x30, &body))
      {
         return 0;
      }
      cert.len -= bag.len;
      if (cert.len > 32767 || SharkSslCertInfo_parseCert(&info, cert.data, (U32)cert.len))
      {
         return 0;
      }
      cms->certs[cms->count].data = cert.data;
      cms->certs[cms->count].length = (U16)cert.len;
      if (same(issuer, info.issuerNameDER, info.issuerNameDERLen) && same(serial, info.sn, info.snLen))
      {
         if (found)
         {
            return 0;
         }
         cms->signer = cms->count;
         found = 1;
      }
      cms->count++;
   }
   return found;
}

static int verifySignature(const SharkSslOsslSignedData* cms, const U8 digest[32])
{
   const SharkSslCertDER* signer = &cms->certs[cms->signer];
   SharkSslCertParam cert;
   SharkSslSignParam params = {0};
   SharkSslSignature sig = {0};
   SharkSslSha256Ctx hash;
   const U8 setTag = 0x31;
   /* RFC 5652 section 5.4 authenticates the DER SET OF encoding,
      including its length, in place of SignerInfo's implicit [0] tag. */
   if (!same(cms->digest, digest, 32) || cms->attrs.len > 0xffffffffU ||
       SharkSslCertParam_parseCert(&cert, (U8*)signer->data, signer->length, NULL) ||
       SharkSslSha256Ctx_constructor(&hash) || SharkSslSha256Ctx_append(&hash, &setTag, 1) ||
       SharkSslSha256Ctx_append(&hash, cms->attrs.data + 1, (U32)cms->attrs.len - 1) ||
       SharkSslSha256Ctx_finish(&hash, sig.hash))
   {
      return 0;
   }
   sig.signature = (U8*)cms->signature.data;
   sig.signLen = (U16)cms->signature.len;
   sig.signatureAlgo = SHARKSSL_SIGNATUREALGORITHM_RSA;
   sig.hashAlgo = SHARKSSL_HASHID_SHA256;
   params.pCertKey = &cert.certKey;
   return SharkSslSignParam_verifyCertSignature(&params, &sig, 1) == 0;
}


#if SHARKSSL_OSSL_ENABLE_CMS_READER
struct SharkSslOsslTimeAttribute
{
   ASN1_TIME time;
   ASN1_TYPE type;
};
struct SharkSslOsslSignerInfo
{
   X509_ATTRIBUTE attribute;
   int timeIndex;
};
struct stack_st_CMS_SignerInfo
{
   CMS_SignerInfo signer;
};
#endif

struct SharkSslOsslCmsInfo
{
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   STACK_OF(CMS_SignerInfo) infos;
   ASN1_OCTET_STRING* inlineContent;
#endif
   SharkSslOsslSignedData signedData;
   STACK_OF(X509) * certificates;
   U8* der;
   int verified;
};
void CMS_ContentInfo_free(CMS_ContentInfo* cms)
{
   if (cms)
   {
#if SHARKSSL_OSSL_ENABLE_CMS_READER && defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
      if (!SharkSslOssl_asn1Borrowed(&cms->infos.signer.attribute.time))
      {
         OPENSSL_free((void*)cms->infos.signer.attribute.time.data);
      }
#endif
      sk_X509_pop_free(cms->certificates, X509_free);
      OPENSSL_free(cms->der);
      OPENSSL_free(cms);
   }
}
CMS_ContentInfo* d2i_CMS_bio(BIO* bio, CMS_ContentInfo** out)
{
   BUF_MEM* input = NULL;
   if (!bio || BIO_method_type(bio) != BIO_TYPE_MEM || BIO_get_mem_ptr(bio, &input) != 1 || !input ||
       !input->length || input->length > 2 * 1024 * 1024)
   {
      return NULL;
   }
   int size = (int)input->length;
   CMS_ContentInfo* cms = OPENSSL_zalloc(sizeof(*cms));
   if (!cms)
   {
      return NULL;
   }
   cms->der = OPENSSL_malloc((size_t)size);
   if (!cms->der || BIO_read(bio, cms->der, (int)size) != size ||
       !parseSignedData(&cms->signedData, cms->der, (size_t)size))
   {
      goto fail;
   }
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   X509_ATTRIBUTE* attr = &cms->infos.signer.attribute;
   cms->infos.signer.timeIndex = cms->signedData.signingTime.len ? cms->signedData.signingTimeIndex : -1;
   attr->time.data = (U8*)cms->signedData.signingTime.data;
   attr->time.length = (int)cms->signedData.signingTime.len;
   attr->time.type = attr->time.length == 13 ? 23 : 24;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   attr->time.flags |= SHARKSSL_OSSL_ASN1_BORROWED;
#endif
   attr->type.value.utctime = &attr->time;
#endif
   cms->certificates = SharkSslOsslCms_newStack(cms->signedData.count);
   if (!cms->certificates)
   {
      goto fail;
   }
   for (U16 i = 0; i < cms->signedData.count; i++)
   {
      SharkSslCertInfo info;
      SharkSslCertDER cert = cms->signedData.certs[i];
      if (SharkSslCertInfo_parseCert(&info, cert.data, cert.length))
      {
         goto fail;
      }
      X509* x = SharkSslOsslX509_fromCertInfo(&info, i == cms->signedData.signer);
      if (!x)
      {
         goto fail;
      }
      cms->certificates->items[cms->certificates->count++] = x;
   }
   if (out)
   {
      CMS_ContentInfo_free(*out);
      *out = cms;
   }
   return cms;
fail:
   CMS_ContentInfo_free(cms);
   ERR_raise(ERR_LIB_CMS, ERR_R_UNSUPPORTED);
   return NULL;
}
int CMS_is_detached(CMS_ContentInfo* cms)
{
   return cms != NULL;
}
STACK_OF(X509) * CMS_get0_signers(CMS_ContentInfo* cms)
{
   if (!cms || !cms->verified)
   {
      return NULL;
   }
   STACK_OF(X509)* result = SharkSslOsslCms_newStack(1);
   if (result)
   {
      result->items[result->count++] = cms->certificates->items[cms->signedData.signer];
   }
   return result;
}
STACK_OF(X509) * CMS_get1_certs(CMS_ContentInfo* cms)
{
   if (!cms)
   {
      return NULL;
   }
   STACK_OF(X509)* copy = SharkSslOsslCms_newStack(cms->signedData.count);
   if (copy)
   {
      for (U16 i = 0; i < cms->signedData.count; i++)
      {
         X509* cert = cms->certificates->items[i];
         if (!X509_up_ref(cert))
         {
            sk_X509_pop_free(copy, X509_free);
            return NULL;
         }
         copy->items[copy->count++] = cert;
      }
   }
   return copy;
}
int CMS_verify(CMS_ContentInfo* cms, STACK_OF(X509) * certs, X509_STORE* store, BIO* content, BIO* out,
               unsigned int flags)
{
   if (!cms)
   {
      return 0;
   }
   cms->verified = 0;
   if (!store || certs || out || (flags != CMS_BINARY && flags != (CMS_BINARY | CMS_DETACHED)) || !content ||
       BIO_method_type(content) != BIO_TYPE_MEM)
   {
      return 0;
   }
   U8 digest[32], buffer[4096];
   SharkSslSha256Ctx hash;
   X509_STORE_CTX* ctx;
   if (SharkSslSha256Ctx_constructor(&hash))
   {
      goto fail;
   }
   while (!BIO_eof(content))
   {
      int n = BIO_read(content, buffer, sizeof(buffer));
      if (n <= 0 || SharkSslSha256Ctx_append(&hash, buffer, (U32)n))
      {
         goto fail;
      }
   }
   if (SharkSslSha256Ctx_finish(&hash, digest) || !verifySignature(&cms->signedData, digest))
   {
      goto fail;
   }
   ctx = X509_STORE_CTX_new();
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, ERR_R_MALLOC_FAILURE);
   }
   if (X509_STORE_CTX_init(ctx, store, cms->certificates->items[cms->signedData.signer], cms->certificates) &&
       X509_verify_cert(ctx))
   {
      cms->verified = store->cmsPurpose || SharkSslOsslCms_signingPurpose(store, ctx->verified);
   }
   X509_STORE_CTX_free(ctx);
   if (cms->verified)
   {
      return 1;
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, CMS_R_CERTIFICATE_VERIFY_ERROR);
fail:
   ERR_raise(ERR_LIB_CMS, CMS_R_VERIFICATION_FAILURE);
   return 0;
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
int CMS_ContentInfo_print_ctx(BIO* bio, const CMS_ContentInfo* cms, int indent, const ASN1_PCTX* ctx)
{
   if (!cms || !bio || ctx || indent < 0 || indent > 128)
   {
      return 0;
   }
   return BIO_printf(bio, "%*sCMS SignedData: detached RSA/SHA-256, one signer, %u certificates\n",
                     indent, "", (unsigned int)cms->signedData.count) > 0;
}
ASN1_OCTET_STRING** CMS_get0_content(CMS_ContentInfo* cms)
{
   return cms ? &cms->inlineContent : NULL;
}
STACK_OF(CMS_SignerInfo) * CMS_get0_SignerInfos(CMS_ContentInfo* cms)
{
   return cms ? &cms->infos : NULL;
}
CMS_SignerInfo* sk_CMS_SignerInfo_value(const STACK_OF(CMS_SignerInfo) * infos, int index)
{
   return infos && index == 0 ? (CMS_SignerInfo*)&infos->signer : NULL;
}
int CMS_signed_get_attr_by_NID(const CMS_SignerInfo* signer, int nid, int previous)
{
   return signer && nid == NID_pkcs9_signingTime && signer->timeIndex > previous ? signer->timeIndex : -1;
}
X509_ATTRIBUTE* CMS_signed_get_attr(const CMS_SignerInfo* signer, int index)
{
   return signer && index >= 0 && index == signer->timeIndex ? (X509_ATTRIBUTE*)&signer->attribute : NULL;
}
ASN1_TYPE* X509_ATTRIBUTE_get0_type(X509_ATTRIBUTE* attr, int index)
{
   /* RAUC 1.13 dereferences the result unconditionally when using the
      optional signing time. An absent value must reach its conversion
      error path without supplying a usable verification timestamp. */
   static ASN1_TYPE absent;
   if (!attr && index == 0)
   {
      return &absent;
   }
   return attr && index == 0 ? &attr->type : NULL;
}
#endif

/* ===== src/SharkSslOsslCmsStore.c ===== */

static int checkPurpose(int purpose, const X509* cert, int ca);

STACK_OF(X509) * SharkSslOsslCms_newStack(int count)
{
   if (count < 1 || count > SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1)
   {
      return NULL;
   }
   STACK_OF(X509)* stack = OPENSSL_zalloc(sizeof(*stack) + (size_t)(count - 1) * sizeof(X509*));
   if (stack)
   {
      stack->capacity = count;
   }
   return stack;
}
int sk_X509_num(const STACK_OF(X509) * chain)
{
   return chain ? chain->count : -1;
}
X509* sk_X509_value(const STACK_OF(X509) * chain, int index)
{
   return chain && index >= 0 && index < chain->count ? chain->items[index] : NULL;
}
void sk_X509_free(STACK_OF(X509) * chain)
{
   OPENSSL_free(chain);
}
void sk_X509_pop_free(STACK_OF(X509) * chain, void (*release)(X509*))
{
   if (chain && release)
   {
      while (chain->count)
      {
         release(chain->items[--chain->count]);
      }
   }
   sk_X509_free(chain);
}
int X509_cmp(const X509* left, const X509* right)
{
   SharkSslCertDER a = SharkSslOsslX509_der(left), b = SharkSslOsslX509_der(right);
   if (a.length != b.length)
   {
      return (int)a.length - (int)b.length;
   }
   return a.length ? memcmp(a.data, b.data, a.length) : left != right;
}
X509_STORE* X509_STORE_new(void)
{
   return SSL_CTX_new(TLS_client_method());
}
void X509_STORE_free(X509_STORE* store)
{
   SSL_CTX_free(store);
}
int X509_STORE_load_locations(X509_STORE* store, const char* file, const char* directory)
{
   return store && file && !directory && SSL_CTX_load_verify_locations(store, file, NULL);
}
X509_STORE_CTX* X509_STORE_CTX_new(void)
{
   return OPENSSL_zalloc(sizeof(X509_STORE_CTX));
}
void X509_STORE_CTX_free(X509_STORE_CTX* ctx)
{
   if (ctx)
   {
      sk_X509_pop_free(ctx->verified, X509_free);
      OPENSSL_free(ctx);
   }
}
int X509_STORE_CTX_init(X509_STORE_CTX* ctx, X509_STORE* store, X509* leaf, STACK_OF(X509) * untrusted)
{
   if (!ctx || !store || !leaf)
   {
      return 0;
   }
   sk_X509_pop_free(ctx->verified, X509_free);
   ctx->verified = NULL;
   ctx->current = leaf;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   ctx->leaf = leaf;
#endif
   ctx->untrusted = untrusted;
   ctx->store = store;
   ctx->error = X509_V_OK;
   return 1;
}
STACK_OF(X509) * X509_STORE_CTX_get1_chain(const X509_STORE_CTX* ctx)
{
   if (!ctx || !ctx->verified)
   {
      return NULL;
   }
   STACK_OF(X509)* copy = SharkSslOsslCms_newStack(ctx->verified->count);
   if (copy)
   {
      for (int i = 0; i < ctx->verified->count; i++)
      {
         X509* x = ctx->verified->items[i];
         if (!X509_up_ref(x))
         {
            sk_X509_pop_free(copy, X509_free);
            return NULL;
         }
         copy->items[copy->count++] = x;
      }
   }
   return copy;
}

int X509_verify_cert(X509_STORE_CTX* ctx)
{
   SharkSslCertDER bag[SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES];
   SharkSslCertDER path[SHARKSSL_SIGNER_CHAIN_MAX_DEPTH];
   SharkSslCertDER* anchors = NULL;
   STACK_OF(X509_INFO)* roots = NULL;
   BIO* input = NULL;
   int count = 0, depth, ok = 0;
   char utc[16];
   struct tm now;
   time_t when = time(NULL);
   if (!ctx || !ctx->store || !ctx->current)
   {
      return 0;
   }
   sk_X509_pop_free(ctx->verified, X509_free);
   ctx->verified = NULL;
   ctx->error = X509_V_ERR_CERT_REJECTED;
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   if (ctx->store->verifyParam.verifyFlags & ~X509_V_FLAG_TRUSTED_FIRST)
   {
      return 0;
   }
   if (ctx->store->verifyParam.useVerifyTime)
   {
      when = ctx->store->verifyParam.verifyTime;
   }
#endif
   if (!ctx->store->authorities || ctx->store->unsupportedPolicy || when == (time_t)-1 ||
       !gmtime_r(&when, &now) || strftime(utc, sizeof(utc), "%Y%m%d%H%M%S", &now) != 14)
   {
      return 0;
   }
   SharkSslCertDER signer = SharkSslOsslX509_der(ctx->current);
   for (int i = 0; i < sk_X509_num(ctx->untrusted); i++)
   {
      X509* x = sk_X509_value(ctx->untrusted, i);
      if (X509_cmp(x, ctx->current) != 0)
      {
         if (count == SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES)
         {
            return 0;
         }
         bag[count++] = SharkSslOsslX509_der(x);
      }
   }
   input = BIO_new_mem_buf(ctx->store->authorities, -1);
   if (input)
   {
      roots = PEM_X509_INFO_read_bio(input, NULL, NULL, NULL);
   }
   if (!roots || roots->count < 1 || roots->count > 128)
   {
      goto done;
   }
   anchors = OPENSSL_malloc((size_t)roots->count * sizeof(*anchors));
   if (!anchors)
   {
      ctx->error = X509_V_ERR_OUT_OF_MEM;
      goto done;
   }
   for (int i = 0; i < roots->count; i++)
   {
      anchors[i] = SharkSslOsslX509_der(roots->items[i]->x509);
   }
   depth = SharkSslCert_verifySignerChain(&signer, bag, anchors, utc, path, (U16)count, (U16)roots->count,
                                          SHARKSSL_SIGNER_CHAIN_MAX_DEPTH, ctx->store->cmsPurpose != 0);
   if (depth < 2)
   {
      goto done;
   }
   ctx->verified = SharkSslOsslCms_newStack(depth);
   if (!ctx->verified)
   {
      ctx->error = X509_V_ERR_OUT_OF_MEM;
      goto done;
   }
   for (int i = 0; i < depth; i++)
   {
      SharkSslCertInfo info;
      if (SharkSslCertInfo_parseCert(&info, path[i].data, path[i].length))
      {
         goto done;
      }
      X509* cert = SharkSslOsslX509_fromCertInfo(&info, i == 0);
      if (!cert)
      {
         goto done;
      }
      ctx->verified->items[ctx->verified->count++] = cert;
   }
   if (ctx->store->cmsPurpose && !SharkSslOsslCms_signingPurpose(ctx->store, ctx->verified))
   {
      goto done;
   }
   ok = 1;
   ctx->error = X509_V_OK;
done:
   if (!ok)
   {
      sk_X509_pop_free(ctx->verified, X509_free);
      ctx->verified = NULL;
   }
   OPENSSL_free(anchors);
   sk_X509_INFO_pop_free(roots, X509_INFO_free);
   BIO_free(input);
   return ok;
}

/* The CMS default is S/MIME signing. An explicitly configured code-signing
   purpose is enforced by the native path verifier and the registered policy. */
int SharkSslOsslCms_signingPurpose(X509_STORE* store, const STACK_OF(X509) * chain)
{
   if (!chain)
   {
      return 0;
   }
   for (int i = 0; i < chain->count; i++)
   {
      X509* cert = chain->items[i];
      if (store->cmsPurpose)
      {
         if (!checkPurpose(store->cmsPurpose, cert, i > 0))
         {
            return 0;
         }
      }
      else
      {
         SharkSslCertDER der = SharkSslOsslX509_der(cert);
         SharkSslCertInfo info;
         if (SharkSslCertInfo_parseCert(&info, der.data, der.length) ||
             (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) >= 0 &&
              !SharkSslCertInfo_kp_emailProtection(&info)) ||
             (!i && SharkSslCertInfo_isKeyUsagePresent(&info) &&
              !SharkSslCertInfo_KU_digitalSignature(&info) && !SharkSslCertInfo_KU_nonRepudiation(&info)))
         {
            return 0;
         }
      }
   }
   return 1;
}

struct SharkSslOsslPurpose
{
   const char* shortName;
   int id;
   int (*check)(const X509_PURPOSE*, const X509*, int);
};
enum
{
   builtinPurposes = 9,
   codeSigningId = builtinPurposes + 1
};
static X509_PURPOSE builtins[builtinPurposes] = {
   {"sslclient",1,NULL}, {"sslserver",2,NULL}, {"nssslserver",3,NULL}, {"smimesign",4,NULL},
   {"smimeencrypt",5,NULL}, {"crlsign",6,NULL}, {"any",7,NULL}, {"ocsphelper",8,NULL}, {"timestampsign",9,NULL}
};
static X509_PURPOSE codeSigning = {"codesign-rauc", codeSigningId, NULL};
static pthread_mutex_t purposeLock = PTHREAD_MUTEX_INITIALIZER;

int X509_PURPOSE_get_count(void)
{
   pthread_mutex_lock(&purposeLock);
   int count = builtinPurposes + (codeSigning.check != NULL);
   pthread_mutex_unlock(&purposeLock);
   return count;
}
int X509_PURPOSE_get_by_id(int id)
{
   if (id >= 1 && id <= builtinPurposes)
   {
      return id - 1;
   }
   return id == codeSigningId && X509_PURPOSE_get_count() > builtinPurposes ? builtinPurposes : -1;
}
int X509_PURPOSE_get_by_sname(const char* name)
{
   if (!name) { return -1; }
   for (int i = 0; i < builtinPurposes; i++)
   {
      if (!strcmp(name,builtins[i].shortName)) { return i; }
   }
   return !strcmp(name,codeSigning.shortName) ? X509_PURPOSE_get_by_id(codeSigningId) : -1;
}
X509_PURPOSE* X509_PURPOSE_get0(int index)
{
   if (index >= 0 && index < builtinPurposes) { return &builtins[index]; }
   return index == builtinPurposes && X509_PURPOSE_get_by_id(codeSigningId) >= 0 ? &codeSigning : NULL;
}
int X509_PURPOSE_get_id(const X509_PURPOSE* purpose)
{
   return purpose ? purpose->id : -1;
}
int X509_PURPOSE_add(int id, int trust, int flags, int (*check)(const X509_PURPOSE*, const X509*, int),
                     const char* name, const char* shortName, void* arg)
{
   if (id != codeSigningId || trust != X509_TRUST_OBJECT_SIGN || flags || !check || !name || !shortName ||
       strcmp(shortName, "codesign-rauc") || arg)
   {
      return 0;
   }
   pthread_mutex_lock(&purposeLock);
   int ok = !codeSigning.check || codeSigning.check == check;
   if (!codeSigning.check)
   {
      codeSigning.check = check;
   }
   pthread_mutex_unlock(&purposeLock);
   return ok;
}
int X509_STORE_set_purpose(X509_STORE* store, int id)
{
   if (!store || id != codeSigningId || X509_PURPOSE_get_by_id(id) < 0)
   {
      return 0;
   }
   store->cmsPurpose = id;
   return 1;
}
static int checkPurpose(int purpose, const X509* cert, int ca)
{
   return purpose == codeSigningId && X509_PURPOSE_get_by_id(purpose) >= 0 &&
          codeSigning.check(&codeSigning, cert, ca) > 0;
}
static int certInfo(X509* cert, SharkSslCertInfo* info)
{
   SharkSslCertDER der = SharkSslOsslX509_der(cert);
   return der.data && !SharkSslCertInfo_parseCert(info, der.data, der.length);
}
int X509_check_ca(X509* cert)
{
   SharkSslCertInfo info;
   if (!certInfo(cert, &info)) return 0;
   if (SharkSslCertInfo_isKeyUsagePresent(&info) && !SharkSslCertInfo_KU_keyCertSign(&info))
      return 0;
   if (info.CAflag) return 1;
   /* OpenSSL reports legacy, self-issued v1 trust entries separately. This
      classifies store objects and does not alter native chain verification. */
   if (X509_get_version(cert) == 0 &&
       !X509_NAME_cmp(X509_get_issuer_name(cert), X509_get_subject_name(cert)))
      return 3;
   return 0;
}
uint32_t X509_get_extension_flags(X509* cert)
{
   return (X509_get_ext_by_NID(cert, NID_key_usage, -1) >= 0 ? EXFLAG_KUSAGE : 0) |
          (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) >= 0 ? EXFLAG_XKUSAGE : 0);
}
uint32_t X509_get_key_usage(X509* cert)
{
   SharkSslCertInfo info;
   if (!certInfo(cert, &info))
   {
      return 0;
   }
   if (!SharkSslCertInfo_isKeyUsagePresent(&info))
   {
      return UINT32_MAX;
   }
   uint32_t mask = 0;
   for (unsigned int i = 0; i < 8; i++)
   {
      if (info.keyUsagePurposes & (1u << i))
      {
         mask |= 0x80u >> i;
      }
   }
   if (SharkSslCertInfo_KU_decipherOnly(&info))
   {
      mask |= 0x8000u;
   }
   return mask;
}
uint32_t X509_get_extended_key_usage(X509* cert)
{
   SharkSslCertInfo info;
   if (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) < 0)
   {
      return UINT32_MAX;
   }
   if (!certInfo(cert, &info))
   {
      return 0;
   }
   return (SharkSslCertInfo_kp_serverAuth(&info) ? 1u : 0) |
          (SharkSslCertInfo_kp_clientAuth(&info) ? 2u : 0) |
          (SharkSslCertInfo_kp_emailProtection(&info) ? 4u : 0) |
          (SharkSslCertInfo_kp_codeSigning(&info) ? XKU_CODE_SIGN : 0) |
          (SharkSslCertInfo_kp_OCSPSigning(&info) ? 0x20u : 0) |
          (SharkSslCertInfo_kp_timeStamping(&info) ? 0x40u : 0);
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
X509_VERIFY_PARAM* X509_STORE_get0_param(const X509_STORE* store)
{
   return store ? (X509_VERIFY_PARAM*)&store->verifyParam : NULL;
}
int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM* param, unsigned long flags)
{
   if (!param)
   {
      return 0;
   }
   param->verifyFlags |= flags;
   return !(flags & ~X509_V_FLAG_TRUSTED_FIRST);
}
unsigned long X509_VERIFY_PARAM_get_flags(const X509_VERIFY_PARAM* param)
{
   return param ? param->verifyFlags : 0;
}
int X509_VERIFY_PARAM_clear_flags(X509_VERIFY_PARAM* param, unsigned long flags)
{
   if (!param)
      return 0;
   param->verifyFlags &= ~flags;
   return 1;
}
void X509_VERIFY_PARAM_set_time(X509_VERIFY_PARAM* param, time_t value)
{
   if (param)
   {
      param->verifyTime = value;
      param->useVerifyTime = 1;
   }
}
STACK_OF(X509) * sk_X509_new_null(void)
{
   return SharkSslOsslCms_newStack(SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1);
}
int sk_X509_push(STACK_OF(X509) * chain, X509* x)
{
   if (!chain || !x || chain->count >= chain->capacity)
   {
      return 0;
   }
   chain->items[chain->count++] = x;
   return chain->count;
}
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER
int ASN1_TIME_print(BIO* bio, const ASN1_TIME* value)
{
   static const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
   if (!bio)
   {
      return 0;
   }
   if (!value || !value->data || (value->length != 13 && value->length != 15))
   {
      BIO_puts(bio, "Bad time value");
      return 0;
   }
   const unsigned char* s = value->data;
   if (s[value->length - 1] != 'Z')
   {
      return 0;
   }
   for (int i = 0; i < value->length - 1; i++)
   {
      if (s[i] < '0' || s[i] > '9')
      {
         return 0;
      }
   }
   int fields[7];
   int n = (value->length - 1) / 2;
   for (int i = 0; i < n; i++)
   {
      fields[i] = 10 * (s[i * 2] - '0') + s[i * 2 + 1] - '0';
   }
   const int* parts = fields + n - 5;
   int year = n == 7 ? fields[0] * 100 + fields[1] : fields[0] + (fields[0] < 50 ? 2000 : 1900);
   if (parts[0] < 1 || parts[0] > 12 || parts[1] < 1 || parts[1] > 31 || parts[2] > 23 || parts[3] > 59 ||
       parts[4] > 59)
   {
      return 0;
   }
   return BIO_printf(bio, "%s %2d %02d:%02d:%02d %04d GMT", months[parts[0] - 1], parts[1], parts[2],
                     parts[3], parts[4], year) > 0;
}
#endif

#endif

/* TLS and credentials */
#if SHARKSSL_OSSL_HAS_TLS
/* ===== src/SharkSslOsslTls.c ===== */

/*
 *   TLS object ownership.
 */

struct SharkSslOsslTlsCipher
{
   const char* name;
   const char* standardName;
   U16 id;
   int version;
   int bits;
   int selectable;
};

/* Keep the default order and feature guards aligned with SharkSslCipher.h.
   Nonselectable entries describe compiled legacy defaults without exposing them
   through the explicit modern-name parser. No private native layout is accessed. */
#define SHARKSSL_OSSL_TLS_SUITE(name, id, version, bits, selectable) \
   {name, #id, id, version, bits, selectable}
static const SSL_CIPHER cipherNames[] =
{
#if SHARKSSL_TLS_1_3
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("TLS_AES_256_GCM_SHA384", TLS_AES_256_GCM_SHA384, TLS1_3_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("TLS_AES_128_GCM_SHA256", TLS_AES_128_GCM_SHA256, TLS1_3_VERSION, 128, 1),
#endif
#if SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("TLS_CHACHA20_POLY1305_SHA256", TLS_CHACHA20_POLY1305_SHA256, TLS1_3_VERSION, 256, 1),
#endif
#endif
#if SHARKSSL_TLS_1_2
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#if SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-CHACHA20-POLY1305", TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-AES256-GCM-SHA384", TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-AES128-GCM-SHA256", TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 1),
#endif
#endif
#if SHARKSSL_ENABLE_RSA
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-CHACHA20-POLY1305", TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-AES256-GCM-SHA384", TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-AES128-GCM-SHA256", TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 1),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-CHACHA20-POLY1305", TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 0),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-AES256-GCM-SHA384", TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 0),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-AES128-GCM-SHA256", TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 0),
#endif
#endif
#endif
   {NULL, NULL, 0, 0, 0, 0}
};
#undef SHARKSSL_OSSL_TLS_SUITE

static const SSL_CIPHER* cipherById(U16 id)
{
   const SSL_CIPHER* cipher;
   for (cipher = cipherNames; cipher->id; cipher++)
   {
      if (cipher->id == id)
      {
         return cipher;
      }
   }
   return NULL;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
STACK_OF(SSL_CIPHER)* SSL_get_ciphers(const SSL* ssl)
{
   if (!ssl)
      return NULL;
   STACK_OF(SSL_CIPHER)* list = ssl->configuredCiphers;
   if (!list)
   {
      list = OPENSSL_zalloc(sizeof(*list));
      if (!list)
         return NULL;
      list->items = OPENSSL_malloc(sizeof(cipherNames) / sizeof(cipherNames[0]) * sizeof(*list->items));
      if (!list->items)
      {
         OPENSSL_free(list);
         return NULL;
      }
      ((SSL*)ssl)->configuredCiphers = list;
   }
   list->count = 0;
   for (int i = 0; i < ssl->controls.count13; ++i)
      list->items[list->count++] = cipherById(ssl->controls.ciphers13[i]);
   for (int i = 0; i < ssl->controls.count12; ++i)
      list->items[list->count++] = cipherById(ssl->controls.ciphers12[i]);
   return list;
}

int sk_SSL_CIPHER_find(STACK_OF(SSL_CIPHER)* list, const SSL_CIPHER* cipher)
{
   for (int i = 0; list && i < list->count; ++i)
      if (list->items[i] == cipher)
         return i;
   return -1;
}

int SSL_CIPHER_is_aead(const SSL_CIPHER* cipher)
{
   return cipher != NULL; /* Every compiled suite uses GCM or Poly1305. */
}
int SSL_CIPHER_get_digest_nid(const SSL_CIPHER* cipher)
{
   (void)cipher;
   return NID_undef; /* AEAD has no separate record MAC. */
}
int SSL_CIPHER_get_cipher_nid(const SSL_CIPHER* cipher)
{
   if (!cipher)
      return NID_undef;
   return strstr(cipher->name, "CHACHA20") ? NID_chacha20_poly1305 :
          cipher->bits == 128 ? NID_aes_128_gcm : NID_aes_256_gcm;
}
int SSL_CIPHER_get_kx_nid(const SSL_CIPHER* cipher)
{
   if (!cipher)
      return NID_undef;
   return cipher->version == TLS1_3_VERSION ? NID_kx_any :
          !strncmp(cipher->name, "ECDHE-", 6) ? NID_kx_ecdhe : NID_kx_dhe;
}
int SSL_CIPHER_get_auth_nid(const SSL_CIPHER* cipher)
{
   if (!cipher)
      return NID_undef;
   return cipher->version == TLS1_3_VERSION ? NID_auth_any :
          strstr(cipher->name, "-ECDSA-") ? NID_auth_ecdsa : NID_auth_rsa;
}
char* SSL_CIPHER_description(const SSL_CIPHER* cipher, char* buffer, int size)
{
   char description[160], encryption[32];
   if (!cipher)
      return NULL;
   int auth = SSL_CIPHER_get_auth_nid(cipher), kx = SSL_CIPHER_get_kx_nid(cipher);
   snprintf(encryption, sizeof(encryption), "%s(%d)",
            SSL_CIPHER_get_cipher_nid(cipher) == NID_chacha20_poly1305 ? "CHACHA20/POLY1305" : "AESGCM",
            cipher->bits);
   int count = snprintf(description, sizeof(description), "%-30s %-7s Kx=%-8s Au=%-5s Enc=%-22s Mac=AEAD\n",
                        cipher->name, SSL_CIPHER_get_version(cipher),
                        kx == NID_kx_any ? "any" : kx == NID_kx_ecdhe ? "ECDH" : "DH",
                        auth == NID_auth_any ? "any" : auth == NID_auth_rsa ? "RSA" : "ECDSA", encryption);
   if (count < 0 || (size_t)count >= sizeof(description) || (buffer && size <= count))
      return NULL;
   if (!buffer)
      buffer = OPENSSL_malloc((size_t)count + 1);
   if (buffer)
      memcpy(buffer, description, (size_t)count + 1);
   return buffer;
}

STACK_OF(SSL_CIPHER) * SSL_get1_supported_ciphers(SSL* ssl)
{
   if (!ssl)
   {
      return NULL;
   }
   STACK_OF(SSL_CIPHER)* list = OPENSSL_zalloc(sizeof(*list));
   int n = ssl->controls.count13 + ssl->controls.count12;
   if (!list)
   {
      return NULL;
   }
   list->items = OPENSSL_malloc((size_t)(n + 1) * sizeof(*list->items));
   if (!list->items)
   {
      OPENSSL_free(list);
      return NULL;
   }
   for (int i = 0; i < n; ++i)
   {
      int v13 = i < ssl->controls.count13;
      const SSL_CIPHER* c =
          cipherById(v13 ? ssl->controls.ciphers13[i] : ssl->controls.ciphers12[i - ssl->controls.count13]);
      if (c && (!ssl->controls.minVersion || c->version >= ssl->controls.minVersion) &&
          (!ssl->controls.maxVersion || c->version <= ssl->controls.maxVersion))
      {
         list->items[list->count++] = c;
      }
   }
   return list;
}
void sk_SSL_CIPHER_free(STACK_OF(SSL_CIPHER) * list)
{
   if (list)
   {
      OPENSSL_free(list->items);
      OPENSSL_free(list);
   }
}
#endif
const SSL_CIPHER* SSL_get_current_cipher(const SSL* ssl)
{
   return ssl && ssl->ready ? cipherById(SharkSslCon_getCiphersuite(ssl->native)) : NULL;
}

const char* SSL_get_cipher_list(const SSL* ssl, int priority)
{
   const SSL_CIPHER* cipher;
   if (!ssl || priority < 0 || priority >= ssl->controls.count13 + ssl->controls.count12)
   {
      return NULL;
   }
   /* OpenSSL enumerates configured preferences even when the handshake is
      restricted to one protocol. Both setters preserve order within a version. */
   if (priority < ssl->controls.count13)
   {
      cipher = cipherById(ssl->controls.ciphers13[priority]);
   }
   else
   {
      cipher = cipherById(ssl->controls.ciphers12[priority - ssl->controls.count13]);
   }
   return cipher ? cipher->name : NULL;
}

const char* SSL_CIPHER_get_name(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->name : "(NONE)";
}

const char* SSL_CIPHER_standard_name(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->standardName : "(NONE)";
}

const char* SSL_CIPHER_get_version(const SSL_CIPHER* cipher)
{
   return cipher ? (cipher->version == TLS1_3_VERSION ? "TLSv1.3" : "TLSv1.2") : "(NONE)";
}

int SSL_CIPHER_get_bits(const SSL_CIPHER* cipher, int* algorithmBits)
{
   if (!cipher)
   {
      return 0;
   }
   if (algorithmBits)
   {
      *algorithmBits = cipher->bits;
   }
   return cipher->bits;
}

uint32_t SSL_CIPHER_get_id(const SSL_CIPHER* cipher)
{
   return cipher ? (uint32_t)0x03000000 | cipher->id : 0;
}

uint16_t SSL_CIPHER_get_protocol_id(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->id : 0;
}

static void controlsInit(SharkSslOsslTlsControls* controls)
{
   const SSL_CIPHER* p;
   for (p = cipherNames; p->id; p++)
   {
      if (p->version == TLS1_2_VERSION)
      {
         controls->ciphers12[controls->count12++] = p->id;
      }
      else
      {
         controls->ciphers13[controls->count13++] = p->id;
      }
   }
}

static int setBound(int* bound, int version)
{
   if (version && version != TLS1_2_VERSION && version != TLS1_3_VERSION)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *bound = version;
   return 1;
}

int SSL_CTX_set_min_proto_version(SSL_CTX* ctx, int version)
{
   return ctx ? setBound(&ctx->controls.minVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_set_max_proto_version(SSL_CTX* ctx, int version)
{
   return ctx ? setBound(&ctx->controls.maxVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_get_min_proto_version(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.minVersion : 0;
}

int SSL_CTX_get_max_proto_version(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.maxVersion : 0;
}

int SSL_set_min_proto_version(SSL* ssl, int version)
{
   return ssl && !ssl->started ? setBound(&ssl->controls.minVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_max_proto_version(SSL* ssl, int version)
{
   return ssl && !ssl->started ? setBound(&ssl->controls.maxVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_get_min_proto_version(const SSL* ssl)
{
   return ssl ? ssl->controls.minVersion : 0;
}

int SSL_get_max_proto_version(const SSL* ssl)
{
   return ssl ? ssl->controls.maxVersion : 0;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11 && SHARKSSL_ENABLE_SELECT_CIPHERSUITE
static int ruleName(const char* text, size_t length, const char* name)
{
   return strlen(name) == length && !memcmp(text, name, length);
}

/* Match selectors against the compiled, selectable TLS 1.2 suite table. */
static int ruleMatches(const SSL_CIPHER* suite, const char* text, size_t len)
{
   if (ruleName(text, len, suite->name) || ruleName(text, len, "DEFAULT") ||
       ruleName(text, len, "HIGH") || ruleName(text, len, "ALL"))
      return 1;
   if (ruleName(text, len, "ECDH") || ruleName(text, len, "ECDHE") ||
       ruleName(text, len, "kECDHE") || ruleName(text, len, "kEECDH"))
      return SSL_CIPHER_get_kx_nid(suite) == NID_kx_ecdhe;
   if (ruleName(text, len, "DHE") || ruleName(text, len, "kDHE"))
      return SSL_CIPHER_get_kx_nid(suite) == NID_kx_dhe;
   if (ruleName(text, len, "aRSA"))
      return SSL_CIPHER_get_auth_nid(suite) == NID_auth_rsa;
   if (ruleName(text, len, "aECDSA") || ruleName(text, len, "ECDSA"))
      return SSL_CIPHER_get_auth_nid(suite) == NID_auth_ecdsa;
   int enc = SSL_CIPHER_get_cipher_nid(suite);
   if (ruleName(text, len, "AES") || ruleName(text, len, "AESGCM"))
      return enc == NID_aes_128_gcm || enc == NID_aes_256_gcm;
   if (ruleName(text, len, "AES128")) return enc == NID_aes_128_gcm;
   if (ruleName(text, len, "AES256")) return enc == NID_aes_256_gcm;
   if (ruleName(text, len, "CHACHA20")) return enc == NID_chacha20_poly1305;
   static const char* const absent[] = {"EXP", "LOW", "MEDIUM", "kDH", "kECDH", "DSS",
      "aDSS", "PSK", "SRP", "kRSA", "aNULL", "eNULL", "SHA1", "AESCCM"};
   for (size_t i = 0; i < sizeof(absent)/sizeof(absent[0]); ++i)
      if (ruleName(text, len, absent[i])) return 0;
   for (const SSL_CIPHER* p = cipherNames; p->id; ++p)
      if (p->selectable && p->version == TLS1_2_VERSION && ruleName(text, len, p->name)) return 0;
   return -1;
}

static int cipherRules(SharkSslOsslTlsControls* controls, const char* text)
{
   U16 ids[9];
   U8 excluded[sizeof(cipherNames) / sizeof(cipherNames[0])] = {0};
   U8 count = 0;
   int level = controls->securityLevel;
   while (*text)
   {
      const char* end = strchr(text, ':');
      if (!end) end = text + strlen(text);
      int remove = *text == '!' || *text == '-';
      int permanent = *text == '!';
      if (remove) ++text;
      if (text == end || *text == '+' || end[-1] == '+')
         return 0;
      if (*text == '@')
      {
         if (remove || end - text != 11 || memcmp(text, "@SECLEVEL=", 10) ||
             text[10] < '0' || text[10] > '2')
            return 0;
         level = text[10] - '0';
      }
      else
      {
         /* An unknown exclusion could silently broaden the requested policy. */
         for (const char* p = text; p < end;)
         {
            const char* plus = memchr(p, '+', (size_t)(end - p));
            const char* stop = plus ? plus : end;
            if (!cipherNames[0].id || ruleMatches(cipherNames, p, (size_t)(stop - p)) < 0)
               return 0;
            p = plus ? plus + 1 : end;
         }
         for (size_t i = 0; cipherNames[i].id; ++i)
         {
            const SSL_CIPHER* suite = &cipherNames[i];
            if (suite->version != TLS1_2_VERSION || !suite->selectable || excluded[i])
               continue;
            const char* atom = text;
            while (atom < end)
            {
               const char* plus = memchr(atom, '+', (size_t)(end - atom));
               const char* stop = plus ? plus : end;
               if (!ruleMatches(suite, atom, (size_t)(stop - atom)))
                  break;
               atom = plus ? plus + 1 : end;
            }
            if (atom != end) continue;
            U8 j = 0;
            while (j < count && ids[j] != suite->id) ++j;
            if (remove)
            {
               excluded[i] = (U8)permanent;
               if (j < count)
               {
                  --count;
                  memmove(ids + j, ids + j + 1, (count - j) * sizeof(*ids));
               }
            }
            else if (j == count)
               ids[count++] = suite->id;
         }
      }
      if (*end && !end[1]) return 0;
      text = *end ? end + 1 : end;
   }
   if (!count)
      return 0;
   memcpy(controls->ciphers12, ids, count * sizeof(*ids));
   controls->count12 = count;
   controls->selected |= 1;
   controls->securityLevel = level;
   return 1;
}
#endif

static int setCiphers(SharkSslOsslTlsControls* controls, const char* names, int version)
{
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE
   U16 ids[9];
   U8 count = 0;
   const char* token = names;
   if (!names || (!*names && version == TLS1_2_VERSION))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (version == TLS1_2_VERSION)
      return cipherRules(controls, names) ? 1 :
         SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
#endif
   while (*token)
   {
      const SSL_CIPHER* p;
      size_t length = 0;
      U8 i;
      while (token[length] && token[length] != ':' && length < 64)
      {
         length++;
      }
      if (!length || length == 64)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      for (p = cipherNames; p->id; p++)
      {
         if (p->version == version && p->selectable && strlen(p->name) == length &&
             !memcmp(p->name, token, length))
         {
            break;
         }
      }
      if (!p->id)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      for (i = 0; i < count && ids[i] != p->id; i++)
      {
      }
      if (i == count)
      {
         if (count == (version == TLS1_2_VERSION ? 9 : 3))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ids[count++] = p->id;
      }
      token += length;
      if (*token && !*++token)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   if (version == TLS1_2_VERSION)
   {
      memset(controls->ciphers12, 0, sizeof(controls->ciphers12));
      memcpy(controls->ciphers12, ids, count * sizeof(ids[0]));
      controls->count12 = count;
      controls->selected |= 1;
   }
   else
   {
      memset(controls->ciphers13, 0, sizeof(controls->ciphers13));
      memcpy(controls->ciphers13, ids, count * sizeof(ids[0]));
      controls->count13 = count;
      controls->selected |= 2;
   }
   return 1;
#else
   (void)controls;
   (void)names;
   (void)version;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
#endif
}

int SSL_CTX_set_cipher_list(SSL_CTX* ctx, const char* names)
{
   return ctx ? setCiphers(&ctx->controls, names, TLS1_2_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_set_ciphersuites(SSL_CTX* ctx, const char* names)
{
   return ctx ? setCiphers(&ctx->controls, names, TLS1_3_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_cipher_list(SSL* ssl, const char* names)
{
   return ssl && !ssl->started ? setCiphers(&ssl->controls, names, TLS1_2_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_ciphersuites(SSL* ssl, const char* names)
{
   return ssl && !ssl->started ? setCiphers(&ssl->controls, names, TLS1_3_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static int allowed(const SharkSslOsslTlsControls* controls, int version)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (controls->options & (version == TLS1_2_VERSION ? SSL_OP_NO_TLSv1_2 : SSL_OP_NO_TLSv1_3))
      return 0;
#endif
   return (!controls->minVersion || controls->minVersion <= version) &&
          (!controls->maxVersion || controls->maxVersion >= version);
}

int SharkSslOsslTls_applyControls(SSL* ssl)
{
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   /* Native TLS consults the trust store before a presented parent. */
   if (ssl->verifyParam.verifyFlags & ~X509_V_FLAG_TRUSTED_FIRST)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
#endif
   const SharkSslOsslTlsControls* controls = &ssl->controls;
   int use12 = SHARKSSL_TLS_1_2 && allowed(controls, TLS1_2_VERSION);
   int use13 = SHARKSSL_TLS_1_3 && allowed(controls, TLS1_3_VERSION);
   unsigned n12 = use12 ? controls->count12 : 0;
   unsigned n13 = use13 ? controls->count13 : 0;
   /* Like the OpenSSL reference, an empty highest-version cipher set does not
      silently lower the configured maximum protocol. The caller sets its bound. */
   if ((!use12 && !use13) || (use13 ? !n13 : !n12))
   {
      return 0;
   }
   if ((!use12 || !use13) && !SharkSslCon_selectProtocol(ssl->native,
           use12 ? SHARKSSL_PROTOCOL_TLS_1_2 : SHARKSSL_PROTOCOL_TLS_1_3))
   {
      return 0;
   }
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE
   if (controls->selected)
   {
      unsigned i;
      if (n12 + n13 > SHARKSSL_SELECT_CIPHERSUITE_LIST_DEPTH ||
          !SharkSslCon_clearCiphersuiteSelection(ssl->native))
      {
         return 0;
      }
      for (i = 0; i < n13; i++)
      {
         if (!SharkSslCon_selectCiphersuite(ssl->native, controls->ciphers13[i]))
         {
            return 0;
         }
      }
      for (i = 0; i < n12; i++)
      {
         if (!SharkSslCon_selectCiphersuite(ssl->native, controls->ciphers12[i]))
         {
            return 0;
         }
      }
   }
#endif
   return 1;
}

int SharkSslOsslTls_checkControls(const SSL* ssl)
{
   const SharkSslOsslTlsControls* controls = &ssl->controls;
   U8 protocol = SharkSslCon_getProtocol(ssl->native);
   U16 cipher = SharkSslCon_getCiphersuite(ssl->native);
   int version;
   const U16* ids;
   unsigned count;
   unsigned i;
   if (protocol == SHARKSSL_PROTOCOL_TLS_1_2)
   {
      version = TLS1_2_VERSION;
      ids = controls->ciphers12;
      count = controls->count12;
   }
   else if (protocol == SHARKSSL_PROTOCOL_TLS_1_3)
   {
      version = TLS1_3_VERSION;
      ids = controls->ciphers13;
      count = controls->count13;
   }
   else
   {
      return 0;
   }
   if (allowed(controls, version))
   {
      for (i = 0; i < count; i++)
      {
         if (ids[i] == cipher)
         {
            return 1;
         }
      }
   }
   return 0;
}

static int validALPNList(const U8* list, unsigned int size)
{
   unsigned int offset = 0;
   if (size && !list)
   {
      return 0;
   }
   while (offset < size)
   {
      unsigned int length = list[offset++];
      if (!length || length > size - offset)
      {
         return 0;
      }
      offset += length;
   }
   return 1;
}

int SSL_select_next_proto(unsigned char** out, unsigned char* outLen,
                          const unsigned char* server, unsigned int serverLen,
                          const unsigned char* client, unsigned int clientLen)
{
   unsigned int s, c;
   if (!out || !outLen)
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   *out = NULL;
   *outLen = 0;
   if (!clientLen || !validALPNList(client, clientLen))
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   /* OpenSSL exposes the first client entry on no overlap. An ALPN callback
      must check the return code before accepting the selected bytes. */
   *out = (unsigned char*)(client + 1);
   *outLen = client[0];
   if (!validALPNList(server, serverLen))
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   for (s = 0; s < serverLen; s += 1U + server[s])
   {
      for (c = 0; c < clientLen; c += 1U + client[c])
      {
         if (server[s] == client[c] && !memcmp(server + s + 1, client + c + 1, server[s]))
         {
            *out = (unsigned char*)(server + s + 1);
            *outLen = server[s];
            return OPENSSL_NPN_NEGOTIATED;
         }
      }
   }
   return OPENSSL_NPN_NO_OVERLAP;
}

static int setALPNList(U8** destination, U16* oldSize, const U8* list, unsigned int size)
{
   U8* copy = NULL;
   if (size > 65533U || !validALPNList(list, size) || (size && !SHARKSSL_ENABLE_ALPN_EXTENSION))
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   if (size)
   {
      copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
      if (!copy)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return 1;
      }
      memcpy(copy, list, size);
   }
   SHARKSSL_OSSL_FREE(*destination);
   *destination = copy;
   *oldSize = (U16)size;
   return 0;
}

int SSL_CTX_set_alpn_protos(SSL_CTX* ctx, const unsigned char* protos, unsigned int size)
{
   if (!ctx)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   return setALPNList(&ctx->alpnList, &ctx->alpnListLen, protos, size);
}

int SSL_set_alpn_protos(SSL* ssl, const unsigned char* protos, unsigned int size)
{
   if (!ssl || ssl->started)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   return setALPNList(&ssl->alpnList, &ssl->alpnListLen, protos, size);
}

void SSL_CTX_set_alpn_select_cb(SSL_CTX* ctx, SSL_CTX_alpn_select_cb_func callback, void* arg)
{
   if (ctx)
   {
      ctx->alpnSelect = callback;
      ctx->alpnArg = arg;
   }
   else
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
}

#if SHARKSSL_ENABLE_ALPN_EXTENSION && SHARKSSL_SSL_SERVER_CODE
static int selectALPN(SharkSslCon* native, const U8** selected, U8* selectedLen,
                      const U8* offered, U16 offeredLen, void* arg)
{
   SSL* ssl = (SSL*)arg;
   int result;
   (void)native;
   if (!ssl->ctx->alpnSelect)
   {
      return SHARKSSL_ALPN_NOACK;
   }
   result = ssl->ctx->alpnSelect(ssl, selected, selectedLen, offered, offeredLen, ssl->ctx->alpnArg);
   if (result == SSL_TLSEXT_ERR_OK)
   {
      return SHARKSSL_ALPN_SELECT;
   }
   return result == SSL_TLSEXT_ERR_NOACK ? SHARKSSL_ALPN_NOACK : SHARKSSL_ALPN_FATAL;
}
#endif

int SharkSslOsslTls_applyALPN(SSL* ssl)
{
#if SHARKSSL_ENABLE_ALPN_EXTENSION
#if SHARKSSL_SSL_CLIENT_CODE
   if (ssl->role == SharkSsl_Client)
   {
      return SharkSslCon_setALPNProtocolsEx(ssl->native, ssl->alpnList, ssl->alpnListLen);
   }
#endif
#if SHARKSSL_SSL_SERVER_CODE
   return SharkSslCon_setALPNFunctionEx(ssl->native, selectALPN, ssl);
#else
   return 0;
#endif
#else
   return !ssl->alpnListLen && !(ssl->role == SharkSsl_Server && ssl->ctx->alpnSelect);
#endif
}

void SSL_get0_alpn_selected(const SSL* ssl, const unsigned char** data, unsigned int* size)
{
   const U8* selected = NULL;
   U8 length = 0;
#if SHARKSSL_ENABLE_ALPN_EXTENSION
   if (ssl && ssl->ready)
   {
      selected = SharkSslCon_getALPNProtocolEx(ssl->native, &length);
   }
#else
   (void)ssl;
#endif
   if (data)
   {
      *data = selected;
   }
   if (size)
   {
      *size = length;
   }
}

#if SHARKSSL_SSL_CLIENT_CODE
static const SSL_METHOD clientMethod = {SharkSsl_Client};
#endif
#if SHARKSSL_SSL_SERVER_CODE
static const SSL_METHOD serverMethod = {SharkSsl_Server};
#endif

const SSL_METHOD* TLS_method(void)
{
   static const SSL_METHOD flexibleMethod = {SharkSsl_Unspecified};
   return &flexibleMethod;
}

const SSL_METHOD* TLS_client_method(void)
{
#if SHARKSSL_SSL_CLIENT_CODE
   return &clientMethod;
#else
   return NULL;
#endif
}

const SSL_METHOD* TLS_server_method(void)
{
#if SHARKSSL_SSL_SERVER_CODE
   return &serverMethod;
#else
   return NULL;
#endif
}

SSL_CTX* SSL_CTX_new_ex(OSSL_LIB_CTX* libctx, const char* properties,
                        const SSL_METHOD* method)
{
   SSL_CTX* ctx;
   if (libctx || (properties && properties[0]) || !method ||
       (method != TLS_method() && method != TLS_client_method() && method != TLS_server_method()))
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   ctx = (SSL_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (!ctx)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ctx, 0, sizeof(*ctx));
   ctx->native = (SharkSsl*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx->native));
   if (!ctx->native)
   {
      SHARKSSL_OSSL_FREE(ctx);
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
   if (pthread_mutex_init(&ctx->lock, NULL) != 0)
   {
      SHARKSSL_OSSL_FREE(ctx->native);
      SHARKSSL_OSSL_FREE(ctx);
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
#endif
   ctx->flexible = method == TLS_method();
   ctx->role = ctx->flexible ? (TLS_server_method() ? SharkSsl_Server : SharkSsl_Client) : method->role;
   ctx->references = 1;
   ctx->sessionTimeout = 7200; /* Default TLS session timeout in seconds. */
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   ctx->controls.verifyDepth = -1;
#endif
   controlsInit(&ctx->controls);
   /* No session cache in this checkpoint. Buffer policy remains private. */
   SharkSsl_constructor(ctx->native, ctx->role, 0, 4096, 4096);
   return ctx;
}

SSL_CTX* SSL_CTX_new(const SSL_METHOD* method)
{
   return SSL_CTX_new_ex(NULL, NULL, method);
}

long SSL_CTX_set_session_cache_mode(SSL_CTX* ctx, long mode)
{
   /* The adapter constructs both native roles with zero cache slots. */
   if (!ctx || (mode != SSL_SESS_CACHE_OFF))
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   return SSL_SESS_CACHE_OFF;
}

long SSL_CTX_set_timeout(SSL_CTX* ctx, long seconds)
{
   long previous;
   if (!ctx)
   {
      return 0;
   }
   previous = ctx->sessionTimeout;
   ctx->sessionTimeout = seconds;
   return previous;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
static uint64_t supportedOptions(void)
{
   uint64_t supported = SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                        SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3 | SSL_OP_NO_COMPRESSION |
                        SSL_OP_CIPHER_SERVER_PREFERENCE;
#if !SHARKSSL_ENABLE_SESSION_CACHE
   supported |= SSL_OP_NO_TICKET;
#endif
#if !SHARKSSL_ENABLE_SECURE_RENEGOTIATION
   supported |= SSL_OP_NO_RENEGOTIATION;
#endif
   return supported;
}
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* Per-connection options: the SSL_CTX_set_options subset, applied to the
   controls the connection copied from its context. */
uint64_t SSL_set_options(SSL* ssl, uint64_t options)
{
   uint64_t supported = supportedOptions();
   if (!ssl)
   {
      return 0;
   }
   if (options & ~supported)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   ssl->controls.options |= options & supported;
   return ssl->controls.options;
}

uint64_t SSL_get_options(const SSL* ssl)
{
   return ssl ? ssl->controls.options : 0;
}

/* Any suite this build knows, by its two-byte TLS identifier. */
const SSL_CIPHER* SSL_CIPHER_find(SSL* ssl, const unsigned char* bytes)
{
   return ssl && bytes ? cipherById((U16)((bytes[0] << 8) | bytes[1])) : NULL;
}
#endif

uint64_t SSL_CTX_set_options(SSL_CTX* ctx, uint64_t options)
{
   if (!ctx)
   {
      return 0;
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   uint64_t supported = supportedOptions();
   if (options & ~supported)
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   ctx->controls.options |= options & supported;
   ctx->preferServerCiphers = !!(ctx->controls.options & SSL_OP_CIPHER_SERVER_PREFERENCE);
   return ctx->controls.options;
#else
   if (options & ~(uint64_t)SSL_OP_CIPHER_SERVER_PREFERENCE)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   else if (options & SSL_OP_CIPHER_SERVER_PREFERENCE)
   {
      /* The native server already ranks a common suite by its index in the
         server's configured list, or in the compiled list when unset. */
      ctx->preferServerCiphers = 1;
   }
   return ctx->preferServerCiphers ? SSL_OP_CIPHER_SERVER_PREFERENCE : 0;
#endif
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
uint64_t SSL_CTX_get_options(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.options : 0;
}

uint64_t SSL_CTX_clear_options(SSL_CTX* ctx, uint64_t options)
{
   if (!ctx)
      return 0;
   ctx->controls.options &= ~options;
   ctx->preferServerCiphers = !!(ctx->controls.options & SSL_OP_CIPHER_SERVER_PREFERENCE);
   return ctx->controls.options;
}

int SSL_CTX_get_security_level(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.securityLevel : 0;
}

const char* SSL_get_servername(const SSL* ssl, int type)
{
   return ssl && ssl->role == SharkSsl_Client && type == TLSEXT_NAMETYPE_host_name ?
      ssl->servername : NULL;
}
#endif

int SSL_CTX_up_ref(SSL_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&ctx->references, 1);
   return 1;
}

void SSL_CTX_free(SSL_CTX* ctx)
{
   if (ctx && SHARKSSL_OSSL_ATOMIC_ADD(&ctx->references, -1) == 0)
   {
#if SHARKSSL_OSSL_ENABLE_EAP
      SharkSslEap_releaseCtx(ctx);
#endif
      if (ctx->alternate)
      {
         SharkSsl_destructor(ctx->alternate);
         SHARKSSL_OSSL_FREE(ctx->alternate);
      }
      SharkSsl_destructor(ctx->native);
      SHARKSSL_OSSL_FREE(ctx->native);
      SharkSslOsslTls_credentialsFree(ctx);
      SHARKSSL_OSSL_FREE(ctx->verifyParam.hostname);
      SHARKSSL_OSSL_FREE(ctx->alpnList);
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
      pthread_mutex_destroy(&ctx->lock);
#endif
      sharkssl_clear(ctx, (U32)sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

/* Only advertise write modes implemented by the record engine. */
#define SHARKSSL_OSSL_WRITE_MODES (SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)

long SSL_CTX_get_mode(const SSL_CTX* ctx)
{
   return ctx->mode;
}

long SSL_CTX_set_mode(SSL_CTX* ctx, long mode)
{
   ctx->mode |= mode & SHARKSSL_OSSL_WRITE_MODES;
   return ctx->mode;
}

long SSL_CTX_clear_mode(SSL_CTX* ctx, long mode)
{
   ctx->mode &= ~mode;
   return ctx->mode;
}

long SSL_get_mode(const SSL* ssl)
{
   return ssl->mode;
}

long SSL_set_mode(SSL* ssl, long mode)
{
   ssl->mode |= mode & SHARKSSL_OSSL_WRITE_MODES;
   return ssl->mode;
}

long SSL_clear_mode(SSL* ssl, long mode)
{
   ssl->mode &= ~mode;
   return ssl->mode;
}

static SSL* newConnection(SSL_CTX* ctx)
{
   SSL* ssl;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!OPENSSL_init_crypto(0, NULL))
   {
      ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
      return NULL;
   }
   if (ctx && (ctx->unsupportedPolicy || ctx->controls.securityLevel < 0 || ctx->controls.securityLevel > 2))
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      return NULL;
   }
#endif
   if (!ctx || ctx->invalidSettings || ctx->connections == 0xFFFFU || ctx->native->nCon == 0xFFFFU)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   ssl = (SSL*)SHARKSSL_OSSL_MALLOC(sizeof(*ssl));
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ssl, 0, sizeof(*ssl));
   if (ctx->alpnListLen)
   {
      ssl->alpnList = (U8*)SHARKSSL_OSSL_MALLOC(ctx->alpnListLen);
      if (!ssl->alpnList)
      {
         SHARKSSL_OSSL_FREE(ssl);
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      memcpy(ssl->alpnList, ctx->alpnList, ctx->alpnListLen);
      ssl->alpnListLen = ctx->alpnListLen;
   }
   ssl->verifyParam = ctx->verifyParam;
   ssl->verifyParam.hostname = NULL;
   if (ctx->verifyParam.hostname &&
       !X509_VERIFY_PARAM_set1_host(&ssl->verifyParam, ctx->verifyParam.hostname, 0))
   {
      SHARKSSL_OSSL_FREE(ssl->alpnList);
      SHARKSSL_OSSL_FREE(ssl);
      return NULL;
   }
   if (!ctx->flexible)
   {
      ssl->role = ctx->role;
      ssl->native = SharkSsl_createCon(ctx->native);
      if (!ssl->native)
      {
         SHARKSSL_OSSL_FREE(ssl->verifyParam.hostname);
         SHARKSSL_OSSL_FREE(ssl->alpnList);
         SHARKSSL_OSSL_FREE(ssl);
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
   }
   ++ctx->connections;
   SSL_CTX_up_ref(ctx);
   ssl->ctx = ctx;
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   ssl->trace.message = ctx->message;
   ssl->trace.messageArg = ctx->messageArg;
#endif
   ssl->mode = ctx->mode;
   ssl->controls = ctx->controls;
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   ssl->requirePostAuth = ctx->requirePostAuth;
   ssl->sessionTimeout = ctx->sessionTimeout;
#endif
   ssl->verifyMode = ctx->verifyMode;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   ssl->verifyCallback = ctx->verifyCallback;
#endif
   ssl->references = 1;
   return ssl;
}

SSL* SSL_new(SSL_CTX* ctx)
{
   if (!ctx)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   SharkSslOsslTls_lock(ctx);
   SSL* ssl = newConnection(ctx);
   SharkSslOsslTls_unlock(ctx);
   return ssl;
}

unsigned long OpenSSL_version_num(void)
{
   return OPENSSL_VERSION_NUMBER;
}

const char* OpenSSL_version(int type)
{
   if (type == SSLEAY_VERSION)
   {
      return OPENSSL_VERSION_TEXT;
   }
   return "not available";
}

const char* SSLeay_version(int type)
{
   return OpenSSL_version(type);
}

#if SHARKSSL_OSSL_ENABLE_TRACE_STUBS
void SSL_CTX_set_msg_callback(SSL_CTX* ctx, void (*cb)(int, int, int,
                              const void*, size_t, SSL*, void*))
{
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (ctx) ctx->message = cb;
#else
   (void)ctx;
   (void)cb;
#endif
}

void SSL_CTX_set_info_callback(SSL_CTX* ctx, void (*cb)(const SSL*, int, int))
{
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (ctx)
   {
      ctx->infoCallback = cb;
   }
#else
   (void)ctx;
   (void)cb;
#endif
}

const char* SSL_state_string_long(const SSL* ssl)
{
   if (!ssl || !ssl->started)
   {
      return "before SSL initialization";
   }
   if (ssl->fatalError)
   {
      return "error";
   }
   return ssl->ready ? "SSL negotiation finished successfully" : "handshake in progress";
}

const char* SSL_alert_type_string_long(int alert)
{
   switch ((alert >> 8) & 255)
   {
      case SHARKSSL_ALERT_LEVEL_WARNING: return "warning";
      case SHARKSSL_ALERT_LEVEL_FATAL: return "fatal";
      default: return "unknown";
   }
}

const char* SSL_alert_desc_string_long(int alert)
{
   switch (alert & 255)
   {
      case SHARKSSL_ALERT_CLOSE_NOTIFY: return "close notify";
      case SHARKSSL_ALERT_UNEXPECTED_MESSAGE: return "unexpected message";
      case SHARKSSL_ALERT_BAD_RECORD_MAC: return "bad record mac";
      case SHARKSSL_ALERT_RECORD_OVERFLOW: return "record overflow";
      case SHARKSSL_ALERT_DECOMPRESSION_FAILURE: return "decompression failure";
      case SHARKSSL_ALERT_HANDSHAKE_FAILURE: return "handshake failure";
      case SHARKSSL_ALERT_BAD_CERTIFICATE: return "bad certificate";
      case SHARKSSL_ALERT_UNSUPPORTED_CERTIFICATE: return "unsupported certificate";
      case SHARKSSL_ALERT_CERTIFICATE_REVOKED: return "certificate revoked";
      case SHARKSSL_ALERT_CERTIFICATE_EXPIRED: return "certificate expired";
      case SHARKSSL_ALERT_CERTIFICATE_UNKNOWN: return "certificate unknown";
      case SHARKSSL_ALERT_ILLEGAL_PARAMETER: return "illegal parameter";
      case SHARKSSL_ALERT_UNKNOWN_CA: return "unknown CA";
      case SHARKSSL_ALERT_ACCESS_DENIED: return "access denied";
      case SHARKSSL_ALERT_DECODE_ERROR: return "decode error";
      case SHARKSSL_ALERT_DECRYPT_ERROR: return "decrypt error";
      case SHARKSSL_ALERT_PROTOCOL_VERSION: return "protocol version";
      case SHARKSSL_ALERT_INSUFFICIENT_SECURITY: return "insufficient security";
      case SHARKSSL_ALERT_INTERNAL_ERROR: return "internal error";
      case SHARKSSL_ALERT_USER_CANCELED: return "user canceled";
      case SHARKSSL_ALERT_NO_RENEGOTIATION: return "no renegotiation";
      case SHARKSSL_ALERT_MISSING_EXTENSION: return "missing extension";
      case SHARKSSL_ALERT_UNSUPPORTED_EXTENSION: return "unsupported extension";
      case SHARKSSL_ALERT_UNRECOGNIZED_NAME: return "unrecognized name";
      case SHARKSSL_ALERT_NO_APPLICATION_PROTOCOL: return "no application protocol";
      default: return "unknown";
   }
}
#endif

int SSL_up_ref(SSL* ssl)
{
   if (!ssl)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&ssl->references, 1);
   return 1;
}

void SSL_free(SSL* ssl)
{
   if (ssl && SHARKSSL_OSSL_ATOMIC_ADD(&ssl->references, -1) == 0)
   {
      BIO_free(ssl->rbio);
      BIO_free(ssl->wbio);
      X509_free(ssl->peerCertificate);
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      SharkSslOsslTrace_reset(&ssl->trace);
      sk_X509_pop_free(ssl->presented, X509_free);
      sk_X509_pop_free(ssl->verified, X509_free);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      sk_SSL_CIPHER_free(ssl->configuredCiphers);
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      SSL_SESSION_free(ssl->session);
#endif
      SHARKSSL_OSSL_FREE(ssl->peername);
      SHARKSSL_OSSL_FREE(ssl->verifyParam.hostname);
      SHARKSSL_OSSL_FREE(ssl->servername);
      SharkSslOsslTls_lock(ssl->ctx);
      if (ssl->native)
      {
#if SHARKSSL_OSSL_ENABLE_EAP
         SharkSsl_terminateCon(SharkSslEap_owner(ssl), ssl->native);
#else
         SharkSsl_terminateCon(SharkSslOsslTls_coordinator(ssl->ctx, ssl->role), ssl->native);
#endif
      }
      --ssl->ctx->connections;
      SharkSslOsslTls_unlock(ssl->ctx);
#if SHARKSSL_OSSL_ENABLE_EAP
      SharkSslEap_release(ssl);
#endif
      SHARKSSL_OSSL_FREE(ssl->alpnList);
      SSL_CTX_free(ssl->ctx);
      sharkssl_clear(ssl, (U32)sizeof(*ssl));
      SHARKSSL_OSSL_FREE(ssl);
   }
}

#if SHARKSSL_OSSL_EX_DATA_SLOTS
int SharkSslOssl_SSL_new_ex_index(void)
{
   static volatile long allocated;
   long index = SHARKSSL_OSSL_ATOMIC_ADD(&allocated, 1) - 1;
   if (index >= SHARKSSL_OSSL_EX_DATA_SLOTS)
   {
      SHARKSSL_OSSL_ATOMIC_ADD(&allocated, -1);
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      return -1;
   }
   /* The hosted OpenSSL app_data macros reserve index zero. */
   return (int)index + SHARKSSL_OSSL_ENABLE_POSIX_THREADS;
}

int SSL_set_ex_data(SSL* ssl, int index, void* data)
{
   if (!ssl || index < 0 || index >= SHARKSSL_OSSL_EX_DATA_SLOTS + SHARKSSL_OSSL_ENABLE_POSIX_THREADS)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   ssl->exData[index] = data;
   return 1;
}

void* SSL_get_ex_data(const SSL* ssl, int index)
{
   return ssl && index >= 0 && index < SHARKSSL_OSSL_EX_DATA_SLOTS + SHARKSSL_OSSL_ENABLE_POSIX_THREADS ?
      ssl->exData[index] : NULL;
}
#endif

SSL_CTX* SSL_get_SSL_CTX(const SSL* ssl)
{
   return ssl ? ssl->ctx : NULL;
}

void SSL_set0_rbio(SSL* ssl, BIO* bio)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   BIO_free(ssl->rbio);
   ssl->rbio = bio;
   if (ssl->started)
   {
      if (!ssl->fatalError)
      {
         ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ssl->fatalError = ssl->lastError = SSL_ERROR_SSL;
   }
}

void SSL_set0_wbio(SSL* ssl, BIO* bio)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   BIO_free(ssl->wbio);
   ssl->wbio = bio;
   if (ssl->started)
   {
      if (!ssl->fatalError)
      {
         ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ssl->fatalError = ssl->lastError = SSL_ERROR_SSL;
   }
}

void SSL_set_bio(SSL* ssl, BIO* rbio, BIO* wbio)
{
   int changeRead, changeWrite;
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   changeRead = rbio != ssl->rbio;
   changeWrite = wbio != ssl->wbio;
   if (!changeRead && !changeWrite)
   {
      return;
   }
   /* SSL owns a reference for each direction. Sharing a new BIO needs
      one extra internal reference, as does sharing an attached BIO with
      the other direction. */
   if (rbio && rbio == wbio && !BIO_up_ref(rbio))
   {
      return;
   }
   /* When splitting a shared pair by replacing its read side, OpenSSL
      also consumes a caller reference for the retained write side. */
   if (changeRead && ssl->rbio == ssl->wbio)
   {
      changeWrite = 1;
   }
   if (changeRead)
   {
      SSL_set0_rbio(ssl, rbio);
   }
   if (changeWrite)
   {
      SSL_set0_wbio(ssl, wbio);
   }
}

BIO* SSL_get_rbio(const SSL* ssl)
{
   return ssl ? ssl->rbio : NULL;
}

BIO* SSL_get_wbio(const SSL* ssl)
{
   return ssl ? ssl->wbio : NULL;
}

#if SHARKSSL_OSSL_PSA_CLIENT
/* ===== ports/psa/SharkSslOsslPsaClient.c ===== */

extern const U8 sharkSslCAList[];

/* The native client owns its PSA operations. Its firmware CA list is borrowed
   for the lifetime of the application. This profile has no local identity. */
SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role)
{
   return role == SharkSsl_Client ? ctx->native : NULL;
}

void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx)
{
   (void)ctx;
}

int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   if (!ctx || ctx->connections || !SharkSsl_setCAList(ctx->native, sharkSslCAList))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->caList = sharkSslCAList;
   return 1;
}

/* The embedded trust configuration has no file loader. Report an error
   if the caller explicitly requests a file or client identity. */
int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* path, int type)
{
   (void)ctx;
   (void)path;
   (void)type;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* path, int type)
{
   return SSL_CTX_use_certificate_file(ctx, path, type);
}

int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* path, const char* directory)
{
   (void)directory;
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_load_verify_locations(ctx, path, NULL);
}

int SSL_CTX_check_private_key(const SSL_CTX* ctx)
{
   (void)ctx;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* callback)
{
   (void)ctx;
   (void)callback;
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data)
{
   (void)ctx;
   (void)data;
}

int RAND_bytes_ex(OSSL_LIB_CTX* library, unsigned char* output, size_t size, unsigned int strength)
{
   if (library || strength > 256 || (!output && size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size && psa_generate_random(output, size) != PSA_SUCCESS)
   {
      while (size)
      {
         U32 count = size > UINT32_MAX ? UINT32_MAX : (U32)size;
         sharkssl_clear(output, count);
         output += count;
         size -= count;
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
   }
   return 1;
}

int RAND_bytes(unsigned char* output, int size)
{
   if (size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return RAND_bytes_ex(NULL, output, (size_t)size, 0);
}

#else
/* ===== src/SharkSslOsslTlsCredentials.c ===== */

/*
 *   Native PEM/CA adapters.
 */

static void freeText(char* text)
{
   if (text)
   {
      sharkssl_clear(text, (U32)strlen(text));
      SHARKSSL_OSSL_FREE(text);
   }
}

static char* copyText(const char* text, size_t size)
{
   char* copy = (char*)SHARKSSL_OSSL_MALLOC(size + 1);
   if (copy)
   {
      memcpy(copy, text, size);
      copy[size] = 0;
   }
   if (!copy)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   return copy;
}

static void freeBlob(SharkSslCert blob)
{
   if (blob)
   {
      sharkssl_clear((void*)blob, SharkSslKey_vectSize((SharkSslKey)blob));
      baFree((void*)blob);
   }
}

static void freeStore(SharkSslCertStore* store)
{
   if (store)
   {
      SharkSslCertStore_destructor(store);
      SHARKSSL_OSSL_FREE(store);
   }
}

void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx)
{
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS && SHARKSSL_OSSL_ENABLE_COMPAT11
   sk_X509_OBJECT_pop_free(ctx->storeObjects, X509_OBJECT_free);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_free(ctx->localCertificate);
   ctx->localCertificate = NULL;
#endif
   freeText(ctx->certificate);
   freeBlob(ctx->key);
   freeText(ctx->authorities);
   freeBlob(ctx->identity);
   freeStore(ctx->store);
}

/* Framing only: decoding, key/certificate parsing and CA construction are
   delegated to native SharkSSL. Limit each encoded certificate to 16 KiB. */
static int nextCertificate(const char** cursor, const char** begin)
{
   const char* start = strstr(*cursor, "-----BEGIN ");
   const char* end;
   if (!start)
   {
      return strstr(*cursor, "-----END ") ? -1 : 0;
   }
   if (strncmp(start, "-----BEGIN CERTIFICATE-----", 27))
   {
      return -1;
   }
   end = strstr(start + 27, "-----END CERTIFICATE-----");
   if (!end || (size_t)(end - (start + 27)) > 16384U)
   {
      return -1;
   }
   end += 25;
   *begin = start;
   *cursor = end;
   return 1;
}

static int equalInteger(const U8* a, U16 an, const U8* b, U16 bn)
{
   while (an > 1 && *a == 0)
   {
      a++;
      an--;
   }
   while (bn > 1 && *b == 0)
   {
      b++;
      bn--;
   }
   return an == bn && !memcmp(a, b, an);
}

/* The native X.509 parser borrows its public components from the DER buffer.
   Compare them before releasing it. For EC, modLen encodes the curve and
   coordinate length. For ML-DSA, the public-key length identifies the parameter set. */
static int keyMatches(const SharkSslCertKey* pub, SharkSslCert privateKey)
{
   SharkSslCertKey key = {0};
   if (!SharkSslCertKey_setFromSharkSslCert(&key, privateKey) ||
       SHARKSSL_EXPLEN_GET_KEYTYPE(key.expLen) != SHARKSSL_EXPLEN_GET_KEYTYPE(pub->expLen) ||
       key.modLen != pub->modLen)
   {
      return 0;
   }
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_RSA(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, key.modLen) &&
         equalInteger(key.exp, SHARKSSL_EXPLEN_GET_EXPLEN(key.expLen),
                      pub->exp, SHARKSSL_EXPLEN_GET_EXPLEN(pub->expLen));
   }
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_EC(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, 2U * SHARKSSL_MODLEN_GET_EC_PUBLEN(key.modLen));
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_MLDSA(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, key.modLen);
   }
#endif
   return 0;
}

static int certificates(const char* pem, int firstOnly, unsigned limit, SharkSslCertStore* store,
                        size_t* firstSize, SharkSslCert key, int* match)
{
   const char* cursor = pem;
   const char* begin;
   unsigned count = 0;
   int found;
   while ((found = nextCertificate(&cursor, &begin)) > 0)
   {
      const char* body = begin + sizeof("-----BEGIN CERTIFICATE-----") - 1;
      const char* end = cursor - (sizeof("-----END CERTIFICATE-----") - 1);
      U32 capacity = (U32)(end - body) * 3U / 4U;
      SharkSslCertParam parsed;
      U8* der;
      U32 len;
      if (++count > limit || capacity < 4)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      der = (U8*)SHARKSSL_OSSL_MALLOC(capacity);
      if (!der)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      }
      len = sharkssl_B64Decode(der, capacity, body, end);
      if (len < 4 || len != SharkSslCert_len(der) ||
          SharkSslCertParam_parseCert(&parsed, der, len, NULL) < 0)
      {
         SHARKSSL_OSSL_FREE(der);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      if (count == 1)
      {
         if (match)
         {
            *match = key && keyMatches(&parsed.certKey, key);
         }
         if (firstSize)
         {
            *firstSize = (size_t)(cursor - pem);
         }
      }
      if (store && SharkSslCertStore_add(store, (const char*)der, len) != 1)
      {
         SHARKSSL_OSSL_FREE(der);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      SHARKSSL_OSSL_FREE(der);
      if (firstOnly)
      {
         return 1;
      }
   }
   return found == 0 && count != 0 ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
}

static int makeIdentity(const char* certificate, SharkSslCert key, SharkSslCert* identity)
{
   *identity = NULL;
   if (!certificate || !key)
   {
      return 1;
   }
   if (sharkssl_PEM_attachCerts(certificate, key, identity) != SHARKSSL_PEM_OK)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   if (!SharkSslKey_vectSize((SharkSslKey)*identity))
   {
      baFree((void*)*identity);
      *identity = NULL;
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   return 1;
}

/* Coordinators borrow the selected identity and trust list. Construct
   them completely before publishing them or replacing credentials. */
static SharkSsl* createCoordinator(SharkSsl_Role role, SharkSslCert identity, SharkSslCAList list)
{
   SharkSsl* native;
   U32 inputSize = 4096;
#if SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_CLIENT_AUTH && SHARKSSL_ENABLE_MLDSA_SIGN
   SharkSslCertKey key;
   if (role == SharkSsl_Client && identity &&
       SharkSslCertKey_setFromSharkSslCert(&key, identity) &&
       SHARKSSL_EXPLEN_IS_KEYTYPE_MLDSA(key.expLen))
   {
      /* SharkSSL builds the outgoing TLS 1.3 client authentication flight in
         its input buffer. Reserve the chain and CertificateVerify signature
         in addition to the usual room for Finished, record framing and padding. */
      inputSize += SharkSslCert_certMsgLen(identity);
      switch (key.modLen)
      {
         case SHARKSSL_MLDSA44_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA44_SIGNATURE_LEN;
            break;
         case SHARKSSL_MLDSA65_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA65_SIGNATURE_LEN;
            break;
         case SHARKSSL_MLDSA87_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA87_SIGNATURE_LEN;
            break;
      }
      if (inputSize > 0xFFFFU)
      {
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
         return NULL;
      }
   }
#endif
   native = (SharkSsl*)SHARKSSL_OSSL_MALLOC(sizeof(*native));
   if (!native)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
#if SHARKSSL_OSSL_ENABLE_EAP
   SharkSsl_constructor(native, role, SHARKSSL_EAP_CACHE_SLOTS, (U16)inputSize, 4096);
#else
   SharkSsl_constructor(native, role, 0, (U16)inputSize, 4096);
#endif
   if ((identity && !SharkSsl_addCertificateEx(native, identity, SharkSslKey_vectSize((SharkSslKey)identity))) ||
       (list && !SharkSsl_setCAList(native, list)))
   {
      SharkSsl_destructor(native);
      SHARKSSL_OSSL_FREE(native);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      return NULL;
   }
   return native;
}

SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role)
{
   if (role == ctx->role)
   {
      return ctx->native;
   }
   if (!ctx->alternate)
   {
      ctx->alternate = createCoordinator(role, ctx->identity, ctx->caList);
   }
   return ctx->alternate;
}

/* An idle flexible context recreates its other role on demand. */
static void discardAlternate(SSL_CTX* ctx)
{
   if (ctx->alternate)
   {
      SharkSsl_destructor(ctx->alternate);
      SHARKSSL_OSSL_FREE(ctx->alternate);
      ctx->alternate = NULL;
   }
}

static int replaceNative(SSL_CTX* ctx, SharkSslCert identity, SharkSslCAList list)
{
   SharkSsl* native = createCoordinator(ctx->role, identity, list);
   if (!native)
   {
      return 0;
   }
   discardAlternate(ctx);
   SharkSsl_destructor(ctx->native);
   SHARKSSL_OSSL_FREE(ctx->native);
   ctx->native = native;
   ctx->caList = list;
   return 1;
}

#if SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
/* The application links one copy from CA-list.h, shared with native clients.
   Its trusted, generated bytes outlive all contexts, just as in Chat-MQTT.c. */
extern const U8 sharkSslCAList[];

int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   if (!ctx || ctx->connections)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (ctx->store)
   {
      /* Preserve the explicit CA store when default trust is requested on
         the same context. */
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   if (ctx->caList != sharkSslCAList)
   {
      if (!SharkSsl_setCAList(ctx->native, sharkSslCAList))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      discardAlternate(ctx);
      ctx->caList = sharkSslCAList;
   }
   return 1;
}
#endif

static int loadCertificate(SSL_CTX* ctx, const char* pem, int chain)
{
   size_t firstSize = 0;
   char* replacement;
   SharkSslCert identity;
   int match = 0;
   if (!ctx || !pem || ctx->connections || strlen(pem) > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!certificates(pem, !chain, 16, NULL, &firstSize, ctx->key, &match))
   {
      return 0;
   }
   replacement = copyText(pem, chain ? strlen(pem) : firstSize);
   if (!replacement)
   {
      return 0;
   }
   if (!makeIdentity(replacement, match ? ctx->key : NULL, &identity))
   {
      freeText(replacement);
      return 0;
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   BIO* input = BIO_new_mem_buf(replacement, -1);
   X509* local = input ? PEM_read_bio_X509(input, NULL, NULL, NULL) : NULL;
   BIO_free(input);
   if (!local)
   {
      freeText(replacement);
      freeBlob(identity);
      return 0;
   }
#endif
   if (!replaceNative(ctx, identity, ctx->caList))
   {
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      X509_free(local);
#endif
      freeText(replacement);
      freeBlob(identity);
      return 0;
   }
   freeText(ctx->certificate);
   freeBlob(ctx->identity);
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_free(ctx->localCertificate);
   ctx->localCertificate = local;
#endif
   ctx->certificate = replacement;
   ctx->identity = identity;
   if (!match)
   {
      freeBlob(ctx->key);
      ctx->key = NULL;
   }
   return 1;
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* cb)
{
   if (ctx)
   {
      ctx->passwordCallback = cb;
   }
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data)
{
   if (ctx)
   {
      ctx->passwordArg = data;
   }
}

static int installKey(SSL_CTX* ctx, SharkSslCert parsed)
{
   SharkSslCert identity;
   if (ctx->certificate)
   {
      int match;
      if (!certificates(ctx->certificate, 1, 16, NULL, NULL, parsed, &match))
      {
         freeBlob(parsed);
         return 0;
      }
      if (!match)
      {
         freeBlob(parsed);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
   }
   if (!makeIdentity(ctx->certificate, parsed, &identity))
   {
      freeBlob(parsed);
      return 0;
   }
   if (!replaceNative(ctx, identity, ctx->caList))
   {
      freeBlob(parsed);
      freeBlob(identity);
      return 0;
   }
   freeBlob(ctx->key);
   freeBlob(ctx->identity);
   ctx->key = parsed;
   ctx->identity = identity;
   return 1;
}

static int loadKey(SSL_CTX* ctx, const char* pem)
{
   SharkSslCert parsed = NULL;
   int status;
   if (!ctx || !pem || ctx->connections || strlen(pem) > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   status = SharkSslOsslPem_readKey(pem, ctx->passwordCallback, ctx->passwordArg, &parsed);
   if (status != SHARKSSL_PEM_OK)
   {
      int reason = SHARKSSL_OSSL_R_PEM_FAILURE;
      if (status == SHARKSSL_PEM_KEY_PASSPHRASE_REQUIRED)
      {
         reason = SHARKSSL_OSSL_R_INVALID_ARGUMENT;
      }
      else if (status == SHARKSSL_PEM_KEY_UNSUPPORTED_FORMAT)
      {
         /* Without encrypted PKCS#8 support the native parser reports a
            format error. Inspect only the selected PEM block's label. */
         static const char label[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
         const char* begin = strstr(pem, "-----BEGIN ");
         if (begin && !strncmp(begin, label, sizeof(label) - 1))
         {
            reason = SHARKSSL_OSSL_R_INVALID_ARGUMENT;
         }
      }
      if (status == SHARKSSL_PEM_OK_PUBLIC)
      {
         freeBlob(parsed);
      }
      else
      {
         baFree((void*)parsed);
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, reason);
   }
   return installKey(ctx, parsed);
}

#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_COMPAT11
int SharkSslOsslTls_copyKey(SSL_CTX* ctx, SharkSslCert key)
{
   U16 size = key ? SharkSslKey_vectSize((SharkSslKey)key) : 0;
   U8* copy;
   if (!ctx || ctx->connections || !size)
   {
      return 0;
   }
   copy = (U8*)baMalloc(size);
   if (!copy)
   {
      return 0;
   }
   memcpy(copy, key, size);
   return installKey(ctx, copy);
}
#endif

static int loadAuthorities(SSL_CTX* ctx, const char* pem)
{
   size_t oldSize, newSize;
   char* replacement;
   SharkSslCertStore* store;
   SharkSslCAList list;
   if (!ctx || !pem || ctx->connections)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
   if (ctx->caList == sharkSslCAList)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
   }
#endif
   oldSize = ctx->authorities ? strlen(ctx->authorities) : 0;
   newSize = strlen(pem);
   if (newSize > SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!certificates(pem, 0, SHARKSSL_OSSL_TLS_CA_INPUT_COUNT, NULL, NULL, NULL, NULL))
   {
      return 0;
   }
   /* Default locations can be loaded repeatedly. A validated PEM bundle
      already present in the installed trust text consumes no extra slots. */
   if (ctx->authorities && strstr(ctx->authorities, pem))
   {
      return 1;
   }
   if (oldSize + newSize + 1 > SHARKSSL_OSSL_TLS_CA_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   replacement = (char*)SHARKSSL_OSSL_MALLOC(oldSize + newSize + 2);
   if (!replacement)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   if (oldSize)
   {
      memcpy(replacement, ctx->authorities, oldSize);
   }
   replacement[oldSize] = '\n';
   memcpy(replacement + oldSize + 1, pem, newSize + 1);
   store = (SharkSslCertStore*)SHARKSSL_OSSL_MALLOC(sizeof(*store));
   if (!store)
   {
      freeText(replacement);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   SharkSslCertStore_constructor(store);
   if (!certificates(replacement, 0, SHARKSSL_OSSL_TLS_CA_COUNT, store, NULL, NULL, NULL))
   {
      goto failed;
   }
   if (!SharkSslCertStore_assemble(store, &list))
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      goto failed;
   }
   if (!replaceNative(ctx, ctx->identity, list))
   {
      goto failed;
   }
   freeStore(ctx->store);
   freeText(ctx->authorities);
   ctx->store = store;
   ctx->authorities = replacement;
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS && SHARKSSL_OSSL_ENABLE_COMPAT11
   sk_X509_OBJECT_pop_free(ctx->storeObjects, X509_OBJECT_free);
   ctx->storeObjects = NULL;
#endif
   return 1;

failed:
   freeStore(store);
   freeText(replacement);
   return 0;
}

int SSL_CTX_check_private_key(const SSL_CTX* ctx)
{
   return ctx && ctx->identity != NULL ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static int loadPemLocked(SSL_CTX* ctx, const char* pem, SharkSslOsslPemType type)
{
   switch (type)
   {
      case SharkSslOsslPem_Certificate:
      case SharkSslOsslPem_Chain:
         return loadCertificate(ctx, pem, type == SharkSslOsslPem_Chain);
      case SharkSslOsslPem_Key:
         return loadKey(ctx, pem);
      case SharkSslOsslPem_Authorities:
         return loadAuthorities(ctx, pem);
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SharkSslOsslTls_loadPem(SSL_CTX* ctx, const char* pem, SharkSslOsslPemType type)
{
   if (!ctx)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER);
   SharkSslOsslTls_lock(ctx);
   int result = loadPemLocked(ctx, pem, type);
   SharkSslOsslTls_unlock(ctx);
   return result;
}

static int loadBuffer(SSL_CTX* ctx, const void* pem, size_t size, SharkSslOsslPemType type)
{
   char* text;
   int result;
   if (!ctx || !pem || !size || size > (type == SharkSslOsslPem_Authorities ?
       SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT : SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT) || memchr(pem, 0, size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   /* Native PEM helpers take strings. Terminate a bounded private copy so the
      caller may supply an exact-size read-only buffer with no sentinel byte. */
   text = copyText((const char*)pem, size);
   if (!text)
   {
      return 0;
   }
   result = SharkSslOsslTls_loadPem(ctx, text, type);
   sharkssl_clear(text, (U32)size + 1);
   SHARKSSL_OSSL_FREE(text);
   return result;
}

int SharkSslOssl_SSL_CTX_use_certificate_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Certificate);
}

int SharkSslOssl_SSL_CTX_use_certificate_chain_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Chain);
}

int SharkSslOssl_SSL_CTX_use_PrivateKey_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Key);
}

int SharkSslOssl_SSL_CTX_load_verify_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Authorities);
}

#endif
/* ===== src/SharkSslOsslTlsIo.c ===== */

/*
 *   TLS BIO adapter.
 */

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
      if ((ssl->verifyMode & SSL_VERIFY_PEER) || ssl->verifyCallback
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
          || (ssl->role == SharkSsl_Client && ssl->controls.verifyDepth >= 0)
#endif
         )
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

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* The leaf is at depth zero. A trust anchor never counts as an intermediate. */
static const SharkSslCertInfo* excessIssuer(const SharkSslCertInfo* cert, int limit, int trustedCA)
{
   if (limit >= 0 && cert)
   {
      cert = cert->parent;
      while (cert && limit > 0)
      {
         cert = cert->parent;
         --limit;
      }
      if (cert && (cert->parent || !trustedCA))
      {
         return cert;
      }
   }
   return NULL;
}
#endif

static int verifyPeer(SSL* ssl, const SharkSslCertInfo* cert, int trustedCA)
{
   const SharkSslCertInfo* iter;
   BaTime now = baGetUnixTime();
   if (!cert)
   {
      return X509_V_ERR_CERT_REJECTED;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (excessIssuer(cert, ssl->controls.verifyDepth, trustedCA))
   {
      return X509_V_ERR_CERT_CHAIN_TOO_LONG;
   }
#endif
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      const SharkSslCertInfo* excess = excessIssuer(leaf, ssl->controls.verifyDepth, trustedCA);
#endif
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         if (cert == excess)
         {
            break;
         }
#endif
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
         if (cert == excess)
         {
            accepted = notifyVerify(&store, X509_V_ERR_CERT_CHAIN_TOO_LONG);
            if (accepted)
            {
               /* The truncated chain ends here, before reaching its trust anchor. */
               accepted = notifyVerify(&store, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
            }
         }
         else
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   /* VERIFY_NONE also exposes the examined chain after a waived error. */
   if (!ssl->policyRejected && trustedCA && !SharkSslOsslTls_verifiedChain(ssl, leaf))
#else
   if (accepted && trustedCA && !SharkSslOsslTls_verifiedChain(ssl, leaf))
#endif
   {
      ssl->chainError = 1;
   }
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

/* ===== src/SharkSslOsslX509.c ===== */

/*
 *   Bounded native certificate metadata.
 */

#if SHARKSSL_ENABLE_CERT_X509_METADATA
struct SharkSslOsslAsn1Object
{
   DerView oid;
};
#endif
struct SharkSslOsslX509NameEntry
{
   int nid;
   ASN1_STRING value;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   ASN1_OBJECT object;
   int rdn;
#endif
};
struct SharkSslOsslX509Name
{
   X509_NAME_ENTRY entries[6];
   int count;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_NAME_ENTRY* full;
#endif
#if SHARKSSL_ENABLE_CERT_X509_METADATA
   DerView der;
#endif
};
#if SHARKSSL_ENABLE_CERT_SPKI
struct SharkSslOsslX509Pubkey
{
   const U8* der;
   int length;
};
#endif
struct SharkSslOsslX509
{
   volatile long references;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   U8* alias;
   int aliasLength;
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_EXTENSION* extList;
   int extCount;
#endif
#if SHARKSSL_ENABLE_CERT_DER
   DerView certificate;
#endif
   long version;
   ASN1_INTEGER serial;
   ASN1_TIME from;
   ASN1_TIME to;
   X509_NAME subject;
   X509_NAME issuer;
   SharkSslSANLen altNamesLen;
#if SHARKSSL_ENABLE_CERT_X509_METADATA
   DerView extensions;
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   SharkSslOsslPeerName* peerNames;
   int peerNameCount;
#endif
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   U32 subjectDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   X509_PUBKEY pubkey;
   #endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   X509_ALGOR tbsSigalg;
   ASN1_OBJECT tbsSigalgObject;
#endif
};

#if SHARKSSL_OSSL_ENABLE_CMS
SharkSslCertDER SharkSslOsslX509_der(const X509* cert)
{
   SharkSslCertDER der = {NULL, 0};
   if (cert && cert->certificate.len <= 32767)
   {
      der.data = cert->certificate.data;
      der.length = (U16)cert->certificate.len;
   }
   return der;
}
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
static int decodePeerNames(X509* cert);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
static int indexExtensions(X509* cert);
static int setNameTypes(X509_NAME* name);
static int decodeCommonName(U8 tag, DerView* name, U8* utf8);
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* TBSCertificate.signature: SEQUENCE { [0] version OPTIONAL, serial,
   AlgorithmIdentifier, ... }. A certificate that does not parse keeps a
   NULL algorithm. */
static void setTbsSigalg(X509* cert)
{
   DerView outer = cert->certificate, all, tbs, skip, alg, oid;
   cert->tbsSigalg.algorithm = NULL;
   if (!takeElement(&outer, 0x30, &all) || !takeElement(&all, 0x30, &tbs))
   {
      return;
   }
   if (tbs.len && tbs.data[0] == 0xa0 && !takeElement(&tbs, 0xa0, &skip))
   {
      return;
   }
   if (takeElement(&tbs, 2, &skip) && takeElement(&tbs, 0x30, &alg) && takeElement(&alg, 6, &oid))
   {
      cert->tbsSigalgObject.oid = oid;
      cert->tbsSigalg.algorithm = &cert->tbsSigalgObject;
   }
}
#endif

static void nameFields(X509_NAME* name, const SharkSslCertDN* source)
{
   /* Native retention has six slots and no original RDN order or type tags.
      Never use emailAddress here: native cloning does not retain its bytes. */
   const U8* data[6] = {source->commonName, source->countryName, source->locality,
      source->province, source->organization, source->unit};
   U8 sizes[6] = {source->commonNameLen, source->countryNameLen, source->localityLen,
      source->provinceLen, source->organizationLen, source->unitLen};
   int i;
   for (i = 0; i < 6; i++)
   {
      if (data[i] || sizes[i])
      {
         X509_NAME_ENTRY* entry = &name->entries[name->count++];
         entry->nid = NID_commonName + i;
         entry->value.data = (U8*)data[i];
         entry->value.length = sizes[i];
      }
   }
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
static void setValidityTypes(X509* cert, const SharkSslCertInfo* info)
{
   /* Metadata-only snapshots retain the RFC 5280 date strings. With the DER,
      read the tags: GeneralizedTime without seconds is also 13 bytes long. */
   cert->from.type = info->timeFromLen == 13 ? V_ASN1_UTCTIME : V_ASN1_GENERALIZEDTIME;
   cert->to.type = info->timeToLen == 13 ? V_ASN1_UTCTIME : V_ASN1_GENERALIZEDTIME;
   cert->from.flags |= SHARKSSL_OSSL_ASN1_BORROWED;
   cert->to.flags |= SHARKSSL_OSSL_ASN1_BORROWED;
   DerView der = {info->certificateDER, info->certificateDERLen};
   DerView seq, tbs, field, validity;
   if (!der.data || !takeElement(&der, 0x30, &seq) || !takeElement(&seq, 0x30, &tbs))
   {
      return;
   }
   (void)takeElement(&tbs, 0xa0, &field); /* Optional explicit version. */
   if (takeElement(&tbs, 0x02, &field) && takeElement(&tbs, 0x30, &field) &&
       takeElement(&tbs, 0x30, &field) && takeElement(&tbs, 0x30, &validity) && validity.len)
   {
      U8 fromTag = validity.data[0];
      if (takeElement(&validity, fromTag, &field) && validity.len)
      {
         cert->from.type = fromTag;
         cert->to.type = validity.data[0];
      }
   }
}
#endif

X509* SharkSslOsslX509_fromCertInfo(const SharkSslCertInfo* info, int leaf)
{
   X509 layout;
   X509* copy;
   ASN1_STRING* fields[15];
   size_t bytes = sizeof(X509);
   U8* cursor;
   int count = 3;
   int i;
   if (!info)
   {
      return NULL;
   }
   memset(&layout, 0, sizeof(layout));
   layout.serial.data = info->sn;
   layout.serial.length = info->snLen;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   layout.serial.type = V_ASN1_INTEGER;
   layout.serial.flags |= SHARKSSL_OSSL_ASN1_BORROWED;
#endif
   layout.from.data = info->timeFrom;
   layout.from.length = info->timeFromLen;
   layout.to.data = info->timeTo;
   layout.to.length = info->timeToLen;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   setValidityTypes(&layout, info);
#endif
   layout.version = info->version;
   layout.references = 1;
   nameFields(&layout.subject, &info->subject);
   nameFields(&layout.issuer, &info->issuer);
   fields[0] = &layout.serial;
   fields[1] = &layout.from;
   fields[2] = &layout.to;
   for (i = 0; i < layout.subject.count; i++)
   {
      fields[count++] = &layout.subject.entries[i].value;
   }
   for (i = 0; i < layout.issuer.count; i++)
   {
      fields[count++] = &layout.issuer.entries[i].value;
   }
   for (i = 0; i < count; i++)
   {
      if (fields[i]->length && !fields[i]->data)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      if (bytes == SIZE_MAX || (size_t)fields[i]->length > SIZE_MAX - bytes - 1)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      bytes += (size_t)fields[i]->length + 1;
   }
   if (info->subjectAltNamesLen && !info->subjectAltNamesPtr)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   if (info->subjectAltNamesLen > SIZE_MAX - bytes)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   layout.altNamesLen = info->subjectAltNamesLen;
   bytes += layout.altNamesLen;
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   if (info->subjectNameDERLen && !info->subjectNameDER)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   if (info->subjectNameDERLen > SIZE_MAX - bytes)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   layout.subjectDERLen = info->subjectNameDERLen;
   bytes += layout.subjectDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_X509_METADATA
   if ((info->issuerNameDERLen && !info->issuerNameDER) || (info->extensionsDERLen && !info->extensionsDER) ||
       (info->issuerNameDERLen > SIZE_MAX - bytes) || (info->extensionsDERLen > SIZE_MAX - bytes - info->issuerNameDERLen))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   bytes += info->issuerNameDERLen + (size_t)info->extensionsDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   if ((leaf || SHARKSSL_OSSL_ENABLE_COMPAT11) && info->subjectPublicKeyInfoDERLen)
   {
      if (!info->subjectPublicKeyInfoDER || info->subjectPublicKeyInfoDERLen > INT_MAX ||
          info->subjectPublicKeyInfoDERLen > SIZE_MAX - bytes)
      {
         ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      layout.pubkey.length = (int)info->subjectPublicKeyInfoDERLen;
      bytes += info->subjectPublicKeyInfoDERLen;
   }
   #else
   (void)leaf;
   #endif
   #if SHARKSSL_ENABLE_CERT_DER
   if ((info->certificateDERLen && !info->certificateDER) || (info->certificateDERLen > SIZE_MAX - bytes))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   bytes += info->certificateDERLen;
   #endif
   copy = (X509*)SHARKSSL_OSSL_MALLOC(bytes);
   if (!copy)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   cursor = (U8*)(copy + 1);
   /* Keep the GeneralNames bytes with the owned snapshot after SSL_free. */
   if (layout.altNamesLen)
   {
      memcpy(cursor, info->subjectAltNamesPtr, layout.altNamesLen);
      cursor += layout.altNamesLen;
   }
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   if (layout.subjectDERLen)
   {
      memcpy(cursor, info->subjectNameDER, layout.subjectDERLen);
      #if SHARKSSL_ENABLE_CERT_X509_METADATA
      layout.subject.der.data = cursor;
      layout.subject.der.len = layout.subjectDERLen;
      #endif
      cursor += layout.subjectDERLen;
   }
   #endif
   #if SHARKSSL_ENABLE_CERT_X509_METADATA
   if (info->issuerNameDERLen)
   {
      memcpy(cursor, info->issuerNameDER, info->issuerNameDERLen);
      layout.issuer.der.data = cursor;
      layout.issuer.der.len = info->issuerNameDERLen;
      cursor += info->issuerNameDERLen;
   }
   if (info->extensionsDERLen)
   {
      memcpy(cursor, info->extensionsDER, info->extensionsDERLen);
      layout.extensions.data = cursor;
      layout.extensions.len = info->extensionsDERLen;
      cursor += info->extensionsDERLen;
   }
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (layout.pubkey.length)
   {
      memcpy(cursor, info->subjectPublicKeyInfoDER, (size_t)layout.pubkey.length);
      layout.pubkey.der = cursor;
      cursor += layout.pubkey.length;
   }
   #endif
   for (i = 0; i < count; i++)
   {
      size_t length = (size_t)fields[i]->length;
      if (length)
      {
         memcpy(cursor, fields[i]->data, length);
      }
      cursor[length] = 0;
      fields[i]->data = cursor;
      cursor += length + 1;
   }
   #if SHARKSSL_ENABLE_CERT_DER
   if (info->certificateDERLen)
   {
      memcpy(cursor, info->certificateDER, info->certificateDERLen);
      layout.certificate.data = cursor;
      layout.certificate.len = info->certificateDERLen;
   }
   #endif
   *copy = layout;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   setTbsSigalg(copy);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!indexExtensions(copy) || !setNameTypes(&copy->subject) || !setNameTypes(&copy->issuer))
   {
      X509_free(copy);
      return NULL;
   }
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   if (!decodePeerNames(copy))
   {
      X509_free(copy);
      return NULL;
   }
#endif
   return copy;
}

#if SHARKSSL_ENABLE_CERT_DER || SHARKSSL_ENABLE_CERT_SPKI || \
    (SHARKSSL_ENABLE_CERT_X509_METADATA && SHARKSSL_OSSL_ENABLE_COMPAT11)
static int encodeDER(const U8* der, size_t length, unsigned char** out)
{
   if (!der || !length || length > INT_MAX)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   if (out)
   {
      if (*out)
      {
         memcpy(*out, der, length);
         *out += length;
      }
      else
      {
         /* With no caller buffer, i2d returns the allocation base. */
         *out = (unsigned char*)OPENSSL_memdup(der, length);
         if (!*out)
         {
            return -1;
         }
      }
   }
   return (int)length;
}
#endif

#if SHARKSSL_ENABLE_CERT_DER
int i2d_X509(const X509* cert, unsigned char** out)
{
   return encodeDER(cert ? cert->certificate.data : NULL, cert ? cert->certificate.len : 0, out);
}
#endif

#if SHARKSSL_OSSL_HAS_EVP_HASH
int X509_digest(const X509* cert, const EVP_MD* md, unsigned char* out, unsigned int* outLen)
{
   if (!cert || !md || !out)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
   }
   #if SHARKSSL_ENABLE_CERT_DER
   if (cert->certificate.len)
   {
      return EVP_Digest(cert->certificate.data, cert->certificate.len, out, outLen, md, NULL);
   }
   #else
   (void)outLen;
   #endif
   return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_UNSUPPORTED);
}
#endif

X509* SSL_get0_peer_certificate(const SSL* ssl)
{
   SSL* mutableSsl = (SSL*)ssl;
   if (!ssl || !ssl->ready)
   {
      return NULL;
   }
   if (!ssl->peerCertificate)
   {
      mutableSsl->peerCertificate = SharkSslOsslX509_fromCertInfo(SharkSslCon_getCertInfo(ssl->native), 1);
   }
   return ssl->peerCertificate;
}

X509* SSL_get1_peer_certificate(const SSL* ssl)
{
   X509* cert = SSL_get0_peer_certificate(ssl);
   return cert && X509_up_ref(cert) ? cert : NULL;
}

int X509_up_ref(X509* cert)
{
   return cert ? SHARKSSL_OSSL_ATOMIC_ADD(&cert->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
}

void X509_free(X509* cert)
{
   if (cert && SHARKSSL_OSSL_ATOMIC_ADD(&cert->references, -1) == 0)
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      OPENSSL_free(cert->alias);
      if (!SharkSslOssl_asn1Borrowed(&cert->serial))
      {
         OPENSSL_free((void*)cert->serial.data);
      }
      if (!SharkSslOssl_asn1Borrowed(&cert->from))
      {
         OPENSSL_free((void*)cert->from.data);
      }
      if (!SharkSslOssl_asn1Borrowed(&cert->to))
      {
         OPENSSL_free((void*)cert->to.data);
      }
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
      SHARKSSL_OSSL_FREE(cert->peerNames);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      OPENSSL_free(cert->extList);
      OPENSSL_free(cert->issuer.full);
      OPENSSL_free(cert->subject.full);
#endif
      SHARKSSL_OSSL_FREE(cert);
   }
}

X509_PUBKEY*
X509_get_X509_PUBKEY(const X509* cert)
{
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (cert && cert->pubkey.length)
   {
      return (X509_PUBKEY*)&cert->pubkey;
   }
   #else
   (void)cert;
   #endif
   return NULL;
}

int
i2d_X509_PUBKEY(const X509_PUBKEY* key, unsigned char** out)
{
   #if SHARKSSL_ENABLE_CERT_SPKI
   return encodeDER(key ? key->der : NULL, key ? (size_t)key->length : 0, out);
   #else
   (void)key;
   (void)out;
   ERR_raise(ERR_LIB_X509, ERR_R_UNSUPPORTED);
   return -1;
   #endif
}


#if SHARKSSL_ENABLE_CERT_X509_METADATA
#if SHARKSSL_OSSL_ENABLE_COMPAT11
const unsigned char* OBJ_get0_data(const ASN1_OBJECT* object)
{
   return object ? object->oid.data : NULL;
}

size_t OBJ_length(const ASN1_OBJECT* object)
{
   return object ? object->oid.len : 0;
}

int i2d_X509_NAME(const X509_NAME* name, unsigned char** out)
{
   return encodeDER(name ? name->der.data : NULL, name ? name->der.len : 0, out);
}
#endif

typedef struct
{
   int count;
   void* entries[1];
} SharkSslOsslExtStack;

static int validOID(DerView oid)
{
   size_t i;
   int first = 1;
   if ((!oid.len) || (oid.data[oid.len - 1] & 0x80))
   {
      return 0;
   }
   for (i = 0; i < oid.len; i++)
   {
      if (first && (0x80 == oid.data[i]))
      {
         return 0;
      }
      first = !(oid.data[i] & 0x80);
   }
   return 1;
}

static GENERAL_NAME* decodeGeneralName(U8 tag, DerView value)
{
   static const U8 tags[] = {0xA0, 0x81, 0x82, 0xA3, 0xA4, 0xA5, 0x86, 0x87, 0x88};
   GENERAL_NAME* name;
   size_t header;
   U8* bytes;
   int type = tag & 0x1F;

   if (((size_t)type >= sizeof(tags)) || (tag != tags[type]) || (value.len > INT_MAX) ||
       ((GEN_IPADD == type) && (value.len != 4) && (value.len != 16)) ||
       ((GEN_RID == type) && !validOID(value)))
   {
      return NULL;
   }
   header = (GEN_DIRNAME == type) ? sizeof(X509_NAME) :
            ((GEN_RID == type) ? sizeof(ASN1_OBJECT) : sizeof(ASN1_STRING));
   if (value.len >= SIZE_MAX - sizeof(*name) - header)
   {
      return NULL;
   }
   name = (GENERAL_NAME*)OPENSSL_zalloc(sizeof(*name) + header + value.len + 1);
   if (name)
   {
      name->type = type;
      bytes = (U8*)(name + 1) + header;
      memcpy(bytes, value.data, value.len);
      if (GEN_DIRNAME == type)
      {
         name->d.directoryName = (X509_NAME*)(name + 1);
         name->d.directoryName->der.data = bytes;
         name->d.directoryName->der.len = value.len;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
         if (!setNameTypes(name->d.directoryName))
         {
            GENERAL_NAME_free(name);
            return NULL;
         }
#endif
      }
      else if (GEN_RID == type)
      {
         name->d.registeredID = (ASN1_OBJECT*)(name + 1);
         name->d.registeredID->oid.data = bytes;
         name->d.registeredID->oid.len = value.len;
      }
      else if ((GEN_EMAIL == type) || (GEN_DNS == type) || (GEN_URI == type) || (GEN_IPADD == type))
      {
         name->d.ia5 = (ASN1_STRING*)(name + 1);
#if SHARKSSL_OSSL_ENABLE_COMPAT11
         name->d.ia5->type = GEN_IPADD == type ? SHARKSSL_ASN1_OCTET_STRING : SHARKSSL_ASN1_IA5_STRING;
#endif
         name->d.ia5->data = bytes;
         name->d.ia5->length = (int)value.len;
      }
   }
   return name;
}

static POLICYINFO* decodePolicy(DerView policy)
{
   POLICYINFO* info;
   DerView oid, qualifiers, qualifier, id, any;
   if (!takeElement(&policy, SHARKSSL_ASN1_OID, &oid) || !validOID(oid))
   {
      return NULL;
   }
   if (policy.len)
   {
      if (!takeElement(&policy, 0x30, &qualifiers) || policy.len || !qualifiers.len)
      {
         return NULL;
      }
      while (qualifiers.len)
      {
         if (!takeElement(&qualifiers, 0x30, &qualifier) || !takeElement(&qualifier, SHARKSSL_ASN1_OID, &id) ||
             !validOID(id) || !qualifier.len || !takeElement(&qualifier, qualifier.data[0], &any) || qualifier.len)
         {
            return NULL;
         }
      }
   }
   if (oid.len > SIZE_MAX - sizeof(*info) - sizeof(*info->policyid))
   {
      return NULL;
   }
   info = (POLICYINFO*)OPENSSL_malloc(sizeof(*info) + sizeof(*info->policyid) + oid.len);
   if (info)
   {
      info->policyid = (ASN1_OBJECT*)(info + 1);
      info->policyid->oid.data = (const U8*)(info->policyid + 1);
      info->policyid->oid.len = oid.len;
      memcpy(info->policyid + 1, oid.data, oid.len);
   }
   return info;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
static ASN1_OBJECT* copyOid(DerView oid);
static SharkSslOsslExtStack* decodeList(DerView list, int nid);

int GENERAL_NAME_print(BIO* bio, const GENERAL_NAME* name)
{
   static const char* const labels[] = {"othername:", "email:", "DNS:", "X400Name:",
      "DirName:", "EdiPartyName:", "URI:", "IP Address:", "Registered ID:"};
   if (!bio || !name || name->type < GEN_OTHERNAME || name->type > GEN_RID ||
       BIO_puts(bio, labels[name->type]) <= 0) return 0;
   switch (name->type)
   {
      case GEN_EMAIL:
      case GEN_DNS:
      case GEN_URI:
         return BIO_write(bio, name->d.ia5->data, name->d.ia5->length) == name->d.ia5->length;
      case GEN_DIRNAME:
      {
         char* dn = X509_NAME_oneline(name->d.directoryName, NULL, 0);
         int ok = dn && BIO_puts(bio, dn) >= 0;
         OPENSSL_free(dn);
         return ok;
      }
      case GEN_RID:
      {
         int n = OBJ_obj2txt(NULL, 0, name->d.registeredID, 0);
         char* text = n > 0 && n < INT_MAX ? OPENSSL_malloc((size_t)n + 1) : NULL;
         int ok = text && OBJ_obj2txt(text, n + 1, name->d.registeredID, 0) == n &&
                  BIO_write(bio, text, n) == n;
         OPENSSL_free(text);
         return ok;
      }
      case GEN_IPADD:
      {
         const ASN1_STRING* ip = name->d.iPAddress;
         if (!ip || (ip->length != 4 && ip->length != 16)) return 0;
         for (int i = 0; i < ip->length;)
         {
            char part[8];
            int n;
            if (ip->length == 4)
            {
               n = snprintf(part, sizeof(part), "%s%u", i ? "." : "", (unsigned)ip->data[i]);
               ++i;
            }
            else
            {
               n = snprintf(part, sizeof(part), "%s%X", i ? ":" : "",
                            ((unsigned)ip->data[i] << 8) | ip->data[i+1]);
               i += 2;
            }
            if (n <= 0 || BIO_write(bio, part, n) != n) return 0;
         }
         return 1;
      }
      default:
         return BIO_puts(bio, "<unsupported>") > 0;
   }
}

static void releaseAccess(ACCESS_DESCRIPTION* access)
{
   if (access)
   {
      ASN1_OBJECT_free(access->method);
      GENERAL_NAME_free(access->location);
      OPENSSL_free(access);
   }
}

static ACCESS_DESCRIPTION* decodeAccess(DerView item)
{
   DerView oid, value;
   if (!takeElement(&item, 6, &oid) || !item.len)
      return NULL;
   U8 tag = item.data[0];
   if (!takeElement(&item, tag, &value) || item.len)
      return NULL;
   ACCESS_DESCRIPTION* access = OPENSSL_zalloc(sizeof(*access));
   if (access)
   {
      access->method = copyOid(oid);
      access->location = decodeGeneralName(tag, value);
      if (!access->method || !access->location)
      {
         releaseAccess(access);
         return NULL;
      }
   }
   return access;
}

static void releasePoint(DIST_POINT* point)
{
   if (point)
   {
      if (point->distpoint)
         GENERAL_NAMES_free(point->distpoint->name.fullname);
      GENERAL_NAMES_free(point->CRLissuer);
      OPENSSL_free(point->reasons);
      OPENSSL_free(point);
   }
}

static DIST_POINT* decodePoint(DerView item)
{
   DerView name, values;
   DIST_POINT* point = OPENSSL_zalloc(sizeof(*point) + sizeof(DIST_POINT_NAME));
   if (!point) return NULL;
   if (item.len && item.data[0] == 0xa0)
   {
      if (!takeElement(&item, 0xa0, &name) || !takeElement(&name, 0xa0, &values) || name.len)
         goto invalid;
      point->distpoint = (DIST_POINT_NAME*)(point + 1);
      point->distpoint->name.fullname = (GENERAL_NAMES*)decodeList(values, NID_subject_alt_name);
      if (!point->distpoint->name.fullname) goto invalid;
   }
   if (item.len && item.data[0] == 0x81)
   {
      if (!takeElement(&item, 0x81, &values) || values.len < 2 || values.len > 3 || values.data[0] > 7)
         goto invalid;
      point->reasons = OPENSSL_zalloc(sizeof(*point->reasons) + values.len - 1);
      if (!point->reasons) goto invalid;
      point->reasons->data = (U8*)(point->reasons + 1);
      point->reasons->length = (int)values.len - 1;
      point->reasons->type = V_ASN1_BIT_STRING;
      memcpy(point->reasons + 1, values.data + 1, values.len - 1);
   }
   if (item.len && item.data[0] == 0xa2)
   {
      if (!takeElement(&item, 0xa2, &values) ||
          !(point->CRLissuer = (GENERAL_NAMES*)decodeList(values, NID_subject_alt_name)))
         goto invalid;
   }
   if (!item.len && (point->distpoint || point->CRLissuer)) return point;
invalid:
   releasePoint(point);
   return NULL;
}

static void freeExtEntries(SharkSslOsslExtStack* stack, int nid)
{
   if (stack)
   {
      while (stack->count)
      {
         void* entry = stack->entries[--stack->count];
         if (nid == NID_info_access) releaseAccess(entry);
         else if (nid == NID_crl_distribution_points) releasePoint(entry);
         else if (nid == NID_subject_alt_name) GENERAL_NAME_free(entry);
         else OPENSSL_free(entry);
      }
      OPENSSL_free(stack);
   }
}
int sk_ACCESS_DESCRIPTION_num(const AUTHORITY_INFO_ACCESS* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
ACCESS_DESCRIPTION* sk_ACCESS_DESCRIPTION_value(const AUTHORITY_INFO_ACCESS* list, int index)
{
   return index >= 0 && index < sk_ACCESS_DESCRIPTION_num(list) ?
      ((const SharkSslOsslExtStack*)list)->entries[index] : NULL;
}
void AUTHORITY_INFO_ACCESS_free(AUTHORITY_INFO_ACCESS* list)
{
   freeExtEntries((SharkSslOsslExtStack*)list, NID_info_access);
}
int sk_DIST_POINT_num(const CRL_DIST_POINTS* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
DIST_POINT* sk_DIST_POINT_value(const CRL_DIST_POINTS* list, int index)
{
   return index >= 0 && index < sk_DIST_POINT_num(list) ?
      ((const SharkSslOsslExtStack*)list)->entries[index] : NULL;
}
void CRL_DIST_POINTS_free(CRL_DIST_POINTS* list)
{
   freeExtEntries((SharkSslOsslExtStack*)list, NID_crl_distribution_points);
}
#endif
static SharkSslOsslExtStack* decodeList(DerView list, int nid)
{
   SharkSslOsslExtStack* stack;
   DerView scan, item;
   size_t count = 0;
   if (!list.len)
   {
      return NULL;
   }
   scan = list;
   while (scan.len)
   {
      if (!takeElement(&scan, scan.data[0], &item))
      {
         return NULL;
      }
      count++;
   }
   if ((count > INT_MAX) || (count > (SIZE_MAX - sizeof(*stack)) / sizeof(void*)))
   {
      return NULL;
   }
   stack = (SharkSslOsslExtStack*)OPENSSL_malloc(sizeof(*stack) + (count - 1) * sizeof(void*));
   if (stack)
   {
      stack->count = 0;
      while (list.len)
      {
         U8 tag = list.data[0];
         void* entry = NULL;
         if (takeElement(&list, tag, &item))
         {
            if (NID_subject_alt_name == nid)
            {
               entry = decodeGeneralName(tag, item);
            }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
            else if (nid == NID_ext_key_usage && tag == 6) { entry = copyOid(item); }
            else if (nid == NID_info_access && tag == 0x30) { entry = decodeAccess(item); }
            else if (nid == NID_crl_distribution_points && tag == 0x30) { entry = decodePoint(item); }
#endif
            else if (nid == NID_certificate_policies && 0x30 == tag)
            {
               entry = decodePolicy(item);
            }
         }
         if (!entry)
         {
#if SHARKSSL_OSSL_ENABLE_COMPAT11
            freeExtEntries(stack, nid);
#else
            while (stack->count)
            {
               OPENSSL_free(stack->entries[--stack->count]);
            }
            OPENSSL_free(stack);
#endif
            return NULL;
         }
         stack->entries[stack->count++] = entry;
      }
   }
   return stack;
}

void* X509_get_ext_d2i(const X509* cert, int nid, int* critical, int* index)
{
   DerView extensions, extension, oid, value, found = {NULL, 0};
   int previous = index ? *index : -1;
   int position = 0;
   U8 arc;
   if (critical)
   {
      *critical = -1;
   }
   if (index)
   {
      *index = -1;
   }
   if (!cert || ((nid != NID_subject_alt_name) && (nid != NID_certificate_policies)
#if SHARKSSL_OSSL_ENABLE_COMPAT11
       && nid != NID_key_usage && nid != NID_ext_key_usage && nid != NID_info_access && nid != NID_crl_distribution_points
#endif
       ))
   {
      return NULL;
   }
   arc = (NID_subject_alt_name == nid) ? SHARKSSL_OID_JIIT_DS_CERTEXT_SUBJALTNAMES : SHARKSSL_OID_JIIT_DS_CERTEXT_CERTPOLICIES;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (nid == NID_key_usage) { arc = 15; }
   if (nid == NID_crl_distribution_points) { arc = 31; }
   if (nid == NID_ext_key_usage) { arc = 37; }
#endif
   extensions = cert->extensions;
   while (extensions.len)
   {
      if (!takeElement(&extensions, 0x30, &extension) || !takeElement(&extension, SHARKSSL_ASN1_OID, &oid))
      {
         return NULL;
      }
      int matches = oid.len == 3 && SHARKSSL_OID_JIIT_DS == oid.data[0] &&
                    SHARKSSL_OID_JIIT_DS_CERTEXT == oid.data[1] && arc == oid.data[2];
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      if (nid == NID_info_access)
         matches = oid.len == 8 && !memcmp(oid.data, "\x2b\x06\x01\x05\x05\x07\x01\x01", 8);
#endif
      if (position > previous && matches)
      {
         int flag = 0;
         if (found.data)
         {
            if (critical)
            {
               *critical = -2;
            }
            return NULL;
         }
         if (extension.len && (SHARKSSL_ASN1_BOOLEAN == extension.data[0]))
         {
            if (!takeElement(&extension, SHARKSSL_ASN1_BOOLEAN, &value) || (1 != value.len) ||
                ((value.data[0] != 0) && (value.data[0] != 0xFF)))
            {
               return NULL;
            }
            flag = (value.data[0] != 0);
         }
         if (!takeElement(&extension, SHARKSSL_ASN1_OCTET_STRING, &found) || extension.len)
         {
            return NULL;
         }
         if (critical)
         {
            *critical = flag;
         }
         if (index)
         {
            *index = position;
            break;
         }
      }
      position++;
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (found.data && nid == NID_key_usage)
   {
      DerView bits;
      if (!takeElement(&found, 3, &bits) || found.len || bits.len < 2 || bits.data[0] > 7 || bits.len > INT_MAX ||
          (bits.data[bits.len-1] & ((1u << bits.data[0])-1u))) { return NULL; }
      ASN1_BIT_STRING* copy = OPENSSL_zalloc(sizeof(*copy) + bits.len-1);
      if (copy)
      {
         copy->type = V_ASN1_BIT_STRING;
         copy->data = (U8*)(copy + 1);
         copy->length = (int)bits.len - 1;
         memcpy(copy + 1, bits.data + 1, (size_t)copy->length);
      }
      return copy;
   }
#endif
   DerView list;
   return found.data && takeElement(&found, 0x30, &list) && !found.len ? decodeList(list, nid) : NULL;
}

int sk_GENERAL_NAME_num(const GENERAL_NAMES* names)
{
   return names ? ((const SharkSslOsslExtStack*)names)->count : -1;
}

GENERAL_NAME* sk_GENERAL_NAME_value(const GENERAL_NAMES* names, int index)
{
   const SharkSslOsslExtStack* stack = (const SharkSslOsslExtStack*)names;
   return (stack && (index >= 0) && (index < stack->count)) ? (GENERAL_NAME*)stack->entries[index] : NULL;
}

void GENERAL_NAME_free(GENERAL_NAME* name)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (name && name->type == GEN_DIRNAME)
      OPENSSL_free(name->d.directoryName->full);
#endif
   OPENSSL_free(name);
}

void sk_GENERAL_NAME_pop_free(GENERAL_NAMES* names, void (*release)(GENERAL_NAME*))
{
   SharkSslOsslExtStack* stack = (SharkSslOsslExtStack*)names;
   if (stack && release)
   {
      while (stack->count)
      {
         release((GENERAL_NAME*)stack->entries[--stack->count]);
      }
   }
   OPENSSL_free(stack);
}

void GENERAL_NAMES_free(GENERAL_NAMES* names)
{
   sk_GENERAL_NAME_pop_free(names, GENERAL_NAME_free);
}

int sk_POLICYINFO_num(const CERTIFICATEPOLICIES* policies)
{
   return policies ? ((const SharkSslOsslExtStack*)policies)->count : -1;
}

POLICYINFO* sk_POLICYINFO_value(const CERTIFICATEPOLICIES* policies, int index)
{
   const SharkSslOsslExtStack* stack = (const SharkSslOsslExtStack*)policies;
   return (stack && (index >= 0) && (index < stack->count)) ? (POLICYINFO*)stack->entries[index] : NULL;
}

void POLICYINFO_free(POLICYINFO* policy)
{
   OPENSSL_free(policy);
}

void sk_POLICYINFO_pop_free(CERTIFICATEPOLICIES* policies, void (*release)(POLICYINFO*))
{
   SharkSslOsslExtStack* stack = (SharkSslOsslExtStack*)policies;
   if (stack && release)
   {
      while (stack->count)
      {
         release((POLICYINFO*)stack->entries[--stack->count]);
      }
   }
   OPENSSL_free(stack);
}

void CERTIFICATEPOLICIES_free(CERTIFICATEPOLICIES* policies)
{
   sk_POLICYINFO_pop_free(policies, POLICYINFO_free);
}

/* X.690 encodes each OID arc in base 128. Use decimal digits so a long arc
 * can be printed without truncating it to a machine integer. */
static int oidText(DerView oid, char* buffer, int size)
{
   U8 local[32], *digits = local;
   size_t start = 0, end, used, i, j;
   int count = 0;
   if (buffer && (size > 0))
   {
      buffer[0] = 0;
   }
   if (!validOID(oid) || (oid.len > 586)) /* Same 4096-bit conversion bound as OpenSSL. */
   {
      return -1;
   }
   while (start < oid.len)
   {
      end = start;
      while (oid.data[end++] & 0x80)
      {
      }
      if ((end - start) * 3 > sizeof(local))
      {
         digits = (U8*)OPENSSL_malloc((end - start) * 3);
         if (!digits)
         {
            return -1;
         }
      }
      digits[0] = 0;
      used = 1;
      for (i = start; i < end; i++)
      {
         unsigned carry = oid.data[i] & 0x7F;
         for (j = 0; j < used; j++)
         {
            carry += 128 * digits[j];
            digits[j] = (U8)(carry % 10);
            carry /= 10;
         }
         while (carry)
         {
            digits[used++] = (U8)(carry % 10);
            carry /= 10;
         }
      }
      if (!start)
      {
         int first = (end == 1) ? (oid.data[0] < 40 ? 0 : (oid.data[0] < 80 ? 1 : 2)) : 2;
         int subtract = 4 * first; /* Subtract 40 * first from the combined arc. */
         if (buffer && (size > 1))
         {
            buffer[0] = (char)('0' + first);
         }
         count++;
         for (j = 1; subtract; j++)
         {
            if (digits[j] >= subtract)
            {
               digits[j] = (U8)(digits[j] - subtract);
               subtract = 0;
            }
            else
            {
               digits[j] = (U8)(digits[j] + 10 - subtract);
               subtract = 1;
            }
         }
         while ((used > 1) && !digits[used - 1])
         {
            used--;
         }
      }
      if (buffer && (size > 0) && (count < size - 1))
      {
         buffer[count] = '.';
      }
      count++;
      while (used)
      {
         used--;
         if (buffer && (size > 0) && (count < size - 1))
         {
            buffer[count] = (char)('0' + digits[used]);
         }
         count++;
      }
      if (digits != local)
      {
         OPENSSL_free(digits);
         digits = local;
      }
      start = end;
   }
   if (buffer && (size > 0))
   {
      buffer[(count < size) ? count : size - 1] = 0;
   }
   return count;
}

static const char* attributeName(DerView oid)
{
   static const U8 emailAddress[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 1};
   static const U8 pilot[] = {9, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 100, 1};
   if ((3 == oid.len) && (0x55 == oid.data[0]) && (4 == oid.data[1]))
   {
      switch (oid.data[2])
      {
         case 3: return "CN";
         case 4: return "SN";
         case 5: return "serialNumber";
         case 6: return "C";
         case 7: return "L";
         case 8: return "ST";
         case 9: return "street";
         case 10: return "O";
         case 11: return "OU";
         case 12: return "title";
         case 17: return "postalCode";
         case 42: return "GN";
         case 46: return "dnQualifier";
         default: break;
      }
   }
   else if ((sizeof(emailAddress) == oid.len) && !memcmp(oid.data, emailAddress, sizeof(emailAddress)))
   {
      return "emailAddress";
   }
   else if ((sizeof(pilot) + 1 == oid.len) && !memcmp(oid.data, pilot, sizeof(pilot)))
   {
      if (1 == oid.data[sizeof(pilot)])
      {
         return "UID";
      }
      if (25 == oid.data[sizeof(pilot)])
      {
         return "DC";
      }
   }
   return NULL;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
/* Static ASN.1 objects carry their DER content without an enclosing tag. */
static const struct
{
   int nid;
   const char *sn, *ln;
   ASN1_OBJECT object;
} namedObjects[] = {
    {NID_info_access, "authorityInfoAccess", "Authority Information Access", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x01\x01", 8}}},
    {NID_ad_OCSP, "OCSP", "OCSP", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x30\x01", 8}}},
    {NID_ad_ca_issuers, "caIssuers", "CA Issuers", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x30\x02", 8}}},
    {NID_crl_distribution_points, "crlDistributionPoints", "X509v3 CRL Distribution Points", {{(const U8*)"\x55\x1d\x1f", 3}}},
#if SHARKSSL_OSSL_ENABLE_CMS_READER
    {NID_pkcs7_signed, "pkcs7-signedData", "pkcs7-signedData", {{sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)}}},
#endif
    {13, "CN", "commonName", {{(const U8*)"\x55\x04\x03", 3}}},
    {14, "C", "countryName", {{(const U8*)"\x55\x04\x06", 3}}},
    {15, "L", "localityName", {{(const U8*)"\x55\x04\x07", 3}}},
    {16, "ST", "stateOrProvinceName", {{(const U8*)"\x55\x04\x08", 3}}},
    {17, "O", "organizationName", {{(const U8*)"\x55\x04\x0a", 3}}},
    {18, "OU", "organizationalUnitName", {{(const U8*)"\x55\x04\x0b", 3}}},
    {48, "emailAddress", "emailAddress", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01", 9}}},
    {100, "SN", "surname", {{(const U8*)"\x55\x04\x04", 3}}},
    {391, "DC", "domainComponent", {{(const U8*)"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19", 10}}},
    {458, "UID", "userId", {{(const U8*)"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01", 10}}},
    {129,
     "serverAuth",
     "TLS Web Server Authentication",
     {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x03\x01", 8}}},
    {130,
     "clientAuth",
     "TLS Web Client Authentication",
     {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x03\x02", 8}}},
    {83, "keyUsage", "X509v3 Key Usage", {{(const U8*)"\x55\x1d\x0f", 3}}},
    {126, "extendedKeyUsage", "X509v3 Extended Key Usage", {{(const U8*)"\x55\x1d\x25", 3}}},
    {85, "subjectAltName", "X509v3 Subject Alternative Name", {{(const U8*)"\x55\x1d\x11", 3}}},
    {64, "SHA1", "sha1", {{(const U8*)"\x2b\x0e\x03\x02\x1a", 5}}},
    {672, "SHA256", "sha256", {{(const U8*)"\x60\x86\x48\x01\x65\x03\x04\x02\x01", 9}}},
    {415, "prime256v1", "secp256r1", {{(const U8*)"\x2a\x86\x48\xce\x3d\x03\x01\x07", 8}}},
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
    {NID_secp384r1, "secp384r1", "secp384r1", {{(const U8*)"\x2b\x81\x04\x00\x22", 5}}},
#endif
    {408, "id-ecPublicKey", "EC", {{(const U8*)"\x2a\x86\x48\xce\x3d\x02\x01", 7}}},
    {6, "rsaEncryption", "RSA", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", 9}}},
    {794, "ecdsa-with-SHA256", "ecdsa-with-SHA256", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x02", 8}}},
    {795, "ecdsa-with-SHA384", "ecdsa-with-SHA384", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x03", 8}}},
    {796, "ecdsa-with-SHA512", "ecdsa-with-SHA512", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x04", 8}}},
    {668, "RSA-SHA256", "sha256WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 9}}},
    {669, "RSA-SHA384", "sha384WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c", 9}}},
    {670, "RSA-SHA512", "sha512WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d", 9}}},
};
/* The native DN stores the bytes of six common attributes. Recover their
   string types from the signed DER before exposing them through ASN1_STRING. */
static int setNameTypes(X509_NAME* name)
{
   DerView data = name->der, rdns, rdn, field, value;
   if (!data.len)
   {
      return !name->count;
   }
   if (!takeElement(&data, 0x30, &rdns) || data.len)
   {
      return 0;
   }
   DerView scan = rdns;
   int count = 0;
   while (scan.len)
   {
      if (!takeElement(&scan, 0x31, &rdn) || !rdn.len)
         return 0;
      while (rdn.len)
      {
         if (!takeElement(&rdn, 0x30, &field) || count == INT_MAX)
            return 0;
         ++count;
      }
   }
   name->count = 0;
   if (count && !(name->full = OPENSSL_zalloc((size_t)count * sizeof(*name->full))))
      return 0;
   int set = 0;
   while (rdns.len)
   {
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return 0;
      }
      while (rdn.len)
      {
         X509_NAME_ENTRY* entry = &name->full[name->count++];
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, 6, &entry->object.oid) ||
             !validOID(entry->object.oid) || !field.len)
         {
            return 0;
         }
         U8 tag = field.data[0];
         if (!takeElement(&field, tag, &value) || field.len)
         {
            return 0;
         }
         entry->nid = OBJ_obj2nid(&entry->object);
         entry->rdn = set;
         entry->value.type = tag;
         entry->value.data = (U8*)value.data;
         entry->value.length = (int)value.len;
      }
      ++set;
   }
   return 1;
}
struct SharkSslOsslExtension
{
   DerView oid, data;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   /* The encoded Extension element and the objects CFFI callers read. */
   DerView der;
   ASN1_OBJECT object;
   ASN1_OCTET_STRING value;
   int critical;
   int owned;
#endif
};
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
static void setExtensionObjects(X509_EXTENSION* entry)
{
   entry->object.oid = entry->oid;
   entry->value.type = 4; /* V_ASN1_OCTET_STRING */
   entry->value.data = (unsigned char*)entry->data.data;
   entry->value.length = (int)entry->data.len;
   entry->value.flags = SHARKSSL_OSSL_ASN1_BORROWED;
}
#endif
static int indexExtensions(X509* cert)
{
   DerView scan = cert->extensions, ext, oid, data, flag;
   int count = 0;
   if (cert->extList || !scan.len)
   {
      return 1;
   }
   while (scan.len)
   {
      if (!takeElement(&scan, 0x30, &ext) || count == INT_MAX)
      {
         return 0;
      }
      ++count;
   }
   if ((size_t)count > SIZE_MAX / sizeof(X509_EXTENSION))
   {
      return 0;
   }
   X509_EXTENSION* entries = OPENSSL_zalloc((size_t)count * sizeof(*entries));
   if (!entries)
   {
      return 0;
   }
   scan = cert->extensions;
   for (int i = 0; i < count; ++i)
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      entries[i].der.data = scan.data;
      flag.len = 0;
#endif
      if (!takeElement(&scan, 0x30, &ext) || !takeElement(&ext, 6, &oid) ||
          (ext.len && ext.data[0] == 1 &&
           (!takeElement(&ext, 1, &flag) || flag.len != 1 || (flag.data[0] != 0 && flag.data[0] != 0xff))) ||
          !takeElement(&ext, 4, &data) || ext.len)
      {
         OPENSSL_free(entries);
         return 0;
      }
      entries[i].oid = oid;
      entries[i].data = data;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      entries[i].der.len = (size_t)(scan.data - entries[i].der.data);
      entries[i].critical = flag.len == 1 && flag.data[0] == 0xff;
      setExtensionObjects(&entries[i]);
#endif
   }
   cert->extList = entries;
   cert->extCount = count;
   return 1;
}
X509_EXTENSION* X509_get_ext(const X509* cert, int index)
{
   return cert && index >= 0 && index < cert->extCount ? &cert->extList[index] : NULL;
}
int X509_get_ext_by_NID(const X509* cert, int nid, int previous)
{
   if (!cert || !nid || previous == INT_MAX)
   {
      return -1;
   }
   for (int i = previous < 0 ? 0 : previous + 1; i < cert->extCount; ++i)
   {
      ASN1_OBJECT obj = {cert->extList[i].oid};
      if (OBJ_obj2nid(&obj) == nid)
      {
         return i;
      }
   }
   return -1;
}
int X509V3_EXT_print(BIO* bio, X509_EXTENSION* ext, unsigned long flags, int indent)
{
   if (!bio || !ext || flags || indent < 0)
   {
      return 0;
   }
   ASN1_OBJECT obj = {ext->oid};
   DerView data = ext->data, list, oid;
   if (OBJ_obj2nid(&obj) != NID_ext_key_usage || !takeElement(&data, 0x30, &list) || data.len)
   {
      return 0;
   }
   while (indent-- > 0)
   {
      if (BIO_write(bio, " ", 1) != 1)
      {
         return 0;
      }
   }
   while (list.len)
   {
      char text[96];
      if (!takeElement(&list, 6, &oid))
      {
         return 0;
      }
      obj.oid = oid;
      int n = OBJ_obj2txt(text, sizeof(text), &obj, 0);
      if (n <= 0 || n >= (int)sizeof(text) || BIO_write(bio, text, n) != n ||
          (list.len && BIO_write(bio, ", ", 2) != 2))
      {
         return 0;
      }
   }
   return 1;
}
static const ASN1_OBJECT* objectByNid(int nid)
{
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return &namedObjects[i].object;
      }
   }
   return NULL;
}
static const char* longName(const ASN1_OBJECT* obj)
{
   int nid = OBJ_obj2nid(obj);
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return namedObjects[i].ln;
      }
   }
   return NULL;
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
const ASN1_OBJECT* SharkSslOssl_CMS_get0_type(const struct SharkSslOsslCmsInfo* cms)
{
   static const ASN1_OBJECT type = {{sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)}};
   return cms ? &type : NULL;
}
#endif
ASN1_OBJECT* OBJ_nid2obj(int nid)
{
   return (ASN1_OBJECT*)objectByNid(nid);
}

const char* OBJ_nid2ln(int nid)
{
   /* Key-exchange and authentication identifiers have no encoded OID. */
   switch (nid)
   {
      case NID_kx_any: return "kx-any";
      case NID_kx_dhe: return "kx-dhe";
      case NID_kx_ecdhe: return "kx-ecdhe";
      case NID_auth_any: return "auth-any";
      case NID_auth_rsa: return "auth-rsa";
      case NID_auth_ecdsa: return "auth-ecdsa";
      case NID_aes_128_gcm: return "aes-128-gcm";
      case NID_aes_256_gcm: return "aes-256-gcm";
      case NID_chacha20_poly1305: return "chacha20-poly1305";
   }
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      if (nid == namedObjects[i].nid)
         return namedObjects[i].ln;
   return NULL;
}

const char* OBJ_nid2sn(int nid)
{
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return namedObjects[i].sn;
      }
   }
   return NULL;
}
int OBJ_obj2nid(const ASN1_OBJECT* obj)
{
   if (obj)
   {
      for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      {
         DerView oid = namedObjects[i].object.oid;
         if (oid.len == obj->oid.len && !memcmp(oid.data, obj->oid.data, oid.len))
         {
            return namedObjects[i].nid;
         }
      }
   }
   return NID_undef;
}
int OBJ_txt2nid(const char* text)
{
   if (text)
   {
      for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      {
         char numeric[64];
         if (!strcmp(text, namedObjects[i].sn) || !strcmp(text, namedObjects[i].ln) ||
             (oidText(namedObjects[i].object.oid, numeric, sizeof(numeric)) > 0 && !strcmp(text, numeric)))
         {
            return namedObjects[i].nid;
         }
      }
   }
   return NID_undef;
}
static ASN1_OBJECT* copyOid(DerView oid)
{
   ASN1_OBJECT* obj;
   if (!validOID(oid) || oid.len > SIZE_MAX - sizeof(*obj))
   {
      return NULL;
   }
   obj = OPENSSL_malloc(sizeof(*obj) + oid.len);
   if (obj)
   {
      obj->oid.data = (const U8*)(obj + 1);
      obj->oid.len = oid.len;
      memcpy(obj + 1, oid.data, oid.len);
   }
   return obj;
}
ASN1_OBJECT* OBJ_txt2obj(const char* text, int numeric)
{
   const ASN1_OBJECT* obj =
       !text || (numeric && (*text < '0' || *text > '9')) ? NULL : objectByNid(OBJ_txt2nid(text));
   return obj ? copyOid(obj->oid) : NULL;
}
void ASN1_OBJECT_free(ASN1_OBJECT* obj)
{
   if (obj && obj != objectByNid(OBJ_obj2nid(obj)))
   {
      OPENSSL_free(obj);
   }
}
ASN1_OBJECT* X509_NAME_ENTRY_get_object(const X509_NAME_ENTRY* entry)
{
   if (entry && entry->object.oid.data)
      return (ASN1_OBJECT*)&entry->object;
   return entry ? (ASN1_OBJECT*)objectByNid(entry->nid) : NULL;
}
int X509_NAME_ENTRY_set(const X509_NAME_ENTRY* entry)
{
   return entry ? entry->rdn : -1;
}
int X509_NAME_get_index_by_OBJ(const X509_NAME* name, const ASN1_OBJECT* obj, int previous)
{
   if (!name || !obj || previous >= name->count - 1) return -1;
   for (int i = previous < 0 ? 0 : previous + 1; i < name->count; ++i)
   {
      const ASN1_OBJECT* candidate = X509_NAME_ENTRY_get_object(X509_NAME_get_entry(name, i));
      if (candidate && obj->oid.len == candidate->oid.len &&
          !memcmp(obj->oid.data, candidate->oid.data, obj->oid.len))
         return i;
   }
   return -1;
}
int ASN1_STRING_to_UTF8(unsigned char** out, const ASN1_STRING* value)
{
   U8 utf8[510];
   if (!out || !value || value->length < 0 || !value->data)
   {
      return -1;
   }
   DerView decoded = {value->data, (size_t)value->length};
   if (!decodeCommonName(value->type, &decoded, utf8))
   {
      return -1;
   }
   U8* text = OPENSSL_malloc(decoded.len + 1);
   if (!text)
   {
      return -1;
   }
   memcpy(text, decoded.data, decoded.len);
   text[decoded.len] = 0;
   *out = text;
   return (int)decoded.len;
}
static size_t derHeader(U8* out, U8 tag, size_t length)
{
   size_t n = 0;
   out[0] = tag;
   if (length < 128)
   {
      out[1] = (U8)length;
      return 2;
   }
   for (size_t value = length; value; value >>= 8) ++n;
   out[1] = (U8)(0x80 | n);
   for (size_t i = n; i; --i)
   {
      out[1 + i] = (U8)length;
      length >>= 8;
   }
   return n + 2;
}

static int printHex(BIO* bio, unsigned char byte)
{
   static const char digits[] = "0123456789ABCDEF";
   char pair[] = {digits[byte >> 4], digits[byte & 15]};
   return BIO_write(bio, pair, 2) == 2;
}

static int printRfcName(BIO* bio, const X509_NAME* name, int indent)
{
   int written = indent;
   while (indent-- > 0)
      if (BIO_write(bio, " ", 1) != 1) return -1;
   for (int i = name->count - 1; i >= 0; --i)
   {
      const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, i);
      int nid = entry->nid;
      char numeric[96];
      const char* label = OBJ_nid2sn(nid);
      if (!label)
      {
         int n = oidText(entry->object.oid, numeric, sizeof(numeric));
         if (n <= 0 || n >= (int)sizeof(numeric)) return -1;
         label = numeric;
      }
      if (i != name->count - 1)
      {
         char sep = entry->rdn == X509_NAME_get_entry(name, i + 1)->rdn ? '+' : ',';
         if (BIO_write(bio, &sep, 1) != 1) return -1;
         ++written;
      }
      int len = (int)strlen(label);
      if (BIO_write(bio, label, len) != len || BIO_write(bio, "=", 1) != 1) return -1;
      written += len + 1;
      DerView value = {entry->value.data, (size_t)entry->value.length};
      U8 utf8[510];
      if (nid == NID_undef || !decodeCommonName(entry->value.type, &value, utf8))
      {
         U8 header[2 + sizeof(size_t)];
         size_t n = derHeader(header, entry->value.type, (size_t)entry->value.length);
         if (BIO_write(bio, "#", 1) != 1) return -1;
         for (size_t j = 0; j < n; ++j) if (!printHex(bio, header[j])) return -1;
         for (int j = 0; j < entry->value.length; ++j)
            if (!printHex(bio, entry->value.data[j])) return -1;
         written += 1 + 2 * ((int)n + entry->value.length);
         continue;
      }
      for (size_t j = 0; j < value.len; ++j)
      {
         U8 ch = value.data[j];
         int hex = ch < 32 || ch >= 127;
         if (hex || strchr(",+\"\\<>;", ch) || (!j && ch == '#') ||
             (ch == ' ' && (!j || j + 1 == value.len)))
         {
            if (BIO_write(bio, "\\", 1) != 1) return -1;
            ++written;
         }
         if (hex)
         {
            if (!printHex(bio, ch)) return -1;
            written += 2;
         }
         else
         {
            if (BIO_write(bio, &ch, 1) != 1) return -1;
            ++written;
         }
      }
   }
   return written;
}

#if SHARKSSL_OSSL_ENABLE_SHA1
/* OpenSSL hashes the DER SETs after canonicalizing each attribute value. */
static int canonicalEntry(const X509_NAME_ENTRY* entry, DerView* encoded)
{
   U8 tag = entry->value.type, utf8[510], folded[510], h[3][2 + sizeof(size_t)];
   DerView value = {entry->value.data, (size_t)entry->value.length};
   if (tag == 12 || tag == 19 || tag == 20 || tag == 22 || tag == 26 || tag == 28 || tag == 30)
   {
      if (!decodeCommonName(tag, &value, utf8) || value.len > sizeof(folded)) return 0;
      size_t pos = 0;
      int space = 0;
      for (size_t i = 0; i < value.len; ++i)
      {
         U8 ch = value.data[i];
         if (ch == ' ' || (ch >= 9 && ch <= 13)) { space = pos != 0; continue; }
         if (space) folded[pos++] = ' ';
         space = 0;
         folded[pos++] = ch >= 'A' && ch <= 'Z' ? (U8)(ch + 'a' - 'A') : ch;
      }
      value.data = folded;
      value.len = pos;
      tag = 12;
   }
   size_t oidLen = entry->object.oid.len;
   size_t a = derHeader(h[0], 6, oidLen), b = derHeader(h[1], tag, value.len);
   size_t body = a + oidLen + b + value.len;
   size_t c = derHeader(h[2], 0x30, body);
   U8* bytes = OPENSSL_malloc(c + body);
   if (!bytes) return 0;
   encoded->data = bytes;
   encoded->len = c + body;
   memcpy(bytes, h[2], c);
   memcpy(bytes + c, h[0], a);
   memcpy(bytes + c + a, entry->object.oid.data, oidLen);
   memcpy(bytes + c + a + oidLen, h[1], b);
   memcpy(bytes + c + a + oidLen + b, value.data, value.len);
   return 1;
}
static int compareDer(const void* first, const void* second)
{
   const DerView *a = first, *b = second;
   int cmp = memcmp(a->data, b->data, a->len < b->len ? a->len : b->len);
   return cmp ? cmp : (a->len > b->len) - (a->len < b->len);
}
static unsigned long nameHash(const X509_NAME* name)
{
   if (!name || (name->count && !name->full)) return 0;
   EVP_MD_CTX* md = EVP_MD_CTX_new();
   DerView* entries = OPENSSL_zalloc(((size_t)name->count + 1) * sizeof(*entries));
   int ok = md && entries && EVP_DigestInit_ex(md, EVP_sha1(), NULL);
   int i = 0;
   while (ok && i < name->count)
   {
      int start = i, group = name->full[i].rdn;
      size_t length = 0;
      while (ok && i < name->count && name->full[i].rdn == group)
      {
         ok = canonicalEntry(&name->full[i], &entries[i]);
         length += entries[i++].len;
      }
      if (ok)
      {
         qsort(entries + start, (size_t)(i - start), sizeof(*entries), compareDer);
         U8 header[2 + sizeof(size_t)];
         size_t n = derHeader(header, 0x31, length);
         ok = EVP_DigestUpdate(md, header, n);
         for (int j = start; ok && j < i; ++j)
            ok = EVP_DigestUpdate(md, entries[j].data, entries[j].len);
      }
   }
   U8 hash[20];
   unsigned int hashLen;
   ok = ok && EVP_DigestFinal_ex(md, hash, &hashLen) && hashLen == sizeof(hash);
   for (int j = 0; j < i; ++j) OPENSSL_free((void*)entries[j].data);
   OPENSSL_free(entries);
   EVP_MD_CTX_free(md);
   return ok ? (unsigned long)hash[0] | ((unsigned long)hash[1] << 8) |
               ((unsigned long)hash[2] << 16) | ((unsigned long)hash[3] << 24) : 0;
}
unsigned long X509_subject_name_hash(const X509* cert)
{
   return nameHash(X509_get_subject_name(cert));
}
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* OpenSSL 1.1 X509_NAME_hash: SHA-1 of the canonical name encoding. */
unsigned long X509_NAME_hash(X509_NAME* name)
{
   return nameHash(name);
}
#endif
#endif
int X509_NAME_print_ex(BIO* bio, const X509_NAME* name, int indent, unsigned long flags)
{
   DerView data, rdns, rdn, field, oid, value;
   int count = 0;
   if (bio && name && indent >= 0 && flags == XN_FLAG_RFC2253)
      return printRfcName(bio, name, indent);
   if (!bio || !name || indent < 0 ||
#if SHARKSSL_OSSL_ENABLE_CMS_READER
       (flags != XN_FLAG_ONELINE &&
#endif
       flags != (XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL)
#if SHARKSSL_OSSL_ENABLE_CMS_READER
       )
#endif
       )
   {
      return -1;
   }
   data = name->der;
   if (!takeElement(&data, 0x30, &rdns) || data.len)
   {
      return -1;
   }
   while (indent-- > 0)
   {
      if (BIO_write(bio, " ", 1) != 1)
      {
         return -1;
      }
      ++count;
   }
   int first = 1;
   while (rdns.len)
   {
      const char* sep = first ? "" : ", ";
      first = 0;
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return -1;
      }
      while (rdn.len)
      {
         char numeric[96];
         U8 utf8[510];
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, 6, &oid) || !field.len)
         {
            return -1;
         }
         U8 tag = field.data[0];
         if (!takeElement(&field, tag, &value) || field.len || !decodeCommonName(tag, &value, utf8))
         {
            return -1;
         }
         const char* label = attributeName(oid);
         if (!label)
         {
            int n = oidText(oid, numeric, sizeof(numeric));
            if (n <= 0 || n >= (int)sizeof(numeric))
            {
               return -1;
            }
            label = numeric;
         }
         const char* equals = "=";
#if SHARKSSL_OSSL_ENABLE_CMS_READER
         if (flags == XN_FLAG_ONELINE) { equals = " = "; }
#endif
         if ((*sep && BIO_puts(bio, sep) < 0) || BIO_puts(bio, label) < 0 || BIO_puts(bio, equals) < 0)
         {
            return -1;
         }
         count += (int)(strlen(sep) + strlen(label) + strlen(equals));
         for (size_t i = 0; i < value.len; ++i)
         {
            unsigned ch = value.data[i];
            if (ch < 32 || ch == 127)
            {
               static const char digits[] = "0123456789ABCDEF";
               char escaped[3] = {'\\', digits[ch >> 4], digits[ch & 15]};
               if (BIO_write(bio, escaped, 3) != 3)
               {
                  return -1;
               }
               count += 3;
            }
            else
            {
               if (BIO_write(bio, value.data + i, 1) != 1)
               {
                  return -1;
               }
               ++count;
            }
         }
         sep = " + ";
      }
   }
   return count;
}
int X509_NAME_cmp(const X509_NAME* a, const X509_NAME* b)
{
   if (!a || !b)
   {
      return a ? 1 : b ? -1 : 0;
   }
   size_t n = a->der.len < b->der.len ? a->der.len : b->der.len;
   int cmp = n ? memcmp(a->der.data, b->der.data, n) : 0;
   return cmp ? cmp : a->der.len < b->der.len ? -1 : a->der.len != b->der.len;
}
int X509_get_signature_nid(const X509* cert)
{
   DerView data, seq, tbs, alg;
   ASN1_OBJECT obj;
   if (!cert)
   {
      return 0;
   }
   data = cert->certificate;
   return takeElement(&data, 0x30, &seq) && takeElement(&seq, 0x30, &tbs) && takeElement(&seq, 0x30, &alg) &&
                  takeElement(&alg, 6, &obj.oid)
              ? OBJ_obj2nid(&obj)
              : 0;
}
int SharkSslOsslX509_security(X509* cert, int level, int leaf, int anchor)
{
   if (!cert || !cert->certificate.len)
   {
      return 0;
   }
   if (leaf && X509_get_ext_by_NID(cert, NID_key_usage, -1) >= 0)
   {
      ASN1_BIT_STRING* usage = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
      int signing = ASN1_BIT_STRING_get_bit(usage, 0);
      ASN1_BIT_STRING_free(usage);
      if (!signing)
      {
         return 0;
      }
   }
   if (!level)
   {
      return 1;
   }
   EVP_PKEY* key = X509_get_pubkey(cert);
   int bits = EVP_PKEY_bits(key);
   int ec = key && EVP_PKEY_base_id(key) == EVP_PKEY_EC;
   int ok = key && (ec || EVP_PKEY_base_id(key) == EVP_PKEY_RSA) &&
            bits >= (ec ? (level == 1 ? 160 : 224) : (level == 1 ? 1024 : 2048));
   EVP_PKEY_free(key);
   int signature = X509_get_signature_nid(cert);
   /* SHA-256, SHA-384 or SHA-512 with RSA or ECDSA. */
   return ok && (anchor || (signature >= 668 && signature <= 670) || (signature >= 794 && signature <= 796));
}
int ASN1_BIT_STRING_get_bit(const ASN1_BIT_STRING* bits, int i)
{
   return bits && i >= 0 && i / 8 < bits->length ? (bits->data[i / 8] >> (7 - (i % 8))) & 1 : 0;
}
int sk_ASN1_OBJECT_num(const EXTENDED_KEY_USAGE* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
ASN1_OBJECT* sk_ASN1_OBJECT_value(const EXTENDED_KEY_USAGE* list, int i)
{
   return i >= 0 && i < sk_ASN1_OBJECT_num(list) ? ((const SharkSslOsslExtStack*)list)->entries[i] : NULL;
}
void sk_ASN1_OBJECT_pop_free(EXTENDED_KEY_USAGE* list, void (*release)(ASN1_OBJECT*))
{
   for (int i = 0; release && i < sk_ASN1_OBJECT_num(list); ++i)
   {
      release(sk_ASN1_OBJECT_value(list, i));
   }
   OPENSSL_free(list);
}
int X509_check_purpose(X509* cert, int purpose, int ca)
{
   int wanted = purpose == X509_PURPOSE_SSL_SERVER ? 129 : purpose == X509_PURPOSE_SSL_CLIENT ? 130 : 0;
   if (!cert || ca || !wanted)
   {
      return 0;
   }
   EXTENDED_KEY_USAGE* eku = X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
   ASN1_BIT_STRING* ku = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
   int ok = 0;
   for (int i = 0; i < sk_ASN1_OBJECT_num(eku); ++i)
   {
      if (OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, i)) == wanted)
      {
         ok = 1;
      }
   }
   ok = ok && (!ku || ASN1_BIT_STRING_get_bit(ku, 0));
   ASN1_BIT_STRING_free(ku);
   sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);
   return ok;
}
#endif
int OBJ_obj2txt(char* buffer, int size, const ASN1_OBJECT* object, int numeric)
{
   static const U8 anyPolicy[] = {0x55, 0x1D, 0x20, 0};
   const char* name = NULL;
   if (!object)
   {
      return 0;
   }
   if (!numeric && (sizeof(anyPolicy) == object->oid.len) && !memcmp(object->oid.data, anyPolicy, sizeof(anyPolicy)))
   {
      name = "X509v3 Any Policy";
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!name && !numeric) { name = longName(object); }
#endif
   if (name)
   {
      int length = (int)strlen(name);
      if (buffer && (size > 0))
      {
         int n = (length < size) ? length : size - 1;
         memcpy(buffer, name, (size_t)n);
         buffer[n] = 0;
      }
      return length;
   }
   return oidText(object->oid, buffer, size);
}

static int renderName(const X509_NAME* name, char* buffer, size_t capacity)
{
   static const char hex[] = "0123456789ABCDEF";
   DerView der = name->der, rdns, rdn, field, oid, value;
   size_t used = 0;
   if (!takeElement(&der, 0x30, &rdns) || der.len)
   {
      return -1;
   }
   while (rdns.len)
   {
      char separator = '/';
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return -1;
      }
      while (rdn.len)
      {
         const char* shortName;
         size_t keyLen, needed, i;
         int length;
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, SHARKSSL_ASN1_OID, &oid) ||
             !field.len || !takeElement(&field, field.data[0], &value) || field.len)
         {
            return -1;
         }
         shortName = attributeName(oid);
         length = shortName ? (int)strlen(shortName) : oidText(oid, NULL, 0);
         if (length < 0)
         {
            return -1;
         }
         keyLen = (size_t)length;
         needed = 2 + keyLen;
         for (i = 0; i < value.len; i++)
         {
            U8 ch = value.data[i];
            unsigned width = (ch < 32 || ch > 126) ? 4 : ((ch == '/' || ch == '+') ? 2 : 1);
            if (needed > INT_MAX - width)
            {
               return -1;
            }
            needed += width;
         }
         if (needed > INT_MAX - used)
         {
            return -1;
         }
         if (buffer && (used + needed >= capacity))
         {
            return (int)used;
         }
         if (buffer)
         {
            char* p = buffer + used;
            *p++ = separator;
            if (shortName)
            {
               memcpy(p, shortName, keyLen);
            }
            else if (oidText(oid, p, length + 1) != length)
            {
               return -1;
            }
            p += keyLen;
            *p++ = '=';
            for (i = 0; i < value.len; i++)
            {
               U8 ch = value.data[i];
               if ((ch < 32) || (ch > 126))
               {
                  *p++ = '\\';
                  *p++ = 'x';
                  *p++ = hex[ch >> 4];
                  *p++ = hex[ch & 15];
               }
               else
               {
                  if ((ch == '/') || (ch == '+'))
                  {
                     *p++ = '\\';
                  }
                  *p++ = (char)ch;
               }
            }
         }
         used += needed;
         separator = '+';
      }
   }
   return (int)used;
}

char* X509_NAME_oneline(const X509_NAME* name, char* buffer, int size)
{
   char* result = buffer;
   int length;
   if (!name || (buffer && (size <= 0)))
   {
      return NULL;
   }
   if (!result)
   {
      length = renderName(name, NULL, 0);
      if ((length < 0) || (INT_MAX == length))
      {
         return NULL;
      }
      size = length + 1;
      result = (char*)OPENSSL_malloc((size_t)size);
      if (!result)
      {
         return NULL;
      }
   }
   length = renderName(name, result, (size_t)size);
   if (length < 0)
   {
      if (!buffer)
      {
         OPENSSL_free(result);
      }
      return NULL;
   }
   result[length] = 0;
   return result;
}
#endif


#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
/* Build the view before handing the certificate to a verifier. A decoding or
   allocation failure must not turn a present SAN into a common-name fallback. */
static int decodePeerNames(X509* cert)
{
   DerView source = {(const U8*)(cert + 1), cert->altNamesLen};
   DerView input;
   DerView value;
   size_t bytes = 0;
   int count = 0;
   int pass;
   U8* out = NULL;
   for (pass = 0; pass < 2; pass++)
   {
      input = source;
      while (input.len)
      {
         U8 tag = input.data[0];
         if ((tag & 0xC0) != 0x80 || !takeElement(&input, tag, &value))
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         if (tag != 0x82 && tag != 0x87)
            continue;
         if ((tag == 0x82 && (!value.len || memchr(value.data, 0, value.len))) ||
             (tag == 0x87 && value.len != 4 && value.len != 16) || value.len > INT_MAX)
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         if (!pass)
         {
            if (count == INT_MAX || value.len >= SIZE_MAX - bytes)
               return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
            count++;
            bytes += value.len + 1;
         }
         else
         {
            SharkSslOsslPeerName* name = &cert->peerNames[cert->peerNameCount++];
            name->type = tag & 0x1F;
            name->value.length = (int)value.len;
            name->value.data = out;
            memcpy(out, value.data, value.len);
            out[value.len] = 0;
            out += value.len + 1;
         }
      }
      if (!pass)
      {
         if (!count)
            return 1;
         if ((size_t)count > (SIZE_MAX - bytes) / sizeof(*cert->peerNames))
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         cert->peerNames = (SharkSslOsslPeerName*)SHARKSSL_OSSL_MALLOC(
            bytes + (size_t)count * sizeof(*cert->peerNames));
         if (!cert->peerNames)
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         out = (U8*)(cert->peerNames + count);
      }
   }
   return 1;
}

int SharkSslOssl_X509_peer_name_count(const X509* cert)
{
   return cert ? cert->peerNameCount : 0;
}

const SharkSslOsslPeerName* SharkSslOssl_X509_peer_name(const X509* cert, int index)
{
   return cert && index >= 0 && index < cert->peerNameCount ? &cert->peerNames[index] : NULL;
}
#endif

static int checkIpAddress(DerView names, const U8* address, size_t length)
{
   DerView value;
   int matched = 0;
   while (names.len)
   {
      U8 tag = names.data[0];
      if ((tag & 0xC0) != 0x80 || !takeElement(&names, tag, &value))
      {
         return -1;
      }
      if (tag == (0x80 | SUBJECTALTNAME_IPADDRESS) && value.len == length &&
          !memcmp(value.data, address, length))
      {
         matched = 1;
      }
   }
   return matched;
}

int X509_check_ip(X509* cert, const unsigned char* address, size_t length,
                  unsigned int flags)
{
   DerView names;
   (void)flags;
   if (!cert || !address)
   {
      return -2;
   }
   if (length != 4 && length != 16)
   {
      return 0;
   }
   names.data = (const U8*)(cert + 1);
   names.len = cert->altNamesLen;
   return checkIpAddress(names, address, length);
}

static U8 lowerAscii(U8 ch)
{
   return ch >= 'A' && ch <= 'Z' ? (U8)(ch + ('a' - 'A')) : ch;
}

static int equalDns(const U8* a, const U8* b, size_t len)
{
   size_t i;
   for (i = 0; i < len; i++)
   {
      if (lowerAscii(a[i]) != lowerAscii(b[i]))
      {
         return 0;
      }
   }
   return 1;
}

static int dnsChar(U8 ch)
{
   ch = lowerAscii(ch);
   return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
}

static int matchesDns(DerView pattern, DerView host, unsigned flags)
{
   const U8* star;
   size_t prefix, suffix, i;
   unsigned dots = 0;
   int wholeLabel;
   if (!pattern.len || memchr(pattern.data, 0, pattern.len))
   {
      return 0;
   }
   if (pattern.len == host.len && equalDns(pattern.data, host.data, host.len))
   {
      return 1;
   }
   if (host.len > 1 && host.data[0] == '.')
   {
      if (pattern.len <= host.len)
      {
         return 0;
      }
      prefix = pattern.len - host.len;
      return equalDns(pattern.data + prefix, host.data, host.len) &&
         (!(flags & X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS) ||
          !memchr(pattern.data, '.', prefix));
   }
   star = (const U8*)memchr(pattern.data, '*', pattern.len);
   if (!star || (flags & X509_CHECK_FLAG_NO_WILDCARDS))
   {
      return 0;
   }
   prefix = (size_t)(star - pattern.data);
   suffix = pattern.len - prefix - 1;
   wholeLabel = !prefix && suffix && star[1] == '.';
   if ((!wholeLabel && (flags & X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS)) ||
       (prefix && (!suffix || star[1] != '.' || star[-1] == '-')) ||
       (prefix >= 4 && equalDns(pattern.data, (const U8*)"xn--", 4)) ||
       (!wholeLabel && host.len >= 4 && equalDns(host.data, (const U8*)"xn--", 4)))
   {
      return 0;
   }
   for (i = 0; i < pattern.len; i++)
   {
      U8 ch = pattern.data[i];
      if (ch == '.')
      {
         if (!i || i < prefix || i + 1 == pattern.len || pattern.data[i - 1] == '.')
         {
            return 0;
         }
         dots++;
      }
      else if (ch == '-')
      {
         if (!i || pattern.data[i - 1] == '.' || i + 1 == pattern.len ||
             pattern.data[i + 1] == '.')
         {
            return 0;
         }
      }
      else if (!dnsChar(ch) && i != prefix)
      {
         return 0;
      }
   }
   if (dots < 2 || host.len < prefix + suffix ||
       (wholeLabel && host.len == suffix) ||
       !equalDns(pattern.data, host.data, prefix) ||
       !equalDns(star + 1, host.data + host.len - suffix, suffix))
   {
      return 0;
   }
   for (i = prefix; i < host.len - suffix; i++)
   {
      if (!dnsChar(host.data[i]) &&
          !(host.data[i] == '.' && wholeLabel && (flags & X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS)))
      {
         return 0;
      }
   }
   return 1;
}

static int matchedName(DerView value, char** peername)
{
   if (peername)
   {
      char* copy = (char*)SHARKSSL_OSSL_MALLOC(value.len + 1);
      *peername = copy;
      if (!copy)
      {
         ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      memcpy(copy, value.data, value.len);
      copy[value.len] = 0;
   }
   return 1;
}

#if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
/* Native attribute values are at most 255 bytes. Even Latin-1 to UTF-8
   fits in twice that space. Keep the ordinary UTF8String view borrowed. */
static int decodeCommonName(U8 tag, DerView* name, U8* utf8)
{
   size_t width, i;
   U8* out = utf8;
   if (name->len > 255)
   {
      return 0;
   }
   if (tag == SHARKSSL_ASN1_UTF8_STRING)
   {
      for (i = 0; i < name->len;)
      {
         U8 ch = name->data[i++];
         unsigned n;
         if (ch < 128)
         {
            continue;
         }
         if (ch < 0xc2 || ch > 0xf4)
         {
            return 0;
         }
         n = ch < 0xe0 ? 1 : (ch < 0xf0 ? 2 : 3);
         if (n > name->len - i || (ch == 0xe0 && name->data[i] < 0xa0) ||
             (ch == 0xed && name->data[i] >= 0xa0) ||
             (ch == 0xf0 && name->data[i] < 0x90) || (ch == 0xf4 && name->data[i] >= 0x90))
         {
            return 0;
         }
         while (n--)
         {
            if ((name->data[i++] & 0xc0) != 0x80)
            {
               return 0;
            }
         }
      }
      return 1;
   }
   switch (tag)
   {
      case SHARKSSL_ASN1_BMP_STRING:
         width = 2;
         break;
      case 0x1c: /* UniversalString */
         width = 4;
         break;
      case SHARKSSL_ASN1_PRINTABLE_STRING:
      case SHARKSSL_ASN1_T61_STRING:
      case SHARKSSL_ASN1_IA5_STRING:
      case 0x12: /* NumericString */
      case 0x1a: /* VisibleString */
         width = 1;
         break;
      default:
         return 0;
   }
   if (name->len % width)
   {
      return 0;
   }
   for (i = 0; i < name->len; )
   {
      size_t j;
      U32 cp = 0;
      for (j = 0; j < width; j++)
      {
         cp = (cp << 8) | name->data[i++];
      }
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
      {
         return 0;
      }
      if (cp < 0x80)
      {
         *out++ = (U8)cp;
         continue;
      }
      if (cp >= 0x10000)
      {
         *out++ = (U8)(0xf0 | (cp >> 18));
         *out++ = (U8)(0x80 | ((cp >> 12) & 63));
      }
      else if (cp >= 0x800)
      {
         *out++ = (U8)(0xe0 | (cp >> 12));
      }
      else
      {
         *out++ = (U8)(0xc0 | (cp >> 6));
      }
      if (cp >= 0x800)
      {
         *out++ = (U8)(0x80 | ((cp >> 6) & 63));
      }
      *out++ = (U8)(0x80 | (cp & 63));
   }
   name->data = utf8;
   name->len = (size_t)(out - utf8);
   return 1;
}

static int checkSubject(DerView der, DerView host, unsigned flags, char** peername)
{
   static const U8 commonNameOID[] = {0x55, 0x04, 0x03};
   DerView rdns, set, attribute, oid, value;
   if (!takeElement(&der, 0x30, &rdns) || der.len)
   {
      return -1;
   }
   while (rdns.len)
   {
      if (!takeElement(&rdns, 0x31, &set) || !set.len)
      {
         return -1;
      }
      while (set.len)
      {
         U8 tag;
         if (!takeElement(&set, 0x30, &attribute) || !takeElement(&attribute, 6, &oid) ||
             !attribute.len)
         {
            return -1;
         }
         tag = attribute.data[0];
         if (!takeElement(&attribute, tag, &value) || attribute.len)
         {
            return -1;
         }
         if (value.len && oid.len == sizeof(commonNameOID) &&
             !memcmp(oid.data, commonNameOID, oid.len))
         {
            U8 utf8[510];
            if (!decodeCommonName(tag, &value, utf8))
            {
               return -1;
            }
            if (matchesDns(value, host, flags))
            {
               return matchedName(value, peername);
            }
         }
      }
   }
   return 0;
}
#endif

static int checkDnsName(DerView names, DerView subject, DerView host,
                        unsigned flags, char** peername)
{
   DerView value;
   DerView match = {NULL, 0};
   int dnsPresent = 0;
   while (names.len)
   {
      U8 tag = names.data[0];
      if ((tag & 0xc0) != 0x80 || !takeElement(&names, tag, &value))
      {
         return -1;
      }
      if (tag == (0x80 | SUBJECTALTNAME_DNSNAME))
      {
         dnsPresent = 1;
         if (!match.data && matchesDns(value, host, flags))
         {
            match = value;
         }
      }
   }
   if (match.data)
   {
      return matchedName(match, peername);
   }
   if ((flags & X509_CHECK_FLAG_NEVER_CHECK_SUBJECT) ||
       (dnsPresent && !(flags & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT)))
   {
      return 0;
   }
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   return checkSubject(subject, host, flags, peername);
   #else
   /* A default-build handshake still has the legacy CN. A standalone
      caller requires typed CNs and passes an empty view in this build. */
   if (!subject.data)
   {
      return -1;
   }
   return matchesDns(subject, host, flags) ? matchedName(subject, peername) : 0;
   #endif
}

int X509_check_host(X509* cert, const char* name, size_t length,
                    unsigned int flags, char** peername)
{
   DerView names, host;
   DerView subject = {NULL, 0};
   if (!cert || !name)
   {
      return -2;
   }
   if (!length)
   {
      length = strlen(name);
   }
   else
   {
      if (length > 1 && !name[length - 1])
      {
         length--;
      }
      if (memchr(name, 0, length))
      {
         return -2;
      }
   }
   if (!length)
   {
      return 0;
   }
   names.data = (const U8*)(cert + 1);
   names.len = cert->altNamesLen;
   host.data = (const U8*)name;
   host.len = length;
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   subject.data = names.data + names.len;
   subject.len = cert->subjectDERLen;
   #endif
   return checkDnsName(names, subject, host, flags, peername);
}

/* Some resolvers accept shortened, octal or hexadecimal IPv4 forms.
   Route numeric references to the native IP check, which accepts only
   canonical IPv4 and unbracketed IPv6 and compares the binary IP SAN. */
static int isNumericReference(const char* name)
{
   if (strchr(name, ':'))
   {
      return 1;
   }
   while (*name >= '0' && *name <= '9')
   {
      size_t digits;
      if (name[0] == '0' && (name[1] == 'x' || name[1] == 'X'))
      {
         name += 2;
         digits = strspn(name, "0123456789abcdefABCDEF");
      }
      else
      {
         digits = strspn(name, "0123456789");
      }
      if (!digits)
      {
         return 0;
      }
      name += digits;
      if (!*name || (*name == '.' && !name[1]))
      {
         return 1;
      }
      if (*name++ != '.')
      {
         return 0;
      }
   }
   return 0;
}

static int matchesPeerName(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param, char** peername)
{
   const char* hostname = param->hostname;
   DerView host, names, subject;
   size_t i, labelLen = 0;
   if (info->subjectAltNamesLen && !info->subjectAltNamesPtr)
   {
      return 0;
   }
   host.data = (const U8*)hostname;
   host.len = strlen(hostname);
   if (param->numericHostAsIp && isNumericReference(hostname))
   {
      return sharkSubjectSubjectAltCmp(NULL, 0, info->subjectAltNamesPtr,
                info->subjectAltNamesLen, hostname, (U16)host.len) == 0;
   }
   /* Keep the handshake's DNS label limits. A leading dot asks for a
      subdomain match, as it does for a standalone OpenSSL DNS check. */
   for (i = hostname[0] == '.' ? 1 : 0; i < host.len; i++)
   {
      U8 ch = host.data[i];
      if (ch == '.')
      {
         if (!labelLen)
         {
            return 0;
         }
         labelLen = 0;
      }
      else if ((!dnsChar(ch) && ch != '_') || ++labelLen > 63)
      {
         return 0;
      }
   }
   if (!labelLen)
   {
      return 0;
   }
   names.data = info->subjectAltNamesPtr;
   names.len = info->subjectAltNamesLen;
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   subject.data = info->subjectNameDER;
   subject.len = info->subjectNameDERLen;
   #else
   subject.data = info->subject.commonName;
   subject.len = info->subject.commonNameLen;
   #endif
   return checkDnsName(names, subject, host, param->hostflags, peername) == 1;
}

int SharkSslOsslX509_checkPeerIdentity(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param, char** peername)
{
   SHARKSSL_OSSL_FREE(*peername);
   *peername = NULL;
   if (param->hostname && !matchesPeerName(info, param, peername))
   {
      return X509_V_ERR_HOSTNAME_MISMATCH;
   }
   if (param->ipLen)
   {
      DerView names;
      names.data = info->subjectAltNamesPtr;
      names.len = info->subjectAltNamesLen;
      if (!names.data || checkIpAddress(names, param->ip, param->ipLen) != 1)
      {
         SHARKSSL_OSSL_FREE(*peername);
         *peername = NULL;
         return X509_V_ERR_IP_ADDRESS_MISMATCH;
      }
   }
   return X509_V_OK;
}

static int ipSpace(char ch)
{
   return ch == ' ' || (ch >= 9 && ch <= 13);
}

static int parseIPv4(const char* text, U8* address, int legacyText)
{
   int i;
   for (i = 0; i < 4; i++)
   {
      unsigned value = 0;
      int negative = 0;
      if (legacyText)
      {
         while (ipSpace(*text)) ++text;
         if (*text == '+' || *text == '-') negative = *text++ == '-';
      }
      if (*text < '0' || *text > '9' ||
          (!legacyText && *text == '0' && text[1] >= '0' && text[1] <= '9'))
      {
         return 0;
      }
      do
      {
         value = value * 10 + (unsigned)(*text++ - '0');
         if (value > 255)
         {
            return 0;
         }
      } while (*text >= '0' && *text <= '9');
      if (negative && value) return 0;
      address[i] = (U8)value;
      if (i < 3 && *text++ != '.')
      {
         return 0;
      }
   }
   if (legacyText) while (ipSpace(*text)) ++text;
   return *text == 0;
}

static int parseIPv6(const char* text, U8* address, int allowIPv4Padding)
{
   unsigned used = 0;
   U8* gap = NULL;
   if (*text == ':')
   {
      if (*++text != ':')
      {
         return 0;
      }
      gap = address;
      text++;
   }
   while (*text)
   {
      const char* start = text;
      unsigned word = 0;
      if (used == 16)
      {
         return 0;
      }
      while (*text && *text != ':' && *text != '.')
      {
         unsigned char ch = (unsigned char)*text++;
         if (text - start > 4)
         {
            return 0;
         }
         if (ch >= '0' && ch <= '9')
         {
            word = word * 16 + ch - '0';
         }
         else if ((ch | 32) >= 'a' && (ch | 32) <= 'f')
         {
            word = word * 16 + (ch | 32) - 'a' + 10;
         }
         else
         {
            return 0;
         }
      }
      if (*text == '.')
      {
         if (used > 12 || !parseIPv4(start, address + used, allowIPv4Padding))
         {
            return 0;
         }
         used += 4;
         break;
      }
      if (text == start)
      {
         return 0;
      }
      address[used++] = (U8)(word >> 8);
      address[used++] = (U8)word;
      if (!*text)
      {
         break;
      }
      text++;
      if (*text == ':')
      {
         if (gap)
         {
            return 0;
         }
         gap = address + used;
         text++;
      }
      else if (!*text)
      {
         return 0;
      }
   }
   if (gap && used < 16)
   {
      /* Expand the one omitted run of zero words in place. */
      memmove(gap + (16 - used), gap, (size_t)(address + used - gap));
      memset(gap, 0, 16 - used);
      return 1;
   }
   return !gap && used == 16;
}

static U8 parseIpAddress(const char* address, U8 bytes[16], int allowIPv4Padding)
{
   if (!address)
   {
      return 0;
   }
   if (strchr(address, ':'))
   {
      return parseIPv6(address, bytes, allowIPv4Padding) ? 16 : 0;
   }
   return parseIPv4(address, bytes, allowIPv4Padding) ? 4 : 0;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
int ASN1_STRING_type(const ASN1_STRING* value)
{
   return value ? value->type : 0;
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
static ASN1_STRING* newAsn1Number(int type)
{
   ASN1_STRING* value = OPENSSL_zalloc(sizeof(*value));
   if (!value)
   {
      ERR_raise(ERR_LIB_ASN1, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   value->type = type;
   return value;
}

static int setAsn1Magnitude(ASN1_STRING* value, int type, const unsigned char* bytes, int length)
{
   unsigned char* data = (unsigned char*)value->data;
   if (SharkSslOssl_asn1Borrowed(value) || length > value->length)
   {
      /* Detach a certificate's inline serial before writing to it. */
      data = OPENSSL_realloc(SharkSslOssl_asn1Borrowed(value) ? NULL : data, (size_t)length);
      if (!data)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_ASN1, ERR_R_MALLOC_FAILURE);
      }
   }
   memmove(data, bytes, (size_t)length);
   value->data = data;
   value->length = length;
   value->type = type;
   value->flags &= ~SHARKSSL_OSSL_ASN1_BORROWED;
   return 1;
}

static int setAsn1Long(ASN1_STRING* value, int type, long number)
{
   unsigned char bytes[sizeof(unsigned long)];
   int first = sizeof(bytes);
   unsigned long magnitude = (unsigned long)number;
   if (!value)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (number < 0)
   {
      magnitude = 0UL - magnitude; /* Also defined for LONG_MIN. */
      type |= V_ASN1_NEG;
   }
   do
   {
      bytes[--first] = (unsigned char)magnitude;
      magnitude >>= 8;
   } while (magnitude);

   return setAsn1Magnitude(value, type, bytes + first, (int)sizeof(bytes) - first);
}

ASN1_ENUMERATED* ASN1_ENUMERATED_new(void)
{
   return newAsn1Number(V_ASN1_ENUMERATED);
}

int ASN1_ENUMERATED_set(ASN1_ENUMERATED* value, long number)
{
   return setAsn1Long(value, V_ASN1_ENUMERATED, number);
}

int ASN1_INTEGER_set(ASN1_INTEGER* value, long number)
{
   return setAsn1Long(value, V_ASN1_INTEGER, number);
}

void ASN1_INTEGER_free(ASN1_INTEGER* value)
{
   if (value)
   {
      OPENSSL_free((void*)value->data);
      OPENSSL_free(value);
   }
}

void ASN1_ENUMERATED_free(ASN1_ENUMERATED* value)
{
   ASN1_INTEGER_free(value);
}

ASN1_INTEGER* BN_to_ASN1_INTEGER(const BIGNUM* number, ASN1_INTEGER* out)
{
   static const unsigned char zero = 0;
   if (!number)
   {
      ERR_raise(ERR_LIB_ASN1, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   /* Adapter BIGNUMs hold an unsigned big-endian magnitude. */
   const unsigned char* bytes = number->data;
   int length = number->length;
   while (length > 0 && *bytes == 0)
   {
      ++bytes;
      --length;
   }
   ASN1_INTEGER* value = out ? out : newAsn1Number(V_ASN1_INTEGER);
   if (value && !setAsn1Magnitude(value, V_ASN1_INTEGER,
                                  length ? bytes : &zero, length ? length : 1))
   {
      if (!out)
      {
         ASN1_INTEGER_free(value);
      }
      return NULL;
   }
   return value;
}
#endif

int i2a_ASN1_INTEGER(BIO* bio, const ASN1_INTEGER* value)
{
   static const char hex[] = "0123456789ABCDEF";
   if (!bio || !value || !value->data || value->length < 1)
      return 0;
   int first = value->length > 1 && !value->data[0] ? 1 : 0;
   int written = 0;
   for (int i = first; i < value->length; ++i)
   {
      if (i != first && (i - first) % 35 == 0)
      {
         if (BIO_write(bio, "\\\n", 2) != 2) return -1;
         written += 2;
      }
      U8 b = value->data[i];
      char pair[] = {hex[b >> 4], hex[b & 15]};
      if (BIO_write(bio, pair, 2) != 2) return -1;
      written += 2;
   }
   return written;
}

ASN1_OCTET_STRING* a2i_IPADDRESS(const char* address)
{
   U8 bytes[16];
   U8 length = parseIpAddress(address, bytes, 1);
   if (!length)
      return NULL;
   ASN1_OCTET_STRING* ip = OPENSSL_zalloc(sizeof(*ip) + length);
   if (ip)
   {
      ip->data = (U8*)(ip + 1);
      memcpy(ip + 1, bytes, length);
      ip->length = length;
      ip->type = SHARKSSL_ASN1_OCTET_STRING;
   }
   return ip;
}

void ASN1_OCTET_STRING_free(ASN1_OCTET_STRING* value)
{
   OPENSSL_free(value);
}
#endif

int X509_check_ip_asc(X509* cert, const char* address, unsigned int flags)
{
   U8 bytes[16];
   U8 length = parseIpAddress(address, bytes, 0);
   return length ? X509_check_ip(cert, bytes, length, flags) : -2;
}

int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM* param, const unsigned char* address, size_t length)
{
   if (!param || (length && (!address || (length != 4 && length != 16))))
   {
      return 0;
   }
   if (length)
   {
      memcpy(param->ip, address, length);
   }
   param->ipLen = (U8)length;
   return 1;
}

int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM* param, const char* address)
{
   U8 bytes[16];
   /* Parse zero-padded IPv4 octets as decimal, as OpenSSL does. Callers
      may use this result to select IP SAN verification. */
   U8 length = parseIpAddress(address, bytes, 1);
   return length && X509_VERIFY_PARAM_set1_ip(param, bytes, length);
}

const char* X509_verify_cert_error_string(long error)
{
   switch (error)
   {
      case X509_V_OK: return "ok";
      case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: return "unable to get issuer certificate";
      case X509_V_ERR_UNABLE_TO_GET_CRL: return "unable to get certificate CRL";
      case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE: return "unable to decrypt certificate's signature";
      case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE: return "unable to decrypt CRL's signature";
      case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY: return "unable to decode issuer public key";
      case X509_V_ERR_CERT_SIGNATURE_FAILURE: return "certificate signature failure";
      case X509_V_ERR_CRL_SIGNATURE_FAILURE: return "CRL signature failure";
      case X509_V_ERR_CERT_NOT_YET_VALID: return "certificate is not yet valid";
      case X509_V_ERR_CERT_HAS_EXPIRED: return "certificate has expired";
      case X509_V_ERR_CRL_NOT_YET_VALID: return "CRL is not yet valid";
      case X509_V_ERR_CRL_HAS_EXPIRED: return "CRL has expired";
      case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD: return "format error in certificate's notBefore field";
      case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD: return "format error in certificate's notAfter field";
      case X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD: return "format error in CRL's lastUpdate field";
      case X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD: return "format error in CRL's nextUpdate field";
      case X509_V_ERR_OUT_OF_MEM: return "out of memory";
      case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: return "self-signed certificate";
      case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: return "self-signed certificate in certificate chain";
      case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: return "unable to get local issuer certificate";
      case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: return "unable to verify the first certificate";
      case X509_V_ERR_CERT_CHAIN_TOO_LONG: return "certificate chain too long";
      case X509_V_ERR_CERT_REVOKED: return "certificate revoked";
      case X509_V_ERR_PATH_LENGTH_EXCEEDED: return "path length constraint exceeded";
      case X509_V_ERR_INVALID_PURPOSE: return "unsuitable certificate purpose";
      case X509_V_ERR_CERT_UNTRUSTED: return "certificate not trusted";
      case X509_V_ERR_CERT_REJECTED: return "certificate rejected";
      case X509_V_ERR_SUBJECT_ISSUER_MISMATCH: return "subject issuer mismatch";
      case X509_V_ERR_AKID_SKID_MISMATCH: return "authority and subject key identifier mismatch";
      case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: return "authority and issuer serial number mismatch";
      case X509_V_ERR_KEYUSAGE_NO_CERTSIGN: return "key usage does not include certificate signing";
      case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER: return "unable to get CRL issuer certificate";
      case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION: return "unhandled critical extension";
      case X509_V_ERR_KEYUSAGE_NO_CRL_SIGN: return "key usage does not include CRL signing";
      case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION: return "unhandled critical CRL extension";
      case X509_V_ERR_INVALID_NON_CA: return "invalid non-CA certificate (has CA markings)";
      case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED: return "proxy path length constraint exceeded";
      case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE: return "key usage does not include digital signature";
      case X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED: return "proxy certificates not allowed, please set the appropriate flag";
      case X509_V_ERR_INVALID_EXTENSION: return "invalid or inconsistent certificate extension";
      case X509_V_ERR_INVALID_POLICY_EXTENSION: return "invalid or inconsistent certificate policy extension";
      case X509_V_ERR_NO_EXPLICIT_POLICY: return "no explicit policy";
      case X509_V_ERR_DIFFERENT_CRL_SCOPE: return "different CRL scope";
      case X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE: return "unsupported extension feature";
      case X509_V_ERR_UNNESTED_RESOURCE: return "RFC 3779 resource not subset of parent's resources";
      case X509_V_ERR_PERMITTED_VIOLATION: return "permitted subtree violation";
      case X509_V_ERR_EXCLUDED_VIOLATION: return "excluded subtree violation";
      case X509_V_ERR_SUBTREE_MINMAX: return "name constraints minimum and maximum not supported";
      case X509_V_ERR_APPLICATION_VERIFICATION: return "application verification failure";
      case X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE: return "unsupported name constraint type";
      case X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX: return "unsupported or invalid name constraint syntax";
      case X509_V_ERR_UNSUPPORTED_NAME_SYNTAX: return "unsupported or invalid name syntax";
      case X509_V_ERR_HOSTNAME_MISMATCH: return "hostname mismatch";
      case X509_V_ERR_IP_ADDRESS_MISMATCH: return "IP address mismatch";
      case X509_V_ERR_INVALID_CA: return "invalid CA certificate";
      default: return "unknown certificate verification error";
   }
}

long X509_get_version(const X509* cert)
{
   return cert ? cert->version : -1;
}

const ASN1_INTEGER* X509_get0_serialNumber(const X509* cert)
{
   return cert ? &cert->serial : NULL;
}

const ASN1_TIME* X509_get0_notBefore(const X509* cert)
{
   return cert ? &cert->from : NULL;
}

const ASN1_TIME* X509_get0_notAfter(const X509* cert)
{
   return cert ? &cert->to : NULL;
}

X509_NAME* X509_get_subject_name(const X509* cert)
{
   return cert ? (X509_NAME*)&cert->subject : NULL;
}

X509_NAME* X509_get_issuer_name(const X509* cert)
{
   return cert ? (X509_NAME*)&cert->issuer : NULL;
}

int X509_NAME_entry_count(const X509_NAME* name)
{
   return name ? name->count : 0;
}

int X509_NAME_get_index_by_NID(const X509_NAME* name, int nid, int lastpos)
{
   int i;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!OBJ_nid2obj(nid))
#else
   if (nid < NID_commonName || nid > NID_organizationalUnitName)
#endif
   {
      return -2;
   }
   if (name)
   {
      for (i = 0; i < name->count; i++)
      {
         if (i > lastpos && X509_NAME_get_entry(name, i)->nid == nid)
         {
            return i;
         }
      }
   }
   return -1;
}

X509_NAME_ENTRY* X509_NAME_get_entry(const X509_NAME* name, int position)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (name && name->full)
      return position >= 0 && position < name->count ? &name->full[position] : NULL;
#endif
   return name && position >= 0 && position < name->count ?
      (X509_NAME_ENTRY*)&name->entries[position] : NULL;
}

ASN1_STRING* X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY* entry)
{
   return entry ? (ASN1_STRING*)&entry->value : NULL;
}

int ASN1_STRING_length(const ASN1_STRING* value)
{
   return value ? value->length : 0;
}

const unsigned char* ASN1_STRING_get0_data(const ASN1_STRING* value)
{
   return value ? value->data : NULL;
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/*
 *   cryptography 44 CFFI interfaces over the immutable X509 snapshot.
 *   Parsing, reading and duplication work; interfaces that build or modify
 *   certificates, requests and CRLs fail with ERR_R_UNSUPPORTED.
 */

/* Length of the DER element at the start of in, header included. */
static size_t derElementLength(const unsigned char* in, long length, U8 tag)
{
   DerView view = {in, length > 0 ? (size_t)length : 0}, value;
   if (!in || length <= 0 || !takeElement(&view, tag, &value))
   {
      return 0;
   }
   return (size_t)(view.data - in);
}

X509* d2i_X509(X509** out, const unsigned char** in, long length)
{
   size_t total = in ? derElementLength(*in, length, 0x30) : 0;
   SharkSslCertInfo info;
   X509* cert = NULL;
   if (total && total <= 0xFFFFFFFFu &&
       !SharkSslCertInfo_parseCert(&info, *in, (U32)total) && info.certificateDERLen == total)
   {
      cert = SharkSslOsslX509_fromCertInfo(&info, 1);
   }
   if (!cert)
   {
      ERR_raise(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   *in += total;
   if (out)
   {
      X509_free(*out);
      *out = cert;
   }
   return cert;
}

X509* X509_dup(X509* cert)
{
   const unsigned char* der;
   if (!cert || !cert->certificate.len || cert->certificate.len > LONG_MAX)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   der = cert->certificate.data;
   return d2i_X509(NULL, &der, (long)cert->certificate.len);
}

X509* X509_new(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(X509*);
}

int X509_set_version(X509* cert, long version)
{
   (void)cert; (void)version;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_set_pubkey(X509* cert, EVP_PKEY* key)
{
   (void)cert; (void)key;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_set_serialNumber(X509* cert, ASN1_INTEGER* serial)
{
   (void)cert; (void)serial;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_set_subject_name(X509* cert, X509_NAME* name)
{
   (void)cert; (void)name;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_set_issuer_name(X509* cert, X509_NAME* name)
{
   (void)cert; (void)name;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_sign(X509* cert, EVP_PKEY* key, const EVP_MD* md)
{
   (void)cert; (void)key; (void)md;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_add_ext(X509* cert, X509_EXTENSION* ext, int location)
{
   (void)cert; (void)ext; (void)location;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_get_ext_count(const X509* cert)
{
   return cert ? cert->extCount : 0;
}

/* OpenSSL: UTCTime for 1950-2049, GeneralizedTime otherwise. */
ASN1_TIME* X509_gmtime_adj(ASN1_TIME* value, long adjust)
{
   time_t now = time(NULL) + (time_t)adjust;
   struct tm date;
   char text[64];
   ASN1_TIME* result = value;
   if (!gmtime_r(&now, &date))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   int year = date.tm_year + 1900;
   if (year >= 1950 && year < 2050)
   {
      snprintf(text, sizeof(text), "%02d%02d%02d%02d%02d%02dZ", year % 100, date.tm_mon + 1,
               date.tm_mday, date.tm_hour, date.tm_min, date.tm_sec);
   }
   else
   {
      snprintf(text, sizeof(text), "%04d%02d%02d%02d%02d%02dZ", year, date.tm_mon + 1,
               date.tm_mday, date.tm_hour, date.tm_min, date.tm_sec);
   }
   if (!result && !(result = ASN1_TIME_new()))
   {
      return NULL;
   }
   if (!ASN1_TIME_set_string(result, text))
   {
      if (!value)
      {
         ASN1_TIME_free(result);
      }
      return NULL;
   }
   return result;
}

ASN1_TIME* X509_getm_notBefore(const X509* cert)
{
   return cert ? (ASN1_TIME*)&cert->from : NULL;
}

ASN1_TIME* X509_getm_notAfter(const X509* cert)
{
   return cert ? (ASN1_TIME*)&cert->to : NULL;
}

const X509_ALGOR* X509_get0_tbs_sigalg(const X509* cert)
{
   return cert && cert->tbsSigalg.algorithm ? &cert->tbsSigalg : NULL;
}

/* The snapshot keeps the algorithm OID only: the parameter type is reported
   as V_ASN1_UNDEF and no parameter value is returned. */
void X509_ALGOR_get0(const ASN1_OBJECT** object, int* type, const void** value, const X509_ALGOR* algorithm)
{
   if (object)
   {
      *object = algorithm ? algorithm->algorithm : NULL;
   }
   if (type)
   {
      *type = V_ASN1_UNDEF;
      if (value)
      {
         *value = NULL;
      }
   }
}

X509_EXTENSION* X509_EXTENSION_dup(X509_EXTENSION* ext)
{
   X509_EXTENSION* copy;
   U8* bytes;
   if (!ext || !ext->der.data || !ext->der.len || ext->der.len > SIZE_MAX - sizeof(*copy))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   if (!(copy = OPENSSL_malloc(sizeof(*copy) + ext->der.len)))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   bytes = (U8*)(copy + 1);
   memcpy(bytes, ext->der.data, ext->der.len);
   *copy = *ext;
   copy->der.data = bytes;
   copy->oid.data = bytes + (ext->oid.data - ext->der.data);
   copy->data.data = bytes + (ext->data.data - ext->der.data);
   copy->owned = 1;
   setExtensionObjects(copy);
   return copy;
}

void X509_EXTENSION_free(X509_EXTENSION* ext)
{
   /* Extensions of a certificate belong to it; only duplicates are freed. */
   if (ext && ext->owned)
   {
      OPENSSL_free(ext);
   }
}

ASN1_OBJECT* X509_EXTENSION_get_object(X509_EXTENSION* ext)
{
   return ext ? &ext->object : NULL;
}

ASN1_OCTET_STRING* X509_EXTENSION_get_data(X509_EXTENSION* ext)
{
   return ext ? &ext->value : NULL;
}

int X509_EXTENSION_get_critical(const X509_EXTENSION* ext)
{
   return ext ? ext->critical : 0;
}

void* X509V3_EXT_d2i(X509_EXTENSION* ext)
{
   X509 view;
   if (!ext || !ext->der.data)
   {
      return NULL;
   }
   memset(&view, 0, sizeof(view));
   view.extensions = ext->der;
   return X509_get_ext_d2i(&view, OBJ_obj2nid(&ext->object), NULL, NULL);
}

void X509V3_set_ctx(X509V3_CTX* ctx, X509* issuer, X509* subject, X509_REQ* req, X509_CRL* crl, int flags)
{
   if (ctx)
   {
      ctx->issuer_cert = issuer;
      ctx->subject_cert = subject;
      ctx->subject_req = req;
      ctx->crl = crl;
      ctx->flags = flags;
   }
}

void X509V3_set_ctx_nodb(X509V3_CTX* ctx)
{
   if (ctx)
   {
      ctx->db = NULL;
      ctx->db_meth = NULL;
   }
}

X509_EXTENSION* X509V3_EXT_nconf(CONF* conf, X509V3_CTX* ctx, const char* name, const char* value)
{
   (void)conf; (void)ctx; (void)name; (void)value;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_EXTENSION*);
}

X509_NAME* X509_NAME_new(void)
{
   X509_NAME* name = OPENSSL_zalloc(sizeof(*name));
   if (!name)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
   }
   return name;
}

/* Only names returned by X509_NAME_new and d2i_X509_NAME are owned by the
   caller; names of a certificate belong to it. */
void X509_NAME_free(X509_NAME* name)
{
   if (name)
   {
      OPENSSL_free(name->full);
      OPENSSL_free(name);
   }
}

X509_NAME* d2i_X509_NAME(X509_NAME** out, const unsigned char** in, long length)
{
   size_t total = in ? derElementLength(*in, length, 0x30) : 0;
   X509_NAME* name;
   if (!total || total > SIZE_MAX - sizeof(*name))
   {
      ERR_raise(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   if (!(name = OPENSSL_zalloc(sizeof(*name) + total)))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memcpy(name + 1, *in, total);
   name->der.data = (const U8*)(name + 1);
   name->der.len = total;
   if (!setNameTypes(name))
   {
      X509_NAME_free(name);
      ERR_raise(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   *in += total;
   if (out)
   {
      X509_NAME_free(*out);
      *out = name;
   }
   return name;
}

void X509_NAME_ENTRY_free(X509_NAME_ENTRY* entry)
{
   /* No interface hands out owned entries. */
   (void)entry;
}

int X509_NAME_add_entry_by_NID(X509_NAME* name, int nid, int type, const unsigned char* bytes,
                               int length, int location, int set)
{
   (void)name; (void)nid; (void)type; (void)bytes; (void)length; (void)location; (void)set;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

X509_NAME_ENTRY* X509_NAME_delete_entry(X509_NAME* name, int location)
{
   (void)name; (void)location;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_NAME_ENTRY*);
}

/* Certificate requests: not available. */
X509_REQ* X509_REQ_new(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(X509_REQ*);
}

void X509_REQ_free(X509_REQ* req)
{
   (void)req;
}

int X509_REQ_set_version(X509_REQ* req, long version)
{
   (void)req; (void)version;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

long X509_REQ_get_version(const X509_REQ* req)
{
   (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(long);
}

int X509_REQ_set_pubkey(X509_REQ* req, EVP_PKEY* key)
{
   (void)req; (void)key;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

EVP_PKEY* X509_REQ_get_pubkey(X509_REQ* req)
{
   (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(EVP_PKEY*);
}

X509_NAME* X509_REQ_get_subject_name(const X509_REQ* req)
{
   (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_NAME*);
}

int X509_REQ_sign(X509_REQ* req, EVP_PKEY* key, const EVP_MD* md)
{
   (void)req; (void)key; (void)md;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* OpenSSL: -1 on error, 0 on a bad signature. */
int X509_REQ_verify(X509_REQ* req, EVP_PKEY* key)
{
   (void)req; (void)key;
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return -1;
}

int X509_REQ_print_ex(BIO* bio, X509_REQ* req, unsigned long nameFlags, unsigned long skip)
{
   (void)bio; (void)req; (void)nameFlags; (void)skip;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_REQ_add_extensions(X509_REQ* req, X509_EXTENSIONS* extensions)
{
   (void)req; (void)extensions;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

X509_EXTENSIONS* X509_REQ_get_extensions(X509_REQ* req)
{
   (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_EXTENSIONS*);
}

int i2d_X509_REQ_bio(BIO* bio, X509_REQ* req)
{
   (void)bio; (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

X509_REQ* d2i_X509_REQ_bio(BIO* bio, X509_REQ** out)
{
   (void)bio; (void)out;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_REQ*);
}

/* Revoked entries and CRLs: not available. */
X509_REVOKED* X509_REVOKED_new(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(X509_REVOKED*);
}

void X509_REVOKED_free(X509_REVOKED* revoked)
{
   (void)revoked;
}

X509_REVOKED* X509_REVOKED_dup(X509_REVOKED* revoked)
{
   (void)revoked;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_REVOKED*);
}

int X509_REVOKED_set_serialNumber(X509_REVOKED* revoked, ASN1_INTEGER* serial)
{
   (void)revoked; (void)serial;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_REVOKED_set_revocationDate(X509_REVOKED* revoked, ASN1_TIME* date)
{
   (void)revoked; (void)date;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

const ASN1_INTEGER* X509_REVOKED_get0_serialNumber(const X509_REVOKED* revoked)
{
   (void)revoked;
   return SHARKSSL_OSSL_UNAVAILABLE(const ASN1_INTEGER*);
}

const ASN1_TIME* X509_REVOKED_get0_revocationDate(const X509_REVOKED* revoked)
{
   (void)revoked;
   return SHARKSSL_OSSL_UNAVAILABLE(const ASN1_TIME*);
}

int X509_REVOKED_get_ext_count(const X509_REVOKED* revoked)
{
   (void)revoked;
   return 0;
}

X509_EXTENSION* X509_REVOKED_get_ext(const X509_REVOKED* revoked, int index)
{
   (void)revoked; (void)index;
   return NULL;
}

X509_EXTENSION* X509_REVOKED_delete_ext(X509_REVOKED* revoked, int index)
{
   (void)revoked; (void)index;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_EXTENSION*);
}

int X509_REVOKED_add1_ext_i2d(X509_REVOKED* revoked, int nid, void* value, int critical, unsigned long flags)
{
   (void)revoked; (void)nid; (void)value; (void)critical; (void)flags;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* OpenSSL returns -1 for a NULL stack; no stack of revoked entries exists. */
int sk_X509_REVOKED_num(const STACK_OF(X509_REVOKED)* stack)
{
   (void)stack;
   return -1;
}

X509_REVOKED* sk_X509_REVOKED_value(const STACK_OF(X509_REVOKED)* stack, int index)
{
   (void)stack; (void)index;
   return NULL;
}

X509_CRL* X509_CRL_new(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(X509_CRL*);
}

X509_CRL* d2i_X509_CRL_bio(BIO* bio, X509_CRL** out)
{
   (void)bio; (void)out;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_CRL*);
}

int i2d_X509_CRL_bio(BIO* bio, X509_CRL* crl)
{
   (void)bio; (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_add0_revoked(X509_CRL* crl, X509_REVOKED* revoked)
{
   (void)crl; (void)revoked;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_print(BIO* bio, X509_CRL* crl)
{
   (void)bio; (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_set_issuer_name(X509_CRL* crl, X509_NAME* name)
{
   (void)crl; (void)name;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_set_version(X509_CRL* crl, long version)
{
   (void)crl; (void)version;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_set1_lastUpdate(X509_CRL* crl, const ASN1_TIME* value)
{
   (void)crl; (void)value;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_set1_nextUpdate(X509_CRL* crl, const ASN1_TIME* value)
{
   (void)crl; (void)value;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_sign(X509_CRL* crl, EVP_PKEY* key, const EVP_MD* md)
{
   (void)crl; (void)key; (void)md;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int X509_CRL_sort(X509_CRL* crl)
{
   (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

X509_NAME* X509_CRL_get_issuer(const X509_CRL* crl)
{
   (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_NAME*);
}

STACK_OF(X509_REVOKED)* X509_CRL_get_REVOKED(X509_CRL* crl)
{
   (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(STACK_OF(X509_REVOKED)*);
}

int PEM_write_bio_X509_CRL(BIO* bio, X509_CRL* crl)
{
   (void)bio; (void)crl;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

X509_REQ* PEM_read_bio_X509_REQ(BIO* bio, X509_REQ** out, pem_password_cb* callback, void* arg)
{
   (void)bio; (void)out; (void)callback; (void)arg;
   return SHARKSSL_OSSL_UNAVAILABLE(X509_REQ*);
}

int PEM_write_bio_X509_REQ(BIO* bio, X509_REQ* req)
{
   (void)bio; (void)req;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}
#endif

#if SHARKSSL_OSSL_HAS_PEM_FILES
/* ===== src/SharkSslOsslTlsFiles.c ===== */

/*
 *   Optional host PEM file front end.
 */

static int printToFile(const char* line, size_t length, void* file)
{
   return fwrite(line, 1, length, (FILE*)file) == length;
}

void ERR_print_errors_fp(FILE* file)
{
   if (file)
   {
      ERR_print_errors_cb(printToFile, file);
   }
}

#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
static int loadAuthorityFile(SSL_CTX* ctx, char* text, size_t size)
{
   if (!strstr(text, "PRIVATE KEY-----"))
      return SharkSslOsslTls_loadPem(ctx, text, SharkSslOsslPem_Authorities);
   BIO* input = BIO_new_mem_buf(text, (int)size);
   BIO* certs = BIO_new(BIO_s_mem());
   int ok = 0;
   while (input && certs && !BIO_eof(input))
   {
      char *label, *header;
      unsigned char* der;
      long length;
      if (!PEM_read_bio(input, &label, &header, &der, &length))
      {
         if (BIO_eof(input) && ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE)
         {
            ERR_clear_error();
            break;
         }
         goto done;
      }
      int allowed = !strcmp(label, "CERTIFICATE") ?
         PEM_write_bio(certs, label, "", der, length) :
         (!strcmp(label, "PRIVATE KEY") || !strcmp(label, "RSA PRIVATE KEY") ||
          !strcmp(label, "EC PRIVATE KEY") || !strcmp(label, "ENCRYPTED PRIVATE KEY"));
      OPENSSL_clear_free(der, (size_t)length);
      OPENSSL_free(header);
      OPENSSL_free(label);
      if (!allowed)
      {
         ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
         goto done;
      }
   }
   if (certs)
   {
      char* pem;
      long len = BIO_get_mem_data(certs, &pem);
      if (len > 0) ok = SharkSslOssl_SSL_CTX_load_verify_pem(ctx, pem, (size_t)len);
   }
done:
   BIO_free(input);
   BIO_free(certs);
   return ok;
}
#endif

static int load(SSL_CTX* ctx, const char* path, SharkSslOsslPemType type)
{
   FILE* file;
   char* data;
   long length;
   int result = 0;
   if (!ctx || !path)
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   file = fopen(path, "rb");
   if (!file)
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
      return 0;
   }
   if (fseek(file, 0, SEEK_END) || (length = ftell(file)) <= 0 ||
       (unsigned long)length > (type == SharkSslOsslPem_Authorities ?
                               SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT : SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT) ||
#if SIZE_MAX <= SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT
       (unsigned long)length >= SIZE_MAX ||
#endif
       fseek(file, 0, SEEK_SET))
   {
      fclose(file);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
      return 0;
   }
   data = (char*)SHARKSSL_OSSL_MALLOC((size_t)length + 1);
   if (!data)
   {
      fclose(file);
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return 0;
   }
   if (fread(data, 1, (size_t)length, file) == (size_t)length &&
       fgetc(file) == EOF && !ferror(file) && !memchr(data, 0, (size_t)length))
   {
      data[length] = 0;
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      if (type == SharkSslOsslPem_Authorities)
         result = loadAuthorityFile(ctx, data, (size_t)length);
      else
#endif
         result = SharkSslOsslTls_loadPem(ctx, data, type);
   }
   else
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   sharkssl_clear(data, (U32)length + 1);
   SHARKSSL_OSSL_FREE(data);
   fclose(file);
   return result;
}

int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* file, int type)
{
   if (type != SSL_FILETYPE_PEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Certificate);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* file)
{
   return load(ctx, file, SharkSslOsslPem_Chain);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* file, int type)
{
   if (type != SSL_FILETYPE_PEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Key);
}

int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* file)
{
   return load(ctx, file, SharkSslOsslPem_Authorities);
}

int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* file, const char* directory)
{
   if (directory)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Authorities);
}

#if SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS && !SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   const char* file = NULL;
#ifdef SHARKSSL_OSSL_TRUST_GETENV
   const char* directory;
#endif
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#ifdef SHARKSSL_OSSL_TRUST_GETENV
   directory = SHARKSSL_OSSL_TRUST_GETENV("SSL_CERT_DIR");
   if (directory && *directory)
   {
      /* A file cannot supply the additional issuers requested by a directory. */
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
   }
   file = SHARKSSL_OSSL_TRUST_GETENV("SSL_CERT_FILE");
#endif
#ifdef SHARKSSL_OSSL_DEFAULT_CA_FILE
   if (!file)
   {
      file = SHARKSSL_OSSL_DEFAULT_CA_FILE;
   }
#endif
   if (!file || !*file)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
   }
   return SSL_CTX_load_verify_file(ctx, file);
}
#endif

#endif
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
/* ===== src/SharkSslOsslTlsInspect.c ===== */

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
   if (!chain)
   {
      return 0;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   int depth = 0;
#endif
   for (const SharkSslCertInfo* cert = leaf; cert; cert = cert->parent)
   {
      X509* copy = SharkSslOsslX509_fromCertInfo(cert, cert == leaf);
      if (!copy || !sk_X509_push(chain, copy))
      {
         X509_free(copy);
         sk_X509_pop_free(chain, X509_free);
         return 0;
      }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      /* With an overridden depth error, verification stopped at this issuer. */
      if (ssl->controls.verifyDepth >= 0 && depth > ssl->controls.verifyDepth)
      {
         break;
      }
      ++depth;
#endif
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* Sessions exist only as metadata of a completed handshake: they cannot be
   resumed, serialized or built from parts. */
SSL_SESSION* SSL_SESSION_new(void)
{
   SSL_SESSION* session = OPENSSL_zalloc(sizeof(*session));
   if (!session)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
   }
   return session;
}
/* OpenSSL returns the session the connection owns, or NULL before one exists. */
SSL_SESSION* SSL_get_session(const SSL* ssl)
{
   SSL* self = (SSL*)ssl;
   if (!self || !self->ready)
   {
      return NULL;
   }
   if (!self->session)
   {
      self->session = SSL_get1_session(self);
   }
   return self->session;
}
/* The master secret is not exported: report an empty one. */
size_t SSL_SESSION_get_master_key(const SSL_SESSION* session, unsigned char* out, size_t outLen)
{
   (void)session; (void)out; (void)outLen;
   return 0;
}
uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION* session)
{
   (void)session;
   return 0;
}
int SSL_SESSION_set1_master_key(SSL_SESSION* session, const unsigned char* key, size_t length)
{
   (void)session; (void)key; (void)length;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
int SSL_SESSION_set_cipher(SSL_SESSION* session, const SSL_CIPHER* cipher)
{
   (void)session; (void)cipher;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
int SSL_SESSION_set_protocol_version(SSL_SESSION* session, int version)
{
   (void)session; (void)version;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
SSL_SESSION* d2i_SSL_SESSION(SSL_SESSION** out, const unsigned char** in, long length)
{
   (void)out; (void)in; (void)length;
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return NULL;
}
int i2d_SSL_SESSION(SSL_SESSION* session, unsigned char** out)
{
   (void)session; (void)out;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
#endif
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
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
/* ===== src/SharkSslOsslTlsTrace.c ===== */

static void report(SSL* ssl, U8 sending, U8 type, const U8* data, size_t length)
{
   SharkSslOsslTrace* e = &ssl->trace;
   int version = SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3) == ssl->native->minor ? TLS1_3_VERSION : TLS1_2_VERSION;
   if (SHARKSSL_CONTENT_TYPE_HANDSHAKE == type && length >= SHARKSSL_HANDSHAKE_HEADER_SIZE &&
       SHARKSSL_HANDSHAKETYPE_FINISHED == data[0] && length - SHARKSSL_HANDSHAKE_HEADER_SIZE <= sizeof(e->finished[0]))
   {
      e->finishedLen[sending] = (U8)(length - SHARKSSL_HANDSHAKE_HEADER_SIZE);
      memcpy(e->finished[sending], data + SHARKSSL_HANDSHAKE_HEADER_SIZE, e->finishedLen[sending]);
   }
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (!sending && type == SHARKSSL_CONTENT_TYPE_HANDSHAKE)
      SharkSslOsslTls_observeHandshake(ssl, version, data, length);
#endif
   if (e->message)
   {
      e->message(sending, version, type, data, length, ssl, e->messageArg);
   }
   if (SHARKSSL_CONTENT_TYPE_ALERT == type && 2 == length && ssl->ctx->infoCallback)
   {
      ssl->ctx->infoCallback(ssl, SSL_CB_ALERT | (sending ? SSL_CB_WRITE : SSL_CB_READ), (data[0] << 8) | data[1]);
   }
}


static size_t messageSize(const U8* data)
{
   return SHARKSSL_HANDSHAKE_HEADER_SIZE + ((size_t)data[1] << 16) + ((size_t)data[2] << 8) + data[3];
}


/* The record layer may split a handshake header or concatenate messages. */
static void record(SSL* ssl, U8 sending, U8 type, const U8* data, size_t length)
{
   SharkSslOsslFragment* f = &ssl->trace.fragment[sending];
   if (type != SHARKSSL_CONTENT_TYPE_HANDSHAKE)
   {
      if (SHARKSSL_CONTENT_TYPE_ALERT == type || SHARKSSL_CONTENT_TYPE_CHANGE_CIPHER_SPEC == type)
      {
         report(ssl, sending, type, data, length);
      }
      return;
   }
   while (length && !ssl->trace.traceError)
   {
      size_t take;
      if (!f->used && length >= sizeof(f->header) && messageSize(data) <= length)
      {
         take = messageSize(data);
         report(ssl, sending, type, data, take);
         data += take;
         length -= take;
         continue;
      }
      while (length && f->used < sizeof(f->header))
      {
         f->header[f->used++] = *data++;
         length--;
      }
      if (f->used < sizeof(f->header))
      {
         return;
      }
      if (!f->message)
      {
         f->length = messageSize(f->header);
         if (f->length > SHARKSSL_MAX_HANDSHAKE_LENGTH + sizeof(f->header) ||
             !(f->message = (U8*)SHARKSSL_OSSL_MALLOC(f->length)))
         {
            ssl->trace.traceError = 1;
            return;
         }
         memcpy(f->message, f->header, sizeof(f->header));
      }
      take = f->length - f->used;
      if (take > length)
      {
         take = length;
      }
      memcpy(f->message + f->used, data, take);
      f->used += (unsigned)take;
      data += take;
      length -= take;
      if (f->used == f->length)
      {
         report(ssl, sending, type, f->message, f->length);
         SHARKSSL_OSSL_FREE(f->message);
         memset(f, 0, sizeof(*f));
      }
   }
}


void SharkSslOsslTrace_protocol(void* arg, U8 sending, U8 type, const U8* data, U32 length)
{
   SSL* ssl = (SSL*)arg;
   SharkSslOsslTrace* e = &ssl->trace;
   SharkSslOsslRecord* item;
   if (!sending)
   {
      record(ssl, 0, type, data, length);
      return;
   }
   /* A flight can contain both cleartext and encrypted records. Keep only
      authenticated protocol plaintext until the BIO accepts the whole flight. */
   item = (SharkSslOsslRecord*)SHARKSSL_OSSL_MALLOC(sizeof(*item) + length);
   if (!item)
   {
      e->traceError = 1;
      return;
   }
   item->next = NULL;
   item->length = length;
   item->type = type;
   memcpy(item + 1, data, length);
   if (e->last)
   {
      e->last->next = item;
   }
   else
   {
      e->first = item;
   }
   e->last = item;
}


void SharkSslOsslTrace_sent(SSL* ssl, const U8* data, size_t length)
{
   SharkSslOsslTrace* e = &ssl->trace;
   while (length >= SHARKSSL_RECORD_HEADER_SIZE)
   {
      U8 type = data[0];
      size_t size = ((size_t)data[3] << 8) + data[4];
      int tls13 = SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3) == ssl->native->minor;
      data += SHARKSSL_RECORD_HEADER_SIZE;
      length -= SHARKSSL_RECORD_HEADER_SIZE;
      if (size > length)
      {
         e->traceError = 1;
         return;
      }
      if ((tls13 && SHARKSSL_CONTENT_TYPE_APPLICATION_DATA == type) ||
          (!tls13 && e->protectedWrite && type != SHARKSSL_CONTENT_TYPE_APPLICATION_DATA))
      {
         SharkSslOsslRecord* item = e->first;
         if (item)
         {
            record(ssl, 1, item->type, (const U8*)(item + 1), item->length);
            e->first = item->next;
            if (!e->first)
            {
               e->last = NULL;
            }
            SHARKSSL_OSSL_FREE(item);
         }
      }
      else
      {
         record(ssl, 1, type, data, size);
         if (SHARKSSL_CONTENT_TYPE_CHANGE_CIPHER_SPEC == type)
         {
            e->protectedWrite = 1;
         }
      }
      data += size;
      length -= size;
   }
   if (length)
   {
      e->traceError = 1;
   }
}


void SharkSslOsslTrace_reset(SharkSslOsslTrace* e)
{
   while (e->first)
   {
      SharkSslOsslRecord* item = e->first;
      e->first = item->next;
      SHARKSSL_OSSL_FREE(item);
   }
   e->last = NULL;
   SHARKSSL_OSSL_FREE(e->fragment[0].message);
   SHARKSSL_OSSL_FREE(e->fragment[1].message);
   memset(e->fragment, 0, sizeof(e->fragment));
   sharkssl_clear(e->finished, sizeof(e->finished));
   memset(e->finishedLen, 0, sizeof(e->finishedLen));
   e->protectedWrite = e->traceError = 0;
}


size_t SharkSslOsslTrace_finished(const SSL* ssl, void* data, size_t capacity, int sending)
{
   size_t length = ssl ? ssl->trace.finishedLen[sending] : 0;
   if (length && data)
   {
      memcpy(data, ssl->trace.finished[sending], capacity < length ? capacity : length);
   }
   return length;
}


#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
void SharkSslOsslTrace_attach(SSL* ssl)
{
   ssl->native->protocolMessage = SharkSslOsslTrace_protocol;
   ssl->native->protocolMessageArg = ssl;
}
#endif

#endif
#if SHARKSSL_OSSL_ENABLE_SOCKET
/* ===== transport/SharkSslOsslSocket.c ===== */

/*
 *   Hosted socket attachment.
 */

typedef struct
{
   int fd;
   int eof;
   U16 payloadLeft;
   U8 headerUsed;
   U8 header[5];
} SharkSslOsslSocket;

static int
socketRetry(void)
{
   #ifdef _WIN32
   int error = WSAGetLastError();
   return error == WSAEWOULDBLOCK || error == WSAEINTR;
   #else
   return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
   #endif
}

static int
socketRead(BIO* bio, char* data, int size)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   int count;
   BIO_clear_retry_flags(bio);
   if (!size || socket->eof)
   {
      return 0;
   }
   count = (int)recv(socket->fd, data, size, 0);
   if (count < 0 && socketRetry())
   {
      BIO_set_retry_read(bio);
   }
   else if (count == 0)
   {
      socket->eof = 1;
   }
   return count;
}

static int
socketWrite(BIO* bio, const char* data, int size)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   int count;
   BIO_clear_retry_flags(bio);
   #ifdef MSG_NOSIGNAL
   count = (int)send(socket->fd, data, size, MSG_NOSIGNAL);
   #else
   count = (int)send(socket->fd, data, size, 0);
   #endif
   if (count < 0 && socketRetry())
   {
      BIO_set_retry_write(bio);
   }
   return count;
}

static void
socketReleaseFd(BIO* bio, SharkSslOsslSocket* socket)
{
   if (socket->fd >= 0 && BIO_get_init(bio) && BIO_get_shutdown(bio) == BIO_CLOSE)
   {
      #ifdef _WIN32
      closesocket(socket->fd);
      #else
      close(socket->fd);
      #endif
   }
}

static long
socketCtrl(BIO* bio, int command, long value, void* ptr)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   switch (command)
   {
      case BIO_C_GET_FD:
         if (!BIO_get_init(bio))
         {
            return -1;
         }
         if (ptr)
         {
            *(int*)ptr = socket->fd;
         }
         return socket->fd;
      case BIO_C_SET_FD:
         if (!ptr || *(int*)ptr < 0 || (value != BIO_CLOSE && value != BIO_NOCLOSE))
         {
            return 0;
         }
         socketReleaseFd(bio, socket);
         BIO_clear_retry_flags(bio);
         memset(socket, 0, sizeof(*socket));
         socket->fd = *(int*)ptr;
         BIO_set_shutdown(bio, (int)value);
         BIO_set_init(bio, 1);
         return 1;
      case BIO_CTRL_EOF:
         return socket->eof;
      case BIO_CTRL_FLUSH:
         return 1;
      case BIO_CTRL_GET_CLOSE:
         return BIO_get_shutdown(bio);
      case BIO_CTRL_SET_CLOSE:
         if (value != BIO_CLOSE && value != BIO_NOCLOSE)
         {
            return 0;
         }
         BIO_set_shutdown(bio, (int)value);
         return 1;
      default:
         return 0;
   }
}

static int
socketCreate(BIO* bio)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)SHARKSSL_OSSL_MALLOC(sizeof(*socket));
   if (!socket)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   memset(socket, 0, sizeof(*socket));
   socket->fd = -1;
   BIO_set_data(bio, socket);
   return 1;
}

static int
socketDestroy(BIO* bio)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   if (socket)
   {
      socketReleaseFd(bio, socket);
      SHARKSSL_OSSL_FREE(socket);
   }
   return 1;
}

static const BIO_METHOD socketMethod = {
   BIO_TYPE_SOCKET, "socket", 0, NULL, NULL, socketCtrl, socketCreate, socketDestroy,
   NULL, socketRead, socketWrite
};

static size_t
recordBytesLeft(const SharkSslOsslSocket* socket)
{
   return socket->payloadLeft ? socket->payloadLeft : sizeof(socket->header) - socket->headerUsed;
}

/* During the handshake, read the available peer flight as before. On Winsock
   leaving its tail unread can reset TCP when a caller closes immediately
   after a certificate rejection, losing the fatal alert. Track framing even
   here because the last handshake read can end partway into another record.
   Once established, leave the next record on the socket so it wakes a caller
   waiting in select/poll after the current plaintext has been consumed. */
int
SharkSslOsslTls_readInput(SSL* ssl, U8* data, size_t size, size_t* received)
{
   BIO* bio = ssl->rbio;
   SharkSslOsslSocket* socket;
   size_t left, part;
   if (!bio || bio->method != &socketMethod)
   {
      return BIO_read_ex(bio, data, size, received);
   }
   socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   part = recordBytesLeft(socket);
   if (ssl->ready && size > part
#if SHARKSSL_OSSL_ENABLE_COMPAT11
       && !ssl->readAhead
#endif
      )
   {
      size = part;
   }
   if (!BIO_read_ex(bio, data, size, received))
   {
      return 0;
   }
   left = *received;
   while (left)
   {
      if (part > left)
      {
         part = left;
      }
      if (socket->payloadLeft)
      {
         socket->payloadLeft -= (U16)part;
      }
      else
      {
         memcpy(socket->header + socket->headerUsed, data, part);
         socket->headerUsed += (U8)part;
         if (socket->headerUsed == sizeof(socket->header))
         {
            /* Only the length bounds recv. SharkSSL validates the record. */
            socket->payloadLeft = (U16)((socket->header[3] << 8) | socket->header[4]);
            socket->headerUsed = 0;
         }
      }
      left -= part;
      data += part;
      part = recordBytesLeft(socket);
   }
   return 1;
}

const BIO_METHOD*
BIO_s_socket(void)
{
   return &socketMethod;
}

BIO*
BIO_new_socket(int fd, int closeFlag)
{
   BIO* bio = BIO_new(&socketMethod);
   if (bio && BIO_set_fd(bio, fd, closeFlag) != 1)
   {
      BIO_free(bio);
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   return bio;
}

int
SSL_get_rfd(const SSL* ssl)
{
   BIO* bio = SSL_get_rbio(ssl);
   return bio && (BIO_method_type(bio) & BIO_TYPE_DESCRIPTOR) ? (int)BIO_get_fd(bio, NULL) : -1;
}

int
SSL_get_wfd(const SSL* ssl)
{
   BIO* bio = SSL_get_wbio(ssl);
   return bio && (BIO_method_type(bio) & BIO_TYPE_DESCRIPTOR) ? (int)BIO_get_fd(bio, NULL) : -1;
}

int
SSL_set_fd(SSL* ssl, int fd)
{
   BIO* bio;
   if (!ssl || ssl->started || fd < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   bio = BIO_new_socket(fd, BIO_NOCLOSE);
   if (!bio)
   {
      return 0;
   }
   /* Commit both directions together only after the new BIO is usable. */
   SSL_set_bio(ssl, bio, bio);
   return 1;
}

#endif
#endif

#if SHARKSSL_OSSL_ENABLE_COMPAT11
/* ===== src/SharkSslOsslCompat11.c ===== */

static int seeded;
static pthread_once_t rngOnce = PTHREAD_ONCE_INIT;
static void seedRng(void)
{
   U8 seed[48];
   size_t offset = 0;
   while (offset != sizeof(seed))
   {
      ssize_t n = getrandom(seed + offset, sizeof(seed) - offset, 0);
      if (n > 0)
      {
         offset += (size_t)n;
      }
      else if (n >= 0 || errno != EINTR)
      {
         break;
      }
   }
   seeded = offset == sizeof(seed) && !sharkssl_entropyEx(seed, sizeof(seed));
   sharkssl_clear(seed, sizeof(seed));
}
int OPENSSL_init_crypto(unsigned long flags, const void* settings)
{
   return !(flags & ~(OPENSSL_INIT_LOAD_CONFIG | OPENSSL_INIT_LOAD_CRYPTO_STRINGS)) && !settings && !pthread_once(&rngOnce, seedRng) && seeded;
}
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
int RAND_status(void)
{
   return OPENSSL_init_crypto(0, NULL);
}


void RAND_add(const void* buf, int count, double entropy)
{
   (void)entropy;
   if (buf && count > 0 && RAND_status())
   {
      sharkssl_entropyEx((const U8*)buf, (U32)count);
   }
}
#endif


unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags)
{
   if (file)
   {
      *file = "";
   }
   if (line)
   {
      *line = 0;
   }
   if (data)
   {
      *data = "";
   }
   if (flags)
   {
      *flags = 0;
   }
   return ERR_get_error();
}
static int sslIo(BIO* bio, void* data, int count, int writing)
{
   SSL* ssl = BIO_get_data(bio);
   BIO_clear_retry_flags(bio);
   int n = writing ? SSL_write(ssl, data, count) : SSL_read(ssl, data, count);
   if (n <= 0)
   {
      int err = SSL_get_error(ssl, n);
      if (err == SSL_ERROR_WANT_READ)
      {
         BIO_set_retry_read(bio);
      }
      else if (err == SSL_ERROR_WANT_WRITE)
      {
         BIO_set_retry_write(bio);
      }
      else if (err == SSL_ERROR_ZERO_RETURN)
      {
         return 0;
      }
      return -1;
   }
   return n;
}
static int sslRead(BIO* b, char* out, int n)
{
   return sslIo(b, out, n, 0);
}
static int sslWrite(BIO* b, const char* in, int n)
{
   return sslIo(b, (void*)in, n, 1);
}
static int sslDestroy(BIO* b)
{
   if (b->shutdown)
   {
      SSL_free((SSL*)b->data);
   }
   return 1;
}
const BIO_METHOD* BIO_f_ssl(void)
{
   static const BIO_METHOD method = {0x0207, "ssl",      0,    NULL,    NULL,    NULL,
                                     NULL,   sslDestroy, NULL, sslRead, sslWrite};
   return &method;
}
long BIO_set_ssl(BIO* b, SSL* ssl, int closeFlag)
{
   if (!b || b->method != BIO_f_ssl() || !ssl)
   {
      return 0;
   }
   if (b->data != ssl)
   {
      sslDestroy(b);
   }
   b->data = ssl;
   b->shutdown = closeFlag;
   b->initialized = 1;
   return 1;
}
void SSL_CTX_set_security_level(SSL_CTX* ctx, int level)
{
   if (ctx)
   {
      ctx->controls.securityLevel = level;
   }
}
int SSL_CTX_set1_groups(SSL_CTX* ctx, const int* groups, size_t count)
{
   /* The native classical group list is fixed at build time. Only accept the
      single-group profile whose advertised list already matches this request. */
#if SHARKSSL_ECC_USE_SECP256R1 && !SHARKSSL_ECC_USE_CURVE25519 && !SHARKSSL_ECC_USE_SECP384R1 && !SHARKSSL_ECC_USE_SECP521R1 && !SHARKSSL_ECC_USE_CURVE448 && !SHARKSSL_ECC_USE_BRAINPOOLP256R1 && !SHARKSSL_ECC_USE_BRAINPOOLP384R1 && !SHARKSSL_ECC_USE_BRAINPOOLP512R1 && !SHARKSSL_ENABLE_PQC
   if (ctx && groups && count == 1 && groups[0] == 415) return 1;
#else
   (void)ctx;
   (void)groups;
   (void)count;
#endif
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
pem_password_cb* SSL_CTX_get_default_passwd_cb(const SSL_CTX* ctx)
{
   return ctx ? ctx->passwordCallback : NULL;
}
void* SSL_CTX_get_default_passwd_cb_userdata(const SSL_CTX* ctx)
{
   return ctx ? ctx->passwordArg : NULL;
}
int X509_STORE_set_flags(X509_STORE* ctx, unsigned long flags)
{
   if (ctx && !flags)
   {
      return 1;
   }
   if (ctx)
   {
      ctx->unsupportedPolicy = 1;
   }
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}
int X509_STORE_add_crl(X509_STORE* ctx, X509_CRL* crl)
{
   (void)crl;
   return X509_STORE_set_flags(ctx, X509_V_FLAG_CRL_CHECK);
}
int X509_cmp_time(const ASN1_TIME* value, const time_t* now)
{
   if (!value || value->length <= 0 || value->length > 255)
   {
      return 0;
   }
   BaTime stamp = sharkParseCertTime(value->data, (U8)value->length);
   return !stamp ? 0 : (time_t)stamp <= (now ? *now : time(NULL)) ? -1 : 1;
}
BIGNUM* ASN1_INTEGER_to_BN(const ASN1_INTEGER* num, BIGNUM* out)
{
   if (!num || num->length <= 0 || !num->data)
   {
      return NULL;
   }
   U8* bytes = OPENSSL_memdup(num->data, (size_t)num->length);
   if (!bytes)
   {
      return NULL;
   }
   BIGNUM* n = out ? out : OPENSSL_zalloc(sizeof(*n));
   if (!n)
   {
      OPENSSL_free(bytes);
      return NULL;
   }
   OPENSSL_free((void*)n->data);
   n->data = bytes;
   n->length = num->length;
   return n;
}
void SharkSslOssl_BN_free(BIGNUM* n)
{
   if (n)
   {
      OPENSSL_free((void*)n->data);
      OPENSSL_free(n);
   }
}
char* BN_bn2dec(const BIGNUM* n)
{
   if (!n || !n->data || n->length <= 0 || n->length > (INT_MAX - 2) / 3)
   {
      return NULL;
   }
   size_t cap = 3u * (size_t)n->length + 2;
   char* digits = OPENSSL_zalloc(cap);
   if (!digits)
   {
      return NULL;
   }
   size_t head = cap - 2;
   digits[head] = '0';
   for (int i = 0; i < n->length; ++i)
   {
      unsigned carry = n->data[i];
      for (size_t j = cap - 1; j > head;)
      {
         --j;
         carry += 256u * (unsigned)(digits[j] - '0');
         digits[j] = '0' + carry % 10;
         carry /= 10;
      }
      while (carry)
      {
         digits[--head] = '0' + carry % 10;
         carry /= 10;
      }
   }
   memmove(digits, digits + head, cap - head);
   return digits;
}

/* ===== src/SharkSslOsslPem11.c ===== */

/* Read one textual envelope from either kind of BIO. Stop at its matching
   end line so a subsequent call can read the next certificate in a bundle. */
BIO* SharkSslOsslPem11_frame(BIO* input)
{
   BIO* memory = BIO_new(BIO_s_mem());
   size_t start = 0, used = 0, labelSize = 0;
   char label[80], ch, *text;
   int inside = 0;
   while (memory && used < SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      int n = BIO_read(input, &ch, 1);
      size_t length;
      if (n <= 0 && !BIO_eof(input))
      {
         break;
      }
      if (n > 0)
      {
         if (!ch || BIO_write(memory, &ch, 1) != 1)
         {
            break;
         }
         ++used;
         if (ch != '\n')
         {
            continue;
         }
      }
      BIO_get_mem_data(memory, &text);
      length = used - start - (n > 0);
      if (length && text[start + length - 1] == '\r')
      {
         --length;
      }
      if (!inside && length > 16 && !memcmp(text + start, "-----BEGIN ", 11) &&
          !memcmp(text + start + length - 5, "-----", 5))
      {
         labelSize = length - 16;
         if (labelSize >= sizeof(label))
         {
            break;
         }
         memcpy(label, text + start + 11, labelSize);
         inside = 1;
      }
      else if (inside && length == 14 + labelSize && !memcmp(text + start, "-----END ", 9) &&
               !memcmp(text + start + 9, label, labelSize) && !memcmp(text + start + length - 5, "-----", 5))
      {
         return memory;
      }
      else if (!inside && length)
      {
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
         /* OpenSSL permits prose between PEM envelopes. Discard the line
            before scanning for the next BEGIN, including any embedded text. */
         if (BIO_reset(memory) != 1) break;
         used = 0;
#else
         for (size_t i = 0; i < length; ++i)
         {
            if (text[start + i] != ' ' && text[start + i] != '\t')
            {
               BIO_free(memory);
               ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
               return NULL;
            }
         }
#endif
      }
      if (n <= 0)
      {
         if (!inside)
         {
            BIO_free(memory);
            ERR_raise(ERR_LIB_PEM, PEM_R_NO_START_LINE);
            return NULL;
         }
         break;
      }
      start = used;
   }
   BIO_free(memory);
   ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return NULL;
}

/* Check the envelope before passing its payload to the native decoder. */
static int validBase64(const char* body, const char* end)
{
   size_t digits = 0;
   unsigned int padding = 0;
   int last = 0;
   for (; body < end; body++)
   {
      char c = *body;
      if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
      {
         continue;
      }
      if (c == '=')
      {
         padding++;
         if (padding > 2)
         {
            return 0;
         }
         continue;
      }
      if (padding)
      {
         return 0;
      }
      if (c >= 'A' && c <= 'Z')
      {
         last = c - 'A';
      }
      else if (c >= 'a' && c <= 'z')
      {
         last = c - 'a' + 26;
      }
      else if (c >= '0' && c <= '9')
      {
         last = c - '0' + 52;
      }
      else if (c == '+')
      {
         last = 62;
      }
      else if (c == '/')
      {
         last = 63;
      }
      else
      {
         return 0;
      }
      digits++;
   }
   return digits && (digits + padding) % 4 == 0 && !(last & (padding == 2 ? 15 : padding == 1 ? 3 : 0));
}

int PEM_read_bio(BIO* bio, char** name, char** header, unsigned char** data, long* length)
{
   BIO* frame;
   char *raw, *begin, *end, *line, *tag = NULL, *meta = NULL;
   U8* der = NULL;
   U32 count;
   int ok = 0;
   if (!bio || !name || !header || !data || !length || !(frame = SharkSslOsslPem11_frame(bio)))
   {
      return 0;
   }
   long size = BIO_get_mem_data(frame, &raw);
   /* Memory BIOs expose bytes without promising a terminating NUL. */
   char* copy = OPENSSL_malloc((size_t)size + 1);
   if (copy && size > 0)
   {
      memcpy(copy, raw, (size_t)size);
      copy[size] = 0;
      begin = strstr(copy, "-----BEGIN ") + 11;
      line = strchr(begin, '\n');
      end = strstr(begin, "-----");
      if (line && end && end < line)
      {
         *end = 0;
         tag = OPENSSL_memdup(begin, strlen(begin) + 1);
         end = strstr(line + 1, "-----END ");
         meta = OPENSSL_zalloc(1);
         der = OPENSSL_malloc((size_t)size);
         if (tag && meta && der && end && validBase64(line + 1, end) &&
             (count = sharkssl_B64Decode(der, (U32)size, line + 1, end)) > 0)
         {
            *name = tag;
            *header = meta;
            *data = der;
            *length = (long)count;
            ok = 1;
         }
      }
   }
   OPENSSL_clear_free(copy, (size_t)size + 1);
   BIO_free(frame);
   if (!ok)
   {
      OPENSSL_free(tag);
      OPENSSL_free(meta);
      OPENSSL_clear_free(der, (size_t)size);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return ok;
}

int PEM_write_bio(BIO* bio, const char* name, const char* header, const U8* data, long length)
{
   if (!bio || !name || !*name || strpbrk(name, "\r\n") || (header && *header) || length <= 0)
   {
      return 0;
   }
   BIO* frame = SharkSslOsslPem_encode(name, data, (size_t)length);
   char* text;
   long n = frame ? BIO_get_mem_data(frame, &text) : 0;
   int ok = n > 0 && BIO_write(bio, text, (int)n) == n;
   BIO_free(frame);
   return ok;
}
X509* PEM_read_bio_X509(BIO* bio, X509** out, pem_password_cb* cb, void* arg)
{
   char *tag, *header;
   unsigned char* der;
   long length;
   SharkSslCertInfo info;
   X509* cert = NULL;
   (void)cb;
   (void)arg;
   while (PEM_read_bio(bio, &tag, &header, &der, &length))
   {
      int wanted = !strcmp(tag, "CERTIFICATE");
      if (wanted && !SharkSslCertInfo_parseCert(&info, der, (U32)length) &&
          info.certificateDERLen == (U32)length)
         cert = SharkSslOsslX509_fromCertInfo(&info, 1);
      OPENSSL_clear_free(der, (size_t)length);
      OPENSSL_free(header);
      OPENSSL_free(tag);
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      if (!wanted) continue;
#endif
      if (!cert)
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      else if (out)
      {
         X509_free(*out);
         *out = cert;
      }
      break;
   }
   return cert;
}
static int writeCertificate(BIO* bio, const X509* cert, const char* label)
{
   U8* der = NULL;
   int size = i2d_X509(cert, &der);
   int ok = size > 0 && PEM_write_bio(bio, label, "", der, size);
   OPENSSL_free(der);
   return ok;
}
int PEM_write_bio_X509(BIO* bio, const X509* cert)
{
   return writeCertificate(bio, cert, "CERTIFICATE");
}
int PEM_write_bio_X509_AUX(BIO* bio, const X509* cert)
{
   /* These certificate objects do not carry auxiliary trust attributes. */
   return writeCertificate(bio, cert, "TRUSTED CERTIFICATE");
}
int i2d_X509_bio(BIO* bio, const X509* cert)
{
   unsigned char* der = NULL;
   int size = i2d_X509(cert, &der);
   int pos = 0;
   while (pos < size)
   {
      int count = BIO_write(bio, der + pos, size - pos);
      if (count <= 0)
         break;
      pos += count;
   }
   OPENSSL_free(der);
   return size > 0 && pos == size;
}

static int readExact(BIO* bio, unsigned char* dest, int size)
{
   while (size > 0)
   {
      int count = BIO_read(bio, dest, size);
      if (count <= 0)
         return 0;
      dest += count;
      size -= count;
   }
   return 1;
}

X509* d2i_X509_bio(BIO* bio, X509** out)
{
   U8 header[2 + sizeof(U32)];
   U32 headerLen = 2, length;
   X509* cert = NULL;
   if (!readExact(bio, header, 2) || header[0] != 0x30)
      goto invalid;
   length = header[1];
   if (length & 0x80)
   {
      U32 count = length & 0x7f;
      if (!count || count > sizeof(U32) || !readExact(bio, header + 2, (int)count) || !header[2])
         goto invalid;
      length = 0;
      headerLen += count;
      for (U32 i = 2; i < headerLen; ++i)
         length = (length << 8) | header[i];
      if (length < 128)
         goto invalid;
   }
   if (!length || length > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT - headerLen)
      goto invalid;
   U8* der = OPENSSL_malloc(headerLen + length);
   if (!der)
      return NULL;
   memcpy(der, header, headerLen);
   SharkSslCertInfo info;
   if (readExact(bio, der + headerLen, (int)length) &&
       !SharkSslCertInfo_parseCert(&info, der, headerLen + length) &&
       info.certificateDERLen == headerLen + length)
      cert = SharkSslOsslX509_fromCertInfo(&info, 1);
   OPENSSL_free(der);
   if (!cert)
      goto invalid;
   if (out)
   {
      X509_free(*out);
      *out = cert;
   }
   return cert;
invalid:
   ERR_raise(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return NULL;
}
void X509_INFO_free(X509_INFO* info)
{
   if (info)
   {
      X509_free(info->x509);
      OPENSSL_free(info);
   }
}
void sk_X509_INFO_pop_free(STACK_OF(X509_INFO) * list, void (*release)(X509_INFO*))
{
   if (list)
   {
      while (release && list->count)
      {
         release(list->items[--list->count]);
      }
      OPENSSL_free(list->items);
      OPENSSL_free(list);
   }
}
STACK_OF(X509_INFO) *
    PEM_X509_INFO_read_bio(BIO* bio, STACK_OF(X509_INFO) * old, pem_password_cb* cb, void* arg)
{
   STACK_OF(X509_INFO)* list = old ? old : OPENSSL_zalloc(sizeof(*list));
   int initial = list ? list->count : 0;
   while (list)
   {
      X509* cert = PEM_read_bio_X509(bio, NULL, cb, arg);
      if (!cert)
      {
         if (ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE)
         {
            ERR_clear_error();
            return list;
         }
         break;
      }
      X509_INFO* info = OPENSSL_zalloc(sizeof(*info));
      X509_INFO** items = list->count < INT_MAX && (size_t)list->count < SIZE_MAX / sizeof(*items) && info
                              ? OPENSSL_realloc(list->items, ((size_t)list->count + 1) * sizeof(*items))
                              : NULL;
      if (!items)
      {
         X509_free(cert);
         OPENSSL_free(info);
         break;
      }
      list->items = items;
      info->x509 = cert;
      items[list->count++] = info;
   }
   if (old)
   {
      while (list->count > initial)
      {
         X509_INFO_free(list->items[--list->count]);
      }
   }
   else
   {
      sk_X509_INFO_pop_free(list, X509_INFO_free);
   }
   return NULL;
}
static BIO* certificatePem(const X509* cert)
{
   BIO* bio = BIO_new(BIO_s_mem());
   if (bio && !PEM_write_bio_X509(bio, cert))
   {
      BIO_free(bio);
      bio = NULL;
   }
   return bio;
}
int X509_STORE_add_cert(X509_STORE* ctx, X509* cert)
{
   BIO* pem = certificatePem(cert);
   char* data;
   long size = pem ? BIO_get_mem_data(pem, &data) : 0;
   int ok = size > 0 && SharkSslOssl_SSL_CTX_load_verify_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   return ok;
}
int SSL_CTX_use_certificate(SSL_CTX* ctx, X509* cert)
{
   BIO* pem = certificatePem(cert);
   char* data;
   long size = pem ? BIO_get_mem_data(pem, &data) : 0;
   int ok = size > 0 && SharkSslOssl_SSL_CTX_use_certificate_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   return ok;
}
X509* SSL_CTX_get0_certificate(const SSL_CTX* ctx)
{
   return ctx ? ctx->localCertificate : NULL;
}

#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
struct SharkSslOsslXObj
{
   X509* cert;
};
struct stack_st_X509_OBJECT
{
   int count;
   X509_OBJECT* items[];
};

int X509_STORE_lock(X509_STORE* store)
{
   return store && !SharkSslOsslTls_lock(store);
}
int X509_STORE_unlock(X509_STORE* store)
{
   return store && !SharkSslOsslTls_unlock(store);
}
X509_OBJECT* X509_OBJECT_new(void)
{
   return OPENSSL_zalloc(sizeof(X509_OBJECT));
}
void X509_OBJECT_free(X509_OBJECT* object)
{
   if (object)
   {
      X509_free(object->cert);
      OPENSSL_free(object);
   }
}
int X509_OBJECT_set1_X509(X509_OBJECT* object, X509* cert)
{
   if (!object || !X509_up_ref(cert))
      return 0;
   X509_free(object->cert);
   object->cert = cert;
   return 1;
}
X509* X509_OBJECT_get0_X509(const X509_OBJECT* object)
{
   return object ? object->cert : NULL;
}
int X509_OBJECT_get_type(const X509_OBJECT* object)
{
   return object && object->cert ? X509_LU_X509 : 0;
}
int sk_X509_OBJECT_num(const STACK_OF(X509_OBJECT)* objects)
{
   return objects ? objects->count : -1;
}
X509_OBJECT* sk_X509_OBJECT_value(const STACK_OF(X509_OBJECT)* objects, int index)
{
   return objects && index >= 0 && index < objects->count ? objects->items[index] : NULL;
}
X509_OBJECT* sk_X509_OBJECT_delete(STACK_OF(X509_OBJECT)* objects, int index)
{
   X509_OBJECT* object = sk_X509_OBJECT_value(objects, index);
   if (object)
   {
      --objects->count;
      memmove(objects->items + index, objects->items + index + 1,
              (size_t)(objects->count - index) * sizeof(object));
   }
   return object;
}
void sk_X509_OBJECT_pop_free(STACK_OF(X509_OBJECT)* objects, void (*release)(X509_OBJECT*))
{
   if (objects && release)
      while (objects->count)
         release(objects->items[--objects->count]);
   OPENSSL_free(objects);
}
static STACK_OF(X509_OBJECT)* newObjectStack(int count)
{
   if (count < 0 || (size_t)count > (SIZE_MAX - sizeof(STACK_OF(X509_OBJECT))) / sizeof(X509_OBJECT*))
      return NULL;
   return OPENSSL_zalloc(sizeof(STACK_OF(X509_OBJECT)) + (size_t)count * sizeof(X509_OBJECT*));
}
STACK_OF(X509_OBJECT)* sk_X509_OBJECT_deep_copy(const STACK_OF(X509_OBJECT)* objects,
                          X509_OBJECT* (*copy)(const X509_OBJECT*), void (*release)(X509_OBJECT*))
{
   if (!objects || !copy || !release)
      return NULL;
   STACK_OF(X509_OBJECT)* list = newObjectStack(objects->count);
   if (list)
   {
      while (list->count < objects->count)
      {
         X509_OBJECT* item = copy(objects->items[list->count]);
         if (!item)
         {
            sk_X509_OBJECT_pop_free(list, release);
            return NULL;
         }
         list->items[list->count++] = item;
      }
   }
   return list;
}

STACK_OF(X509_OBJECT)* X509_STORE_get0_objects(const X509_STORE* store)
{
   if (!store || store->storeObjects)
      return store ? store->storeObjects : NULL;
   /* Callers using the borrowed stack concurrently hold X509_STORE_lock. */
   STACK_OF(X509_INFO)* certs = NULL;
   if (store->authorities)
   {
      BIO* pem = BIO_new_mem_buf(store->authorities, -1);
      certs = pem ? PEM_X509_INFO_read_bio(pem, NULL, NULL, NULL) : NULL;
      BIO_free(pem);
      if (!certs)
         return NULL;
   }
   STACK_OF(X509_OBJECT)* list = newObjectStack(certs ? certs->count : 0);
   for (int i = 0; list && certs && i < certs->count; ++i)
   {
      X509_OBJECT* item = X509_OBJECT_new();
      if (!X509_OBJECT_set1_X509(item, certs->items[i]->x509))
      {
         X509_OBJECT_free(item);
         sk_X509_OBJECT_pop_free(list, X509_OBJECT_free);
         list = NULL;
         break;
      }
      list->items[list->count++] = item;
   }
   sk_X509_INFO_pop_free(certs, X509_INFO_free);
   ((X509_STORE*)store)->storeObjects = list;
   return list;
}
#endif

int SSL_CTX_add_extra_chain_cert(SSL_CTX* ctx, X509* cert)
{
   BIO* pem = BIO_new(BIO_s_mem());
   char* data;
   long size;
   int ok = ctx && ctx->certificate && pem && BIO_puts(pem, ctx->certificate) > 0 &&
            BIO_write(pem, "\n", 1) == 1 && PEM_write_bio_X509(pem, cert) &&
            (size = BIO_get_mem_data(pem, &data)) > 0 &&
            SharkSslOssl_SSL_CTX_use_certificate_chain_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   if (ok)
   {
      X509_free(cert);
   }
   return ok;
}
int SSL_CTX_use_PrivateKey(SSL_CTX* ctx, EVP_PKEY* key)
{
   if (!ctx) return 0;
   SharkSslOsslTls_lock(ctx);
   int ok = SharkSslOsslTls_copyKey(ctx, SharkSslOssl_privateKey(key));
   SharkSslOsslTls_unlock(ctx);
   return ok;
}
EVP_PKEY* X509_get_pubkey(X509* cert)
{
   U8* der = NULL;
   int size = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
   BIO* pem = size > 0 ? SharkSslOsslPem_encode("PUBLIC KEY", der, (size_t)size) : NULL;
   EVP_PKEY* key = pem ? PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL) : NULL;
   OPENSSL_free(der);
   BIO_free(pem);
   return key;
}

#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* ===== src/SharkSslOsslAsn1Time.c ===== */

static int isDigit(unsigned char c)
{
   return c >= '0' && c <= '9';
}

static int readPair(const unsigned char* text)
{
   if (!isDigit(text[0]) || !isDigit(text[1]))
   {
      return -1;
   }
   return (text[0] - '0') * 10 + text[1] - '0';
}

static int monthLength(int year, int month)
{
   static const unsigned char days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
   if (month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0))
   {
      return 29;
   }
   return days[month - 1];
}

/* ASN.1 offsets are at most 12:59, so adjustment crosses at most one midnight. */
static int adjustToUtc(struct tm* date, int minutes)
{
   if (minutes == 0)
   {
      return 1;
   }
   minutes += date->tm_hour * 60 + date->tm_min;
   if (minutes < 0)
   {
      minutes += 24 * 60;
      if (--date->tm_mday == 0)
      {
         if (--date->tm_mon < 0)
         {
            date->tm_mon = 11;
            --date->tm_year;
         }
         date->tm_mday = monthLength(date->tm_year + 1900, date->tm_mon + 1);
      }
   }
   else if (minutes >= 24 * 60)
   {
      minutes -= 24 * 60;
      if (++date->tm_mday > monthLength(date->tm_year + 1900, date->tm_mon + 1))
      {
         date->tm_mday = 1;
         if (++date->tm_mon == 12)
         {
            date->tm_mon = 0;
            ++date->tm_year;
         }
      }
   }
   date->tm_hour = minutes / 60;
   date->tm_min = minutes % 60;
   /* OpenSSL's offset arithmetic accepts result years from 1900 to 9999. */
   return date->tm_year >= 0 && date->tm_year <= 9999 - 1900;
}

static int parseTime(const unsigned char* text, int length, int type, struct tm* utc)
{
   int yearWidth = type == V_ASN1_UTCTIME ? 2 : 4;
   if ((type != V_ASN1_UTCTIME && type != V_ASN1_GENERALIZEDTIME) ||
       !text || length < yearWidth + 9)
   {
      return 0;
   }
   int year = readPair(text);
   if (year < 0)
   {
      return 0;
   }
   if (type == V_ASN1_UTCTIME)
   {
      year += year < 50 ? 2000 : 1900;
   }
   else
   {
      int low = readPair(text + 2);
      if (low < 0)
      {
         return 0;
      }
      year = year * 100 + low;
   }
   const unsigned char* field = text + yearWidth;
   int month = readPair(field);
   int day = readPair(field + 2);
   int hour = readPair(field + 4);
   int minute = readPair(field + 6);
   if (month < 1 || month > 12 || day < 1 || day > monthLength(year, month) ||
       hour < 0 || hour > 23 || minute < 0 || minute > 59)
   {
      return 0;
   }
   const unsigned char* end = text + length;
   const unsigned char* zone = field + 8;
   int second = 0;
   if (isDigit(*zone))
   {
      if (end - zone < 3 || (second = readPair(zone)) < 0 || second > 59)
      {
         return 0;
      }
      zone += 2;
      if (type == V_ASN1_GENERALIZEDTIME && *zone == '.')
      {
         ++zone;
         const unsigned char* fraction = zone;
         while (zone < end && isDigit(*zone))
         {
            ++zone;
         }
         if (zone == fraction || zone == end)
         {
            return 0;
         }
      }
   }
   int offset = 0;
   if (*zone == '+' || *zone == '-')
   {
      if (end - zone != 5)
      {
         return 0;
      }
      int hours = readPair(zone + 1);
      int minutes = readPair(zone + 3);
      if (hours < 0 || hours > 12 || minutes < 0 || minutes > 59)
      {
         return 0;
      }
      offset = hours * 60 + minutes;
      if (*zone == '+')
      {
         offset = -offset;
      }
   }
   else if (*zone != 'Z' || end - zone != 1)
   {
      return 0;
   }
   if (utc)
   {
      utc->tm_year = year - 1900;
      utc->tm_mon = month - 1;
      utc->tm_mday = day;
      utc->tm_hour = hour;
      utc->tm_min = minute;
      utc->tm_sec = second;
      return adjustToUtc(utc, offset);
   }
   return 1;
}

static int storeTime(ASN1_TIME* value, int type, const char* text, int length)
{
   /* The input may alias value->data, and certificate/CMS dates may be borrowed. */
   unsigned char* copy = OPENSSL_malloc((size_t)length + 1);
   if (!copy)
   {
      ERR_raise(ERR_LIB_ASN1, ERR_R_MALLOC_FAILURE);
      return 0;
   }
   memcpy(copy, text, (size_t)length + 1);
   if (!SharkSslOssl_asn1Borrowed(value))
   {
      OPENSSL_free((void*)value->data);
   }
   value->data = copy;
   value->length = length;
   value->type = type;
   value->flags &= ~SHARKSSL_OSSL_ASN1_BORROWED;
   return 1;
}

ASN1_TIME* ASN1_TIME_new(void)
{
   ASN1_TIME* value = OPENSSL_zalloc(sizeof(*value));
   if (value)
   {
      value->type = V_ASN1_UNDEF;
   }
   else
   {
      ERR_raise(ERR_LIB_ASN1, ERR_R_MALLOC_FAILURE);
   }
   return value;
}

void ASN1_TIME_free(ASN1_TIME* value)
{
   if (value)
   {
      if (!SharkSslOssl_asn1Borrowed(value))
      {
         OPENSSL_free((void*)value->data);
      }
      OPENSSL_free(value);
   }
}

void ASN1_GENERALIZEDTIME_free(ASN1_GENERALIZEDTIME* value)
{
   ASN1_TIME_free(value);
}

int ASN1_TIME_set_string(ASN1_TIME* value, const char* text)
{
   if (!text)
   {
      return 0;
   }
   size_t length = strlen(text);
   if (length > INT_MAX)
   {
      return 0;
   }
   const unsigned char* bytes = (const unsigned char*)text;
   int type = V_ASN1_UTCTIME;
   if (!parseTime(bytes, (int)length, type, NULL))
   {
      type = V_ASN1_GENERALIZEDTIME;
      if (!parseTime(bytes, (int)length, type, NULL))
      {
         return 0;
      }
   }
   return !value || storeTime(value, type, text, (int)length);
}

ASN1_GENERALIZEDTIME* ASN1_TIME_to_generalizedtime(const ASN1_TIME* value, ASN1_GENERALIZEDTIME** out)
{
   struct tm utc;
   char text[16];
   if (value)
   {
      if (!parseTime(value->data, value->length, value->type, &utc))
      {
         return NULL;
      }
   }
   else
   {
      time_t now = time(NULL);
      if (now == (time_t)-1 || !gmtime_r(&now, &utc))
      {
         return NULL;
      }
   }
   if (snprintf(text, sizeof(text), "%04d%02d%02d%02d%02d%02dZ", utc.tm_year + 1900,
                utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec) != 15)
   {
      return NULL;
   }
   ASN1_GENERALIZEDTIME* previous = out ? *out : NULL;
   ASN1_GENERALIZEDTIME* result = previous ? previous : ASN1_TIME_new();
   if (!result)
   {
      return NULL;
   }
   if (!storeTime(result, V_ASN1_GENERALIZEDTIME, text, sizeof(text) - 1))
   {
      if (!previous)
      {
         ASN1_GENERALIZEDTIME_free(result);
      }
      return NULL;
   }
   if (out)
   {
      *out = result;
   }
   return result;
}

/* ===== src/SharkSslOsslWheel.c ===== */

/*
 *   Interfaces of the cryptography 44 CFFI binding that the hosted
 *   cryptography-wheel profile adds (SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL).
 *   Certificate interfaces are in SharkSslOsslX509.c, sessions in
 *   SharkSslOsslTlsInspect.c. integrations/cryptography/README.md lists
 *   the interfaces that fail with ERR_R_UNSUPPORTED.
 */

/* ---------------------------------------------------------------------
 *   Generic stacks: the layout of the adapter's X509 stacks, with a fixed
 *   capacity. A push to a full stack fails.
 */
struct SharkSslOsslWheelStack
{
   int count;
   int capacity;
   void* items[SHARKSSL_OSSL_WHEEL_STACK_CAPACITY];
};

SharkSslOsslWheelStack* SharkSslOsslWheelStack_new(void)
{
   SharkSslOsslWheelStack* stack = OPENSSL_zalloc(sizeof(*stack));
   if (stack)
   {
      stack->capacity = SHARKSSL_OSSL_WHEEL_STACK_CAPACITY;
   }
   else
   {
      ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
   }
   return stack;
}

int SharkSslOsslWheelStack_num(const SharkSslOsslWheelStack* stack)
{
   return stack ? stack->count : -1;
}

void* SharkSslOsslWheelStack_value(const SharkSslOsslWheelStack* stack, int index)
{
   return stack && index >= 0 && index < stack->count ? stack->items[index] : NULL;
}

int SharkSslOsslWheelStack_push(SharkSslOsslWheelStack* stack, void* item)
{
   if (!stack || stack->count >= stack->capacity)
   {
      ERR_raise(ERR_LIB_CRYPTO, stack ? ERR_R_MALLOC_FAILURE : ERR_R_PASSED_NULL_PARAMETER);
      return 0;
   }
   stack->items[stack->count++] = item;
   return stack->count;
}

void* SharkSslOsslWheelStack_pop(SharkSslOsslWheelStack* stack)
{
   return stack && stack->count ? stack->items[--stack->count] : NULL;
}

void SharkSslOsslWheelStack_free(SharkSslOsslWheelStack* stack)
{
   OPENSSL_free(stack);
}

STACK_OF(X509_NAME)* sk_X509_NAME_new_null(void)
{
   return (STACK_OF(X509_NAME)*)SharkSslOsslWheelStack_new();
}

void sk_X509_NAME_free(STACK_OF(X509_NAME)* stack)
{
   SharkSslOsslWheelStack_free((SharkSslOsslWheelStack*)stack);
}

X509_NAME* sk_X509_NAME_value(const STACK_OF(X509_NAME)* stack, int index)
{
   return SharkSslOsslWheelStack_value((const SharkSslOsslWheelStack*)stack, index);
}

X509_EXTENSIONS* sk_X509_EXTENSION_new_null(void)
{
   return (X509_EXTENSIONS*)SharkSslOsslWheelStack_new();
}

int sk_X509_EXTENSION_num(const X509_EXTENSIONS* stack)
{
   return SharkSslOsslWheelStack_num((const SharkSslOsslWheelStack*)stack);
}

X509_EXTENSION* sk_X509_EXTENSION_value(const X509_EXTENSIONS* stack, int index)
{
   return SharkSslOsslWheelStack_value((const SharkSslOsslWheelStack*)stack, index);
}

int sk_X509_EXTENSION_push(X509_EXTENSIONS* stack, X509_EXTENSION* ext)
{
   return SharkSslOsslWheelStack_push((SharkSslOsslWheelStack*)stack, ext);
}

void sk_X509_EXTENSION_free(X509_EXTENSIONS* stack)
{
   SharkSslOsslWheelStack_free((SharkSslOsslWheelStack*)stack);
}

void sk_X509_EXTENSION_pop_free(X509_EXTENSIONS* stack, sk_X509_EXTENSION_freefunc release)
{
   SharkSslOsslWheelStack* items = (SharkSslOsslWheelStack*)stack;
   if (items && release)
   {
      for (int i = 0; i < items->count; ++i)
      {
         release(items->items[i]);
      }
   }
   SharkSslOsslWheelStack_free(items);
}

/* ---------------------------------------------------------------------
 *   TLS. The adapter is a TLS client without DTLS, early data, external
 *   PSK, custom extensions, OCSP stapling, session cache or
 *   per-connection identities.
 */
const SSL_METHOD* DTLS_method(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(const SSL_METHOD*);
}

const SSL_METHOD* DTLS_server_method(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(const SSL_METHOD*);
}

const SSL_METHOD* DTLS_client_method(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(const SSL_METHOD*);
}

/* No DTLS timer is ever running. */
long DTLSv1_get_timeout(SSL* ssl, struct timeval* timeout)
{
   (void)ssl; (void)timeout;
   return 0;
}

long DTLSv1_handle_timeout(SSL* ssl)
{
   (void)ssl;
   return 0;
}

int DTLSv1_listen(SSL* ssl, BIO_ADDR* peer)
{
   (void)ssl; (void)peer;
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return -1;
}

size_t DTLS_get_data_mtu(const SSL* ssl)
{
   (void)ssl;
   return 0;
}

long SSL_set_mtu(SSL* ssl, long mtu)
{
   (void)ssl; (void)mtu;
   return SHARKSSL_OSSL_UNAVAILABLE(long);
}

void SSL_CTX_set_cookie_generate_cb(SSL_CTX* ctx, int (*cb)(SSL*, unsigned char*, unsigned int*))
{
   (void)ctx;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

void SSL_CTX_set_cookie_verify_cb(SSL_CTX* ctx, int (*cb)(SSL*, const unsigned char*, unsigned int))
{
   (void)ctx;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

int SSL_CTX_add_client_custom_ext(SSL_CTX* ctx, unsigned int type, custom_ext_add_cb add, custom_ext_free_cb release,
                                  void* addArg, custom_ext_parse_cb parse, void* parseArg)
{
   (void)ctx; (void)type; (void)add; (void)release; (void)addArg; (void)parse; (void)parseArg;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int SSL_CTX_add_server_custom_ext(SSL_CTX* ctx, unsigned int type, custom_ext_add_cb add, custom_ext_free_cb release,
                                  void* addArg, custom_ext_parse_cb parse, void* parseArg)
{
   (void)ctx; (void)type; (void)add; (void)release; (void)addArg; (void)parse; (void)parseArg;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* OpenSSL 1.1.1 returns 1 for the extensions it handles itself. */
int SSL_extension_supported(unsigned int type)
{
   static const unsigned short builtIn[] = {0, 1, 5, 10, 11, 13, 14, 16, 18, 21, 22, 23, 35, 41, 42, 43,
                                           44, 45, 47, 49, 50, 51, 0xff01};
   for (size_t i = 0; i < sizeof(builtIn) / sizeof(builtIn[0]); ++i)
   {
      if (builtIn[i] == type)
      {
         return 1;
      }
   }
   return 0;
}

long SSL_CTX_get_session_cache_mode(SSL_CTX* ctx)
{
   (void)ctx;
   return SSL_SESS_CACHE_OFF;
}

long SSL_CTX_get_timeout(const SSL_CTX* ctx)
{
   return ctx ? ctx->sessionTimeout : 0;
}

void SSL_CTX_set_verify_depth(SSL_CTX* ctx, int depth)
{
   if (ctx)
   {
      SharkSslOsslTls_lock(ctx);
      ctx->controls.verifyDepth = depth;
      SharkSslOsslTls_unlock(ctx);
   }
}

int SSL_CTX_get_verify_depth(const SSL_CTX* ctx)
{
   int depth = -1;
   if (ctx)
   {
      SSL_CTX* owner = (SSL_CTX*)ctx;
      SharkSslOsslTls_lock(owner);
      depth = owner->controls.verifyDepth;
      SharkSslOsslTls_unlock(owner);
   }
   return depth;
}

int SSL_CTX_set1_sigalgs_list(SSL_CTX* ctx, const char* list)
{
   (void)ctx; (void)list;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

void SSL_CTX_set_cert_cb(SSL_CTX* ctx, int (*cb)(SSL*, void*), void* arg)
{
   (void)ctx; (void)arg;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

void SSL_set_cert_cb(SSL* ssl, int (*cb)(SSL*, void*), void* arg)
{
   (void)ssl; (void)arg;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

/* X509_STORE is the SSL_CTX itself; another store cannot replace it. The
   call takes ownership of store, as in OpenSSL. */
void SSL_CTX_set_cert_store(SSL_CTX* ctx, X509_STORE* store)
{
   if (store && store != ctx)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      X509_STORE_free(store);
   }
}

int SSL_CTX_set_max_early_data(SSL_CTX* ctx, uint32_t bytes)
{
   if (ctx && !bytes)
   {
      return 1;
   }
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

void SSL_CTX_set_psk_find_session_callback(SSL_CTX* ctx, int (*cb)(SSL*, const unsigned char*, size_t, SSL_SESSION**))
{
   (void)ctx;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

void SSL_CTX_set_psk_use_session_callback(SSL_CTX* ctx,
                                          int (*cb)(SSL*, const EVP_MD*, const unsigned char**, size_t*, SSL_SESSION**))
{
   (void)ctx;
   if (cb)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
}

long SSL_CTX_set_tlsext_status_cb(SSL_CTX* ctx, int (*cb)(SSL*, void*))
{
   if (ctx && !cb)
   {
      return 1;
   }
   return SHARKSSL_OSSL_UNAVAILABLE(long);
}

long SSL_CTX_set_tlsext_status_arg(SSL_CTX* ctx, void* arg)
{
   (void)arg;
   return ctx ? 1 : 0;
}

long SSL_set_tlsext_status_type(SSL* ssl, long type)
{
   (void)ssl; (void)type;
   return SHARKSSL_OSSL_UNAVAILABLE(long);
}

long SSL_set_tlsext_status_ocsp_resp(SSL* ssl, unsigned char* response, int length)
{
   (void)ssl; (void)response; (void)length;
   return SHARKSSL_OSSL_UNAVAILABLE(long);
}

/* No OCSP response is ever received. */
long SSL_get_tlsext_status_ocsp_resp(SSL* ssl, const unsigned char** response)
{
   (void)ssl;
   if (response)
   {
      *response = NULL;
   }
   return -1;
}

/* The client certificate of the context, if any: connections have no
   identity of their own. */
X509* SSL_get_certificate(const SSL* ssl)
{
   return ssl && ssl->ctx ? ssl->ctx->localCertificate : NULL;
}

STACK_OF(X509_NAME)* SSL_get_client_CA_list(const SSL* ssl)
{
   (void)ssl;
   return NULL;
}

STACK_OF(X509_NAME)* SSL_load_client_CA_file(const char* file)
{
   (void)file;
   return SHARKSSL_OSSL_UNAVAILABLE(STACK_OF(X509_NAME)*);
}

/* The adapter cannot tell whether extended master secret was negotiated. */
long SSL_get_extms_support(SSL* ssl)
{
   (void)ssl;
   return -1;
}

int SSL_want_read(const SSL* ssl)
{
   return ssl && ssl->lastError == SSL_ERROR_WANT_READ;
}

int SSL_want_write(const SSL* ssl)
{
   return ssl && ssl->lastError == SSL_ERROR_WANT_WRITE;
}

int SSL_renegotiate_pending(const SSL* ssl)
{
   (void)ssl;
   return 0;
}

long SSL_total_renegotiations(SSL* ssl)
{
   (void)ssl;
   return 0;
}

int SSL_use_certificate(SSL* ssl, X509* cert)
{
   (void)ssl; (void)cert;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int SSL_use_PrivateKey(SSL* ssl, EVP_PKEY* key)
{
   (void)ssl; (void)key;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int SSL_read_early_data(SSL* ssl, void* buffer, size_t size, size_t* read)
{
   (void)ssl; (void)buffer; (void)size;
   if (read)
   {
      *read = 0;
   }
   ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   return SSL_READ_EARLY_DATA_ERROR;
}

int SSL_write_early_data(SSL* ssl, const void* buffer, size_t size, size_t* written)
{
   (void)ssl; (void)buffer; (void)size;
   if (written)
   {
      *written = 0;
   }
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* ---------------------------------------------------------------------
 *   Stores. X509_STORE is the SSL_CTX that holds the trust anchors.
 */
int X509_STORE_up_ref(X509_STORE* store)
{
   return SSL_CTX_up_ref(store);
}

int X509_STORE_set_default_paths(X509_STORE* store)
{
   return SSL_CTX_set_default_verify_paths(store);
}

int X509_STORE_set1_param(X509_STORE* store, X509_VERIFY_PARAM* param)
{
   X509_VERIFY_PARAM* target = store ? SSL_CTX_get0_param(store) : NULL;
   if (!target || !param)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
   }
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   target->verifyFlags = param->verifyFlags;
   target->verifyTime = param->verifyTime;
   target->useVerifyTime = param->useVerifyTime;
#endif
   target->hostflags = param->hostflags;
   if (param->hostname)
   {
      return X509_VERIFY_PARAM_set1_host(target, param->hostname, 0);
   }
   if (param->ipLen)
   {
      return X509_VERIFY_PARAM_set1_ip(target, param->ip, param->ipLen);
   }
   return 1;
}

void X509_STORE_CTX_cleanup(X509_STORE_CTX* ctx)
{
   if (ctx)
   {
      sk_X509_pop_free(ctx->verified, X509_free);
      memset(ctx, 0, sizeof(*ctx));
   }
}

X509* X509_STORE_CTX_get0_cert(const X509_STORE_CTX* ctx)
{
   return ctx ? (ctx->leaf ? ctx->leaf : ctx->current) : NULL;
}

X509_VERIFY_PARAM* X509_VERIFY_PARAM_new(void)
{
   X509_VERIFY_PARAM* param = OPENSSL_zalloc(sizeof(*param));
   if (!param)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
   }
   return param;
}

void X509_VERIFY_PARAM_free(X509_VERIFY_PARAM* param)
{
   if (param)
   {
      SHARKSSL_OSSL_FREE(param->hostname);
      OPENSSL_free(param);
   }
}

/* ---------------------------------------------------------------------
 *   Keys.
 */
void OPENSSL_cleanup(void)
{
   /* Nothing to release: the adapter has no global state to tear down. */
}

int EVP_PKEY_type(int type)
{
   switch (type)
   {
      case EVP_PKEY_RSA:
      case EVP_PKEY_EC:
      case EVP_PKEY_DSA:
      case EVP_PKEY_DH:
      case EVP_PKEY_X25519:
      case EVP_PKEY_X448:
#ifdef EVP_PKEY_ED25519
      case EVP_PKEY_ED25519:
#endif
#ifdef EVP_PKEY_ED448
      case EVP_PKEY_ED448:
#endif
         return type;
      default:
         return NID_undef;
   }
}

int EVP_PKEY_assign_RSA(EVP_PKEY* key, RSA* rsa)
{
   if (!EVP_PKEY_set1_RSA(key, rsa))
   {
      return 0;
   }
   RSA_free(rsa); /* The key keeps the reference set1 took. */
   return 1;
}

int EVP_PKEY_set1_DSA(EVP_PKEY* key, DSA* dsa)
{
   (void)key; (void)dsa;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

DSA* DSA_new(void)
{
   return SHARKSSL_OSSL_UNAVAILABLE(DSA*);
}

void DSA_free(DSA* dsa)
{
   (void)dsa;
}

int DSA_generate_key(DSA* dsa)
{
   (void)dsa;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int DSA_generate_parameters_ex(DSA* dsa, int bits, const unsigned char* seed, int seedLen,
                               int* counter, unsigned long* h, BN_GENCB* cb)
{
   (void)dsa; (void)bits; (void)seed; (void)seedLen; (void)counter; (void)h; (void)cb;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

size_t EC_get_builtin_curves(EC_builtin_curve* curves, size_t count)
{
   static const EC_builtin_curve builtIn[] = {
      {NID_X9_62_prime256v1, "NIST/X9.62/SECG curve over a 256 bit prime field"},
      {NID_secp384r1, "NIST/SECG curve over a 384 bit prime field"},
   };
   size_t total = sizeof(builtIn) / sizeof(builtIn[0]);
   for (size_t i = 0; curves && i < count && i < total; ++i)
   {
      curves[i] = builtIn[i];
   }
   return total;
}

/* Uniform in [0, range) by rejection sampling. */
int BN_rand_range(BIGNUM* out, const BIGNUM* range)
{
   int bits = BN_num_bits(range);
   unsigned char buffer[1024];
   int bytes = (bits + 7) / 8;
   if (!out || bits <= 0 || bytes > (int)sizeof(buffer) || BN_is_negative(range))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_CRYPTO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (int attempt = 0; attempt < 100; ++attempt)
   {
      if (RAND_bytes(buffer, bytes) != 1)
      {
         return 0;
      }
      if (bits % 8)
      {
         buffer[0] &= (unsigned char)((1u << (bits % 8)) - 1);
      }
      if (!BN_bin2bn(buffer, bytes, out))
      {
         OPENSSL_cleanse(buffer, sizeof(buffer));
         return 0;
      }
      if (BN_cmp(out, range) < 0)
      {
         OPENSSL_cleanse(buffer, sizeof(buffer));
         return 1;
      }
   }
   OPENSSL_cleanse(buffer, sizeof(buffer));
   return SHARKSSL_OSSL_FAIL(ERR_LIB_CRYPTO, ERR_R_INTERNAL_ERROR);
}

int BN_generate_prime_ex(BIGNUM* out, int bits, int safe, const BIGNUM* add, const BIGNUM* rem, BN_GENCB* cb)
{
   (void)out; (void)bits; (void)safe; (void)add; (void)rem; (void)cb;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* Native conversion validates the private components. Also exercise the
   encoded CRT key with a private operation and its public inverse. */
int RSA_check_key(const RSA* rsa)
{
   unsigned char input[SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES], signature[sizeof(input)], output[sizeof(input)];
   U16 size = 0;
   SharkSslKey native;
   int width, ok;
   if (!rsa || !rsa->field[SSH_RSA_N] || !rsa->field[SSH_RSA_D])
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   width = BN_num_bytes(rsa->field[SSH_RSA_N]);
   if (width < 3 || width > (int)sizeof(input))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, width < 3 ? SHARKSSL_OSSL_R_INVALID_ARGUMENT : ERR_R_UNSUPPORTED);
   }
   native = SharkSslOsslRsa_native(rsa, &size);
   if (!native)
   {
      return 0;
   }
   memset(input, 0x5a, (size_t)width);
   input[0] = 0;
   input[1] = 1;
   ok = (int)sharkssl_RSA_private_encrypt((SharkSslRSAKey)native, input, width, signature, SHARKSSL_RSA_NO_PADDING) == width &&
        (int)sharkssl_RSA_public_decrypt((SharkSslRSAKey)native, signature, width, output, SHARKSSL_RSA_NO_PADDING) == width &&
        !memcmp(input, output, (size_t)width);
   sharkssl_clear(native, size);
   baFree(native);
   if (!ok)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return ok;
}

/* Shift a full-width big-endian word vector left, inserting its low bit. */
static void shiftIn(SharkSslBigInt* value, SharkSslBigIntWord bit)
{
   for (U16 i = value->len; i > 0; --i)
   {
      SharkSslBigIntWord word = value->beg[i - 1];
      value->beg[i - 1] = (word << 1) | bit;
      bit = word >> (SHARKSSL_BIGINT_WORDSIZE - 1);
   }
}

/* Restoring division. Scan exactly the factor width. The subtraction's
   borrow selects the previous or the reduced remainder without trimming
   either value or indexing memory by a private bit. */
static void divideFactor(const SharkSslBigInt* dividend, const SharkSslBigInt* divisor,
                         SharkSslBigInt* quotient, SharkSslBigInt* remainder, SharkSslBigInt* difference)
{
   SharkSslBigInt_zero(remainder);
   for (U16 i = 0; i < dividend->len; ++i)
   {
      SharkSslBigIntWord word = dividend->beg[i], result = 0;
      for (U16 j = 0; j < SHARKSSL_BIGINT_WORDSIZE; ++j)
      {
         shiftIn(remainder, word >> (SHARKSSL_BIGINT_WORDSIZE - 1));
         word <<= 1;
         SharkSslBigInt_copy(remainder, difference);
         SharkSslBigIntWord borrow = SharkSslBigInt_sub(difference, divisor);
         for (U16 k = 0; k < remainder->len; ++k)
         {
            remainder->beg[k] ^= (remainder->beg[k] ^ difference->beg[k]) & ~borrow;
         }
         result = (result << 1) | ((~borrow) & 1);
      }
      quotient->beg[i] = result;
   }
}

/* The native key contains the CRT exponents. Recover the least positive
   private exponent modulo lcm(p-1,q-1) for the OpenSSL RSA object. */
static int rsaPrivateExponent(const U8* factors, U16 bits, BIGNUM** out)
{
   enum { FACTOR_WORDS = SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES / (2 * SHARKSSL__M) };
   struct
   {
      SharkSslBigIntWord p[FACTOR_WORDS], q[FACTOR_WORDS], a[FACTOR_WORDS], b[FACTOR_WORDS];
      SharkSslBigIntWord gcd[FACTOR_WORDS], divisor[FACTOR_WORDS], quotient[FACTOR_WORDS];
      SharkSslBigIntWord lambda[2 * FACTOR_WORDS], d[2 * FACTOR_WORDS];
   } work;
   SharkSslBigInt p, q, a, b, gcd, divisor, quotient, lambda, d;
   U16 width = bits / 8, half = width / 2, words = half / SHARKSSL__M, common = 0;
   int reason = ERR_R_MALLOC_FAILURE;
   SharkSslBigInt_constructor_w(&p, words, work.p);
   SharkSslBigInt_constructor_w(&q, words, work.q);
   SharkSslBigInt_constructor_w(&a, words, work.a);
   SharkSslBigInt_constructor_w(&b, words, work.b);
   SharkSslBigInt_constructor_w(&gcd, words, work.gcd);
   SharkSslBigInt_constructor_w(&divisor, words, work.divisor);
   SharkSslBigInt_constructor_w(&quotient, words, work.quotient);
   SharkSslBigInt_constructor(&lambda, bits, work.lambda);
   SharkSslBigInt_constructor(&d, bits, work.d);
   memmove_endianness((U8*)p.beg, factors, half);
   memmove_endianness((U8*)q.beg, factors + half, half);
   --p.beg[words - 1];
   --q.beg[words - 1];
   SharkSslBigInt_copy(&p, &a);
   SharkSslBigInt_copy(&q, &b);
   /* Remove the common power of two. At least one remaining operand is odd,
      which is the precondition of the native binary GCD. */
   while (((a.beg[words - 1] | b.beg[words - 1]) & 1) == 0)
   {
      SharkSslBigInt_shiftr(&a);
      SharkSslBigInt_shiftr(&b);
      ++common;
   }
   if (SharkSslBigInt_GCD(&a, &b, &gcd) == 0)
   {
      SharkSslBigInt_zero(&divisor);
      memcpy(divisor.beg + words - gcd.len, gcd.beg, gcd.len * SHARKSSL__M);
      for (U16 i = 0; i < common; ++i)
      {
         shiftIn(&divisor, 0);
      }
      divideFactor(&q, &divisor, &quotient, &a, &b);
      SharkSslBigInt_mult(&p, &quotient, &lambda);
      reason = ERR_R_INTERNAL_ERROR;
      if (!SharkSslBigInt_invmod65537CT(&d, &lambda))
      {
         memmove_endianness((U8*)work.lambda, (const U8*)d.beg, width);
         *out = BN_bin2bn((const U8*)work.lambda, width, NULL);
         reason = *out ? 0 : ERR_R_MALLOC_FAILURE;
      }
   }
   sharkssl_clear(&work, sizeof(work));
   return reason;
}

/* A child inherits the DRBG at fork. Reseed before private-key generation
   and before generating an ECDSA nonce, even for an imported key. */
int SharkSslOsslWheel_reseed(void)
{
   U8 seed[48];
   int ok = RAND_status() && getentropy(seed, sizeof(seed)) == 0 &&
            sharkssl_entropyEx(seed, sizeof(seed)) == 0;
   sharkssl_clear(seed, sizeof(seed));
   return ok || SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
}


int RSA_generate_key_ex(RSA* rsa, int bits, BIGNUM* e, BN_GENCB* cb)
{
   static const U8 f4[] = {1, 0, 1};
   BIGNUM* fields[SSH_RSA_COMPONENTS] = {NULL};
   SharkSslRSAKey key = NULL;
   const U8* n;
   int size, width, half, reason;
   if (!rsa || !e)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (bits < 512)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, RSA_R_KEY_SIZE_TOO_SMALL);
   }
   if (BN_num_bits(e) < 2 || !BN_is_bit_set(e, 0))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
   }
   if (cb || (bits != SHARKSSL_PSA_RSA_MIN_BITS && bits != SHARKSSL_PSA_RSA_MAX_BITS &&
              bits != 8 * SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES) ||
       e->length != sizeof(f4) || memcmp(e->data, f4, sizeof(f4)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, ERR_R_UNSUPPORTED);
   }
   if (!SharkSslOsslWheel_reseed())
   {
      return 0;
   }
   size = SharkSslRSAKey_create(&key, (U16)bits);
   if (size <= 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, size == -2 ? ERR_R_MALLOC_FAILURE : ERR_R_INTERNAL_ERROR);
   }
   width = bits / 8;
   half = width / 2;
   n = SharkSslRSAKey_getPublic(key);
   reason = ERR_R_INTERNAL_ERROR;
   if (size >= width + 5 * half && n == key + (size - width - 5 * half))
   {
      reason = rsaPrivateExponent(n + width, (U16)bits, &fields[SSH_RSA_D]);
      if (!reason)
      {
         fields[SSH_RSA_N] = BN_bin2bn(n, width, NULL);
         fields[SSH_RSA_E] = BN_dup(e);
         for (int i = SSH_RSA_P; i < SSH_RSA_COMPONENTS; ++i)
         {
            fields[i] = BN_bin2bn(n + width + (i - SSH_RSA_P) * half, half, NULL);
         }
         for (int i = 0; i < SSH_RSA_COMPONENTS; ++i)
         {
            if (!fields[i])
            {
               reason = ERR_R_MALLOC_FAILURE;
               break;
            }
         }
      }
   }
   sharkssl_clear((void*)key, (U32)size);
   SharkSslRSAKey_free(key);
   for (int i = 0; i < SSH_RSA_COMPONENTS; ++i)
   {
      if (!reason)
      {
         /* Commit only a complete tuple. Keep existing get0 objects alive
            even when the caller supplied the RSA object's own exponent. */
         if (rsa->field[i])
         {
            BIGNUM old = *rsa->field[i];
            *rsa->field[i] = *fields[i];
            *fields[i] = old;
         }
         else
         {
            rsa->field[i] = fields[i];
            fields[i] = NULL;
         }
      }
      BN_clear_free(fields[i]);
   }
   if (reason)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, reason);
   }
   ++rsa->revision;
   return 1;
}

int RSA_print(BIO* bio, const RSA* rsa, int indent)
{
   (void)bio; (void)rsa; (void)indent;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

int PEM_write_bio_PUBKEY(BIO* bio, EVP_PKEY* key)
{
   unsigned char* der = NULL;
   int length = i2d_PUBKEY(key, &der), ok;
   if (!bio || length <= 0)
   {
      OPENSSL_free(der);
      return 0;
   }
   ok = PEM_write_bio(bio, "PUBLIC KEY", "", der, length) > 0;
   OPENSSL_free(der);
   return ok;
}

int i2d_PUBKEY_bio(BIO* bio, EVP_PKEY* key)
{
   unsigned char* der = NULL;
   int length = i2d_PUBKEY(key, &der), ok;
   ok = bio && length > 0 && BIO_write(bio, der, length) == length;
   OPENSSL_free(der);
   return ok;
}

/* Every byte left in a BIO, for the DER readers. */
unsigned char* SharkSslOsslWheel_readAll(BIO* bio, size_t* length)
{
   size_t used = 0, size = 4096;
   unsigned char* data = bio ? OPENSSL_malloc(size) : NULL;
   while (data)
   {
      int n;
      if (used == size)
      {
         unsigned char* grown;
         if (size >= SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT || !(grown = OPENSSL_realloc(data, size * 2)))
         {
            break;
         }
         data = grown;
         size *= 2;
      }
      n = BIO_read(bio, data + used, (int)(size - used));
      if (n <= 0)
      {
         *length = used;
         return data;
      }
      used += (size_t)n;
   }
   OPENSSL_free(data);
   return NULL;
}

/* DER key: wrap it in PEM and use the PEM readers. Labels end with NULL. */
EVP_PKEY* SharkSslOsslWheel_readDerKey(const unsigned char* der, size_t length, int isPrivate,
                                       const char* const* labels, EVP_PKEY** out,
                                       pem_password_cb* callback, void* arg)
{
   EVP_PKEY* key = NULL;
   if (!der || !length)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   for (int i = 0; labels[i] && !key; ++i)
   {
      BIO* pem = SharkSslOsslPem_encode(labels[i], der, length);
      if (!pem)
      {
         ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      ERR_set_mark();
      key = isPrivate ? PEM_read_bio_PrivateKey(pem, NULL, callback, arg) : PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL);
      if (key || labels[i + 1])
      {
         ERR_pop_to_mark();
      }
      BIO_free(pem);
   }
   if (key && out)
   {
      EVP_PKEY_free(*out);
      *out = key;
   }
   return key;
}

const char* const SharkSslOsslWheel_privateLabels[] = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", NULL};
static const char* const publicLabels[] = {"PUBLIC KEY", NULL};

EVP_PKEY* d2i_PUBKEY_bio(BIO* bio, EVP_PKEY** out)
{
   size_t length = 0;
   unsigned char* der = SharkSslOsslWheel_readAll(bio, &length);
   EVP_PKEY* key = der ? SharkSslOsslWheel_readDerKey(der, length, 0, publicLabels, out, NULL, NULL) : NULL;
   OPENSSL_free(der);
   return key;
}

EVP_PKEY* d2i_PrivateKey_bio(BIO* bio, EVP_PKEY** out)
{
   size_t length = 0;
   unsigned char* der = SharkSslOsslWheel_readAll(bio, &length);
   EVP_PKEY* key = der ? SharkSslOsslWheel_readDerKey(der, length, 1, SharkSslOsslWheel_privateLabels, out, NULL, NULL) : NULL;
   if (der)
   {
      OPENSSL_clear_free(der, length);
   }
   return key;
}

/* The adapter has no private key encoder. */
int i2d_PrivateKey_bio(BIO* bio, EVP_PKEY* key)
{
   (void)bio; (void)key;
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}

/* ===== src/SharkSslOsslWheelCipher.c ===== */

void SharkSslOsslXTS_setKey(SharkSslOsslXTS* ctx, const U8* key, U8 half, int encrypt)
{
   SharkSslAesCtx_constructor(&ctx->dataKey, encrypt ? SharkSslAesCtx_Encrypt : SharkSslAesCtx_Decrypt, key, half);
   SharkSslAesCtx_constructor(&ctx->tweakKey, SharkSslAesCtx_Encrypt, key + half, half);
}

/** Multiply the little-endian tweak by x modulo x^128 + x^7 + x^2 + x + 1. */
static void xtsNext(U8 tweak[16])
{
   unsigned carry = 0;
   for (unsigned i = 0; i < 16; ++i)
   {
      unsigned value = tweak[i];
      tweak[i] = (U8)((value << 1) | carry);
      carry = value >> 7;
   }
   tweak[0] ^= (U8)(0x87U & (0U - carry));
}

static void xtsBlock(SharkSslOsslXTS* ctx, const U8* tweak, const U8* in, U8* out, int encrypt)
{
   for (unsigned i = 0; i < 16; ++i)
   {
      out[i] = in[i] ^ tweak[i];
   }
   if (encrypt)
   {
      SharkSslAesCtx_encrypt(&ctx->dataKey, out, out);
   }
   else
   {
      SharkSslAesCtx_decrypt(&ctx->dataKey, out, out);
   }
   for (unsigned i = 0; i < 16; ++i)
   {
      out[i] ^= tweak[i];
   }
}

void SharkSslOsslXTS_crypt(SharkSslOsslXTS* ctx, const U8* iv, const U8* in, U8* out, int size, int encrypt)
{
   U8 tweak[16], next[16], stolen[16], tail[16];
   memcpy(tweak, iv, sizeof(tweak));
   SharkSslAesCtx_encrypt(&ctx->tweakKey, tweak, tweak);
   while ((size >= 32) || (16 == size))
   {
      xtsBlock(ctx, tweak, in, out, encrypt);
      xtsNext(tweak);
      in += 16;
      out += 16;
      size -= 16;
   }
   if (size)
   {
      /* Ciphertext stealing uses the last complete block and the partial block. */
      int remainder = size - 16;
      memcpy(next, tweak, sizeof(next));
      xtsNext(next);
      xtsBlock(ctx, encrypt ? tweak : next, in, stolen, encrypt);
      memcpy(tail, in + 16, (size_t)remainder);
      memcpy(tail + remainder, stolen + remainder, 16U - (unsigned)remainder);
      memcpy(out + 16, stolen, (size_t)remainder);
      xtsBlock(ctx, encrypt ? next : tweak, tail, out, encrypt);
      sharkssl_clear(tail, sizeof(tail));
      sharkssl_clear(stolen, sizeof(stolen));
   }
   sharkssl_clear(tweak, sizeof(tweak));
   sharkssl_clear(next, sizeof(next));
}

void SharkSslOsslChaCha_init(SharkSslOsslChaCha* ctx, const U8* key, const U8* iv)
{
   SharkSslChaChaCtx_constructor(&ctx->cipher, key, 32);
   /* EVP supplies a little-endian 64-bit counter followed by a 64-bit nonce. */
   SharkSslChaChaCtx_setIV(&ctx->cipher, iv + 4);
   GET_U32_LE(ctx->cipher.state[12], iv, 0);
   ctx->offset = 0;
}

void SharkSslOsslChaCha_crypt(SharkSslOsslChaCha* ctx, const U8* in, U8* out, int size)
{
   while (size)
   {
      if ((!ctx->offset) && (size >= 64))
      {
         int whole = size & ~63;
         SharkSslChaChaCtx_crypt(&ctx->cipher, in, out, (U32)whole);
         in += whole;
         out += whole;
         size -= whole;
      }
      else
      {
         if (!ctx->offset)
         {
            memset(ctx->block, 0, sizeof(ctx->block));
            SharkSslChaChaCtx_crypt(&ctx->cipher, ctx->block, ctx->block, sizeof(ctx->block));
         }
         unsigned take = 64U - ctx->offset;
         if (take > (unsigned)size)
         {
            take = (unsigned)size;
         }
         for (unsigned i = 0; i < take; ++i)
         {
            *out++ = *in++ ^ ctx->block[ctx->offset + i];
         }
         ctx->offset = (U8)((ctx->offset + take) & 63U);
         size -= (int)take;
      }
   }
}

void SharkSslOsslRC4_setKey(SharkSslOsslRC4* ctx, const U8* key, int length)
{
   U8* s = ctx->permutation;
   U8 j = 0;
   int k = 0;
   for (unsigned i = 0; i < 256; ++i)
   {
      s[i] = (U8)i;
   }
   for (unsigned i = 0; i < 256; ++i)
   {
      U8 value = s[i];
      j = (U8)(j + value + key[k]);
      s[i] = s[j];
      s[j] = value;
      if (++k == length)
      {
         k = 0;
      }
   }
   ctx->i = ctx->j = 0;
}

void SharkSslOsslRC4_crypt(SharkSslOsslRC4* ctx, const U8* in, U8* out, int size)
{
   U8* s = ctx->permutation;
   while (size-- > 0)
   {
      U8 i = ++ctx->i;
      U8 value = s[i];
      U8 j = ctx->j = (U8)(ctx->j + value);
      s[i] = s[j];
      s[j] = value;
      *out++ = *in++ ^ s[(U8)(s[i] + value)];
   }
}

/* FIPS 46-3 tables use one-based bit positions, most significant bit first. */
static const U8 initialPermutation[64] =
{
   58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4, 62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
   57,49,41,33,25,17,9,1, 59,51,43,35,27,19,11,3, 61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7
};
static const U8 finalPermutation[64] =
{
   40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31, 38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
   36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27, 34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25
};
static const U8 keyChoice1[56] =
{
   57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27, 19,11,3,60,52,44,36,
   63,55,47,39,31,23,15, 7,62,54,46,38,30,22, 14,6,61,53,45,37,29, 21,13,5,28,20,12,4
};
static const U8 keyChoice2[48] =
{
   14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
   41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32
};
static const U8 expansion[48] =
{
   32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
   16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1
};
static const U8 roundPermutation[32] =
{
   16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10,
   2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25
};

/**
 * For box b and six-bit input x, bit x in each word is one output bit
 * of S_b(x), from MSB to LSB. Only the public box number indexes memory.
 */
static const U64 sboxBits[8][4] =
{
   {0x869d497a86e67619ULL, 0xb0c7871b497826bdULL, 0x27e9d492609f1f29ULL, 0x917be9066f81b478ULL},
   {0xe196196e69c3a659ULL, 0x68f93c169346c3e9ULL, 0x746a8b7462949fc3ULL, 0xcd235ad2b865168fULL},
   {0x96692d696b9c90d3ULL, 0xd96a863526f4794aULL, 0x76b9960c39c2b749ULL, 0x4b8d9c63a965569aULL},
   {0x92c3e719ed90583eULL, 0xcb69718c74ca0e97ULL, 0xacd1168f692cce71ULL, 0x09b77c1ac34998e7ULL},
   {0x429dcd6a79e1348eULL, 0x695b9ca191666b96ULL, 0xc70b39c692f05d2bULL, 0xa4cd96d24b76b948ULL},
   {0xb44ab695c9a4695bULL, 0xc69938d615e69a69ULL, 0x52cbe13c6d9216daULL, 0x95a36a597c3ca34cULL},
   {0x92c761f82c96d966ULL, 0x869cd96699e643c3ULL, 0x6a95f41a9e4b81f4ULL, 0x348e9679497969a6ULL},
   {0xc17abd2438c716b9ULL, 0x394e96b1596aa569ULL, 0xa71658a7c8f13f0cULL, 0x9f6281cd619c7c2bULL}
};

static U64 desPermute(U64 value, unsigned width, const U8* positions, unsigned count)
{
   U64 result = 0;
   for (unsigned i = 0; i < count; ++i)
   {
      result = (result << 1) | ((value >> (width - positions[i])) & 1U);
   }
   return result;
}

static U64 desLoad(const U8* input)
{
   U64 value = 0;
   for (unsigned i = 0; i < 8; ++i)
   {
      value = (value << 8) | input[i];
   }
   return value;
}

void SharkSslOsslDES3_setKey(SharkSslOsslDES3* ctx, const U8* key)
{
   static const U8 rotations[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
   const U32 mask = 0x0fffffff;
   for (unsigned k = 0; k < 3; ++k)
   {
      U64 permuted = desPermute(desLoad(key + 8 * k), 64, keyChoice1, 56);
      U32 left = (U32)(permuted >> 28), right = (U32)permuted & mask;
      for (unsigned r = 0; r < 16; ++r)
      {
         unsigned shift = rotations[r];
         left = ((left << shift) | (left >> (28 - shift))) & mask;
         right = ((right << shift) | (right >> (28 - shift))) & mask;
         ctx->subkeys[k][r] = desPermute(((U64)left << 28) | right, 56, keyChoice2, 48);
      }
   }
}

static U32 desRound(U32 right, U64 subkey)
{
   U64 expanded = desPermute(right, 32, expansion, 48) ^ subkey;
   U32 result = 0;
   for (unsigned box = 0; box < 8; ++box)
   {
      unsigned index = (unsigned)(expanded >> (42 - box * 6)) & 63U;
      for (unsigned bit = 0; bit < 4; ++bit)
      {
         result = (result << 1) | (U32)((sboxBits[box][bit] >> index) & 1U);
      }
   }
   return (U32)desPermute(result, 32, roundPermutation, 32);
}

void SharkSslOsslDES3_block(const SharkSslOsslDES3* ctx, const U8* in, U8* out, int encrypt)
{
   U64 data = desPermute(desLoad(in), 64, initialPermutation, 64);
   for (unsigned pass = 0; pass < 3; ++pass)
   {
      unsigned key = encrypt ? pass : 2 - pass;
      int forward = encrypt ^ (1 == pass);
      U32 left = (U32)(data >> 32), right = (U32)data;
      for (unsigned r = 0; r < 16; ++r)
      {
         U32 next = left ^ desRound(right, ctx->subkeys[key][forward ? r : 15 - r]);
         left = right;
         right = next;
      }
      data = ((U64)right << 32) | left;
   }
   data = desPermute(data, 64, finalPermutation, 64);
   for (unsigned i = 0; i < 8; ++i)
   {
      out[7 - i] = (U8)(data >> (8 * i));
   }
}

/* ===== src/SharkSslOsslWheelEc.c ===== */

/* Named prime curves for the OpenSSL 1.1 EC interface used by cryptography. */

#if !SHARKSSL_ECC_VERIFY_POINT_REQUIRED || !SHARKSSL_ECC_USE_SECP256R1 || !SHARKSSL_ECC_USE_SECP384R1
#error The cryptography wheel requires checked P-256 and P-384 arithmetic
#endif

#define EC_MAX_BYTES 48
typedef SharkSslBigIntWord FieldWords[EC_MAX_BYTES / SHARKSSL__M];

struct SharkSslOsslEcGroup
{
   int nid;
   U16 curveId, width;
};

struct SharkSslOsslEcPoint
{
   U8 xy[2 * EC_MAX_BYTES]; /* Big-endian affine coordinates of group width. */
   int nid, infinity;
};

struct SharkSslOsslEcKey
{
   volatile long references;
   EC_GROUP group;
   EC_POINT pub;
   BIGNUM* scalar;
   /* EVP and TLS borrow this stable address for the lifetime of the key. */
   U8 native[8 + 3 * EC_MAX_BYTES];
};

typedef struct
{
   FieldWords x, y;
   SharkSslECPoint point;
} NativePoint;

static const EC_GROUP groups[] = {
   {NID_X9_62_prime256v1, SHARKSSL_EC_CURVE_ID_SECP256R1, 32},
   {NID_secp384r1, SHARKSSL_EC_CURVE_ID_SECP384R1, 48}
};


static const EC_GROUP* namedGroup(int nid)
{
   for (size_t i = 0; i < sizeof(groups) / sizeof(*groups); ++i)
   {
      if (groups[i].nid == nid)
      {
         return &groups[i];
      }
   }
   ERR_raise(ERR_LIB_EC, EC_R_UNKNOWN_GROUP);
   return NULL;
}


EC_GROUP* EC_GROUP_new_by_curve_name(int nid)
{
   const EC_GROUP* named = namedGroup(nid);
   if (!named)
   {
      return NULL;
   }
   EC_GROUP* group = OPENSSL_malloc(sizeof(*group));
   if (group)
   {
      *group = *named;
   }
   else
   {
      ERR_raise(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   return group;
}


void EC_GROUP_free(EC_GROUP* group)
{
   OPENSSL_free(group);
}


int EC_GROUP_get_asn1_flag(const EC_GROUP* group)
{
   return group ? OPENSSL_EC_NAMED_CURVE : 0;
}


int EC_GROUP_get_curve_name(const EC_GROUP* group)
{
   return group ? group->nid : NID_undef;
}


int EC_GROUP_get_degree(const EC_GROUP* group)
{
   return group ? group->width * 8 : 0;
}


int EC_GROUP_get_order(const EC_GROUP* group, BIGNUM* order, BN_CTX* ctx)
{
   SharkSslECCurve curve;
   U8 bytes[EC_MAX_BYTES];
   (void)ctx;
   if (!group || !order)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_PASSED_NULL_PARAMETER);
   }
   SharkSslECCurve_constructor(&curve, group->curveId);
   memmove_endianness(bytes, (const U8*)curve.order.beg, group->width);
   return BN_bin2bn(bytes, group->width, order) != NULL;
}


static int fixedBytes(const BIGNUM* number, U8* out, int width)
{
   int length = number ? BN_num_bytes(number) : -1;
   if (length < 0 || length > width || BN_is_negative(number))
   {
      return 0;
   }
   memset(out, 0, (size_t)(width - length));
   return !length || BN_bn2bin(number, out + width - length) == length;
}


static unsigned below(const U8* bytes, const U8* limit, int width)
{
   unsigned borrow = 0;
   for (int i = width - 1; i >= 0; --i)
   {
      borrow = ((unsigned)bytes[i] - limit[i] - borrow) >> (sizeof(borrow) * CHAR_BIT - 1);
   }
   return borrow;
}


/* EVP distinguishes malformed DER (-1) from a canonical signature with an
   invalid scalar (0, EC_R_BAD_SIGNATURE). Validate both INTEGER encodings
   before checking their values, as OpenSSL decodes the whole sequence first. */
int SharkSslOsslWheelEc_checkSignature(const EC_KEY* key, const U8* signature, size_t length)
{
   DerView input = {signature, length}, sequence, component;
   SharkSslECCurve curve;
   U8 order[EC_MAX_BYTES];
   size_t width = key->group.width;
   int valid = 1;
   if (!takeElement(&input, 0x30, &sequence) || input.len)
   {
      return -1;
   }
   SharkSslECCurve_constructor(&curve, key->group.curveId);
   memmove_endianness(order, (const U8*)curve.order.beg, key->group.width);
   for (int i = 0; i < 2; ++i)
   {
      if (!takeElement(&sequence, 0x02, &component) || !component.len || (component.data[0] & 0x80))
      {
         return -1;
      }
      if (!component.data[0])
      {
         ++component.data;
         --component.len;
         if (component.len && !(component.data[0] & 0x80))
         {
            return -1;
         }
      }
      valid &= component.len && (component.len < width ||
               (component.len == width && memcmp(component.data, order, width) < 0));
   }
   if (sequence.len)
   {
      return -1;
   }
   return valid || SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_BAD_SIGNATURE);
}


/* Numeric affine coordinates are field elements and scalar arguments to
   EC_POINT_mul are taken modulo the order. SEC1 byte encodings are stricter. */
static int reducedBytes(const BIGNUM* number, const SharkSslBigInt* mod, U8* bytes, int width, BN_CTX* ctx)
{
   U8 limit[EC_MAX_BYTES];
   if (!number)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_PASSED_NULL_PARAMETER);
   }
   memmove_endianness(limit, (const U8*)mod->beg, (U16)width);
   if (fixedBytes(number, bytes, width) && below(bytes, limit, width))
   {
      return 1;
   }
   BIGNUM* modulus = BN_bin2bn(limit, width, NULL);
   BIGNUM* remainder = BN_new();
   BN_CTX* owned = ctx ? NULL : BN_CTX_new();
   int ok = modulus && remainder && BN_mod(remainder, number, modulus, ctx ? ctx : owned) &&
            fixedBytes(remainder, bytes, width);
   BN_CTX_free(owned);
   BN_free(modulus);
   BN_clear_free(remainder);
   return ok || SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
}


EC_POINT* EC_POINT_new(const EC_GROUP* group)
{
   if (!group)
   {
      ERR_raise(ERR_LIB_EC, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   EC_POINT* point = OPENSSL_zalloc(sizeof(*point));
   if (point)
   {
      point->nid = group->nid;
      point->infinity = 1;
   }
   else
   {
      ERR_raise(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   return point;
}


void EC_POINT_free(EC_POINT* point)
{
   OPENSSL_free(point);
}


static int compatible(const EC_GROUP* group, const EC_POINT* point)
{
   return group && point && group->nid == point->nid;
}


int EC_POINT_is_at_infinity(const EC_GROUP* group, const EC_POINT* point)
{
   return compatible(group, point) && point->infinity;
}


int EC_POINT_cmp(const EC_GROUP* group, const EC_POINT* a, const EC_POINT* b, BN_CTX* ctx)
{
   (void)ctx;
   if (!compatible(group, a) || !compatible(group, b))
   {
      ERR_raise(ERR_LIB_EC, EC_R_INCOMPATIBLE_OBJECTS);
      return -1;
   }
   return a->infinity != b->infinity || (!a->infinity && memcmp(a->xy, b->xy, 2 * group->width) != 0);
}


static void initNativePoint(NativePoint* p, U16 bits)
{
   SharkSslECPoint_constructor(&p->point, bits, p->x, p->y);
}


/* setPoint retains pointers into storage. The caller owns it until the
   multiplication finishes. Compare field elements before modular arithmetic. */
static int setNativePoint(SharkSslECCurve* curve, NativePoint* storage, const U8* xy, int offCurveReason)
{
   U16 width = curve->bits / 8;
   initNativePoint(storage, curve->bits);
   memmove_endianness((U8*)storage->x, xy, width);
   memmove_endianness((U8*)storage->y, xy + width, width);
   if (SharkSslBigInt_ge(&storage->point.x, &curve->prime) || SharkSslBigInt_ge(&storage->point.y, &curve->prime))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_COORDINATES_OUT_OF_RANGE);
   }
   int rc = SharkSslECCurve_setPoint(curve, &storage->point);
   if (rc)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, rc == SHARKSSL_EC_SETPOINT_ALLOCATION_ERROR ?
                                ERR_R_MALLOC_FAILURE : offCurveReason);
   }
   return 1;
}


int EC_POINT_get_affine_coordinates(const EC_GROUP* group, const EC_POINT* point, BIGNUM* x, BIGNUM* y, BN_CTX* ctx)
{
   (void)ctx;
   if (!compatible(group, point))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INCOMPATIBLE_OBJECTS);
   }
   if (point->infinity)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_POINT_AT_INFINITY);
   }
   return (!x || BN_bin2bn(point->xy, group->width, x)) && (!y || BN_bin2bn(point->xy + group->width, group->width, y));
}


int EC_POINT_set_affine_coordinates_GFp(const EC_GROUP* group, EC_POINT* point, const BIGNUM* x, const BIGNUM* y, BN_CTX* ctx)
{
   U8 xy[2 * EC_MAX_BYTES];
   SharkSslECCurve curve;
   NativePoint storage;
   if (!compatible(group, point))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INCOMPATIBLE_OBJECTS);
   }
   SharkSslECCurve_constructor(&curve, group->curveId);
   if (!reducedBytes(x, &curve.prime, xy, group->width, ctx) ||
       !reducedBytes(y, &curve.prime, xy + group->width, group->width, ctx) ||
       !setNativePoint(&curve, &storage, xy, EC_R_POINT_IS_NOT_ON_CURVE))
   {
      return 0;
   }
   memcpy(point->xy, xy, 2 * group->width);
   point->infinity = 0;
   return 1;
}


/* Both NIST field primes are 3 modulo 4. Recover y from x as
   (x^3 - 3x + b)^((p+1)/4). setNativePoint then checks the result. */
static int decompress(SharkSslECCurve* curve, U8* xy, unsigned odd)
{
   FieldWords xWords, rhsWords, rootWords, expWords;
   SharkSslBigInt x, rhs, root, exponent, three, one;
   SharkSslBigIntWord threeWord = 3, oneWord = 1;
   U16 bits = curve->bits, width = bits / 8;
   SharkSslBigInt_constructor(&x, bits, xWords);
   SharkSslBigInt_constructor(&rhs, bits, rhsWords);
   SharkSslBigInt_constructor(&root, bits, rootWords);
   SharkSslBigInt_constructor(&exponent, bits, expWords);
   SharkSslBigInt_constructor_w(&three, 1, &threeWord);
   SharkSslBigInt_constructor_w(&one, 1, &oneWord);
   memmove_endianness((U8*)xWords, xy, width);
   if (SharkSslBigInt_ge(&x, &curve->prime))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_ENCODING);
   }
   if (SharkSslBigInt_expmodPublicCT(&x, &three, &curve->prime, &rhs))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   SharkSslBigInt_addmod(&rhs, &curve->b, &curve->prime);
   for (int i = 0; i < 3; ++i)
   {
      SharkSslBigInt_submod(&rhs, &x, &curve->prime);
   }
   SharkSslBigInt_copy(&curve->prime, &exponent);
   SharkSslBigInt_add(&exponent, &one);
   SharkSslBigInt_shiftr(&exponent);
   SharkSslBigInt_shiftr(&exponent);
   if (SharkSslBigInt_expmodPublicCT(&rhs, &exponent, &curve->prime, &root))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   if ((root.beg[root.len - 1] & 1) != odd)
   {
      SharkSslBigInt_copy(&curve->prime, &rhs);
      SharkSslBigInt_sub(&rhs, &root);
      SharkSslBigInt_copy(&rhs, &root);
   }
   memmove_endianness(xy + width, (U8*)root.beg, width);
   return 1;
}


int EC_POINT_oct2point(const EC_GROUP* group, EC_POINT* point, const unsigned char* data, size_t length, BN_CTX* ctx)
{
   U8 xy[2 * EC_MAX_BYTES];
   SharkSslECCurve curve;
   NativePoint storage;
   (void)ctx;
   if (!compatible(group, point) || !data || !length)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_ENCODING);
   }
   if (data[0] == 0 && length == 1)
   {
      point->infinity = 1;
      return 1;
   }
   unsigned form = data[0] & ~1U;
   U16 width = group->width;
   SharkSslECCurve_constructor(&curve, group->curveId);
   if (form == POINT_CONVERSION_COMPRESSED && length == (size_t)1 + width)
   {
      memcpy(xy, data + 1, width);
      if (!decompress(&curve, xy, data[0] & 1))
      {
         return 0;
      }
   }
   else if ((data[0] == POINT_CONVERSION_UNCOMPRESSED || form == POINT_CONVERSION_HYBRID) && length == (size_t)1 + 2 * width)
   {
      memcpy(xy, data + 1, 2 * width);
      if (form == POINT_CONVERSION_HYBRID && ((xy[2 * width - 1] ^ data[0]) & 1))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_ENCODING);
      }
   }
   else
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_ENCODING);
   }
   if (!setNativePoint(&curve, &storage, xy, form == POINT_CONVERSION_COMPRESSED ?
                       EC_R_INVALID_COMPRESSED_POINT : EC_R_POINT_IS_NOT_ON_CURVE))
   {
      return 0;
   }
   memcpy(point->xy, xy, 2 * width);
   point->infinity = 0;
   return 1;
}


size_t EC_POINT_point2oct(const EC_GROUP* group, const EC_POINT* point, point_conversion_form_t form,
                          unsigned char* out, size_t length, BN_CTX* ctx)
{
   (void)ctx;
   if (!compatible(group, point) || (form != POINT_CONVERSION_COMPRESSED &&
       form != POINT_CONVERSION_UNCOMPRESSED && form != POINT_CONVERSION_HYBRID))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_ENCODING);
   }
   size_t size = point->infinity ? 1 : 1 + (form == POINT_CONVERSION_COMPRESSED ? group->width : 2 * group->width);
   if (out)
   {
      if (length < size)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_BUFFER_TOO_SMALL);
      }
      out[0] = 0;
      if (!point->infinity)
      {
         out[0] = (U8)form;
         if (form != POINT_CONVERSION_UNCOMPRESSED)
         {
            out[0] |= point->xy[2 * group->width - 1] & 1;
         }
         memcpy(out + 1, point->xy, size - 1);
      }
   }
   return size;
}


/* Single-scalar multiplication uses the native fixed-width private path.
   Larger public API inputs are reduced before conversion to native words. */
static int scalarWords(const SharkSslECCurve* curve, const BIGNUM* n, FieldWords words, BN_CTX* ctx)
{
   U8 bytes[EC_MAX_BYTES];
   U16 width = curve->bits / 8;
   int ok = reducedBytes(n, &curve->order, bytes, width, ctx);
   if (ok)
   {
      memmove_endianness((U8*)words, bytes, width);
   }
   sharkssl_clear(bytes, sizeof(bytes));
   return ok;
}


int EC_POINT_mul(const EC_GROUP* group, EC_POINT* result, const BIGNUM* n, const EC_POINT* q,
                 const BIGNUM* m, BN_CTX* ctx)
{
   SharkSslECCurve g, peer;
   NativePoint basePoint, product;
   FieldWords nw, mw;
   SharkSslBigInt k, l;
   int rc;
   if (!compatible(group, result) || (!!q != !!m) || (q && !compatible(group, q)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INCOMPATIBLE_OBJECTS);
   }
   if (q && q->infinity)
   {
      m = NULL;
   }
   SharkSslECCurve_constructor(&g, group->curveId);
   peer = g;
   initNativePoint(&product, g.bits);
   if (m && !setNativePoint(&peer, &basePoint, q->xy, EC_R_POINT_IS_NOT_ON_CURVE))
   {
      return 0;
   }
   SharkSslBigInt_constructor(&k, g.bits, nw);
   SharkSslBigInt_constructor(&l, g.bits, mw);
   if ((n && !scalarWords(&g, n, nw, ctx)) || (m && !scalarWords(&g, m, mw, ctx)))
   {
      sharkssl_clear(nw, sizeof(nw));
      sharkssl_clear(mw, sizeof(mw));
      return 0;
   }
   if (n && m)
   {
      rc = SharkSslECCurve_multiply2(&g, &k, &peer, &l, &product.point);
   }
   else if (n || m)
   {
      rc = SharkSslECCurve_multiply(n ? &g : &peer, n ? &k : &l, &product.point);
   }
   else
   {
      rc = 1; /* Infinity is a valid result. */
   }
   sharkssl_clear(nw, sizeof(nw));
   sharkssl_clear(mw, sizeof(mw));
   if (rc == 0)
   {
      memmove_endianness(result->xy, (const U8*)product.point.x.beg, group->width);
      memmove_endianness(result->xy + group->width, (const U8*)product.point.y.beg, group->width);
   }
   sharkssl_clear(&product, sizeof(product));
   if (rc != 0 && rc != 1)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   result->infinity = rc;
   return 1;
}


/* The scalar is in [1, order). Subtract at the full curve width. */
static int privateBytes(const EC_KEY* key, U8* bytes)
{
   U8 order[EC_MAX_BYTES];
   SharkSslECCurve curve;
   unsigned any = 0;
   if (!key->group.width || !fixedBytes(key->scalar, bytes, key->group.width))
   {
      return 0;
   }
   SharkSslECCurve_constructor(&curve, key->group.curveId);
   memmove_endianness(order, (const U8*)curve.order.beg, key->group.width);
   for (int i = key->group.width - 1; i >= 0; --i)
   {
      any |= bytes[i];
   }
   return below(bytes, order, key->group.width) & (any != 0);
}


/* Keep the SharkSSL key header and its d, x, y payload together. A public
   key has no d field. The key blob is cleared on every component change. */
static void refreshNative(EC_KEY* key)
{
   U16 width = key->group.width;
   U8* buf = key->native;
   sharkssl_clear(buf, sizeof(key->native));
   if (!width || (key->scalar && !privateBytes(key, buf + 8)))
   {
      sharkssl_clear(buf, sizeof(key->native));
      return;
   }
   buf[0] = 0x30;
   buf[1] = 0x82;
   buf[4] = SHARKSSL_EXPLEN_KEYTYPE_EC | (key->scalar ? 0 : SHARKSSL_EXPLEN_PUBLIC_KEY);
   buf[5] = key->scalar ? (U8)width : 0;
   buf[6] = (U8)key->group.curveId;
   buf[7] = (U8)width;
   if (compatible(&key->group, &key->pub) && !key->pub.infinity)
   {
      memcpy(buf + 8 + buf[5], key->pub.xy, 2 * width);
   }
}


SharkSslKey SharkSslOsslWheelEc_native(EC_KEY* key)
{
   return key ? key->native : NULL;
}


EC_KEY* EC_KEY_new(void)
{
   EC_KEY* key = OPENSSL_zalloc(sizeof(*key));
   if (key)
   {
      key->references = 1;
   }
   else
   {
      ERR_raise(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   return key;
}


EC_KEY* EC_KEY_new_by_curve_name(int nid)
{
   const EC_GROUP* group = namedGroup(nid);
   EC_KEY* key = group ? EC_KEY_new() : NULL;
   if (key)
   {
      EC_KEY_set_group(key, group);
   }
   return key;
}


int EC_KEY_up_ref(EC_KEY* key)
{
   return key && SHARKSSL_OSSL_ATOMIC_ADD(&key->references, 1) > 1;
}


void EC_KEY_free(EC_KEY* key)
{
   if (key && SHARKSSL_OSSL_ATOMIC_ADD(&key->references, -1) == 0)
   {
      BN_clear_free(key->scalar);
      OPENSSL_clear_free(key, sizeof(*key));
   }
}


const EC_GROUP* EC_KEY_get0_group(const EC_KEY* key)
{
   return key && key->group.nid ? &key->group : NULL;
}


const EC_POINT* EC_KEY_get0_public_key(const EC_KEY* key)
{
   return key && key->pub.nid ? &key->pub : NULL;
}


const BIGNUM* EC_KEY_get0_private_key(const EC_KEY* key)
{
   return key ? key->scalar : NULL;
}


int EC_KEY_set_group(EC_KEY* key, const EC_GROUP* group)
{
   if (!key || !group)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_PASSED_NULL_PARAMETER);
   }
   key->group = *group;
   refreshNative(key);
   return 1;
}


int EC_KEY_set_public_key(EC_KEY* key, const EC_POINT* point)
{
   if (!key || !compatible(EC_KEY_get0_group(key), point))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INCOMPATIBLE_OBJECTS);
   }
   key->pub = *point;
   refreshNative(key);
   return 1;
}


int EC_KEY_set_private_key(EC_KEY* key, const BIGNUM* value)
{
   if (!EC_KEY_get0_group(key))
   {
      return 0;
   }
   BIGNUM* copy = value ? BN_dup(value) : NULL;
   if (value && !copy)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   BN_clear_free(key->scalar);
   key->scalar = copy;
   refreshNative(key);
   return value != NULL; /* The 1.1 setter clears d and returns zero for NULL. */
}


int EC_KEY_check_key(const EC_KEY* key)
{
   SharkSslECCurve curve;
   NativePoint storage;
   if (!EC_KEY_get0_group(key) || !compatible(&key->group, &key->pub))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_MISSING_PARAMETERS);
   }
   if (key->pub.infinity)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_POINT_AT_INFINITY);
   }
   SharkSslECCurve_constructor(&curve, key->group.curveId);
   if (!setNativePoint(&curve, &storage, key->pub.xy, EC_R_POINT_IS_NOT_ON_CURVE))
   {
      return 0;
   }
   if (key->scalar)
   {
      EC_POINT expected = { .nid = key->group.nid };
      if (!key->native[0])
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_PRIVATE_KEY);
      }
      if (!EC_POINT_mul(&key->group, &expected, key->scalar, NULL, NULL, NULL))
      {
         return 0;
      }
      if (EC_POINT_cmp(&key->group, &expected, &key->pub, NULL))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_INVALID_KEY);
      }
   }
   return 1;
}


EC_KEY* SharkSslOsslWheelEc_fromNative(SharkSslKey native)
{
   SharkSslCertKey parsed;
   if (!SharkSslCertKey_setFromSharkSslCert(&parsed, native) || !SHARKSSL_EXPLEN_IS_KEYTYPE_EC(parsed.expLen))
   {
      return NULL;
   }
   U16 curveId = SHARKSSL_MODLEN_GET_EC_OID(parsed.modLen);
   int nid = curveId == SHARKSSL_EC_CURVE_ID_SECP256R1 ? NID_X9_62_prime256v1 :
             curveId == SHARKSSL_EC_CURVE_ID_SECP384R1 ? NID_secp384r1 : NID_undef;
   EC_KEY* key = EC_KEY_new_by_curve_name(nid);
   if (!key)
   {
      return NULL;
   }
   U16 width = key->group.width;
   U16 scalarLength = SHARKSSL_EXPLEN_GET_EXPLEN(parsed.expLen);
   if (SHARKSSL_MODLEN_GET_EC_PUBLEN(parsed.modLen) == width && (!parsed.exp || scalarLength <= width))
   {
      key->pub.nid = nid;
      memcpy(key->pub.xy, parsed.mod, 2 * width);
      key->scalar = parsed.exp ? BN_bin2bn(parsed.exp, scalarLength, NULL) : NULL;
      if (!parsed.exp || key->scalar)
      {
         refreshNative(key);
         if (EC_KEY_check_key(key))
         {
            return key;
         }
      }
   }
   EC_KEY_free(key);
   return NULL;
}


int EC_KEY_generate_key(EC_KEY* key)
{
   SharkSslECCKey native = NULL;
   if (!EC_KEY_get0_group(key))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_MISSING_PARAMETERS);
   }
   if (!SharkSslOsslWheel_reseed())
   {
      return 0;
   }
   int size = SharkSslECCKey_create(&native, key->group.curveId);
   if (size <= 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, size == -2 ? SHARKSSL_OSSL_R_RNG_FAILURE : ERR_R_MALLOC_FAILURE);
   }
   EC_KEY* generated = SharkSslOsslWheelEc_fromNative(native);
   sharkssl_clear(native, (U32)size);
   SharkSslECCKey_free(native);
   if (!generated)
   {
      return 0;
   }
   if (key->scalar)
   {
      if (!BN_copy(key->scalar, generated->scalar))
      {
         EC_KEY_free(generated);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
      }
   }
   else
   {
      key->scalar = generated->scalar;
      generated->scalar = NULL;
   }
   key->pub = generated->pub;
   refreshNative(key);
   EC_KEY_free(generated);
   return 1;
}


int SharkSslOsslWheelEc_secret(const EC_KEY* local, const EC_KEY* peer, U8* out, size_t* length)
{
   if (!local || !peer || !length)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_KEYS_NOT_SET);
   }
   size_t width = local->group.width;
   if (!out)
   {
      *length = width;
      return 1;
   }
   if (!local->scalar || !local->native[0])
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, EC_R_MISSING_PRIVATE_KEY);
   }
   if (!compatible(&local->group, &peer->pub) || peer->pub.infinity || !*length)
   {
      return 0;
   }
   EC_POINT shared = { .nid = local->group.nid };
   int ok = EC_POINT_mul(&local->group, &shared, NULL, &peer->pub, local->scalar, NULL);
   if (ok && !shared.infinity)
   {
      *length = *length < width ? *length : width;
      memcpy(out, shared.xy, *length);
   }
   else
   {
      ok = 0;
   }
   sharkssl_clear(&shared, sizeof(shared));
   return ok;
}

/* ===== src/SharkSslOsslWheelRsa.c ===== */

/*
 *   RSA encryption and private RSA and EC key encoding in the wheel profile.
 *
 *   Encryption uses OAEP (RFC 8017 section 7.1) with independent OAEP and
 *   MGF1 digests, or PKCS#1 v1.5. Both padding checks on decryption run in
 *   constant time over the decoded block; only the final accept or reject
 *   and the length of an accepted message are observable.
 *
 *   Private keys are written as PKCS#1 RSA, SEC1 EC or PKCS#8 PrivateKeyInfo.
 *   PKCS#8 reads also accept scrypt. Writers use PBES2 with PBKDF2-HMAC-SHA256
 *   (2048 iterations, 16-byte salt) and AES-CBC, as OpenSSL 3 writes it.
 *   Traditional PEM encryption is the OpenSSL Proc-Type/DEK-Info format
 *   with an MD5 EVP_BytesToKey derivation.
 */

/* All inputs have been bounded by componentWidth() before this check. */
static void loadComponent(SharkSslBigInt* value, SharkSslBigIntWord* words, U16 width, const BIGNUM* field)
{
   U8* bytes = (U8*)words;
   memset(bytes, 0, width - field->length);
   memcpy(bytes + width - field->length, field->data, (size_t)field->length);
   memmove_endianness(bytes, bytes, width);
   SharkSslBigInt_constructor(value, width * 8, words);
}

static int equalsLowWords(const SharkSslBigInt* large, const SharkSslBigInt* small)
{
   SharkSslBigIntWord different = 0;
   U16 excess = large->len - small->len;
   for (U16 i = 0; i < excess; ++i)
   {
      different |= large->beg[i];
   }
   for (U16 i = 0; i < small->len; ++i)
   {
      different |= large->beg[excess + i] ^ small->beg[i];
   }
   return different == 0;
}

/* The PSA provider owns the 2048/3072-bit formats. Check the algebraic
   relations for the wheel's 4096-bit representation before discarding d
   and using the CRT factors for a native private operation. */
int SharkSslOsslWheel_validateRsa4096(const RSA* rsa)
{
   enum { WIDTH = SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES, HALF = WIDTH / 2, WORDS = HALF / SHARKSSL__M };
   struct
   {
      SharkSslBigIntWord factors[2][WORDS], d[2 * WORDS], n[2 * WORDS];
      SharkSslBigIntWord component[WORDS], exponent[4 / SHARKSSL__M], product[2 * WORDS + 1];
      SharkSslBigIntWord remainder[WORDS + 1], difference[WORDS + 1];
   } w;
   SharkSslBigInt factors[2], d, n, crt, e, product, one;
   SharkSslBigIntWord unit = 1;
   const BIGNUM* exponent = rsa->field[SSH_RSA_E];
   if (BN_num_bits(rsa->field[SSH_RSA_N]) != WIDTH * 8 || BN_num_bits(exponent) < 2 ||
       !BN_is_bit_set(exponent, 0) || BN_num_bits(rsa->field[SSH_RSA_D]) < 2 ||
       BN_cmp(rsa->field[SSH_RSA_D], rsa->field[SSH_RSA_N]) >= 0)
   {
      return 0;
   }
   for (int i = 0; i < 2; ++i)
   {
      const BIGNUM* factor = rsa->field[SSH_RSA_P + i];
      if (BN_num_bits(factor) != HALF * 8 || !BN_is_bit_set(factor, 0))
      {
         return 0;
      }
   }
   if (BN_cmp(rsa->field[SSH_RSA_P], rsa->field[SSH_RSA_Q]) == 0 ||
       BN_cmp(rsa->field[SSH_RSA_QINV], rsa->field[SSH_RSA_P]) >= 0)
   {
      return 0;
   }
   SharkSslBigInt_constructor_w(&one, 1, &unit);
   SharkSslBigInt_constructor_w(&product, 2 * WORDS + 1, w.product);
   loadComponent(&d, w.d, WIDTH, rsa->field[SSH_RSA_D]);
   loadComponent(&n, w.n, WIDTH, rsa->field[SSH_RSA_N]);
   loadComponent(&e, w.exponent, 4, exponent);
   loadComponent(&factors[0], w.factors[0], HALF, rsa->field[SSH_RSA_P]);
   loadComponent(&factors[1], w.factors[1], HALF, rsa->field[SSH_RSA_Q]);
   SharkSslBigInt_mult(&factors[0], &factors[1], &product);
   int ok = equalsLowWords(&product, &n);
   loadComponent(&crt, w.component, HALF, rsa->field[SSH_RSA_QINV]);
   SharkSslBigInt_mult(&crt, &factors[1], &product);
   SharkSslBigInt_moduloRSACT(&product, &factors[0], w.remainder, w.difference);
   ok &= equalsLowWords(&product, &one);
   for (int i = 0; i < 2; ++i)
   {
      SharkSslBigInt* modulus = &factors[i];
      --modulus->beg[WORDS - 1];
      loadComponent(&crt, w.component, HALF, rsa->field[SSH_RSA_DP + i]);
      SharkSslBigInt_copy(&d, &product);
      SharkSslBigInt_moduloRSACT(&product, modulus, w.remainder, w.difference);
      ok &= equalsLowWords(&product, &crt);
      /* e*d = 1 modulo both p-1 and q-1 iff e*d = 1 modulo their lcm. */
      SharkSslBigInt_mult(&e, &crt, &product);
      SharkSslBigInt_moduloRSACT(&product, modulus, w.remainder, w.difference);
      ok &= equalsLowWords(&product, &one);
   }
   sharkssl_clear(&w, sizeof(w));
   return ok;
}

#define WHEEL_PASSWORD_MAX 1024
#define WHEEL_PBKDF2_ITERATIONS 2048
#define WHEEL_SALT_BYTES 16
#define WHEEL_IV_BYTES 16

/* ---------------------------------------------------------------------
 *   Constant-time masks: all ones when the condition holds, else zero.
 *   maskLess requires both operands below 2^31.
 */
static unsigned maskZero(unsigned x)
{
   return 0u - ((~x & (x - 1u)) >> (sizeof(unsigned) * 8 - 1));
}

static unsigned maskEqual(unsigned a, unsigned b)
{
   return maskZero(a ^ b);
}

static unsigned maskLess(unsigned a, unsigned b)
{
   return 0u - ((a - b) >> (sizeof(unsigned) * 8 - 1));
}

static unsigned maskSelect(unsigned mask, unsigned a, unsigned b)
{
   return (mask & a) | (~mask & b);
}


/* Digest of up to three concatenated parts. */
static int digestParts(const EVP_MD* md, const U8* a, size_t aLength, const U8* b, size_t bLength,
                       const U8* c, size_t cLength, U8* out)
{
   EVP_MD_CTX* ctx = EVP_MD_CTX_new();
   unsigned int size;
   int ok = ctx && EVP_DigestInit_ex(ctx, md, NULL) &&
            (!aLength || EVP_DigestUpdate(ctx, a, aLength)) &&
            (!bLength || EVP_DigestUpdate(ctx, b, bLength)) &&
            (!cLength || EVP_DigestUpdate(ctx, c, cLength)) &&
            EVP_DigestFinal_ex(ctx, out, &size);
   EVP_MD_CTX_free(ctx);
   return ok;
}


/* data ^= MGF1(seed, length), RFC 8017 appendix B.2.1. */
static int mgf1Xor(const EVP_MD* md, U8* data, size_t length, const U8* seed, size_t seedLength)
{
   U8 block[EVP_MAX_MD_SIZE], counter[4];
   size_t hashLength = (size_t)EVP_MD_get_size(md), done, i;
   U32 count = 0;
   int ok = 1;
   for (done = 0; ok && done < length; done += hashLength, ++count)
   {
      counter[0] = (U8)(count >> 24);
      counter[1] = (U8)(count >> 16);
      counter[2] = (U8)(count >> 8);
      counter[3] = (U8)count;
      ok = digestParts(md, seed, seedLength, counter, sizeof(counter), NULL, 0, block);
      for (i = 0; ok && i < hashLength && done + i < length; ++i)
      {
         data[done + i] ^= block[i];
      }
   }
   OPENSSL_cleanse(block, sizeof(block));
   return ok;
}


static int isCrypt(const EVP_PKEY_CTX* ctx)
{
   return ctx && (ctx->signing == SHARKSSL_OSSL_RSA_ENCRYPT || ctx->signing == SHARKSSL_OSSL_RSA_DECRYPT);
}


/* OAEP digests cryptography accepts; the adapter has no SHA-224. */
static const EVP_MD* oaepDigest(const EVP_MD* md)
{
   const EVP_MD* canonical = md ? EVP_get_digestbynid(EVP_MD_get_type(md)) : NULL;
   switch (canonical ? EVP_MD_get_type(canonical) : 0)
   {
      case NID_sha1:
      case NID_sha256:
      case NID_sha384:
      case NID_sha512:
         return canonical;
   }
   return NULL;
}


int SharkSslOsslWheel_rsaCryptInit(EVP_PKEY_CTX* ctx, int encrypt)
{
   U16 width;
   if (!ctx || !ctx->owned || !SharkSslOsslWheel_rsaNative(ctx->key, !encrypt, &width))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -2;
   }
   ctx->signing = encrypt ? SHARKSSL_OSSL_RSA_ENCRYPT : SHARKSSL_OSSL_RSA_DECRYPT;
   ctx->padding = RSA_PKCS1_PADDING;
   ctx->md = NULL;
   ctx->mgf = NULL;
   ctx->oaepMd = EVP_sha1();
   OPENSSL_clear_free(ctx->label, ctx->labelLength);
   ctx->label = NULL;
   ctx->labelLength = 0;
   return 1;
}


int SharkSslOsslWheel_rsaCryptPadding(EVP_PKEY_CTX* ctx, int padding)
{
   if (!isCrypt(ctx) || (padding != RSA_PKCS1_PADDING && padding != RSA_PKCS1_OAEP_PADDING))
   {
      ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
      return -2;
   }
   ctx->padding = padding;
   return 1;
}


int SharkSslOsslWheel_rsaCryptMd(EVP_PKEY_CTX* ctx, const EVP_MD* md, int mgf1)
{
   const EVP_MD* canonical = oaepDigest(md);
   if (!isCrypt(ctx) || ctx->padding != RSA_PKCS1_OAEP_PADDING)
   {
      ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
      return -2;
   }
   if (!canonical)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, ERR_R_UNSUPPORTED);
   }
   if (mgf1)
   {
      ctx->mgf = canonical;
   }
   else
   {
      ctx->oaepMd = canonical;
   }
   return 1;
}


/* Takes ownership of an OPENSSL_malloc'd label on success only. */
int SharkSslOsslWheel_rsaCryptLabel(EVP_PKEY_CTX* ctx, unsigned char* label, int length)
{
   if (!isCrypt(ctx) || ctx->padding != RSA_PKCS1_OAEP_PADDING)
   {
      ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
      return -2;
   }
   if (length < 0 || (!label && length))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   OPENSSL_clear_free(ctx->label, ctx->labelLength);
   ctx->label = label;
   ctx->labelLength = (size_t)length;
   return 1;
}


static int rsaEncrypt(EVP_PKEY_CTX* ctx, SharkSslKey native, U16 width, U8* out, const U8* in, size_t length)
{
   U8 em[SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES];
   int result;
   if (!SharkSslOsslWheel_reseed())
   {
      return 0;
   }
   if (ctx->padding == RSA_PKCS1_PADDING)
   {
      if (length + 11 > width)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_KEY_SIZE);
      }
      result = (int)sharkssl_RSA_public_encrypt((SharkSslRSAKey)native, in, (int)length, out,
                                                SHARKSSL_RSA_PKCS1_PADDING);
   }
   else
   {
      const EVP_MD* md = ctx->oaepMd;
      const EVP_MD* mgf = ctx->mgf ? ctx->mgf : md;
      size_t hashLength = (size_t)EVP_MD_get_size(md), dbLength;
      U8 *seed = em + 1, *db;
      if (2 * hashLength + 2 > width || length > width - 2 * hashLength - 2)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_KEY_SIZE);
      }
      db = seed + hashLength;
      dbLength = width - hashLength - 1;
      em[0] = 0;
      /* DB = lHash || PS || 0x01 || M */
      result = digestParts(md, ctx->label, ctx->labelLength, NULL, 0, NULL, 0, db) &&
               RAND_bytes(seed, (int)hashLength) == 1;
      memset(db + hashLength, 0, dbLength - hashLength - length - 1);
      db[dbLength - length - 1] = 1;
      if (length)
      {
         memcpy(db + dbLength - length, in, length);
      }
      result = result && mgf1Xor(mgf, db, dbLength, seed, hashLength) &&
               mgf1Xor(mgf, seed, hashLength, db, dbLength);
      result = result ? (int)sharkssl_RSA_public_encrypt((SharkSslRSAKey)native, em, width, out,
                                                         SHARKSSL_RSA_NO_PADDING) : -1;
      OPENSSL_cleanse(em, sizeof(em));
   }
   if (result != width)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
   }
   return 1;
}


/* EM = 0x00 || 0x02 || PS (at least 8 nonzero bytes) || 0x00 || M */
static unsigned pkcs1Unpad(const U8* em, unsigned width, unsigned* start)
{
   unsigned good = maskZero(em[0]) & maskEqual(em[1], 2), found = 0, zero = 0, i;
   for (i = 2; i < width; ++i)
   {
      unsigned isZero = maskZero(em[i]);
      zero = maskSelect(~found & isZero, i, zero);
      found |= isZero;
   }
   good &= found & ~maskLess(zero, 10);
   *start = zero + 1;
   return good;
}


/* EM = 0x00 || maskedSeed || maskedDB, DB = lHash || PS || 0x01 || M */
static unsigned oaepUnpad(const EVP_PKEY_CTX* ctx, U8* em, unsigned width, unsigned* start, int* failed)
{
   const EVP_MD* md = ctx->oaepMd;
   const EVP_MD* mgf = ctx->mgf ? ctx->mgf : md;
   U8 labelHash[EVP_MAX_MD_SIZE];
   unsigned hashLength = (unsigned)EVP_MD_get_size(md), dbLength, good, found = 0, one = 0, diff = 0, i;
   U8 *seed = em + 1, *db = em + 1 + hashLength;
   if (width < 2 * hashLength + 2)
   {
      *failed = 1;
      return 0;
   }
   dbLength = width - hashLength - 1;
   if (!digestParts(md, ctx->label, ctx->labelLength, NULL, 0, NULL, 0, labelHash) ||
       !mgf1Xor(mgf, seed, hashLength, db, dbLength) || !mgf1Xor(mgf, db, dbLength, seed, hashLength))
   {
      *failed = 1;
      return 0;
   }
   good = maskZero(em[0]);
   for (i = 0; i < hashLength; ++i)
   {
      diff |= (unsigned)(db[i] ^ labelHash[i]);
   }
   good &= maskZero(diff);
   for (i = hashLength; i < dbLength; ++i)
   {
      unsigned isOne = maskEqual(db[i], 1), isZero = maskZero(db[i]);
      one = maskSelect(~found & isOne, i, one);
      /* Before the separator every byte must be zero. */
      good &= found | isZero | isOne;
      found |= isOne;
   }
   good &= found;
   *start = 1 + hashLength + one + 1;
   OPENSSL_cleanse(labelHash, sizeof(labelHash));
   return good;
}


static int rsaDecrypt(EVP_PKEY_CTX* ctx, SharkSslKey native, U16 width, U8* out, size_t* outLength,
                      const U8* in, size_t length)
{
   U8 input[SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES], em[sizeof(input)];
   unsigned good, start = 0;
   int failed = 0, result;
   if (length != width)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   memcpy(input, in, width);
   result = (int)sharkssl_RSA_private_decrypt((SharkSslRSAKey)native, input, width, em, SHARKSSL_RSA_NO_PADDING);
   if (result != width)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, ERR_R_INTERNAL_ERROR);
   }
   good = ctx->padding == RSA_PKCS1_PADDING ? pkcs1Unpad(em, width, &start) :
          oaepUnpad(ctx, em, width, &start, &failed);
   if (!failed && good && width - start <= *outLength)
   {
      *outLength = width - start;
      memcpy(out, em + start, *outLength);
      result = 1;
   }
   else
   {
      ERR_raise(ERR_LIB_RSA, failed ? ERR_R_INTERNAL_ERROR :
                ctx->padding == RSA_PKCS1_PADDING ? RSA_R_PADDING_CHECK_FAILED : RSA_R_OAEP_DECODING_ERROR);
      result = 0;
   }
   OPENSSL_cleanse(em, sizeof(em));
   return result;
}


int SharkSslOsslWheel_rsaCrypt(EVP_PKEY_CTX* ctx, unsigned char* out, size_t* outLength,
                               const unsigned char* in, size_t length)
{
   int encrypt = ctx && ctx->signing == SHARKSSL_OSSL_RSA_ENCRYPT;
   SharkSslKey native = NULL;
   U16 width = 0;
   if (!isCrypt(ctx) || !outLength || (!in && length) ||
       !(native = SharkSslOsslWheel_rsaNative(ctx->key, !encrypt, &width)) || width > SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!out)
   {
      *outLength = width;
      return 1;
   }
   if (!encrypt)
   {
      return rsaDecrypt(ctx, native, width, out, outLength, in, length);
   }
   if (*outLength < width)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RSA, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!rsaEncrypt(ctx, native, width, out, in, length))
   {
      return 0;
   }
   *outLength = width;
   return 1;
}


/* ---------------------------------------------------------------------
 *   DER writers.
 */
static size_t headerLength(size_t length)
{
   return length < 0x80 ? 2 : length < 0x100 ? 3 : length < 0x10000 ? 4 : 5;
}

static U8* putHeader(U8* p, U8 tag, size_t length)
{
   *p++ = tag;
   if (length < 0x80)
   {
      *p++ = (U8)length;
   }
   else
   {
      int bytes = length < 0x100 ? 1 : length < 0x10000 ? 2 : 3;
      *p++ = (U8)(0x80 | bytes);
      while (bytes--)
      {
         *p++ = (U8)(length >> (8 * bytes));
      }
   }
   return p;
}

/* Minimal big-endian magnitude of a nonnegative BIGNUM. */
static const U8* magnitude(const BIGNUM* value, size_t* length)
{
   const U8* data = value->data;
   size_t n = value->length > 0 ? (size_t)value->length : 0;
   while (n > 1 && !*data)
   {
      ++data;
      --n;
   }
   *length = n;
   return data;
}

static size_t integerLength(const BIGNUM* value)
{
   size_t n;
   const U8* data = magnitude(value, &n);
   size_t content = n ? n + ((data[0] & 0x80) ? 1 : 0) : 1;
   return headerLength(content) + content;
}

static U8* putInteger(U8* p, const BIGNUM* value)
{
   size_t n;
   const U8* data = magnitude(value, &n);
   if (!n)
   {
      *p++ = 0x02;
      *p++ = 1;
      *p++ = 0;
      return p;
   }
   p = putHeader(p, 0x02, n + ((data[0] & 0x80) ? 1 : 0));
   if (data[0] & 0x80)
   {
      *p++ = 0;
   }
   memcpy(p, data, n);
   return p + n;
}


/* RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } */
int i2d_RSAPublicKey(const RSA* rsa, unsigned char** out)
{
   const BIGNUM* n = rsa ? rsa->field[SSH_RSA_N] : NULL;
   const BIGNUM* e = rsa ? rsa->field[SSH_RSA_E] : NULL;
   size_t content, total;
   unsigned char *der, *p;
   if (!n || !e)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   content = integerLength(n) + integerLength(e);
   total = headerLength(content) + content;
   if (total > 0xFFFFFF || !out)
   {
      return out ? -1 : (int)total;
   }
   der = *out ? *out : OPENSSL_malloc(total);
   if (!der)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return -1;
   }
   p = putHeader(der, 0x30, content);
   p = putInteger(p, n);
   putInteger(p, e);
   if (*out)
   {
      *out += total;
   }
   else
   {
      *out = der;
   }
   return (int)total;
}

/* RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dP, dQ, qInv } */
int SharkSslOsslWheel_i2dRsaPrivateKey(const RSA* rsa, unsigned char** out)
{
   size_t content = 3, total;
   U8 *der, *p;
   int i;
   for (i = SSH_RSA_N; rsa && i < SSH_RSA_COMPONENTS; ++i)
   {
      if (!rsa->field[i])
      {
         break;
      }
      content += integerLength(rsa->field[i]);
   }
   if (!rsa || i != SSH_RSA_COMPONENTS)
   {
      ERR_raise(ERR_LIB_RSA, rsa ? SHARKSSL_OSSL_R_INVALID_ARGUMENT : ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   total = headerLength(content) + content;
   if (!out)
   {
      return (int)total;
   }
   der = *out ? *out : (U8*)OPENSSL_malloc(total);
   if (!der)
   {
      ERR_raise(ERR_LIB_RSA, ERR_R_MALLOC_FAILURE);
      return -1;
   }
   p = putHeader(der, 0x30, content);
   *p++ = 0x02;
   *p++ = 1;
   *p++ = 0;
   for (i = SSH_RSA_N; i < SSH_RSA_COMPONENTS; ++i)
   {
      p = putInteger(p, rsa->field[i]);
   }
   if (*out)
   {
      *out += total;
   }
   else
   {
      *out = der;
   }
   return (int)total;
}


static const U8* namedCurveOid(const EC_KEY* ec, size_t* length)
{
   switch (EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)))
   {
      case NID_X9_62_prime256v1:
         *length = sizeof(sharkssl_oid_prime256v1);
         return sharkssl_oid_prime256v1;
      case NID_secp384r1:
         *length = sizeof(sharkssl_oid_secp384r1);
         return sharkssl_oid_secp384r1;
      default:
         return NULL;
   }
}

/* RFC 5915 includes parameters in a stand-alone ECPrivateKey. PKCS#8
   carries the named curve in its outer AlgorithmIdentifier instead. */
int SharkSslOsslWheel_i2dEcPrivateKey(const EC_KEY* ec, unsigned char** out, int parameters)
{
   const EC_GROUP* group = EC_KEY_get0_group(ec);
   const EC_POINT* publicKey = EC_KEY_get0_public_key(ec);
   const BIGNUM* scalar = EC_KEY_get0_private_key(ec);
   size_t oidSize = 0;
   const U8* oid = namedCurveOid(ec, &oidSize);
   int width = EC_GROUP_get_degree(group) / 8;
   if (!group || !publicKey)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (scalar && BN_num_bytes(scalar) > width)
   {
      ERR_raise(ERR_LIB_EC, EC_R_BUFFER_TOO_SMALL);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_EC_LIB);
   }
   if (!oid || !scalar)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_EC_LIB);
   }
   U8 point[1 + 2 * 48];
   size_t pointSize = EC_POINT_point2oct(group, publicKey, POINT_CONVERSION_UNCOMPRESSED, point, sizeof(point), NULL);
   if (!pointSize)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_EC_LIB);
   }
   size_t content = 3 + 2 + width + (parameters ? 4 + oidSize : 0) + 5 + pointSize;
   size_t total = headerLength(content) + content;
   if (!out)
   {
      return (int)total;
   }
   U8* der = *out ? *out : OPENSSL_malloc(total);
   if (!der)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EC, ERR_R_MALLOC_FAILURE);
   }
   U8* p = putHeader(der, 0x30, content);
   p = putHeader(p, 0x02, 1);
   *p++ = 1;
   p = putHeader(p, 0x04, (size_t)width);
   int padding = width - BN_num_bytes(scalar);
   memset(p, 0, (size_t)padding);
   BN_bn2bin(scalar, p + padding);
   p += width;
   if (parameters)
   {
      p = putHeader(p, 0xa0, oidSize + 2);
      p = putHeader(p, 0x06, oidSize);
      memcpy(p, oid, oidSize);
      p += oidSize;
   }
   p = putHeader(p, 0xa1, 3 + pointSize);
   p = putHeader(p, 0x03, 1 + pointSize);
   *p++ = 0;
   memcpy(p, point, pointSize);
   *out = *out ? der + total : der;
   return (int)total;
}

static U8* privateKeyInfo(const RSA* rsa, const EC_KEY* ec, size_t* length)
{
   size_t oidSize = 0;
   const U8* curve = ec ? namedCurveOid(ec, &oidSize) : NULL;
   const U8* algorithm = ec ? sharkssl_oid_ecPublicKey : sharkssl_oid_rsaEncryption;
   size_t algorithmSize = ec ? sizeof(sharkssl_oid_ecPublicKey) : sizeof(sharkssl_oid_rsaEncryption);
   size_t algContent = 2 + algorithmSize + 2 + oidSize;
   int inner = ec ? SharkSslOsslWheel_i2dEcPrivateKey(ec, NULL, 0) : SharkSslOsslWheel_i2dRsaPrivateKey(rsa, NULL);
   if (inner <= 0)
   {
      return NULL;
   }
   size_t content = 3 + 2 + algContent + headerLength((size_t)inner) + (size_t)inner;
   size_t total = headerLength(content) + content;
   U8* info = OPENSSL_malloc(total);
   if (!info)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   U8* p = putHeader(info, 0x30, content);
   p = putHeader(p, 0x02, 1);
   *p++ = 0;
   p = putHeader(p, 0x30, algContent);
   p = putHeader(p, 0x06, algorithmSize);
   memcpy(p, algorithm, algorithmSize);
   p = putHeader(p + algorithmSize, ec ? 0x06 : 0x05, oidSize);
   if (ec)
   {
      memcpy(p, curve, oidSize);
   }
   p = putHeader(p + oidSize, 0x04, (size_t)inner);
   if ((ec ? SharkSslOsslWheel_i2dEcPrivateKey(ec, &p, 0) : SharkSslOsslWheel_i2dRsaPrivateKey(rsa, &p)) != inner)
   {
      OPENSSL_clear_free(info, total);
      return NULL;
   }
   *length = total;
   return info;
}


/* Key length and DER/PEM names of the AES-CBC ciphers accepted for key
   encryption. */
static int aesCbc(const EVP_CIPHER* cipher, U8* oidArc, const char** name)
{
   switch (cipher ? EVP_CIPHER_get_nid(cipher) : 0)
   {
      case NID_aes_128_cbc:
         *oidArc = 0x02;
         *name = "AES-128-CBC";
         return 16;
      case NID_aes_192_cbc:
         *oidArc = 0x16;
         *name = "AES-192-CBC";
         return 24;
      case NID_aes_256_cbc:
         *oidArc = 0x2a;
         *name = "AES-256-CBC";
         return 32;
   }
   return 0;
}

static U8* cbcEncrypt(const EVP_CIPHER* cipher, const U8* key, const U8* iv, const U8* in, size_t length,
                      size_t* outLength)
{
   EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
   U8* out = length < 0x7fff0000 ? (U8*)OPENSSL_malloc(length + WHEEL_IV_BYTES) : NULL;
   int first = 0, last = 0;
   int ok = ctx && out && EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) &&
            EVP_EncryptUpdate(ctx, out, &first, in, (int)length) &&
            EVP_EncryptFinal_ex(ctx, out + first, &last);
   EVP_CIPHER_CTX_free(ctx);
   if (!ok)
   {
      OPENSSL_free(out);
      return NULL;
   }
   *outLength = (size_t)first + (size_t)last;
   return out;
}

/* The password given by the caller or its callback. Without either,
   OpenSSL prompts on the terminal; this adapter refuses. */
static int getPassword(const char* given, int givenLength, pem_password_cb* callback, void* arg,
                       char* buffer, const char** password, int* length)
{
   if (given)
   {
      *password = given;
      *length = givenLength < 0 ? (int)strlen(given) : givenLength;
      return 1;
   }
   if (callback)
   {
      int n = callback(buffer, WHEEL_PASSWORD_MAX, 1, arg);
      if (n > 0 && n <= WHEEL_PASSWORD_MAX)
      {
         *password = buffer;
         *length = n;
         return 1;
      }
   }
   ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return 0;
}


/* EncryptedPrivateKeyInfo with PBES2 { PBKDF2 { salt, 2048,
   hmacWithSHA256 }, aesNNN-CBC { iv } }. */
static U8* encryptPkcs8(const U8* info, size_t infoLength, const EVP_CIPHER* cipher, const char* password,
                        int passwordLength, size_t* length)
{
   static const U8 pbes2[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d};
   static const U8 pbkdf2[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c};
   static const U8 iterations[] = {0x02, 0x02, WHEEL_PBKDF2_ITERATIONS >> 8, WHEEL_PBKDF2_ITERATIONS & 0xff};
   static const U8 hmacSha256[] = {0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09,
                                   0x05, 0x00};
   U8 aes[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x00};
   U8 salt[WHEEL_SALT_BYTES], iv[WHEEL_IV_BYTES], key[32];
   const char* name;
   size_t paramsLength = 2 + sizeof(salt) + sizeof(iterations) + sizeof(hmacSha256);
   size_t kdfLength = sizeof(pbkdf2) + 2 + paramsLength;
   size_t schemeLength = sizeof(aes) + 2 + sizeof(iv);
   size_t pbes2Length = 2 + kdfLength + 2 + schemeLength;
   size_t algorithmLength = sizeof(pbes2) + 2 + pbes2Length;
   size_t encryptedLength = 0, content, total;
   int keyLength = aesCbc(cipher, &aes[sizeof(aes) - 1], &name);
   U8 *encrypted = NULL, *der = NULL, *p;
   if (!keyLength)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   if (RAND_bytes(salt, sizeof(salt)) == 1 && RAND_bytes(iv, sizeof(iv)) == 1 &&
       PKCS5_PBKDF2_HMAC(password, passwordLength, salt, sizeof(salt), WHEEL_PBKDF2_ITERATIONS,
                         EVP_sha256(), keyLength, key) == 1)
   {
      encrypted = cbcEncrypt(cipher, key, iv, info, infoLength, &encryptedLength);
   }
   OPENSSL_cleanse(key, sizeof(key));
   if (!encrypted)
   {
      return NULL;
   }
   content = 2 + algorithmLength + headerLength(encryptedLength) + encryptedLength;
   total = headerLength(content) + content;
   der = (U8*)OPENSSL_malloc(total);
   if (der)
   {
      p = putHeader(der, 0x30, content);
      p = putHeader(p, 0x30, algorithmLength);
      memcpy(p, pbes2, sizeof(pbes2));
      p = putHeader(p + sizeof(pbes2), 0x30, pbes2Length);
      p = putHeader(p, 0x30, kdfLength);
      memcpy(p, pbkdf2, sizeof(pbkdf2));
      p = putHeader(p + sizeof(pbkdf2), 0x30, paramsLength);
      p = putHeader(p, 0x04, sizeof(salt));
      memcpy(p, salt, sizeof(salt));
      p += sizeof(salt);
      memcpy(p, iterations, sizeof(iterations));
      p += sizeof(iterations);
      memcpy(p, hmacSha256, sizeof(hmacSha256));
      p = putHeader(p + sizeof(hmacSha256), 0x30, schemeLength);
      memcpy(p, aes, sizeof(aes));
      p = putHeader(p + sizeof(aes), 0x04, sizeof(iv));
      memcpy(p, iv, sizeof(iv));
      p = putHeader(p + sizeof(iv), 0x04, encryptedLength);
      memcpy(p, encrypted, encryptedLength);
      *length = total;
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   OPENSSL_free(encrypted);
   return der;
}


/* RFC 8410 PrivateKeyInfo, absent algorithm parameters and nested OCTET STRING. */
static const U8 x25519PrivateHeader[] =
   {0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x6e,0x04,0x22,0x04,0x20};

static int wheelX25519Private(const EVP_PKEY* key, U8* out, size_t* length)
{
   if (!key || key->type != EVP_PKEY_X25519 || !key->isPrivate || !length || (out && *length < 32))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (out)
   {
      const X25519Key* x = (const X25519Key*)key;
      for (int i = 0; i < 32; ++i)
         out[i] = x->scalar[31 - i];
      out[0] = (out[0] & 0xf8) | (x->originalBits & 7);
      out[31] = (out[31] & 0x3f) | (x->originalBits & 0xc0);
   }
   *length = 32;
   return 1;
}

int SharkSslOsslWheel_writePkcs8(BIO* bio, const EVP_PKEY* key, int pem, const EVP_CIPHER* cipher,
                                 const char* password, int passwordLength,
                                 pem_password_cb* callback, void* arg)
{
   char buffer[WHEEL_PASSWORD_MAX];
   int type = EVP_PKEY_get_base_id(key);
   size_t infoLength = 0, length = 0;
   U8 *info, *der;
   int ok = 0;
   if (!bio || (type != EVP_PKEY_RSA && type != EVP_PKEY_EC && type != EVP_PKEY_X25519))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (cipher && !getPassword(password, passwordLength, callback, arg, buffer, &password, &passwordLength))
   {
      return 0;
   }
   EC_KEY* ec = type == EVP_PKEY_EC ? EVP_PKEY_get1_EC_KEY((EVP_PKEY*)key) : NULL;
   if (type == EVP_PKEY_X25519)
   {
      size_t raw = 32;
      infoLength = sizeof(x25519PrivateHeader) + raw;
      info = OPENSSL_malloc(infoLength);
      if (info)
      {
         memcpy(info, x25519PrivateHeader, sizeof(x25519PrivateHeader));
         if (!wheelX25519Private(key, info + sizeof(x25519PrivateHeader), &raw))
         {
            OPENSSL_clear_free(info, infoLength);
            info = NULL;
         }
      }
   }
   else
      info = privateKeyInfo(type == EVP_PKEY_RSA ? EVP_PKEY_get0_RSA(key) : NULL, ec, &infoLength);
   EC_KEY_free(ec);
   der = info && cipher ? encryptPkcs8(info, infoLength, cipher, password, passwordLength, &length) : info;
   if (der)
   {
      if (der == info)
      {
         length = infoLength;
      }
      ok = pem ? PEM_write_bio(bio, cipher ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY", "", der, (long)length) > 0 :
           BIO_write(bio, der, (int)length) == (int)length;
   }
   if (der && der != info)
   {
      OPENSSL_free(der);
   }
   if (info)
   {
      OPENSSL_clear_free(info, infoLength);
   }
   OPENSSL_cleanse(buffer, sizeof(buffer));
   return ok;
}


/* EVP_BytesToKey(cipher, MD5, salt = iv[0..7], password, count 1). */
static int bytesToKey(const char* password, int passwordLength, const U8* salt, U8* key, int keyLength)
{
   U8 block[16];
   int done = 0, ok = 1;
   while (ok && done < keyLength)
   {
      int take = keyLength - done < 16 ? keyLength - done : 16;
      ok = digestParts(EVP_md5(), block, done ? sizeof(block) : 0, (const U8*)password, (size_t)passwordLength,
                       salt, 8, block);
      memcpy(key + done, block, (size_t)take);
      done += take;
   }
   OPENSSL_cleanse(block, sizeof(block));
   return ok;
}


int SharkSslOsslWheel_writePrivatePem(BIO* bio, const RSA* rsa, const EC_KEY* ec, const EVP_CIPHER* cipher,
                                      const unsigned char* password, int passwordLength,
                                      pem_password_cb* callback, void* arg)
{
   static const char hex[] = "0123456789ABCDEF";
   char buffer[WHEEL_PASSWORD_MAX], header[96];
   U8 iv[WHEEL_IV_BYTES], key[32], *der = NULL, *encrypted = NULL, oidArc;
   const char *name, *text, *pass = (const char*)password, *split;
   size_t encryptedLength = 0;
   int length, keyLength, ok = 0, i;
   long textLength;
   BIO* frame;
   if (!bio)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER);
   }
   const char* label = ec ? "EC PRIVATE KEY" : "RSA PRIVATE KEY";
   length = ec ? SharkSslOsslWheel_i2dEcPrivateKey(ec, &der, 1) : SharkSslOsslWheel_i2dRsaPrivateKey(rsa, &der);
   if (length <= 0)
   {
      return 0;
   }
   if (!cipher)
   {
      ok = PEM_write_bio(bio, label, "", der, length) > 0;
      OPENSSL_clear_free(der, (size_t)length);
      return ok;
   }
   keyLength = aesCbc(cipher, &oidArc, &name);
   if (!keyLength)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   else if (getPassword(pass, passwordLength, callback, arg, buffer, &pass, &passwordLength) &&
            RAND_bytes(iv, sizeof(iv)) == 1 && bytesToKey(pass, passwordLength, iv, key, keyLength))
   {
      encrypted = cbcEncrypt(cipher, key, iv, der, (size_t)length, &encryptedLength);
   }
   OPENSSL_cleanse(key, sizeof(key));
   OPENSSL_cleanse(buffer, sizeof(buffer));
   OPENSSL_clear_free(der, (size_t)length);
   frame = encrypted ? SharkSslOsslPem_encode(label, encrypted, encryptedLength) : NULL;
   OPENSSL_free(encrypted);
   textLength = frame ? BIO_get_mem_data(frame, &text) : 0;
   split = textLength > 0 ? memchr(text, '\n', (size_t)textLength) : NULL;
   if (split)
   {
      /* The headers follow the BEGIN line and end with an empty line. */
      int used = snprintf(header, sizeof(header), "Proc-Type: 4,ENCRYPTED\nDEK-Info: %s,", name);
      for (i = 0; i < WHEEL_IV_BYTES; ++i)
      {
         header[used++] = hex[iv[i] >> 4];
         header[used++] = hex[iv[i] & 15];
      }
      header[used++] = '\n';
      header[used++] = '\n';
      int first = (int)(split - text) + 1;
      ok = BIO_write(bio, text, first) == first && BIO_write(bio, header, used) == used &&
           BIO_write(bio, split + 1, (int)textLength - first) == (int)textLength - first;
   }
   BIO_free(frame);
   return ok;
}


/* ---------------------------------------------------------------------
 *   Encrypted private key readers: PKCS#8 PBES2 (PBKDF2 with
 *   HMAC-SHA1/256/384/512, AES-CBC or DES-EDE3-CBC) and traditional PEM
 *   with Proc-Type/DEK-Info headers. The plaintext key goes to the
 *   adapter's unencrypted reader.
 */
typedef struct
{
   const U8* p;
   const U8* end;
} DerCursor;

static int derTake(DerCursor* cursor, U8 tag, DerCursor* content)
{
   const U8* p = cursor->p;
   size_t length, bytes;
   if (cursor->end - p < 2 || p[0] != tag)
   {
      return 0;
   }
   length = p[1];
   p += 2;
   if (length & 0x80)
   {
      bytes = length & 0x7f;
      if (!bytes || bytes > 3 || (size_t)(cursor->end - p) < bytes)
      {
         return 0;
      }
      for (length = 0; bytes--; )
      {
         length = (length << 8) | *p++;
      }
   }
   if ((size_t)(cursor->end - p) < length)
   {
      return 0;
   }
   content->p = p;
   content->end = p + length;
   cursor->p = p + length;
   return 1;
}

/* oid holds the complete encoding, tag and length included. */
static int derOid(DerCursor* cursor, const U8* oid, size_t length)
{
   if ((size_t)(cursor->end - cursor->p) < length || memcmp(cursor->p, oid, length))
   {
      return 0;
   }
   cursor->p += length;
   return 1;
}

static const EVP_CIPHER* pbes2Cipher(DerCursor* scheme, size_t* ivLength)
{
   static const U8 aes[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01};
   static const U8 des3[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07};
   if (derOid(scheme, des3, sizeof(des3)))
   {
      *ivLength = 8;
      return EVP_des_ede3_cbc();
   }
   if (derOid(scheme, aes, sizeof(aes)) && scheme->p < scheme->end)
   {
      *ivLength = 16;
      switch (*scheme->p++)
      {
         case 0x02:
            return EVP_aes_128_cbc();
         case 0x16:
            return EVP_aes_192_cbc();
         case 0x2a:
            return EVP_aes_256_cbc();
      }
   }
   return NULL;
}

static const EVP_MD* pbkdf2Prf(DerCursor* params)
{
   static const U8 hmac[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02};
   static const U8 null[] = {0x05, 0x00};
   DerCursor prf;
   const EVP_MD* md = NULL;
   if (params->p == params->end)
   {
      return EVP_sha1(); /* DEFAULT algid-hmacWithSHA1 */
   }
   if (!derTake(params, 0x30, &prf) || !derOid(&prf, hmac, sizeof(hmac)) || prf.p == prf.end)
   {
      return NULL;
   }
   switch (*prf.p++)
   {
      case 0x07:
         md = EVP_sha1();
         break;
      case 0x09:
         md = EVP_sha256();
         break;
      case 0x0a:
         md = EVP_sha384();
         break;
      case 0x0b:
         md = EVP_sha512();
         break;
   }
   if (prf.p != prf.end && !derOid(&prf, null, sizeof(null)))
   {
      return NULL;
   }
   return prf.p == prf.end ? md : NULL;
}

static U8* cbcDecrypt(const EVP_CIPHER* cipher, const U8* key, const U8* iv, const U8* in, size_t length,
                      size_t* outLength)
{
   EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
   U8* out = length && length < 0x7fff0000 ? (U8*)OPENSSL_malloc(length + WHEEL_IV_BYTES) : NULL;
   int first = 0, last = 0;
   int ok = ctx && out && EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) &&
            EVP_DecryptUpdate(ctx, out, &first, in, (int)length) &&
            EVP_DecryptFinal_ex(ctx, out + first, &last);
   EVP_CIPHER_CTX_free(ctx);
   if (!ok)
   {
      OPENSSL_clear_free(out, out ? length + WHEEL_IV_BYTES : 0);
      return NULL;
   }
   *outLength = (size_t)first + (size_t)last;
   return out;
}

/* EncryptedPrivateKeyInfo with PBES2 to PrivateKeyInfo. */
/* Parse a nonnegative DER INTEGER without truncating optional key lengths
   or wrapping a 64-bit cost parameter. */
static int derUnsigned(DerCursor* params, uint64_t* value)
{
   DerCursor n;
   if (!derTake(params, 0x02, &n) || n.p == n.end || (*n.p & 0x80))
   {
      return 0;
   }
   if (n.end - n.p > 1 && *n.p == 0)
   {
      if (!(n.p[1] & 0x80))
      {
         return 0;
      }
      ++n.p;
   }
   if (n.end - n.p > 8)
   {
      return 0;
   }
   *value = 0;
   while (n.p < n.end)
   {
      *value = (*value << 8) | *n.p++;
   }
   return 1;
}

static U8* wheelDecryptFields(DerCursor info, U8 tag, const char* password, int passwordLength,
                              size_t* outLength)
{
   static const U8 pbes2[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d};
   static const U8 pbkdf2[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c};
   static const U8 scrypt[] = {0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b};
   DerCursor algorithm, params, kdf, options, salt, scheme, iv, encrypted;
   const EVP_CIPHER* cipher;
   size_t ivLength = 0;
   if (!derTake(&info, 0x30, &algorithm) || !derOid(&algorithm, pbes2, sizeof(pbes2)) ||
       !derTake(&algorithm, 0x30, &params) || algorithm.p != algorithm.end ||
       !derTake(&params, 0x30, &kdf) || !derTake(&params, 0x30, &scheme) || params.p != params.end ||
       !(cipher = pbes2Cipher(&scheme, &ivLength)) || !derTake(&scheme, 0x04, &iv) || scheme.p != scheme.end ||
       (size_t)(iv.end - iv.p) != ivLength || !derTake(&info, tag, &encrypted) || info.p != info.end)
   {
      return NULL;
   }
   int useScrypt = derOid(&kdf, scrypt, sizeof(scrypt));
   uint64_t cost, r = 0, p = 0, keyLength = EVP_CIPHER_get_key_length(cipher);
   if ((!useScrypt && !derOid(&kdf, pbkdf2, sizeof(pbkdf2))) ||
       !derTake(&kdf, 0x30, &options) || kdf.p != kdf.end ||
       !derTake(&options, 0x04, &salt) || !derUnsigned(&options, &cost) ||
       (useScrypt && (!derUnsigned(&options, &r) || !derUnsigned(&options, &p))))
   {
      return NULL;
   }
   if (options.p < options.end && *options.p == 0x02)
   {
      uint64_t specified;
      if (!derUnsigned(&options, &specified) || specified != keyLength)
      {
         return NULL;
      }
   }
   U8 key[32], *plain = NULL;
   int ok;
   if (useScrypt)
   {
      ok = options.p == options.end && EVP_PBE_scrypt(password, (size_t)passwordLength, salt.p,
              (size_t)(salt.end - salt.p), cost, r, p, 0, key, (size_t)keyLength);
   }
   else
   {
      const EVP_MD* md = pbkdf2Prf(&options);
      ok = md && cost >= 1 && cost <= 10000000 && PKCS5_PBKDF2_HMAC(password, passwordLength, salt.p,
              (int)(salt.end - salt.p), (int)cost, md, (int)keyLength, key);
   }
   if (ok)
   {
      plain = cbcDecrypt(cipher, key, iv.p, encrypted.p, (size_t)(encrypted.end - encrypted.p), outLength);
   }
   OPENSSL_cleanse(key, sizeof(key));
   return plain;
}

static U8* decryptPkcs8(const U8* der, size_t length, const char* password, int passwordLength,
                        size_t* outLength)
{
   DerCursor all = {der, der + length}, info;
   if (!derTake(&all, 0x30, &info) || all.p != all.end)
      return NULL;
   return wheelDecryptFields(info, 4, password, passwordLength, outLength);
}

/* Traditional PEM: "Proc-Type: 4,ENCRYPTED" and "DEK-Info: NAME,IV". */
static U8* decryptLegacy(const char* dekInfo, size_t dekLength, const U8* der, size_t length,
                         const char* password, int passwordLength, size_t* outLength)
{
   static const struct
   {
      const char* name;
      const EVP_CIPHER* (*cipher)(void);
   } ciphers[] = {{"AES-128-CBC", EVP_aes_128_cbc}, {"AES-192-CBC", EVP_aes_192_cbc},
                  {"AES-256-CBC", EVP_aes_256_cbc}, {"DES-EDE3-CBC", EVP_des_ede3_cbc}};
   const EVP_CIPHER* cipher = NULL;
   const char* comma = memchr(dekInfo, ',', dekLength);
   U8 iv[WHEEL_IV_BYTES], key[32], *plain = NULL;
   size_t i, ivLength, hexLength;
   for (i = 0; comma && i < sizeof(ciphers) / sizeof(ciphers[0]); ++i)
   {
      if ((size_t)(comma - dekInfo) == strlen(ciphers[i].name) &&
          !memcmp(dekInfo, ciphers[i].name, (size_t)(comma - dekInfo)))
      {
         cipher = ciphers[i].cipher();
      }
   }
   if (!cipher)
   {
      return NULL;
   }
   ivLength = (size_t)EVP_CIPHER_get_iv_length(cipher);
   hexLength = dekLength - (size_t)(comma + 1 - dekInfo);
   if (ivLength < 8 || ivLength > sizeof(iv) || hexLength != 2 * ivLength)
   {
      return NULL;
   }
   for (i = 0; i < 2 * ivLength; ++i)
   {
      char c = comma[1 + i];
      int v = c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 :
              c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
      if (v < 0)
      {
         return NULL;
      }
      iv[i / 2] = (U8)(i & 1 ? (iv[i / 2] << 4) | v : v);
   }
   if (bytesToKey(password, passwordLength, iv, key, EVP_CIPHER_get_key_length(cipher)))
   {
      plain = cbcDecrypt(cipher, key, iv, der, length, outLength);
   }
   OPENSSL_cleanse(key, sizeof(key));
   return plain;
}

static const char* findText(const char* data, size_t length, const char* text)
{
   size_t n = strlen(text), i;
   for (i = 0; n <= length && i <= length - n; ++i)
   {
      if (!memcmp(data + i, text, n))
      {
         return data + i;
      }
   }
   return NULL;
}

/* Returns 0 when the first private key in a memory BIO is not encrypted.
   Otherwise decrypts it with the callback's password, stores the key or
   NULL in *key, consumes the envelope on success and returns 1. */
int SharkSslOsslWheel_readEncryptedKey(BIO* bio, EVP_PKEY** out, pem_password_cb* callback, void* arg,
                                       EVP_PKEY** key)
{
   static const char begin[] = "-----BEGIN ", proc[] = "Proc-Type: 4,ENCRYPTED", dek[] = "DEK-Info: ";
   const char *data = NULL, *label, *labelEnd, *line, *body, *endLine, *lineEnd;
   const char *dekInfo = NULL, *labels[2] = {NULL, NULL};
   char name[32], password[WHEEL_PASSWORD_MAX], endMarker[48];
   size_t dekLength = 0, derLength = 0, plainLength = 0;
   long available;
   U8 *der = NULL, *plain = NULL;
   int pkcs8, passwordLength;
   *key = NULL;
   if (!bio || BIO_method_type(bio) != BIO_TYPE_MEM || (available = BIO_get_mem_data(bio, (char**)&data)) <= 0 ||
       !(label = findText(data, (size_t)available, begin)))
   {
      return 0;
   }
   label += sizeof(begin) - 1;
   labelEnd = findText(label, (size_t)(data + available - label), "-----");
   line = labelEnd ? memchr(labelEnd, '\n', (size_t)(data + available - labelEnd)) : NULL;
   if (!line || (size_t)(labelEnd - label) >= sizeof(name))
   {
      return 0;
   }
   memcpy(name, label, (size_t)(labelEnd - label));
   name[labelEnd - label] = 0;
   body = line + 1;
   if (!strcmp(name, "PRIVATE KEY"))
   {
      /* Let the usual PEM reader handle all other key types. */
      U8 buf[128];
      endLine = findText(body, (size_t)(data + available - body), "-----END PRIVATE KEY-----");
      if (!endLine || (size_t)(endLine - body) >= sizeof(buf))
         return 0;
      U32 n = sharkssl_B64Decode(buf, sizeof(buf), body, endLine);
      if (n == sizeof(x25519PrivateHeader) + 32 && !memcmp(buf, x25519PrivateHeader, sizeof(x25519PrivateHeader)))
      {
         *key = importX25519(EVP_PKEY_X25519, NULL, buf + sizeof(x25519PrivateHeader), 32, 1);
         sharkssl_clear(buf, sizeof(buf));
         if (*key && out)
         {
            EVP_PKEY_free(*out);
            *out = *key;
         }
         goto consumeKey;
      }
      sharkssl_clear(buf, sizeof(buf));
      return 0;
   }
   pkcs8 = !strcmp(name, "ENCRYPTED PRIVATE KEY");
   if (!pkcs8)
   {
      size_t rest = (size_t)(data + available - body);
      if ((strcmp(name, "RSA PRIVATE KEY") && strcmp(name, "EC PRIVATE KEY")) ||
          rest < sizeof(proc) - 1 || memcmp(body, proc, sizeof(proc) - 1))
      {
         return 0;
      }
      /* Headers end with an empty line; DEK-Info gives cipher and IV. */
      while ((lineEnd = memchr(body, '\n', (size_t)(data + available - body))) != NULL)
      {
         size_t n = (size_t)(lineEnd - body) - (lineEnd > body && lineEnd[-1] == '\r');
         if (!n)
         {
            body = lineEnd + 1;
            break;
         }
         if (n > sizeof(dek) - 1 && !memcmp(body, dek, sizeof(dek) - 1))
         {
            dekInfo = body + sizeof(dek) - 1;
            dekLength = n - (sizeof(dek) - 1);
         }
         body = lineEnd + 1;
      }
      if (!lineEnd || !dekInfo)
      {
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return 1;
      }
   }
   snprintf(endMarker, sizeof(endMarker), "-----END %s-----", name);
   endLine = findText(body, (size_t)(data + available - body), endMarker);
   if (!endLine)
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   der = (U8*)OPENSSL_malloc((size_t)(endLine - body) + 1);
   derLength = der ? sharkssl_B64Decode(der, (U32)(endLine - body) + 1, body, endLine) : 0;
   if (pkcs8 && derLength)
   {
      /* Ask for a password only after recognizing EncryptedPrivateKeyInfo.
         In particular the DER loader also tries this path on plain input. */
      DerView outer = {der, derLength}, info, algorithm, oid, encrypted;
      if (!takeElement(&outer, 0x30, &info) || outer.len ||
          !takeElement(&info, 0x30, &algorithm) || !takeElement(&algorithm, 6, &oid) || !oid.len ||
          !takeElement(&info, 4, &encrypted) || !encrypted.len || info.len)
      {
         OPENSSL_clear_free(der, derLength);
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return 1;
      }
   }
   passwordLength = derLength && callback ? callback(password, sizeof(password), 0, arg) : 0;
   if (passwordLength > 0 && passwordLength <= (int)sizeof(password))
   {
      plain = pkcs8 ? decryptPkcs8(der, derLength, password, passwordLength, &plainLength) :
              decryptLegacy(dekInfo, dekLength, der, derLength, password, passwordLength, &plainLength);
   }
   OPENSSL_cleanse(password, sizeof(password));
   OPENSSL_free(der);
   if (!plain)
   {
      ERR_raise(ERR_LIB_PEM, !derLength ? SHARKSSL_OSSL_R_INVALID_ARGUMENT :
                passwordLength > 0 ? EVP_R_BAD_DECRYPT : ERR_R_PASSED_NULL_PARAMETER);
      return 1;
   }
   labels[0] = pkcs8 ? "PRIVATE KEY" : name;
   *key = SharkSslOsslWheel_readDerKey(plain, plainLength, 1, labels, out, NULL, NULL);
   OPENSSL_clear_free(plain, plainLength);
consumeKey:
   if (*key)
   {
      /* Consume through the END line. */
      const char* stop = memchr(endLine, '\n', (size_t)(data + available - endLine));
      size_t consumed = stop ? (size_t)(stop + 1 - data) : (size_t)available;
      char discard[128];
      while (consumed)
      {
         int part = consumed > sizeof(discard) ? (int)sizeof(discard) : (int)consumed;
         if (BIO_read(bio, discard, part) != part)
         {
            break;
         }
         consumed -= (size_t)part;
      }
   }
   else
   {
      ERR_raise(ERR_LIB_PEM, EVP_R_BAD_DECRYPT);
   }
   return 1;
}

/* ===== src/SharkSslOsslWheelScrypt.c ===== */

/* RFC 7914 uses the little-endian Salsa20/8 core, independently of the
   target's byte order. The words of V are in host order. */
static inline uint32_t rotate(uint32_t x, unsigned shift)
{
   return (x << shift) | (x >> (32 - shift));
}

static inline void quarter(uint32_t* x, int a, int b, int c, int d)
{
   x[b] ^= rotate(x[a] + x[d], 7);
   x[c] ^= rotate(x[b] + x[a], 9);
   x[d] ^= rotate(x[c] + x[b], 13);
   x[a] ^= rotate(x[d] + x[c], 18);
}

static void salsa8(uint32_t state[16])
{
   uint32_t x[16];
   memcpy(x, state, sizeof(x));
   for (unsigned round = 0; round < 8; round += 2)
   {
      quarter(x, 0, 4, 8, 12);
      quarter(x, 5, 9, 13, 1);
      quarter(x, 10, 14, 2, 6);
      quarter(x, 15, 3, 7, 11);
      quarter(x, 0, 1, 2, 3);
      quarter(x, 5, 6, 7, 4);
      quarter(x, 10, 11, 8, 9);
      quarter(x, 15, 12, 13, 14);
   }
   for (unsigned i = 0; i < 16; ++i)
   {
      state[i] += x[i];
   }
   OPENSSL_cleanse(x, sizeof(x));
}

static void blockMix(uint32_t* out, const uint32_t* in, size_t r)
{
   uint32_t x[16];
   memcpy(x, in + 16 * (2 * r - 1), sizeof(x));
   for (size_t i = 0; i < 2 * r; ++i)
   {
      for (unsigned j = 0; j < 16; ++j)
      {
         x[j] ^= *in++;
      }
      salsa8(x);
      memcpy(out + 16 * (i / 2 + (i & 1) * r), x, sizeof(x));
   }
   OPENSSL_cleanse(x, sizeof(x));
}

static void romix(U8* bytes, size_t n, size_t r, uint32_t* x, uint32_t* temp, uint32_t* v)
{
   size_t words = 32 * r;
   for (size_t j = 0; j < words; ++j)
   {
      const U8* b = bytes + 4 * j;
      x[j] = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
   }
   for (size_t i = 0; i < n; ++i)
   {
      memcpy(v + i * words, x, words * sizeof(*x));
      blockMix(temp, x, r);
      uint32_t* swap = x;
      x = temp;
      temp = swap;
   }
   for (size_t i = 0; i < n; ++i)
   {
      uint64_t integer = x[words - 16] | ((uint64_t)x[words - 15] << 32);
      const uint32_t* row = v + (size_t)(integer & (n - 1)) * words;
      for (size_t j = 0; j < words; ++j)
      {
         x[j] ^= row[j];
      }
      blockMix(temp, x, r);
      uint32_t* swap = x;
      x = temp;
      temp = swap;
   }
   for (size_t j = 0; j < words; ++j)
   {
      for (unsigned k = 0; k < 4; ++k)
      {
         bytes[4 * j + k] = (U8)(x[j] >> (8 * k));
      }
   }
}

/* The embedded PBKDF2 API takes a 16-bit output and password length.
   For larger requests derive consecutive PBKDF2 blocks with the same HMAC.
   scrypt uses exactly one iteration. */
static int pbkdf2Once(const char* pass, size_t passLen, const U8* salt, size_t saltLen, U8* out, size_t len)
{
   if (!len)
   {
      return 1;
   }
   if (len <= UINT16_MAX && passLen <= UINT16_MAX && saltLen <= INT_MAX)
   {
      return PKCS5_PBKDF2_HMAC(pass, (int)passLen, salt, (int)saltLen, 1, EVP_sha256(), (int)len, out);
   }
   SharkSslOsslHmac hmac;
   U8 digest[32], index[4];
   int ok = 1;
   for (uint32_t block = 1; len && ok; ++block)
   {
      index[0] = (U8)(block >> 24);
      index[1] = (U8)(block >> 16);
      index[2] = (U8)(block >> 8);
      index[3] = (U8)block;
      ok = SharkSslOsslHmac_init(&hmac, SHARKSSL_HASHID_SHA256, (const U8*)pass, passLen) &&
           SharkSslOsslHmac_update(&hmac, salt, saltLen) && SharkSslOsslHmac_update(&hmac, index, 4) &&
           SharkSslOsslHmac_final(&hmac, digest);
      if (ok)
      {
         size_t take = len < sizeof(digest) ? len : sizeof(digest);
         memcpy(out, digest, take);
         out += take;
         len -= take;
      }
   }
   OPENSSL_cleanse(&hmac, sizeof(hmac));
   OPENSSL_cleanse(digest, sizeof(digest));
   return ok;
}

int EVP_PBE_scrypt(const char* password, size_t passLen, const unsigned char* salt, size_t saltLen,
                   uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem, unsigned char* out, size_t len)
{
   if (!r || !p || n < 2 || (n & (n - 1)))
   {
      return 0;
   }
   /* Validate all products before converting sizes or offsets to size_t.
      OpenSSL counts two scratch blocks in addition to the V and B arrays. */
   if (p > UINT64_C(0x3fffffff) / r || (r < 4 && n >= (UINT64_C(1) << (16 * r))))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_MEMORY_LIMIT_EXCEEDED);
   }
   uint64_t block = 128 * r, bsize = block * p;
   if (!maxmem)
   {
      maxmem = UINT64_C(32) << 20;
   }
   if (maxmem > SIZE_MAX)
   {
      maxmem = SIZE_MAX;
   }
   if (bsize > INT_MAX || bsize > maxmem || n + 2 > (maxmem - bsize) / block)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_MEMORY_LIMIT_EXCEEDED);
   }
   if (!out)
   {
      return 1;
   }
   if ((!salt && saltLen) || len > INT_MAX || saltLen > INT_MAX || passLen > INT_MAX)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_PBKDF2_ERROR);
   }
   size_t total = (size_t)(bsize + (n + 2) * block);
   U8* b = OPENSSL_malloc(total);
   if (!b)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   uint32_t* x = (uint32_t*)(b + bsize);
   uint32_t* temp = x + 32 * r;
   uint32_t* v = temp + 32 * r;
   if (!password)
   {
      passLen = 0;
   }
   int ok = pbkdf2Once(password, passLen, salt, saltLen, b, (size_t)bsize);
   if (ok)
   {
      for (size_t i = 0; i < (size_t)p; ++i)
      {
         romix(b + i * block, (size_t)n, (size_t)r, x, temp, v);
      }
      ok = pbkdf2Once(password, passLen, b, (size_t)bsize, out, len);
   }
   OPENSSL_clear_free(b, total);
   return ok || SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, EVP_R_PBKDF2_ERROR);
}

#endif

/* The unprefixed entry points undefine API macros. Keep them last. */
#if SHARKSSL_OSSL_HAS_ERR
/* ===== src/SharkSslOsslErr.c ===== */

/*
 *   Allocation-free thread error queue.
 */

#if defined(SHARKSSL_OSSL_ERR_STATE) && defined(SHARKSSL_OSSL_ERR_SINGLE_THREAD)
#error Select a storage hook or single-thread storage, not both
#endif
#ifndef SHARKSSL_OSSL_ERR_STATE
#if defined(SHARKSSL_OSSL_ERR_SINGLE_THREAD)
static SharkSslOsslErrorState state;
#elif defined(_WIN32) && defined(_MSC_VER)
static __declspec(thread) SharkSslOsslErrorState state;
#elif defined(__linux__) && (defined(__GNUC__) || defined(__clang__))
static __thread SharkSslOsslErrorState state;
#else
#error Supply SHARKSSL_OSSL_ERR_STATE or explicitly select SHARKSSL_OSSL_ERR_SINGLE_THREAD
#endif
#define SHARKSSL_OSSL_ERR_STATE() (&state)
#endif

static unsigned int appendError(SharkSslOsslErrorState* s, unsigned long code)
{
   unsigned int slot;
   if (s->count == SHARKSSL_OSSL_ERR_CAPACITY)
   {
      s->first = (s->first + 1) % SHARKSSL_OSSL_ERR_CAPACITY;
      s->count--;
   }
   slot = (s->first + s->count) % SHARKSSL_OSSL_ERR_CAPACITY;
   s->codes[slot] = code;
   s->marks[slot] = 0;
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   memset(&s->source[slot], 0, sizeof(s->source[slot]));
   #endif
   s->count++;
   return slot;
}

void ERR_raise(int library, int reason)
{
   unsigned long code = (((unsigned long)library & 255UL) << 23) |
                        ((unsigned long)reason & 0x7FFFFFUL);
   if (code)
   {
      appendError(SHARKSSL_OSSL_ERR_STATE(), code);
   }
}

unsigned long ERR_peek_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? s->codes[s->first] : 0;
}

unsigned long ERR_peek_last_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? s->codes[(s->first + s->count - 1) % SHARKSSL_OSSL_ERR_CAPACITY] : 0;
}

unsigned long ERR_get_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned long code = 0;
   if (s->count)
   {
      code = s->codes[s->first];
      s->codes[s->first] = 0;
      s->marks[s->first] = 0;
      s->first = (s->first + 1) % SHARKSSL_OSSL_ERR_CAPACITY;
      s->count--;
   }
   return code;
}

void ERR_clear_error(void)
{
   memset(SHARKSSL_OSSL_ERR_STATE(), 0, sizeof(SharkSslOsslErrorState));
}

int ERR_set_mark(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned int slot;
   if (!s->count)
   {
      return 0;
   }
   slot = (s->first + s->count - 1) % SHARKSSL_OSSL_ERR_CAPACITY;
   if (s->marks[slot] == UCHAR_MAX)
   {
      return 0;
   }
   ++s->marks[slot];
   return 1;
}

static int removeLastMark(int popErrors)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned int count = s->count;
   while (count)
   {
      unsigned int slot = (s->first + --count) % SHARKSSL_OSSL_ERR_CAPACITY;
      if (s->marks[slot])
      {
         --s->marks[slot];
         return 1;
      }
      if (popErrors)
      {
         s->codes[slot] = 0;
         s->count = count;
      }
   }
   return 0;
}

int ERR_pop_to_mark(void)
{
   return removeLastMark(1);
}

int ERR_clear_last_mark(void)
{
   return removeLastMark(0);
}

const char* ERR_lib_error_string(unsigned long code)
{
   switch (ERR_GET_LIB(code))
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      case ERR_LIB_RSA:
         return "rsa routines";
      case ERR_LIB_EC:
         return "elliptic curve routines";
      case ERR_LIB_PROV:
         return "Provider routines";
#endif
      case ERR_LIB_EVP:
         return "digital envelope routines";
      case ERR_LIB_PEM:
         return "PEM routines";
#if SHARKSSL_OSSL_ENABLE_CMS
      case ERR_LIB_CMS:
         return "CMS routines";
#endif
      case ERR_LIB_X509:
         return "x509 certificate routines";
      case ERR_LIB_CRYPTO:
         return "common libcrypto routines";
      case ERR_LIB_SSL:
         return "SSL routines";
      case ERR_LIB_BIO:
         return "BIO routines";
      case ERR_LIB_RAND:
         return "random number generator";
      case ERR_LIB_USER:
         return "user library";
      default:
         return NULL;
   }
}

const char* ERR_reason_error_string(unsigned long code)
{
   int reason = ERR_GET_REASON(code);
   switch (reason)
   {
      case ERR_R_MALLOC_FAILURE:
         return "malloc failure";
      case ERR_R_PASSED_NULL_PARAMETER:
         return "passed a null parameter";
      case ERR_R_INTERNAL_ERROR:
         return "internal error";
      case ERR_R_UNSUPPORTED:
         return "unsupported";
   }
   switch (ERR_GET_LIB(code))
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      case ERR_LIB_EC:
         switch (reason)
         {
            case ERR_R_EC_LIB: return "EC lib";
            case EC_R_BUFFER_TOO_SMALL: return "buffer too small";
            case EC_R_INCOMPATIBLE_OBJECTS: return "incompatible objects";
            case EC_R_INVALID_ENCODING: return "invalid encoding";
            case EC_R_POINT_AT_INFINITY: return "point at infinity";
            case EC_R_POINT_IS_NOT_ON_CURVE: return "point is not on curve";
            case EC_R_INVALID_COMPRESSED_POINT: return "invalid compressed point";
            case EC_R_INVALID_KEY: return "invalid key";
            case EC_R_INVALID_PRIVATE_KEY: return "invalid private key";
            case EC_R_MISSING_PARAMETERS: return "missing parameters";
            case EC_R_MISSING_PRIVATE_KEY: return "missing private key";
            case EC_R_UNKNOWN_GROUP: return "unknown group";
            case EC_R_KEYS_NOT_SET: return "keys not set";
            case EC_R_COORDINATES_OUT_OF_RANGE: return "coordinates out of range";
            case EC_R_BAD_SIGNATURE: return "bad signature";
         }
         break;
      case ERR_LIB_PROV:
         if (reason == PROV_R_INVALID_KEY_LENGTH)
         {
            return "invalid key length";
         }
         break;
      case ERR_LIB_EVP:
         switch (reason)
         {
            case EVP_R_DIFFERENT_KEY_TYPES:
               return "different key types";
            case EVP_R_DIFFERENT_PARAMETERS:
               return "different parameters";
            case EVP_R_EXPECTING_A_EC_KEY:
               return "expecting a ec key";
            case EVP_R_OPERATON_NOT_INITIALIZED:
               return "operaton not initialized";
            case EVP_R_INVALID_KEY_LENGTH:
               return "invalid key length";
            case EVP_R_MEMORY_LIMIT_EXCEEDED: return "memory limit exceeded";
            case EVP_R_PBKDF2_ERROR: return "pbkdf2 error";
            case EVP_R_BAD_DECRYPT:
               return "bad decrypt";
            case EVP_R_WRONG_FINAL_BLOCK_LENGTH:
               return "wrong final block length";
            case EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH:
               return "data not multiple of block length";
            case EVP_R_XTS_DATA_UNIT_IS_TOO_LARGE:
               return "xts data unit is too large";
            case EVP_R_XTS_DUPLICATED_KEYS:
               return "xts duplicated keys";
         }
         break;
      case ERR_LIB_RSA:
         switch (reason)
         {
            case RSA_R_BAD_E_VALUE:
               return "bad e value";
            case RSA_R_KEY_SIZE_TOO_SMALL:
               return "key size too small";
         }
         break;
#endif
#if SHARKSSL_OSSL_ENABLE_CMS
      case ERR_LIB_CMS:
         if (reason == CMS_R_VERIFICATION_FAILURE)
         {
            return "CMS digest or signature verification failed";
         }
         if (reason == CMS_R_CERTIFICATE_VERIFY_ERROR)
         {
            return "CMS signer certificate verification failed";
         }
         break;
#endif
      case ERR_LIB_SSL:
         switch (reason)
         {
            case SSL_R_BAD_LENGTH:
               return "bad length";
            case SSL_R_BAD_WRITE_RETRY:
               return "bad write retry";
            case SSL_R_BIO_NOT_SET:
               return "BIO not set";
            case SSL_R_CERTIFICATE_VERIFY_FAILED:
               return "certificate verify failed";
            case SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE:
               return "peer did not return a certificate";
            case SSL_R_UNEXPECTED_EOF_WHILE_READING:
               return "unexpected eof while reading";
            case SHARKSSL_OSSL_R_TLS_FAILURE:
               return "native TLS operation failed";
            case SHARKSSL_OSSL_R_IO_FAILURE:
               return "transport operation failed";
            case 1020:
               return "TLS alert bad record mac";
            case 1040:
               return "TLS alert handshake failure";
            case 1070:
               return "TLS alert protocol version";
            case 1120:
               return "TLS alert no application protocol";
         }
         break;
      case ERR_LIB_PEM:
         if (reason == SHARKSSL_OSSL_R_PEM_FAILURE)
         {
            return "PEM loading failed";
         }
         if (reason == SHARKSSL_OSSL_R_IO_FAILURE)
         {
            return "file operation failed";
         }
         break;
      case ERR_LIB_RAND:
         if (reason == SHARKSSL_OSSL_R_RNG_FAILURE)
         {
            return "native RNG failed";
         }
         break;
   }
   if ((ERR_GET_LIB(code) == ERR_LIB_RAND || ERR_GET_LIB(code) == ERR_LIB_PEM ||
        ERR_GET_LIB(code) == ERR_LIB_EVP || ERR_GET_LIB(code) == ERR_LIB_BIO ||
        ERR_GET_LIB(code) == ERR_LIB_SSL) && reason == SHARKSSL_OSSL_R_INVALID_ARGUMENT)
   {
      return "invalid argument or state";
   }
   if (ERR_GET_LIB(code) == ERR_LIB_EVP && reason == SHARKSSL_OSSL_R_OPERATION_FAILED)
   {
      return "operation failed";
   }
   return NULL;
}

static void appendText(char** buffer, size_t* available, const char* text)
{
   while (*text && *available > 1)
   {
      *(*buffer)++ = *text++;
      --*available;
   }
}

char* ERR_error_string(unsigned long code, char* buffer)
{
   /* The historical NULL-buffer form returns shared storage. */
   static char shared[256];
   if (!buffer)
   {
      buffer = shared;
   }
   ERR_error_string_n(code, buffer, 256);
   return buffer;
}

void ERR_error_string_n(unsigned long code, char* buffer, size_t size)
{
   const char* library = ERR_lib_error_string(code);
   const char* reason = ERR_reason_error_string(code);
   if (buffer && size)
   {
      static const char digits[] = "0123456789ABCDEF";
      char hex[2 * sizeof(unsigned long) + 1];
      size_t at = sizeof(hex) - 1;
      size_t count = 0;
      hex[at] = 0;
      do
      {
         hex[--at] = digits[code & 15];
         code >>= 4;
         count++;
      } while (code || count < 8);
      appendText(&buffer, &size, "error:");
      appendText(&buffer, &size, hex + at);
      appendText(&buffer, &size, ":");
      appendText(&buffer, &size, library ? library : "unknown library");
      appendText(&buffer, &size, "::");
      appendText(&buffer, &size, reason ? reason : "unknown reason");
      *buffer = 0;
   }
}

void ERR_print_errors_cb(int (*callback)(const char*, size_t, void*), void* data)
{
   unsigned long code;
   char line[192];
   while (callback && (code = ERR_get_error()) != 0)
   {
      size_t length;
      ERR_error_string_n(code, line, sizeof(line) - 1);
      length = strlen(line);
      line[length++] = '\n';
      line[length] = 0;
      if (callback(line, length, data) <= 0)
      {
         break;
      }
   }
}

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* The CFFI and Rust bindings both consume the OpenSSL 1.1 ABI. Native
   callers keep their original code layout and share this same FIFO. */
#undef ERR_get_error
#undef ERR_peek_error
#undef ERR_peek_last_error
#undef ERR_get_error_line_data
#undef ERR_clear_error

void ERR_put_error(int library, int function, int reason, const char* file, int line)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned long code = (((unsigned long)library & 255UL) << 23) |
                        ((unsigned long)reason & 0xFFFUL);
   unsigned int slot = appendError(s, code);
   /* OpenSSL 1.1 borrows the caller's static source filename. */
   s->source[slot].file = file;
   s->source[slot].line = line;
   s->source[slot].function = (unsigned int)function & 0xFFFU;
}

static unsigned long wheelCode(const SharkSslOsslErrorState* s, unsigned int slot)
{
   unsigned long native = s->codes[slot];
   unsigned long reason = ERR_GET_REASON(native);
   switch (reason)
   {
      case ERR_R_MALLOC_FAILURE: reason = SHARKSSL_OSSL_111_R_MALLOC_FAILURE; break;
      case ERR_R_PASSED_NULL_PARAMETER: reason = SHARKSSL_OSSL_111_R_PASSED_NULL_PARAMETER; break;
      case ERR_R_INTERNAL_ERROR: reason = SHARKSSL_OSSL_111_R_INTERNAL_ERROR; break;
   }
   return ((unsigned long)ERR_GET_LIB(native) << 24) |
          ((unsigned long)s->source[slot].function << 12) | (reason & 0xFFFUL);
}

unsigned long ERR_peek_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? wheelCode(s, s->first) : 0;
}

unsigned long ERR_peek_last_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? wheelCode(s, (s->first + s->count - 1) % SHARKSSL_OSSL_ERR_CAPACITY) : 0;
}

unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned long code = ERR_peek_error();
   if (file)
   {
      *file = s->count && s->source[s->first].file ? s->source[s->first].file : "";
   }
   if (line)
   {
      *line = s->count ? s->source[s->first].line : 0;
   }
   if (data)
   {
      *data = "";
   }
   if (flags)
   {
      *flags = 0;
   }
   SharkSslOssl_ERR_get_error();
   return code;
}

unsigned long ERR_get_error(void)
{
   return ERR_get_error_line_data(NULL, NULL, NULL, NULL);
}

void ERR_clear_error(void)
{
   SharkSslOssl_ERR_clear_error();
}
#endif

#endif
#if SHARKSSL_OSSL_ENABLE_LINK_ALIASES
/* ===== src/SharkSslOsslLinkAliases.c ===== */

/* Some upstream configuration tests link a standard symbol without including
   its OpenSSL header. Keep those entry points opt-in for source adapter builds. */

#ifdef RAND_add
#undef RAND_add
void RAND_add(const void* data, int len, double entropy)
{
   SharkSslOssl_RAND_add(data, len, entropy);
}
#endif

#ifdef OpenSSL_version
#undef OpenSSL_version
const char* OpenSSL_version(int type)
{
   return SharkSslOssl_OpenSSL_version(type);
}
#endif

#ifdef OpenSSL_version_num
#undef OpenSSL_version_num
unsigned long OpenSSL_version_num(void)
{
   return SharkSslOssl_OpenSSL_version_num();
}
#endif

#ifdef EVP_sha256
#undef EVP_sha256
const EVP_MD* EVP_sha256(void)
{
   return SharkSslOssl_EVP_sha256();
}
#endif

#ifdef EVP_sha384
#undef EVP_sha384
const EVP_MD* EVP_sha384(void)
{
   return SharkSslOssl_EVP_sha384();
}
#endif

#ifdef EVP_sha512
#undef EVP_sha512
const EVP_MD* EVP_sha512(void)
{
   return SharkSslOssl_EVP_sha512();
}
#endif

#ifdef EVP_DigestSign
#undef EVP_DigestSign
int EVP_DigestSign(EVP_MD_CTX* ctx, unsigned char* sig, size_t* len, const unsigned char* msg, size_t size)
{
   return SharkSslOssl_EVP_DigestSign(ctx, sig, len, msg, size);
}
#endif

#ifdef EVP_DigestVerify
#undef EVP_DigestVerify
int EVP_DigestVerify(EVP_MD_CTX* ctx, const unsigned char* sig, size_t len, const unsigned char* msg,
                     size_t size)
{
   return SharkSslOssl_EVP_DigestVerify(ctx, sig, len, msg, size);
}
#endif

#ifdef EVP_CIPHER_CTX_get_iv
#undef EVP_CIPHER_CTX_get_iv
int EVP_CIPHER_CTX_get_iv(const EVP_CIPHER_CTX* ctx, unsigned char* iv, size_t len)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get_iv(ctx, iv, len);
}
#endif

#ifdef EVP_CIPHER_CTX_set_iv
#undef EVP_CIPHER_CTX_set_iv
int EVP_CIPHER_CTX_set_iv(EVP_CIPHER_CTX* ctx, const unsigned char* iv, size_t len)
{
   return SharkSslOssl_EVP_CIPHER_CTX_set_iv(ctx, iv, len);
}
#endif

#ifdef SSL_CTX_new
#undef SSL_CTX_new
SSL_CTX* SSL_CTX_new(const SSL_METHOD* method)
{
   return SharkSslOssl_SSL_CTX_new(method);
}
#endif

#ifdef EVP_CIPHER_CTX_new
#undef EVP_CIPHER_CTX_new
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new(void)
{
   return SharkSslOssl_EVP_CIPHER_CTX_new();
}
#endif

#ifdef EVP_aes_256_gcm
#undef EVP_aes_256_gcm
const EVP_CIPHER* EVP_aes_256_gcm(void)
{
   return SharkSslOssl_EVP_aes_256_gcm();
}
#endif

#endif
#if defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL) || defined(SHARKSSL_OSSL_RUST_RSA)
/* ===== integrations/cryptography/SharkSslOsslRustRsa.c ===== */

/* OpenSSL 1.1 binary entry points used by the pinned Rust RSA binding.
   The hosted C interface normally maps names at preprocessing time. */

#undef BN_bin2bn
BIGNUM* BN_bin2bn(const unsigned char* bytes, int length, BIGNUM* out)
{
   return SharkSslOssl_BN_bin2bn(bytes, length, out);
}


#undef BN_bn2bin
int BN_bn2bin(const BIGNUM* value, unsigned char* out)
{
   return SharkSslOssl_BN_bn2bin(value, out);
}


#undef BN_free
void BN_free(BIGNUM* value)
{
   SharkSslOssl_BN_free(value);
}


#undef BN_num_bits
int BN_num_bits(const BIGNUM* value)
{
   return SharkSslOssl_BN_num_bits(value);
}


#undef RSA_new
RSA* RSA_new(void)
{
   return SharkSslOssl_RSA_new();
}


#undef RSA_free
void RSA_free(RSA* rsa)
{
   SharkSslOssl_RSA_free(rsa);
}


#undef RSA_set0_key
int RSA_set0_key(RSA* rsa, BIGNUM* n, BIGNUM* e, BIGNUM* d)
{
   return SharkSslOssl_RSA_set0_key(rsa, n, e, d);
}


#undef RSA_get0_key
void RSA_get0_key(const RSA* rsa, const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
{
   SharkSslOssl_RSA_get0_key(rsa, n, e, d);
}


#undef EVP_PKEY_new
EVP_PKEY* EVP_PKEY_new(void)
{
   return SharkSslOssl_EVP_PKEY_new();
}


#undef EVP_PKEY_free
void EVP_PKEY_free(EVP_PKEY* key)
{
   SharkSslOssl_EVP_PKEY_free(key);
}


#undef EVP_PKEY_size
int EVP_PKEY_size(const EVP_PKEY* key)
{
   return SharkSslOssl_EVP_PKEY_get_size(key);
}


#undef EVP_PKEY_set1_RSA
int EVP_PKEY_set1_RSA(EVP_PKEY* key, RSA* rsa)
{
   return SharkSslOssl_EVP_PKEY_set1_RSA(key, rsa);
}


#undef EVP_PKEY_CTX_new
EVP_PKEY_CTX* EVP_PKEY_CTX_new(EVP_PKEY* key, ENGINE* engine)
{
   return SharkSslOssl_EVP_PKEY_CTX_new(key, engine);
}


#undef EVP_PKEY_CTX_free
void EVP_PKEY_CTX_free(EVP_PKEY_CTX* ctx)
{
   SharkSslOssl_EVP_PKEY_CTX_free(ctx);
}


#undef EVP_PKEY_verify_init
int EVP_PKEY_verify_init(EVP_PKEY_CTX* ctx)
{
   return SharkSslOssl_EVP_PKEY_verify_init(ctx);
}


#undef EVP_PKEY_verify
int EVP_PKEY_verify(EVP_PKEY_CTX* ctx, const unsigned char* sig, size_t sigLen,
                    const unsigned char* digest, size_t digestLen)
{
   return SharkSslOssl_EVP_PKEY_verify(ctx, sig, sigLen, digest, digestLen);
}


#undef EVP_MD_CTX_new
EVP_MD_CTX* EVP_MD_CTX_new(void)
{
   return SharkSslOssl_EVP_MD_CTX_new();
}


#undef EVP_MD_CTX_free
void EVP_MD_CTX_free(EVP_MD_CTX* ctx)
{
   SharkSslOssl_EVP_MD_CTX_free(ctx);
}


#undef EVP_DigestInit_ex
int EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* md, ENGINE* engine)
{
   return SharkSslOssl_EVP_DigestInit_ex(ctx, md, engine);
}


#undef EVP_DigestUpdate
int EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* input, size_t length)
{
   return SharkSslOssl_EVP_DigestUpdate(ctx, input, length);
}


#undef EVP_DigestFinal_ex
int EVP_DigestFinal_ex(EVP_MD_CTX* ctx, unsigned char* digest, unsigned int* length)
{
   return SharkSslOssl_EVP_DigestFinal_ex(ctx, digest, length);
}


#undef EVP_MD_type
int EVP_MD_type(const EVP_MD* md)
{
   return SharkSslOssl_EVP_MD_get_type(md);
}


#undef EVP_get_digestbyname
const EVP_MD* EVP_get_digestbyname(const char* name)
{
   return SharkSslOssl_EVP_get_digestbyname(name);
}


#undef OBJ_nid2sn
const char* OBJ_nid2sn(int nid)
{
   const EVP_MD* md = EVP_get_digestbynid(nid);
   return md ? EVP_MD_get0_name(md) : SharkSslOssl_OBJ_nid2sn(nid);
}


enum
{
   OSSL11_OP_SIGN = 1 << 3,
   OSSL11_OP_VERIFY = 1 << 4,
   OSSL11_CTRL_MD = 1,
   OSSL11_CTRL_RSA_PADDING = 0x1000 + 1,
   OSSL11_CTRL_RSA_PSS_SALTLEN = 0x1000 + 2,
   OSSL11_CTRL_RSA_MGF1_MD = 0x1000 + 5,
   OSSL11_CTRL_GET_RSA_PADDING = 0x1000 + 6,
   OSSL11_CTRL_RSA_OAEP_MD = 0x1000 + 9,
   OSSL11_CTRL_RSA_OAEP_LABEL = 0x1000 + 10,
   OSSL11_OP_ENCRYPT = 1 << 8,
   OSSL11_OP_DECRYPT = 1 << 9,
   OSSL11_INIT_NO_ATEXIT = 0x00080000,
   OSSL11_INIT_LOAD_SSL_STRINGS = 0x00200000,
   OSSL11_LIBRARY_SHIFT = 24,
   OSSL11_REASON_MASK = 0xfff
};


int EVP_PKEY_CTX_ctrl(EVP_PKEY_CTX* ctx, int type, int operations, int command, int arg, void* data)
{
   int operation = !ctx ? 0 : ctx->signing == 1 ? OSSL11_OP_SIGN : ctx->signing == 0 ? OSSL11_OP_VERIFY : 0;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ctx && ctx->signing == SHARKSSL_OSSL_RSA_ENCRYPT)
   {
      operation = OSSL11_OP_ENCRYPT;
   }
   else if (ctx && ctx->signing == SHARKSSL_OSSL_RSA_DECRYPT)
   {
      operation = OSSL11_OP_DECRYPT;
   }
#endif
   if (!operation || !ctx->key || (type != -1 && type != EVP_PKEY_get_base_id(ctx->key)) ||
       !(operations & operation))
   {
      return -1;
   }
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (operation & (OSSL11_OP_ENCRYPT | OSSL11_OP_DECRYPT))
   {
      switch (command)
      {
         case OSSL11_CTRL_RSA_PADDING:
            return SharkSslOsslWheel_rsaCryptPadding(ctx, arg);
         case OSSL11_CTRL_GET_RSA_PADDING:
            if (!data)
            {
               return -1;
            }
            *(int*)data = ctx->padding;
            return 1;
         case OSSL11_CTRL_RSA_OAEP_MD:
            return SharkSslOsslWheel_rsaCryptMd(ctx, data, 0);
         case OSSL11_CTRL_RSA_MGF1_MD:
            return SharkSslOsslWheel_rsaCryptMd(ctx, data, 1);
         case OSSL11_CTRL_RSA_OAEP_LABEL:
            return SharkSslOsslWheel_rsaCryptLabel(ctx, data, arg);
      }
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -2;
   }
#endif
   switch (command)
   {
      case OSSL11_CTRL_MD:
         return EVP_PKEY_CTX_set_signature_md(ctx, data);
      case OSSL11_CTRL_RSA_PADDING:
         return EVP_PKEY_CTX_set_rsa_padding(ctx, arg);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      case OSSL11_CTRL_RSA_PSS_SALTLEN:
         return EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, arg);
      case OSSL11_CTRL_RSA_MGF1_MD:
         return EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, data);
      case OSSL11_CTRL_GET_RSA_PADDING:
         return EVP_PKEY_CTX_get_rsa_padding(ctx, data);
#endif
      default:
         ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
         return -2;
   }
}


int OPENSSL_init_ssl(uint64_t flags, const void* settings)
{
   /* The hosted adapter has static error strings and no atexit handler. */
   flags &= ~(uint64_t)(OSSL11_INIT_LOAD_SSL_STRINGS | OSSL11_INIT_NO_ATEXIT);
   if (flags & ~(uint64_t)(OPENSSL_INIT_LOAD_CRYPTO_STRINGS | OPENSSL_INIT_LOAD_CONFIG))
   {
      return 0;
   }
   return OPENSSL_init_crypto((unsigned long)flags, settings);
}


#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* Change the error macros only for the OpenSSL 1.1 entry points below. */
#include "integrations/cryptography/SharkSslOsslWheelErr.h"
#else
/* The standalone Rust RSA profile only needs the library and reason. */
#undef ERR_get_error_line_data
unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags)
{
   unsigned long code = SharkSslOssl_ERR_get_error_line_data(file, line, data, flags);
   return ((unsigned long)ERR_GET_LIB(code) << OSSL11_LIBRARY_SHIFT) |
          (ERR_GET_REASON(code) & OSSL11_REASON_MASK);
}
#endif


static unsigned long nativeError(unsigned long code)
{
   unsigned long reason = code & OSSL11_REASON_MASK;
   switch (reason)
   {
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
      case SHARKSSL_OSSL_111_R_MALLOC_FAILURE: reason = ERR_R_MALLOC_FAILURE; break;
      case SHARKSSL_OSSL_111_R_PASSED_NULL_PARAMETER: reason = ERR_R_PASSED_NULL_PARAMETER; break;
      case SHARKSSL_OSSL_111_R_INTERNAL_ERROR: reason = ERR_R_INTERNAL_ERROR; break;
#endif
      case ERR_R_MALLOC_FAILURE & OSSL11_REASON_MASK:
      case ERR_R_PASSED_NULL_PARAMETER & OSSL11_REASON_MASK:
      case ERR_R_INTERNAL_ERROR & OSSL11_REASON_MASK:
         reason |= ERR_R_FATAL;
         break;
      case ERR_R_UNSUPPORTED & OSSL11_REASON_MASK:
         reason |= ERR_RFLAG_COMMON;
         break;
   }
   return (((code >> OSSL11_LIBRARY_SHIFT) & 255UL) << 23) | reason;
}


#undef ERR_lib_error_string
const char* ERR_lib_error_string(unsigned long code)
{
   return SharkSslOssl_ERR_lib_error_string(nativeError(code));
}


#undef ERR_reason_error_string
const char* ERR_reason_error_string(unsigned long code)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ERR_GET_LIB(code) == ERR_LIB_EVP &&
       ERR_GET_REASON(code) == EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH)
   {
      return "data not multiple of block length";
   }
#endif
   return SharkSslOssl_ERR_reason_error_string(nativeError(code));
}


const char* ERR_func_error_string(unsigned long code)
{
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   if (ERR_GET_LIB(code) == ERR_LIB_EVP && ERR_GET_FUNC(code) == EVP_F_EVP_ENCRYPTFINAL_EX)
   {
      return "EVP_EncryptFinal_ex";
   }
#endif
   (void)code;
   return NULL;
}

#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* ===== integrations/cryptography/SharkSslOsslRustWheel.c ===== */

/*
 *   OpenSSL 1.1.1 binary entry points referenced by the Rust crates of the
 *   cryptography 44 wheel (openssl 0.10.68, openssl-sys 0.9.104 and
 *   cryptography's own crates), beyond those in SharkSslOsslRustRsa.c.
 *
 *   The C headers map OpenSSL names to SharkSslOssl_* at preprocessing
 *   time, so Rust code needs real symbols:
 *   - SHARKSSL_OSSL_RUST_ALIAS: the adapter function has the OpenSSL
 *     prototype; the raw name is a tail-call jump to it.
 *   - Functions below: the C interface is a macro, or the adapter has no
 *     implementation. Missing algorithms (DH, DSA, PKCS#7, PKCS#12,
 *     XOF and DSA private key encoding) fail the way OpenSSL
 *     reports an unsupported operation.
 *
 *   Every symbol the extension leaves undefined must be defined here or
 *   in libc: the extension is loaded after Python's ssl module, whose
 *   libcrypto would otherwise satisfy it.
 */

/* Both names are stringified here: an argument passed on to another macro
   would first be renamed by the adapter headers. */
#if defined(__x86_64__)
#define SHARKSSL_OSSL_RUST_JUMP(target) "\tjmp " target "@PLT\n"
#elif defined(__aarch64__)
#define SHARKSSL_OSSL_RUST_JUMP(target) "\tb " target "\n"
#else
#error "SharkSslOsslRustWheel.c: add the tail-call jump for this architecture"
#endif
#define SHARKSSL_OSSL_RUST_ALIAS(name) \
   __asm__(".text\n.globl " #name "\n.type " #name ", %function\n" #name ":\n" \
           SHARKSSL_OSSL_RUST_JUMP("SharkSslOssl_" #name) ".size " #name ", .-" #name "\n");

SHARKSSL_OSSL_RUST_ALIAS(BIO_ctrl)
SHARKSSL_OSSL_RUST_ALIAS(BIO_new)
SHARKSSL_OSSL_RUST_ALIAS(BIO_s_mem)
SHARKSSL_OSSL_RUST_ALIAS(BN_CTX_free)
SHARKSSL_OSSL_RUST_ALIAS(BN_CTX_new)
SHARKSSL_OSSL_RUST_ALIAS(BN_dup)
SHARKSSL_OSSL_RUST_ALIAS(BN_new)
SHARKSSL_OSSL_RUST_ALIAS(BN_set_word)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_CTX_copy)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_CTX_free)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_CTX_new)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_Final)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_Init)
SHARKSSL_OSSL_RUST_ALIAS(CMAC_Update)
SHARKSSL_OSSL_RUST_ALIAS(CRYPTO_memcmp)
SHARKSSL_OSSL_RUST_ALIAS(EVP_CIPHER_CTX_copy)
SHARKSSL_OSSL_RUST_ALIAS(EVP_CIPHER_CTX_ctrl)
SHARKSSL_OSSL_RUST_ALIAS(EVP_CIPHER_CTX_free)
SHARKSSL_OSSL_RUST_ALIAS(EVP_CIPHER_CTX_set_padding)
SHARKSSL_OSSL_RUST_ALIAS(EVP_CipherUpdate)
SHARKSSL_OSSL_RUST_ALIAS(EVP_DecryptInit_ex)
SHARKSSL_OSSL_RUST_ALIAS(EVP_DigestSignFinal)
SHARKSSL_OSSL_RUST_ALIAS(EVP_DigestSignInit)
SHARKSSL_OSSL_RUST_ALIAS(EVP_DigestVerifyInit)
SHARKSSL_OSSL_RUST_ALIAS(EVP_EncryptInit_ex)
SHARKSSL_OSSL_RUST_ALIAS(EVP_MD_CTX_copy_ex)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_CTX_new_id)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_cmp)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_derive)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_derive_init)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_derive_set_peer)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_get1_RSA)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_get_raw_public_key)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_keygen)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_keygen_init)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_new_raw_private_key)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_new_raw_public_key)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_sign)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_sign_init)
SHARKSSL_OSSL_RUST_ALIAS(EVP_PKEY_up_ref)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_128_cbc)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_128_cfb128)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_128_ctr)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_128_gcm)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_192_cbc)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_192_ctr)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_256_cbc)
SHARKSSL_OSSL_RUST_ALIAS(EVP_aes_256_ctr)
SHARKSSL_OSSL_RUST_ALIAS(EVP_get_cipherbyname)
SHARKSSL_OSSL_RUST_ALIAS(EVP_sha1)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_CTX_copy)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_CTX_free)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_CTX_new)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_Final)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_Init_ex)
SHARKSSL_OSSL_RUST_ALIAS(HMAC_Update)
SHARKSSL_OSSL_RUST_ALIAS(OBJ_obj2nid)
SHARKSSL_OSSL_RUST_ALIAS(PEM_read_bio_PrivateKey)
SHARKSSL_OSSL_RUST_ALIAS(PKCS5_PBKDF2_HMAC)
SHARKSSL_OSSL_RUST_ALIAS(RSA_get0_crt_params)
SHARKSSL_OSSL_RUST_ALIAS(RSA_get0_factors)
SHARKSSL_OSSL_RUST_ALIAS(RSA_set0_crt_params)
SHARKSSL_OSSL_RUST_ALIAS(RSA_set0_factors)
SHARKSSL_OSSL_RUST_ALIAS(X509_STORE_add_cert)
SHARKSSL_OSSL_RUST_ALIAS(X509_STORE_free)
SHARKSSL_OSSL_RUST_ALIAS(X509_STORE_new)
SHARKSSL_OSSL_RUST_ALIAS(X509_free)
SHARKSSL_OSSL_RUST_ALIAS(i2d_PUBKEY)
SHARKSSL_OSSL_RUST_ALIAS(i2d_X509)

#define SHARKSSL_OSSL_RUST_UNSUPPORTED(type) (ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED), (type)0)

/* ---------------------------------------------------------------------
 *   Interfaces that are macros in the C headers.
 */
#undef BIO_free_all
void BIO_free_all(BIO* bio)
{
   BIO_free(bio);
}

/* OpenSSL 1.1.1 takes an int length; -1 means a NUL-terminated string. */
#undef BIO_new_mem_buf
BIO* BIO_new_mem_buf(const void* data, int length)
{
   if (data && length < 0)
   {
      length = (int)strlen((const char*)data);
   }
   return SharkSslOssl_BIO_new_mem_buf_sized(data, length);
}

/* Adapter integers are unsigned. */
#undef BN_is_negative
int BN_is_negative(const BIGNUM* value)
{
   (void)value;
   return 0;
}

#undef EVP_CIPHER_CTX_block_size
int EVP_CIPHER_CTX_block_size(const EVP_CIPHER_CTX* ctx)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get_block_size(ctx);
}

#undef EVP_CIPHER_CTX_cipher
const EVP_CIPHER* EVP_CIPHER_CTX_cipher(const EVP_CIPHER_CTX* ctx)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get0_cipher(ctx);
}

#undef EVP_CIPHER_CTX_iv_length
int EVP_CIPHER_CTX_iv_length(const EVP_CIPHER_CTX* ctx)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get_iv_length(ctx);
}

#undef EVP_CIPHER_CTX_key_length
int EVP_CIPHER_CTX_key_length(const EVP_CIPHER_CTX* ctx)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get_key_length(ctx);
}

#undef EVP_CIPHER_iv_length
int EVP_CIPHER_iv_length(const EVP_CIPHER* cipher)
{
   return SharkSslOssl_EVP_CIPHER_get_iv_length(cipher);
}

#undef EVP_CIPHER_key_length
int EVP_CIPHER_key_length(const EVP_CIPHER* cipher)
{
   return SharkSslOssl_EVP_CIPHER_get_key_length(cipher);
}

#undef EVP_CipherFinal
int EVP_CipherFinal(EVP_CIPHER_CTX* ctx, unsigned char* out, int* length)
{
   return SharkSslOssl_EVP_CipherFinal_ex(ctx, out, length);
}

#undef EVP_MD_block_size
int EVP_MD_block_size(const EVP_MD* md)
{
   return SharkSslOssl_EVP_MD_get_block_size(md);
}

#undef EVP_MD_size
int EVP_MD_size(const EVP_MD* md)
{
   return SharkSslOssl_EVP_MD_get_size(md);
}

#undef EVP_PKEY_id
int EVP_PKEY_id(const EVP_PKEY* key)
{
   return SharkSslOssl_EVP_PKEY_get_id(key);
}

/* ---------------------------------------------------------------------
 *   Memory, BIGNUM and stacks.
 */
void* CRYPTO_malloc(size_t size, const char* file, int line)
{
   (void)file; (void)line;
   return OPENSSL_malloc(size);
}

void CRYPTO_free(void* data, const char* file, int line)
{
   (void)file; (void)line;
   OPENSSL_free(data);
}

int FIPS_mode(void)
{
   return 0;
}

int BN_bn2binpad(const BIGNUM* value, unsigned char* out, int size)
{
   int length = value ? BN_num_bytes(value) : -1;
   if (length < 0 || size < length || !out)
   {
      return -1;
   }
   memset(out, 0, (size_t)(size - length));
   if (length && BN_bn2bin(value, out + size - length) != length)
   {
      return -1;
   }
   return size;
}

int BN_is_odd(const BIGNUM* value)
{
   return value && value->length > 0 && (value->data[value->length - 1] & 1);
}

typedef struct stack_st OPENSSL_STACK;

OPENSSL_STACK* OPENSSL_sk_new_null(void)
{
   return (OPENSSL_STACK*)SharkSslOsslWheelStack_new();
}

int OPENSSL_sk_num(const OPENSSL_STACK* stack)
{
   return SharkSslOsslWheelStack_num((const SharkSslOsslWheelStack*)stack);
}

void* OPENSSL_sk_value(const OPENSSL_STACK* stack, int index)
{
   return SharkSslOsslWheelStack_value((const SharkSslOsslWheelStack*)stack, index);
}

void* OPENSSL_sk_pop(OPENSSL_STACK* stack)
{
   return SharkSslOsslWheelStack_pop((SharkSslOsslWheelStack*)stack);
}

void OPENSSL_sk_free(OPENSSL_STACK* stack)
{
   SharkSslOsslWheelStack_free((SharkSslOsslWheelStack*)stack);
}

/* ---------------------------------------------------------------------
 *   Ciphers and digests without an implementation: non-NULL descriptors
 *   that fail at initialization.
 */
#define SHARKSSL_OSSL_RUST_CIPHER(function, name) \
   const EVP_CIPHER* function(void) { return SharkSslOsslWheel_unsupportedCipher(name); }

#define SHARKSSL_OSSL_RUST_AES(function, nid) \
   const EVP_CIPHER* function(void) { return EVP_get_cipherbynid(nid); }
SHARKSSL_OSSL_RUST_AES(EVP_aes_128_ecb, NID_aes_128_ecb)
SHARKSSL_OSSL_RUST_AES(EVP_aes_192_ecb, NID_aes_192_ecb)
SHARKSSL_OSSL_RUST_AES(EVP_aes_256_ecb, NID_aes_256_ecb)
SHARKSSL_OSSL_RUST_AES(EVP_aes_128_ofb, NID_aes_128_ofb128)
SHARKSSL_OSSL_RUST_AES(EVP_aes_192_ofb, NID_aes_192_ofb128)
SHARKSSL_OSSL_RUST_AES(EVP_aes_256_ofb, NID_aes_256_ofb128)
SHARKSSL_OSSL_RUST_AES(EVP_aes_128_cfb8, NID_aes_128_cfb8)
SHARKSSL_OSSL_RUST_AES(EVP_aes_192_cfb8, NID_aes_192_cfb8)
SHARKSSL_OSSL_RUST_AES(EVP_aes_256_cfb8, NID_aes_256_cfb8)
SHARKSSL_OSSL_RUST_AES(EVP_aes_192_cfb128, NID_aes_192_cfb128)
SHARKSSL_OSSL_RUST_AES(EVP_aes_256_cfb128, NID_aes_256_cfb128)
SHARKSSL_OSSL_RUST_AES(EVP_aes_192_gcm, NID_aes_192_gcm)
#undef SHARKSSL_OSSL_RUST_AES

SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_128_ccm, "id-aes128-CCM")
SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_192_ccm, "id-aes192-CCM")
SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_256_ccm, "id-aes256-CCM")
SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_128_ocb, "AES-128-OCB")
SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_192_ocb, "AES-192-OCB")
SHARKSSL_OSSL_RUST_CIPHER(EVP_aes_256_ocb, "AES-256-OCB")

/* SHA-224 is not in the hosted profile: NULL, as the lookup reports. */
const EVP_MD* EVP_sha224(void)
{
   return EVP_get_digestbyname("SHA224");
}

int EVP_DigestFinalXOF(EVP_MD_CTX* ctx, unsigned char* out, size_t length)
{
   (void)ctx; (void)out; (void)length;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

/* EVP_PBE_scrypt is provided by the wheel KDF module. */

/* ---------------------------------------------------------------------
 *   Key operations without an implementation. OpenSSL returns -2 when a
 *   key type does not support an operation.
 */
/* RSA encryption with PKCS#1 v1.5 or OAEP padding (SharkSslOsslWheelRsa.c);
   other key types return -2. */
int EVP_PKEY_encrypt_init(EVP_PKEY_CTX* ctx)
{
   return SharkSslOsslWheel_rsaCryptInit(ctx, 1);
}

int EVP_PKEY_encrypt(EVP_PKEY_CTX* ctx, unsigned char* out, size_t* outLength, const unsigned char* in, size_t length)
{
   return SharkSslOsslWheel_rsaCrypt(ctx, out, outLength, in, length);
}

int EVP_PKEY_decrypt_init(EVP_PKEY_CTX* ctx)
{
   return SharkSslOsslWheel_rsaCryptInit(ctx, 0);
}

int EVP_PKEY_decrypt(EVP_PKEY_CTX* ctx, unsigned char* out, size_t* outLength, const unsigned char* in, size_t length)
{
   return SharkSslOsslWheel_rsaCrypt(ctx, out, outLength, in, length);
}

int EVP_PKEY_verify_recover_init(EVP_PKEY_CTX* ctx)
{
   (void)ctx;
   ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   return -2;
}

int EVP_PKEY_verify_recover(EVP_PKEY_CTX* ctx, unsigned char* out, size_t* outLength,
                            const unsigned char* signature, size_t length)
{
   (void)ctx; (void)out; (void)outLength; (void)signature; (void)length;
   ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   return -2;
}

int EVP_PKEY_get_raw_private_key(const EVP_PKEY* key, unsigned char* out, size_t* length)
{
   return wheelX25519Private(key, out, length);
}

/* DH and DSA key objects are unavailable in this profile. */
DH* EVP_PKEY_get1_DH(EVP_PKEY* key)
{
   (void)key;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(DH*);
}

DSA* EVP_PKEY_get1_DSA(EVP_PKEY* key)
{
   (void)key;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(DSA*);
}

int EVP_PKEY_set1_DH(EVP_PKEY* key, DH* dh)
{
   (void)key; (void)dh;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

#undef DH_new
DH* DH_new(void)
{
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(DH*);
}

#undef DH_free
void DH_free(DH* dh)
{
   (void)dh;
}

int DH_check(const DH* dh, int* codes)
{
   (void)dh;
   if (codes)
   {
      *codes = 0;
   }
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

#undef DH_generate_key
int DH_generate_key(DH* dh)
{
   (void)dh;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

int DH_generate_parameters_ex(DH* dh, int bits, int generator, BN_GENCB* cb)
{
   (void)dh; (void)bits; (void)generator; (void)cb;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

#undef DH_get0_pqg
void DH_get0_pqg(const DH* dh, const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
{
   (void)dh;
   if (p) *p = NULL;
   if (q) *q = NULL;
   if (g) *g = NULL;
}

#undef DH_get0_key
void DH_get0_key(const DH* dh, const BIGNUM** publicKey, const BIGNUM** privateKey)
{
   (void)dh;
   if (publicKey) *publicKey = NULL;
   if (privateKey) *privateKey = NULL;
}

#undef DH_set0_pqg
int DH_set0_pqg(DH* dh, BIGNUM* p, BIGNUM* q, BIGNUM* g)
{
   (void)dh; (void)p; (void)q; (void)g;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

int DH_set0_key(DH* dh, BIGNUM* publicKey, BIGNUM* privateKey)
{
   (void)dh; (void)publicKey; (void)privateKey;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

void DSA_get0_pqg(const DSA* dsa, const BIGNUM** p, const BIGNUM** q, const BIGNUM** g)
{
   (void)dsa;
   if (p) *p = NULL;
   if (q) *q = NULL;
   if (g) *g = NULL;
}

void DSA_get0_key(const DSA* dsa, const BIGNUM** publicKey, const BIGNUM** privateKey)
{
   (void)dsa;
   if (publicKey) *publicKey = NULL;
   if (privateKey) *privateKey = NULL;
}

int DSA_set0_pqg(DSA* dsa, BIGNUM* p, BIGNUM* q, BIGNUM* g)
{
   (void)dsa; (void)p; (void)q; (void)g;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

int DSA_set0_key(DSA* dsa, BIGNUM* publicKey, BIGNUM* privateKey)
{
   (void)dsa; (void)publicKey; (void)privateKey;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

/* ---------------------------------------------------------------------
 *   PKCS#7 and PKCS#12 wheel bindings.
 */
typedef struct SharkSslOsslRustPkcs7 PKCS7;
struct stack_st_X509;

/* The Rust wheel uses the OpenSSL 1.1 ownership conventions. PKCS7
   and PKCS12 objects own their DER. Parse into temporary objects and
   transfer ownership only after all required checks have succeeded. */
#define WHEEL_CONTAINER_LIMIT (1024U * 1024U)
struct SharkSslOsslP12
{
   size_t length;
   U8 bytes[1];
};

static void wheelFreeCertStack(SharkSslOsslWheelStack* stack)
{
   if (stack)
   {
      while (stack->count)
         X509_free(SharkSslOsslWheelStack_pop(stack));
      SharkSslOsslWheelStack_free(stack);
   }
}

static int wheelVersion(DerView* seq, U8 expected)
{
   DerView v;
   return takeElement(seq, 2, &v) && v.len == 1 && v.data[0] == expected;
}

static int wheelContentInfo(DerView* input, DerView* body)
{
   DerView seq, oid;
   if (!takeElement(input, 0x30, &seq) || !takeElement(&seq, 6, &oid) ||
       oid.len != sizeof(dataOid) || memcmp(oid.data, dataOid, sizeof(dataOid) - 1) ||
       !takeElement(&seq, 0xa0, body) || seq.len)
      return 0;
   return oid.data[oid.len - 1];
}

static const EVP_MD* wheelDigestAlgorithm(DerView* input)
{
   static const U8 sha1[] = {0x2b,0x0e,3,2,0x1a};
   static const U8 sha2[] = {0x60,0x86,0x48,1,0x65,3,4,2};
   DerView seq, oid, nil;
   if (!takeElement(input, 0x30, &seq) || !takeElement(&seq, 6, &oid) ||
       (seq.len && (!takeElement(&seq, 5, &nil) || nil.len || seq.len)))
      return NULL;
   if (same(oid, sha1, sizeof(sha1)))
      return EVP_sha1();
   if (oid.len == sizeof(sha2) + 1 && !memcmp(oid.data, sha2, sizeof(sha2)))
   {
      switch (oid.data[sizeof(sha2)])
      {
         case 1: return EVP_sha256();
         case 2: return EVP_sha384();
         case 3: return EVP_sha512();
      }
   }
   return NULL;
}

/* openssl-sys 0.9.x reads the OpenSSL 1.1 PKCS7.type, d.sign and
   PKCS7_SIGNED.cert fields directly. Keep these prefixes ABI compatible.
   The rest of the views below borrow the owning object's DER buffer. */
struct SharkSslOsslRustPkcs7
{
   U8* asn1;
   long length;
   int state, detached;
   ASN1_OBJECT* type;
   struct WheelSigned* sign;
   struct WheelSigned
   {
      void *version, *mdAlgs;
      SharkSslOsslWheelStack* cert;
      void *crl, *signerInfo, *contents;
   } sd;
   ASN1_OBJECT object;
   DerView digests, content, signers;
};

void PKCS7_free(PKCS7* p7)
{
   if (p7)
   {
      wheelFreeCertStack(p7->sd.cert);
      OPENSSL_free(p7->asn1);
      OPENSSL_free(p7);
   }
}

/* Certificate-only .p7b files may use streaming BER wrappers. Walk only
   constructed wrappers, stopping at the matching end-of-contents marker.
   Inner certificates remain DER. Never use BER for signature verification. */
static int wheelWrapper(DerView* input, U8 tag, DerView* value, unsigned depth)
{
   if (input->len < 2 || input->data[0] != tag || input->data[1] != 0x80)
      return takeElement(input, tag, value);
   if (!(tag & 0x20) || !depth)
      return 0;
   input->data += 2;
   input->len -= 2;
   *value = *input;
   while (input->len >= 2)
   {
      DerView item;
      U8 next = input->data[0];
      if (!next)
      {
         if (input->data[1])
            return 0;
         value->len -= input->len;
         input->data += 2;
         input->len -= 2;
         return 1;
      }
      if (!wheelWrapper(input, next, &item, depth - 1))
         return 0;
   }
   return 0;
}

static int wheelSignedData(PKCS7* p7, DerView body)
{
   unsigned ber = p7->asn1[1] == 0x80 ? 6 : 0;
   DerView sd, version, content, explicitData, bag = {NULL, 0};
   if (!wheelWrapper(&body, 0x30, &sd, ber) || body.len ||
       !takeElement(&sd, 2, &version) || version.len != 1 ||
       (version.data[0] != 1 && version.data[0] != 3) ||
       !takeElement(&sd, 0x31, &p7->digests) || !wheelWrapper(&sd, 0x30, &content, ber) ||
       !readOid(&content, dataOid, sizeof(dataOid)))
      return 0;
   p7->detached = !content.len;
   if (content.len && (!wheelWrapper(&content, 0xa0, &explicitData, ber) || content.len ||
                       !(ber ? (wheelWrapper(&explicitData, 0x24, &p7->content, ber) && !p7->content.len)
                             : takeElement(&explicitData, 4, &p7->content)) || explicitData.len))
      return 0;
   if (sd.len && sd.data[0] == 0xa0 && !takeElement(&sd, 0xa0, &bag))
      return 0;
   if (!takeElement(&sd, 0x31, &p7->signers) || sd.len || (ber && (p7->signers.len || p7->digests.len)))
      return 0;
   p7->sign = &p7->sd;
   if (bag.len && !(p7->sd.cert = SharkSslOsslWheelStack_new()))
      return 0;
   while (bag.len)
   {
      const U8* start = bag.data;
      const U8* ptr = start;
      DerView item;
      if (!takeElement(&bag, 0x30, &item))
         return 0;
      X509* x = d2i_X509(NULL, &ptr, (long)(bag.data - start));
      if (!x || ptr != bag.data || !SharkSslOsslWheelStack_push(p7->sd.cert, x))
      {
         X509_free(x);
         return 0;
      }
   }
   return 1;
}

PKCS7* d2i_PKCS7(PKCS7** out, const unsigned char** in, long length)
{
   DerView der, seq, body;
   PKCS7* p7;
   if (!in || !*in || length < 1 || (unsigned long)length > WHEEL_CONTAINER_LIMIT)
      return NULL;
   der.data = *in;
   der.len = (size_t)length;
   if (!wheelWrapper(&der, 0x30, &seq, 6) || !(p7 = OPENSSL_zalloc(sizeof(*p7))))
      return NULL;
   p7->length = (long)(der.data - *in);
   p7->asn1 = OPENSSL_memdup(*in, (size_t)p7->length);
   p7->type = &p7->object;
   if (!p7->asn1)
      goto fail;
   seq.data = p7->asn1 + (seq.data - *in);
   if (!takeElement(&seq, 6, &p7->object.oid) || !p7->object.oid.len ||
       !wheelWrapper(&seq, 0xa0, &body, p7->asn1[1] == 0x80 ? 6 : 0) || seq.len || !body.len ||
       (OBJ_obj2nid(p7->type) == NID_pkcs7_signed && !wheelSignedData(p7, body)))
      goto fail;
   *in = der.data;
   if (out)
   {
      PKCS7_free(*out);
      *out = p7;
   }
   return p7;
fail:
   PKCS7_free(p7);
   return NULL;
}

static PKCS7* wheelDecodeSigned(const char* begin, const char* end)
{
   size_t size = (size_t)(end - begin);
   U8* der = size && size <= 2 * WHEEL_CONTAINER_LIMIT ? OPENSSL_malloc(size) : NULL;
   U32 n = der ? sharkssl_B64Decode(der, (U32)size, begin, end) : 0;
   const U8* cursor = der;
   PKCS7* p7 = n && n <= size ? d2i_PKCS7(NULL, &cursor, (long)n) : NULL;
   if (p7 && cursor != der + n)
   {
      PKCS7_free(p7);
      p7 = NULL;
   }
   OPENSSL_free(der);
   return p7;
}

PKCS7* PEM_read_bio_PKCS7(BIO* bio, PKCS7** out, pem_password_cb* callback, void* arg)
{
   static const char marker[] = "-----BEGIN PKCS7-----";
   size_t n = 0;
   char* text = (char*)SharkSslOsslWheel_readAll(bio, &n);
   const char* begin = text ? findText(text, n, marker) : NULL;
   PKCS7* p7 = NULL;
   (void)callback;
   (void)arg;
   if (begin)
   {
      begin += sizeof(marker) - 1;
      const char* end = findText(begin, (size_t)(text + n - begin), "-----END PKCS7-----");
      if (end)
         p7 = wheelDecodeSigned(begin, end);
   }
   OPENSSL_free(text);
   if (p7 && out)
   {
      PKCS7_free(*out);
      *out = p7;
   }
   return p7;
}

/* The wheel emits detached, two-part S/MIME with a quoted boundary,
   CRLF and a base64 PKCS7 signature. Reject other MIME layouts. */
PKCS7* SMIME_read_PKCS7(BIO* bio, BIO** content)
{
   static const char header[] = "MIME-Version: 1.0\r\nContent-Type: multipart/signed;";
   static const char parameter[] = "boundary=\"";
   static const char signature[] = "Content-Type: application/x-pkcs7-signature;";
   char delimiter[75] = "\r\n--";
   size_t n = 0, len;
   char* text = (char*)SharkSslOsslWheel_readAll(bio, &n);
   const char *limit, *headers, *boundary, *quote, *first, *second, *body, *last;
   PKCS7* p7 = NULL;
   if (content)
      *content = NULL;
   if (!text || n < sizeof(header) || memcmp(text, header, sizeof(header) - 1))
      goto done;
   limit = text + n;
   headers = findText(text, n, "\r\n\r\n");
   if (!headers || !(boundary = findText(text, (size_t)(headers - text), parameter)))
      goto done;
   boundary += sizeof(parameter) - 1;
   quote = memchr(boundary, '"', (size_t)(headers - boundary));
   if (!quote || quote == boundary || quote - boundary > 70)
      goto done;
   for (const char* ch = boundary; ch < quote; ++ch)
      if (*ch < 33 || *ch > 126)
         goto done;
   memcpy(delimiter + 4, boundary, (size_t)(quote - boundary));
   len = strlen(delimiter);
   first = findText(headers + 2, (size_t)(limit - headers - 2), delimiter);
   if (!first || (size_t)(limit - first) < len + 2 || memcmp(first + len, "\r\n", 2))
      goto done;
   first += len + 2;
   second = findText(first, (size_t)(limit - first), delimiter);
   if (!second || (size_t)(limit - second) < len + 2 + sizeof(signature) ||
       memcmp(second + len, "\r\n", 2))
      goto done;
   body = second + len + 2;
   if (memcmp(body, signature, sizeof(signature) - 1) ||
       !(headers = findText(body, (size_t)(limit - body), "\r\n\r\n")) ||
       !findText(body, (size_t)(headers - body), "\r\nContent-Transfer-Encoding: base64"))
      goto done;
   body = headers + 4;
   last = findText(body, (size_t)(limit - body), delimiter);
   if (!last || (size_t)(limit - last) != len + 4 || memcmp(last + len, "--\r\n", 4))
      goto done;
   p7 = wheelDecodeSigned(body, last);
   if (p7 && p7->sign && p7->detached)
   {
      if (!content)
         goto done;
      BIO* part = BIO_new(BIO_s_mem());
      if (part && (first == second || BIO_write(part, first, (int)(second - first)) == second - first))
      {
         *content = part;
         goto done;
      }
      BIO_free(part);
   }
   PKCS7_free(p7);
   p7 = NULL;
done:
   OPENSSL_free(text);
   return p7;
}

/* A self-issued signer is acceptable only if the caller explicitly
   installed this exact certificate. Other signers require a verified
   path to the caller's trust store. Embedded certificates never add trust. */
static int wheelTrustedSigner(X509_STORE* store, X509* signer, SharkSslOsslWheelStack* certs)
{
   time_t now = time(NULL);
   int ok = 0;
   if (!store || !store->authorities || store->unsupportedPolicy || store->cmsPurpose ||
       store->verifyParam.useVerifyTime || store->verifyParam.verifyFlags || now == (time_t)-1 ||
       !(X509_get_key_usage(signer) & 0xc0) || !(X509_get_extended_key_usage(signer) & 4))
      return 0;
   if (!X509_NAME_cmp(X509_get_subject_name(signer), X509_get_issuer_name(signer)))
   {
      ASN1_GENERALIZEDTIME* start = ASN1_TIME_to_generalizedtime(&signer->from, NULL);
      ASN1_GENERALIZEDTIME* end = ASN1_TIME_to_generalizedtime(&signer->to, NULL);
      char utc[16];
      struct tm tm;
      if (start && end && gmtime_r(&now, &tm) && strftime(utc, sizeof(utc), "%Y%m%d%H%M%SZ", &tm) == 15 &&
          memcmp(start->data, utc, 15) <= 0 && memcmp(end->data, utc, 15) >= 0)
      {
         BIO* pem = BIO_new_mem_buf(store->authorities, -1);
         STACK_OF(X509_INFO)* roots = pem ? PEM_X509_INFO_read_bio(pem, NULL, NULL, NULL) : NULL;
         for (int i = 0; roots && i < roots->count; ++i)
            if (!X509_cmp(roots->items[i]->x509, signer))
               ok = 1;
         sk_X509_INFO_pop_free(roots, X509_INFO_free);
         BIO_free(pem);
      }
      ASN1_GENERALIZEDTIME_free(start);
      ASN1_GENERALIZEDTIME_free(end);
   }
   else
   {
      STACK_OF(X509)* chain = SharkSslOsslCms_newStack(certs->count);
      X509_STORE_CTX* ctx = X509_STORE_CTX_new();
      if (chain && ctx)
      {
         for (int i = 0; i < certs->count; ++i)
            chain->items[chain->count++] = certs->items[i];
         ok = X509_STORE_CTX_init(ctx, store, signer, chain) && X509_verify_cert(ctx) == 1;
         /* A CA may restrict its descendants to other purposes. */
         for (int i = 1; ok && i < ctx->verified->count; ++i)
            ok = (X509_get_extended_key_usage(ctx->verified->items[i]) & 4) != 0;
      }
      X509_STORE_CTX_free(ctx);
      sk_X509_free(chain);
   }
   return ok;
}

static X509* wheelSigner(SharkSslOsslWheelStack* certs, DerView sid)
{
   DerView issuer = sid, name, serial;
   X509* result = NULL;
   if (!takeElement(&sid, 0x30, &name) || !name.len)
      return NULL;
   issuer.len -= sid.len;
   if (!takeElement(&sid, 2, &serial) || sid.len || !serial.len || (serial.data[0] & 0x80))
      return NULL;
   if (serial.len > 1 && !serial.data[0])
   {
      if (!(serial.data[1] & 0x80))
         return NULL;
      serial.data++;
      serial.len--;
   }
   for (int i = 0; i < certs->count; ++i)
   {
      SharkSslCertInfo info;
      if (certInfo(certs->items[i], &info) && same(issuer, info.issuerNameDER, info.issuerNameDERLen) &&
          same(serial, info.sn, info.snLen))
      {
         if (result)
            return NULL;
         result = certs->items[i];
      }
   }
   return result;
}

static int wheelSignatureAlgorithm(DerView* input, const EVP_MD* md, int type)
{
   static const U8 ec[] = {0x2a,0x86,0x48,0xce,0x3d,4,3};
   U8 hash = md == EVP_sha256() ? 2 : md == EVP_sha384() ? 3 : md == EVP_sha512() ? 4 : 0;
   DerView alg, oid, nil;
   if (!hash || !takeElement(input, 0x30, &alg) || !takeElement(&alg, 6, &oid))
      return 0;
   if (type == EVP_PKEY_EC)
      return !alg.len && oid.len == sizeof(ec) + 1 && !memcmp(oid.data, ec, sizeof(ec)) &&
             oid.data[sizeof(ec)] == hash;
   if (type != EVP_PKEY_RSA || (alg.len && (!takeElement(&alg, 5, &nil) || nil.len || alg.len)))
      return 0;
   return oid.len == sizeof(sharkssl_oid_rsaEncryption) &&
          !memcmp(oid.data, sharkssl_oid_rsaEncryption, oid.len - 1) &&
          (oid.data[oid.len - 1] == 1 || oid.data[oid.len - 1] == hash + 9);
}

static int wheelVerifySigner(PKCS7* p7, DerView si, DerView content, X509_STORE* store)
{
   DerView sid, signature, digests = p7->digests, message = content;
   const EVP_MD* md;
   X509* signer;
   EVP_PKEY* key = NULL;
   EVP_MD_CTX* ctx = NULL;
   U8* encoded = NULL;
   int listed = 0, ok = 0;
   if (!wheelVersion(&si, 1) || !takeElement(&si, 0x30, &sid) ||
       !(signer = wheelSigner(p7->sd.cert, sid)) || !(md = wheelDigestAlgorithm(&si)))
      return 0;
   while (digests.len)
   {
      const EVP_MD* digest = wheelDigestAlgorithm(&digests);
      if (!digest)
         return 0;
      listed += digest == md;
   }
   if (listed != 1)
      return 0;
   if (si.len && si.data[0] == 0xa0)
   {
      SharkSslOsslSignedData attrs = {0};
      U8 digest[64];
      unsigned int size;
      if (EVP_Digest(content.data, content.len, digest, &size, md, NULL) != 1 ||
          !attributes(&attrs, &si, size, 1) || CRYPTO_memcmp(digest, attrs.digest.data, size) ||
          !(encoded = OPENSSL_memdup(attrs.attrs.data, attrs.attrs.len)))
         return 0;
      encoded[0] = 0x31; /* DER SET OF, as in CMS_verify */
      message.data = encoded;
      message.len = attrs.attrs.len;
   }
   if ((key = X509_get_pubkey(signer)) && wheelSignatureAlgorithm(&si, md, EVP_PKEY_id(key)) &&
       takeElement(&si, 4, &signature) && signature.len && !si.len && (ctx = EVP_MD_CTX_new()) &&
       EVP_DigestVerifyInit(ctx, NULL, md, NULL, key) == 1 &&
       EVP_DigestVerify(ctx, signature.data, signature.len, message.data, message.len) == 1)
      ok = wheelTrustedSigner(store, signer, p7->sd.cert) ? 1 : -1;
   EVP_MD_CTX_free(ctx);
   EVP_PKEY_free(key);
   OPENSSL_free(encoded);
   return ok;
}

int PKCS7_verify(PKCS7* p7, struct stack_st_X509* certs, X509_STORE* store, BIO* data, BIO* out, int flags)
{
   DerView content, signers;
   char* bytes = NULL;
   if (!p7 || !p7->sign || !p7->sd.cert || !p7->signers.len || !store || (flags & ~1) ||
       (certs && ((SharkSslOsslWheelStack*)certs)->count))
      return 0;
   content = p7->content;
   if (data)
   {
      long n = BIO_get_mem_data(data, &bytes);
      if (BIO_method_type(data) != BIO_TYPE_MEM || n < 0 || (n && !bytes) ||
          (!p7->detached && ((size_t)n != content.len || (n && memcmp(bytes, content.data, (size_t)n)))))
         return 0;
      content.data = (const U8*)bytes;
      content.len = (size_t)n;
   }
   else if (p7->detached)
      return 0;
   signers = p7->signers;
   int count = 0;
   while (signers.len)
   {
      DerView si;
      if (++count > 16 || !takeElement(&signers, 0x30, &si))
         return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, CMS_R_VERIFICATION_FAILURE);
      int status = wheelVerifySigner(p7, si, content, store);
      if (status < 0)
         return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, CMS_R_CERTIFICATE_VERIFY_ERROR);
      if (!status)
         return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, CMS_R_VERIFICATION_FAILURE);
   }
   if (flags & 1) /* PKCS7_TEXT */
   {
      static const char plain[] = "Content-Type: text/plain\r\n\r\n";
      if (content.len < sizeof(plain) - 1 || memcmp(content.data, plain, sizeof(plain) - 1))
         return 0;
      content.data += sizeof(plain) - 1;
      content.len -= sizeof(plain) - 1;
   }
   return !out || !content.len || (content.len <= INT_MAX &&
          BIO_write(out, content.data, (int)content.len) == (int)content.len);
}

/* RFC 7292 Appendix B. D selects a key (1), IV (2) or MAC key (3).
   Only the legacy 24-byte 3DES import needs a second SHA-1 block. */
static int pfxDerive(const EVP_MD* md, unsigned purpose, DerView salt, DerView pass,
                     unsigned rounds, U8* out, size_t length)
{
   U8 a[64];
   unsigned int n;
   size_t v = EVP_MD_get_size(md) > 32 ? 128 : 64;
   size_t s = ((salt.len + v - 1) / v) * v;
   size_t p = ((pass.len + v - 1) / v) * v;
   size_t total = v + s + p;
   U8* block;
   int ok = 0;
   if (!salt.len || salt.len > 1024 || !rounds || rounds > 1000000 ||
       !(block = OPENSSL_malloc(total)))
      return 0;
   memset(block, (int)purpose, v);
   for (size_t i = 0; i < s; ++i)
      block[v + i] = salt.data[i % salt.len];
   for (size_t i = 0; i < p; ++i)
      block[v + s + i] = pass.data[i % pass.len];
   while (length)
   {
      if (EVP_Digest(block, total, a, &n, md, NULL) != 1)
         goto done;
      for (unsigned i = 1; i < rounds; ++i)
         if (EVP_Digest(a, n, a, &n, md, NULL) != 1)
            goto done;
      size_t take = length < n ? length : n;
      memcpy(out, a, take);
      out += take;
      length -= take;
      if (length)
      {
         /* I_j = (I_j + B + 1) mod 2^(8v), B is A repeated to v bytes. */
         for (size_t j = v; j < total; j += v)
         {
            unsigned carry = 1;
            for (size_t k = v; k-- > 0;)
            {
               carry += block[j + k] + a[k % n];
               block[j + k] = (U8)carry;
               carry >>= 8;
            }
         }
      }
   }
   ok = 1;
done:
   OPENSSL_cleanse(a, sizeof(a));
   OPENSSL_clear_free(block, total);
   return ok;
}

static int pfxMac(DerView mac, DerView safe, DerView password)
{
   DerView info, expected, salt;
   const EVP_MD* md;
   U8 key[64], result[64];
   unsigned int n;
   uint64_t rounds = 1;
   if (!takeElement(&mac, 0x30, &info) || !(md = wheelDigestAlgorithm(&info)) ||
       !takeElement(&info, 4, &expected) || info.len || expected.len != (size_t)EVP_MD_get_size(md) ||
       !takeElement(&mac, 4, &salt))
      return 0;
   DerCursor count = {mac.data, mac.data + mac.len};
   if (mac.len && (!derUnsigned(&count, &rounds) || count.p != count.end || rounds > 1000000))
      return 0;
   int ok = pfxDerive(md, 3, salt, password, (unsigned)rounds, key, expected.len) &&
      HMAC(md, key, (int)expected.len, safe.data, safe.len, result, &n) &&
      n == expected.len && !CRYPTO_memcmp(result, expected.data, n);
   OPENSSL_cleanse(key, sizeof(key));
   OPENSSL_cleanse(result, sizeof(result));
   return ok;
}

typedef struct
{
   const char* text;
   int length;
   U8 utf16[512];
   DerView encoded;
} WheelPassword;

static U8* pfxDecrypt(DerView fields, U8 tag, const WheelPassword* pass, size_t* size)
{
   static const U8 tripleDes[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,1,12,1,3};
   DerCursor all = {fields.data, fields.data + fields.len};
   DerView alg, oid, params, salt, encrypted;
   if (!takeElement(&fields, 0x30, &alg) || !takeElement(&alg, 6, &oid))
      return NULL;
   if (!same(oid, tripleDes, sizeof(tripleDes)))
      return wheelDecryptFields(all, tag, pass->text, pass->length, size);
   if (!takeElement(&alg, 0x30, &params) || alg.len || !takeElement(&params, 4, &salt) ||
       !takeElement(&fields, tag, &encrypted) || fields.len)
      return NULL;
   DerCursor count = {params.data, params.data + params.len};
   uint64_t rounds;
   U8 key[24], iv[8], *plain = NULL;
   if (derUnsigned(&count, &rounds) && count.p == count.end && rounds <= 1000000 &&
       EVP_sha1() && EVP_des_ede3_cbc() &&
       pfxDerive(EVP_sha1(), 1, salt, pass->encoded, (unsigned)rounds, key, sizeof(key)) &&
       pfxDerive(EVP_sha1(), 2, salt, pass->encoded, (unsigned)rounds, iv, sizeof(iv)))
      plain = cbcDecrypt(EVP_des_ede3_cbc(), key, iv, encrypted.data, encrypted.len, size);
   OPENSSL_cleanse(key, sizeof(key));
   OPENSSL_cleanse(iv, sizeof(iv));
   return plain;
}

static int pfxCheckPassword(DerView mac, DerView safe, WheelPassword* pass)
{
   const char* password = pass->text;
   size_t length = (size_t)pass->length;
   /* Validate UTF-8 before decoding. The scalar encoding excludes surrogates. */
   DerView text = {(const U8*)password, length};
   U8* q = pass->utf16;
   if (!decodeCommonName(SHARKSSL_ASN1_UTF8_STRING, &text, NULL))
      return 0;
   for (size_t i = 0; i < length; )
   {
      U32 cp = (U8)password[i++];
      if (cp >= 128)
      {
         unsigned n = cp < 224 ? 1 : cp < 240 ? 2 : 3;
         cp &= 63u >> n;
         while (n--)
            cp = (cp << 6) | (password[i++] & 63);
      }
      if (cp > 65535)
      {
         cp -= 65536;
         *q++ = (U8)(0xd8 | (cp >> 18));
         *q++ = (U8)(cp >> 10);
         cp = 0xdc00 | (cp & 1023);
      }
      *q++ = (U8)(cp >> 8);
      *q++ = (U8)cp;
   }
   *q++ = 0;
   *q++ = 0;
   pass->encoded.data = pass->utf16;
   pass->encoded.len = (size_t)(q - pass->utf16);
   int ok = pfxMac(mac, safe, pass->encoded);
   if (!length && !ok)
   {
      pass->encoded.len = 0; /* Some writers encode an absent password. */
      ok = pfxMac(mac, safe, pass->encoded);
   }
   return ok;
}

static int pfxAttributes(DerView rest, X509* cert)
{
   DerView list, attr, oid, values, name;
   if (!rest.len)
      return 1;
   if (!takeElement(&rest, 0x31, &list) || rest.len)
      return 0;
   while (list.len)
   {
      if (!takeElement(&list, 0x30, &attr) || !takeElement(&attr, 6, &oid) ||
          !takeElement(&attr, 0x31, &values) || attr.len || !values.len)
         return 0;
      if (cert && oid.len == sizeof(attributePrefix) + 1 &&
          !memcmp(oid.data, attributePrefix, sizeof(attributePrefix)) && oid.data[oid.len - 1] == 20)
      {
         U8 utf8[510];
         if (cert->alias || !takeElement(&values, 0x1e, &name) || values.len ||
             !decodeCommonName(SHARKSSL_ASN1_BMP_STRING, &name, utf8))
            return 0;
         cert->alias = OPENSSL_malloc(name.len + 1);
         if (!cert->alias)
            return 0;
         memcpy(cert->alias, name.data, name.len);
         cert->alias[name.len] = 0;
         cert->aliasLength = (int)name.len;
      }
   }
   return 1;
}

/* Extra certificates can use a public-key algorithm that SharkSSL
   cannot operate on. Preserve the DER for the Rust X.509 parser, which
   decodes every returned certificate. Only a natively parsed certificate
   can supply the matching key's SPKI. This path is private to PKCS12. */
static X509* pfxCertificate(DerView bytes)
{
   SharkSslCertInfo info;
   DerView der = bytes, seq, tbs, algorithm, signature;
   if (!takeElement(&der, 0x30, &seq) || der.len || !takeElement(&seq, 0x30, &tbs) || !tbs.len ||
       !takeElement(&seq, 0x30, &algorithm) || !algorithm.len || !takeElement(&seq, 3, &signature) ||
       signature.len < 2 || signature.data[0] || seq.len)
      return NULL;
   if (!SharkSslCertInfo_parseCert(&info, bytes.data, (U32)bytes.len) && info.certificateDERLen == bytes.len)
      return SharkSslOsslX509_fromCertInfo(&info, 1);
   X509* x = SHARKSSL_OSSL_MALLOC(sizeof(*x) + bytes.len);
   if (x)
   {
      memset(x, 0, sizeof(*x));
      x->references = 1;
      x->certificate.data = (U8*)(x + 1);
      x->certificate.len = bytes.len;
      memcpy(x + 1, bytes.data, bytes.len);
   }
   return x;
}

static int pfxBags(DerView contents, const WheelPassword* pass,
                   EVP_PKEY** key, SharkSslOsslWheelStack* certs)
{
   static const U8 bagPrefix[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,1,12,10,1};
   static const U8 x509Bag[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,1,9,22,1};
   DerView bags, bag, oid, value, seq, bytes;
   if (!takeElement(&contents, 0x30, &bags) || contents.len)
      return 0;
   while (bags.len)
   {
      X509* cert = NULL;
      if (!takeElement(&bags, 0x30, &bag) || !takeElement(&bag, 6, &oid) ||
          oid.len != sizeof(bagPrefix) + 1 || memcmp(oid.data, bagPrefix, sizeof(bagPrefix)) ||
          !takeElement(&bag, 0xa0, &value) || !value.len)
         return 0;
      int kind = oid.data[sizeof(bagPrefix)];
      if (kind == 3)
      {
         if (!takeElement(&value, 0x30, &seq) || value.len || !readOid(&seq, x509Bag, sizeof(x509Bag)) ||
             !takeElement(&seq, 0xa0, &value) || seq.len || !takeElement(&value, 4, &bytes) || value.len)
            return 0;
         cert = pfxCertificate(bytes);
         if (!cert || !SharkSslOsslWheelStack_push(certs, cert))
         {
            X509_free(cert);
            return 0;
         }
      }
      else if ((kind == 1 || kind == 2) && !*key)
      {
         U8* plain = NULL;
         size_t length = value.len;
         static const char* const privateInfo[] = {"PRIVATE KEY", NULL};
         if (kind == 2 && (!takeElement(&value, 0x30, &seq) || value.len ||
                           !(plain = pfxDecrypt(seq, 4, pass, &length))))
            return 0;
         *key = SharkSslOsslWheel_readDerKey(plain ? plain : value.data, length, 1, privateInfo, NULL, NULL, NULL);
         if (plain)
            OPENSSL_clear_free(plain, length);
         if (!*key)
            return 0;
      }
      else
         return 0;
      if (!pfxAttributes(bag, cert))
         return 0;
   }
   return 1;
}

static int pfxContents(DerView safe, const WheelPassword* pass,
                       EVP_PKEY** key, SharkSslOsslWheelStack* certs)
{
   DerView list, body, seq, encrypted, contents;
   unsigned int remaining = 16;
   if (!takeElement(&safe, 0x30, &list) || safe.len || !list.len)
      return 0;
   while (list.len)
   {
      if (!remaining--)
         return 0;
      switch (wheelContentInfo(&list, &body))
      {
         case 1: /* data */
            if (!takeElement(&body, 4, &contents) || body.len ||
                !pfxBags(contents, pass, key, certs))
               return 0;
            break;
         case 6: /* encryptedData */
         {
            if (!takeElement(&body, 0x30, &seq) || body.len || !wheelVersion(&seq, 0) ||
                !takeElement(&seq, 0x30, &encrypted) || seq.len ||
                !readOid(&encrypted, dataOid, sizeof(dataOid)) || !encrypted.len)
               return 0;
            size_t length = 0;
            U8* plain = pfxDecrypt(encrypted, 0x80, pass, &length);
            if (!plain)
               return 0;
            contents.data = plain;
            contents.len = length;
            int ok = pfxBags(contents, pass, key, certs);
            OPENSSL_clear_free(plain, length);
            if (!ok)
               return 0;
            break;
         }
         default:
            return 0;
      }
   }
   return 1;
}

#undef PKCS12_free
void PKCS12_free(PKCS12* p12)
{
   if (p12)
      OPENSSL_clear_free(p12, sizeof(*p12) + p12->length);
}

PKCS12* d2i_PKCS12(PKCS12** out, const unsigned char** in, long length)
{
   DerView input = {in ? *in : NULL, length > 0 ? (size_t)length : 0}, seq, version;
   if (!input.data || !takeElement(&input, 0x30, &seq) || seq.len > WHEEL_CONTAINER_LIMIT)
      return NULL;
   version = seq;
   if (!wheelVersion(&version, 3))
      return NULL;
   PKCS12* p12 = OPENSSL_malloc(sizeof(*p12) + seq.len);
   if (!p12)
      return NULL;
   p12->length = seq.len;
   memcpy(p12->bytes, seq.data, seq.len);
   *in = input.data;
   if (out)
   {
      PKCS12_free(*out);
      *out = p12;
   }
   return p12;
}

#undef PKCS12_parse
int PKCS12_parse(PKCS12* p12, const char* password, EVP_PKEY** key, X509** cert, struct stack_st_X509** ca)
{
   DerView seq, data, safe, mac;
   SharkSslOsslWheelStack* certs = NULL;
   EVP_PKEY* found = NULL;
   X509* match = NULL;
   U8* spki = NULL;
   int ok = 0;
   if (!p12 || !key || !cert || (ca && *ca))
      return 0;
   *key = NULL;
   *cert = NULL;
   if (!password)
      password = "";
   size_t passLen = strlen(password);
   if (passLen > 255)
      return 0;
   WheelPassword pass = {password, (int)passLen, {0}, {NULL, 0}};
   seq.data = p12->bytes;
   seq.len = p12->length;
   if (!wheelVersion(&seq, 3) || wheelContentInfo(&seq, &data) != 1 ||
       !takeElement(&data, 4, &safe) || data.len || !takeElement(&seq, 0x30, &mac) || seq.len ||
       !pfxCheckPassword(mac, safe, &pass) ||
       !(certs = SharkSslOsslWheelStack_new()) ||
       !pfxContents(safe, &pass, &found, certs) || (!found && !certs->count))
      goto done;
   /* Match the key itself, not the optional friendly name or localKeyID. */
   if (found && certs->count)
   {
      int size = i2d_PUBKEY(found, &spki);
      if (size <= 0)
         goto done;
      for (int i = 0; i < certs->count; ++i)
      {
         X509* candidate = certs->items[i];
         const X509_PUBKEY* pub = X509_get_X509_PUBKEY(candidate);
         if (pub && pub->length == size && !memcmp(pub->der, spki, (size_t)size))
         {
            match = candidate;
            memmove(certs->items + i, certs->items + i + 1,
                    (size_t)(certs->count - i - 1) * sizeof(void*));
            --certs->count;
            break;
         }
      }
   }
   *key = found;
   *cert = match;
   found = NULL;
   if (ca && certs->count)
   {
      /* OpenSSL 1.1 callers enumerate this stack from last to first. */
      for (int i = 0, j = certs->count - 1; i < j; ++i, --j)
      {
         void* tmp = certs->items[i];
         certs->items[i] = certs->items[j];
         certs->items[j] = tmp;
      }
      *ca = (struct stack_st_X509*)certs;
      certs = NULL;
   }
   ok = 1;
done:
   OPENSSL_cleanse(pass.utf16, sizeof(pass.utf16));
   OPENSSL_free(spki);
   EVP_PKEY_free(found);
   wheelFreeCertStack(certs);
   if (!ok)
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return ok;
}

unsigned char* X509_alias_get0(X509* cert, int* length)
{
   if (length)
      *length = cert ? cert->aliasLength : 0;
   return cert ? cert->alias : NULL;
}

/* ---------------------------------------------------------------------
 *   Key encodings.
 */
static size_t derLength(const unsigned char* in, long length)
{
   DerView view = {in, length > 0 ? (size_t)length : 0}, value;
   return in && length > 0 && takeElement(&view, 0x30, &value) ? (size_t)(view.data - in) : 0;
}

EVP_PKEY* d2i_AutoPrivateKey(EVP_PKEY** out, const unsigned char** in, long length)
{
   size_t total = in ? derLength(*in, length) : 0;
   EVP_PKEY* key = total ? SharkSslOsslWheel_readDerKey(*in, total, 1, SharkSslOsslWheel_privateLabels, out, NULL, NULL)
                         : NULL;
   if (key)
   {
      *in += total;
   }
   else if (!total)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return key;
}

RSA* d2i_RSAPrivateKey(RSA** out, const unsigned char** in, long length)
{
   static const char* const labels[] = {"RSA PRIVATE KEY", NULL};
   size_t total = in ? derLength(*in, length) : 0;
   EVP_PKEY* key = total ? SharkSslOsslWheel_readDerKey(*in, total, 1, labels, NULL, NULL, NULL) : NULL;
   RSA* rsa = key ? EVP_PKEY_get1_RSA(key) : NULL;
   EVP_PKEY_free(key);
   if (!rsa)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   *in += total;
   if (out)
   {
      RSA_free(*out);
      *out = rsa;
   }
   return rsa;
}

EVP_PKEY* d2i_PKCS8PrivateKey_bio(BIO* bio, EVP_PKEY** out, pem_password_cb* callback, void* arg)
{
   static const char* const labels[] = {"PRIVATE KEY", "ENCRYPTED PRIVATE KEY", NULL};
   size_t length = 0;
   unsigned char* der = SharkSslOsslWheel_readAll(bio, &length);
   EVP_PKEY* key = der ? SharkSslOsslWheel_readDerKey(der, length, 1, labels, out, callback, arg) : NULL;
   if (der)
   {
      OPENSSL_clear_free(der, length);
   }
   return key;
}

int PEM_write_bio_RSAPublicKey(BIO* bio, const RSA* rsa)
{
   unsigned char* der = NULL;
   int length = i2d_RSAPublicKey(rsa, &der), ok;
   ok = bio && length > 0 && PEM_write_bio(bio, "RSA PUBLIC KEY", "", der, length) > 0;
   OPENSSL_free(der);
   return ok;
}

/* Private key writers use the shared wheel encoders. */
int i2d_RSAPrivateKey(const RSA* rsa, unsigned char** out)
{
   return SharkSslOsslWheel_i2dRsaPrivateKey(rsa, out);
}

int i2d_DSAPrivateKey(const DSA* dsa, unsigned char** out)
{
   (void)dsa; (void)out;
   ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   return -1;
}

int i2d_ECPrivateKey(const EC_KEY* key, unsigned char** out)
{
   return SharkSslOsslWheel_i2dEcPrivateKey(key, out, 1);
}

int i2d_PKCS8PrivateKey_bio(BIO* bio, const EVP_PKEY* key, const EVP_CIPHER* cipher, const char* password,
                            int passwordLength, pem_password_cb* callback, void* arg)
{
   return SharkSslOsslWheel_writePkcs8(bio, key, 0, cipher, password, passwordLength, callback, arg);
}

#undef PEM_write_bio_RSAPrivateKey
int PEM_write_bio_RSAPrivateKey(BIO* bio, const RSA* rsa, const EVP_CIPHER* cipher, const unsigned char* password,
                                int passwordLength, pem_password_cb* callback, void* arg)
{
   return SharkSslOsslWheel_writePrivatePem(bio, rsa, NULL, cipher, password, passwordLength, callback, arg);
}

int PEM_write_bio_DSAPrivateKey(BIO* bio, const DSA* dsa, const EVP_CIPHER* cipher, const unsigned char* password,
                                int passwordLength, pem_password_cb* callback, void* arg)
{
   (void)bio; (void)dsa; (void)cipher; (void)password; (void)passwordLength; (void)callback; (void)arg;
   return SHARKSSL_OSSL_RUST_UNSUPPORTED(int);
}

int PEM_write_bio_ECPrivateKey(BIO* bio, const EC_KEY* key, const EVP_CIPHER* cipher, const unsigned char* password,
                               int passwordLength, pem_password_cb* callback, void* arg)
{
   return SharkSslOsslWheel_writePrivatePem(bio, NULL, key, cipher, password, passwordLength, callback, arg);
}

int PEM_write_bio_PKCS8PrivateKey(BIO* bio, const EVP_PKEY* key, const EVP_CIPHER* cipher, const char* password,
                                  int passwordLength, pem_password_cb* callback, void* arg)
{
   return SharkSslOsslWheel_writePkcs8(bio, key, 1, cipher, password, passwordLength, callback, arg);
}

#endif
#endif /* !SHARKSSL_OSSL_DISPATCHER_ONLY */
