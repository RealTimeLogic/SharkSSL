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
 *   $Id: SharkSslOsslDispatcher.c 7075 2026-12-03 03:26:20Z wini $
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
#include <SharkSslOsslDispatcher.h>

/* BIO-only builds do not acquire a dependency on the TLS component. */
#if SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_HAS_DISPATCHER
#include <SharkSslOsslBioDisp.h>
#include <BaTimer.h>
#include <openssl/err.h>
#include <openssl/sslerr.h>
#include "../src/SharkSslOsslErr.h"
#include "../src/SharkSslOsslPort.h"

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
#else
/* A BIO-only component selection must still be a valid C translation unit. */
typedef int SharkSslOsslDispatcherNotSelected;
#endif
