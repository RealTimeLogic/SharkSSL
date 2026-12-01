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
 *   $Id: SharkSslOsslBioDisp.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Optional BAS transport adapter.
 */

#include "../src/SharkSslOsslBio.h"
#if !SHARKSSL_OSSL_HAS_DISPATCHER
#error This source requires the DISPATCHER component
#endif
#include <SharkSslOsslBioDisp.h>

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
