/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 Barracuda Embedded Web-Server
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: SoDispCon.c 7038 2026-11-30 20:47:21Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2006 - 2026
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

#ifndef BA_LIB
#define BA_LIB 1
#endif

#define sodispcon_c 1
#define INL_baConvBin2Hex 1

#include <SoDispCon.h>
#include <BaServerLib.h>
#include <HttpTrace.h>
#include <string.h>
#if BA_ENABLE_UDP && !defined(SoDispCon_platPeekDgram) && \
   (defined(__linux__) || BA_USE_POLL || BA_USE_EPOLL)
#include <poll.h>
#endif

#if BA_ENABLE_SHARKSSL
#include <HttpSharkSslServCon.h>
#endif

#ifndef SoDispCon_readEmptyDgram
#define SoDispCon_readEmptyDgram(con) FALSE
#endif

void
SoDispCon_internalAllocAsynchBuf(SoDispCon* con, AllocAsynchBufArgs* args)
{
   NonBlockingSendBuf* buf;
    /* Already allocated so return the same buffer */
   if(con->sslData &&
      ((NonBlockingSendBuf*)con->sslData)->maxBufLen>=args->size)
   {
      buf = (NonBlockingSendBuf*)con->sslData;
      args->size=buf->maxBufLen;
   }
   else
   {
      size_t size =  sizeof(NonBlockingSendBuf)+args->size;
      if(con->sslData) /* release old buffer if any */
         SoDispCon_releaseAsyncBuf(con);
      buf = (NonBlockingSendBuf*)baMalloc(size);
      if(buf)
      {
         size -= sizeof(NonBlockingSendBuf);
         args->size = buf->maxBufLen = (int)size;
         con->sslData = buf;
      }
      else
         args->retVal = 0; /* Failed allocating buffer */
   }
   if(buf)
   {
      args->retVal = buf->buf;
      buf->cursor = buf->bufLen = 0;
   }
}


/* Designed for non blocking send */
static int
SoDispCon_internalAsynchSend(SoDispCon* con, int len)
{
   if(con->sslData)  /* Make sure we are in non blocking send mode */
   {
      BaBool isTerminated=FALSE;
      ThreadMutex* m=0;
      NonBlockingSendBuf* buf = (NonBlockingSendBuf*)con->sslData;
      if( ! buf->bufLen )
      {
         if( ! len ) /* If called via macro SoDispCon_asyncReady */
            return 1; /* We are ready for next packet */

         /* If the caller wrote past end of buf */
         baAssert(buf->maxBufLen >= len);

         buf->bufLen = len; /* Starting a new packet */
      }
      len = buf->bufLen - buf->cursor;
      HttpSocket_send(&con->httpSocket, m, &isTerminated,
                      buf->buf+buf->cursor, len, &len);
      (void)isTerminated;
      if(len < 0 || !SoDispCon_isValid(con))
         return E_SOCKET_WRITE_FAILED; /* Socket send failed */
      buf->cursor+=len;
      baAssert(buf->cursor <= buf->bufLen);
      if(buf->cursor == buf->bufLen)
      {
         buf->cursor = buf->bufLen = 0; /* we are done with this packet */
         return 1; /* Signal done: ready for next packet */
      }
      return 0; /* Not done */
   }
   return 1; /* Signal done: ready for next packet */
}


void
SoDispCon_releaseAsyncBuf(SoDispCon* con)
{
   if(con->sslData)
   {
      baFree(con->sslData);
      con->sslData=0;
   }
}


static int
SoDispCon_execute(SoDispCon* con,
                    ThreadMutex* m,
                    SoDispCon_ExType s,
                    void* data,
                    int len)
{
   int status;
   BaBool isTerminated=FALSE;

   if( ! SoDispCon_isValid(con) )
   {
      baAssert( ! con->sslData );
      if(s == SoDispCon_GetSharkSslCon)
      {
         if(data) *((void**)data) = 0;
         return FALSE;
      }
      if(s == SoDispCon_ExTypeMoveCon)
         goto L_ExTypeMoveCon;
      return -1;
   }

   switch(s)
   {
      case SoDispCon_ExTypeRead:
         if( SoDispCon_hasMoreData(con) )
         {
            if(con->recTermPtr) /* Only one thread can do read */
               return E_SOCKET_READ_FAILED;
            con->recTermPtr=&isTerminated;
            status = SoDispCon_platReadData(con,m,&isTerminated,data,len);
            if(isTerminated)
               return E_SOCKET_READ_FAILED;
            con->recTermPtr=0;
            if( ! SoDispCon_socketHasNonBlockData(con) ||
                (status <= 0 && !SoDispCon_readEmptyDgram(con)))
               SoDispCon_clearHasMoreData(con);
            return status;
         }
         return 0;

      case SoDispCon_ExTypeWrite:
         if(con->sendTermPtr) /* Only one thread can do write */
            return E_SOCKET_WRITE_FAILED;
         con->sendTermPtr=&isTerminated;
         /*Note: we assume that caller wants to use async buf if data is NULL*/
         HttpSocket_send(&con->httpSocket,m,&isTerminated, data?data:
                         ((NonBlockingSendBuf*)con->sslData)->buf,len,&status);
         if(isTerminated)
            return E_SOCKET_WRITE_FAILED;
         con->sendTermPtr=0;
         return status < 0 ? E_SOCKET_WRITE_FAILED : status;

      case SoDispCon_GetSharkSslCon:
         if(data) *((void**)data) = 0;
         return FALSE;

      case SoDispCon_ExTypeClose:
         if( con->sendTermPtr )
         {
            *con->sendTermPtr=TRUE;
            con->sendTermPtr=0;
         }
         if( con->recTermPtr )
         {
            *con->recTermPtr=TRUE;
            con->recTermPtr=0;
         }
#ifdef BA_LWIP
         /* Cancel native writes before releasing their payload storage. */
         HttpSocket_close(&con->httpSocket);
#endif
         SoDispCon_releaseAsyncBuf(con);
         return 0;

      case SoDispCon_ExTypeMoveCon:
      L_ExTypeMoveCon:
         baAssert(con->exec == SoDispCon_execute);
         ((SoDispCon*)data)->exec=SoDispCon_execute;
         ((SoDispCon*)data)->sslData= con->sslData; /* AsynchDataBuf */
         con->sslData=0;
         return 0;

      case SoDispCon_ExTypeAllocAsynchBuf:
         SoDispCon_internalAllocAsynchBuf(con, (AllocAsynchBufArgs*)data);
         return 0;

      case SoDispCon_ExTypeAsyncReady:
         return SoDispCon_internalAsynchSend(con, len);

      case SoDispCon_ExTypeIdle:
         SoDispCon_releaseAsyncBuf(con);
         return TRUE;
   }
   baAssert(0);
   return -1;
}


BA_API void
SoDispCon_bindExec(SoDispCon* con)
{
   con->exec=SoDispCon_execute;
}

/* Validate before touching the socket. The nonblocking operations below keep
   the caller's lock, so close/move cannot invalidate it in the middle of I/O. */
static SoDispCon_IoStatus
SoDispCon_checkStreamIo(SoDispCon* con, const void* data, int len,
                       SoDispCon_IoInfo* info)
{
   if(!info)
      return SoDispCon_IoInvalid;
   info->bytes=0;
   info->nativeError=0;
   if(!con || !data || len <= 0)
      return SoDispCon_IoInvalid;
   if(con->dispatcher && SoDisp_getMutex(con->dispatcher) &&
      !ThreadMutex_isOwner(SoDisp_getMutex(con->dispatcher)))
      return SoDispCon_IoInvalid;
   if(!SoDispCon_isValid(con))
      return SoDispCon_IoClosed;
   if(con->exec != SoDispCon_execute || SoDispCon_isDGRAM(con))
      return SoDispCon_IoUnsupported;
   if(!SoDispCon_isNonBlocking(con))
      return SoDispCon_IoInvalid;
   if(con->sslData || con->sendTermPtr || con->recTermPtr || con->isSending)
      return SoDispCon_IoBusy;
   return SoDispCon_IoData; /* Validated, no transfer yet. */
}

BA_API SoDispCon_IoStatus
SoDispCon_readSome(SoDispCon* con, void* data, int len, SoDispCon_IoInfo* info)
{
   SoDispCon_IoStatus status=SoDispCon_checkStreamIo(con,data,len,info);
   if(status != SoDispCon_IoData)
      return status;
#if BA_HAVE_SOCKET_STREAM_IO
   HttpSocket_readSome(&con->httpSocket,data,len,info,&status);
   if(status == SoDispCon_IoData)
      SoDispCon_setDispHasRecData(con);
   else if(status != SoDispCon_IoInterrupted)
   {
      SoDispCon_clearHasMoreData(con);
      SoDispCon_clearSocketHasNonBlockData(con);
   }
   return status;
#else
   return SoDispCon_IoUnsupported;
#endif
}

BA_API SoDispCon_IoStatus
SoDispCon_writeSome(SoDispCon* con, const void* data, int len,
                   SoDispCon_IoInfo* info)
{
   SoDispCon_IoStatus status=SoDispCon_checkStreamIo(con,data,len,info);
   if(status != SoDispCon_IoData)
      return status;
#if BA_HAVE_SOCKET_STREAM_IO
   HttpSocket_writeSome(&con->httpSocket,data,len,info,&status);
   return status;
#else
   return SoDispCon_IoUnsupported;
#endif
}


static int
SoDispCon_invalidExecute(SoDispCon* con,
                         ThreadMutex* m,
                         SoDispCon_ExType s,
                         void* d1,
                         int d2)
{
   (void)con; /* not used */
   (void)m; /* not used */
   (void)s; /* not used */
   (void)d1; /* not used */
   (void)d2; /* not used */
   return E_INCORRECT_USE;
}


static void
SoDispCon_invalidDispSendEv(SoDispCon* o)
{
   SoDispCon_zzCloseCon(o, 2);
}


BA_API void
SoDispCon_constructor(SoDispCon* o, SoDisp* dispatcher, SoDispCon_DispRecEv e)
{
   memset(o, 0, sizeof(SoDispCon));
   HttpSocket_constructor(&o->httpSocket);
   o->dispatcher = dispatcher;
   o->dispRecEv = e;
   o->dispSendEv = SoDispCon_invalidDispSendEv;
   o->exec = SoDispCon_invalidExecute;
   if(dispatcher)
      SoDisp_newCon(dispatcher, o);
   /* It is the callers responsibility to do a memset on this struct */
   baAssert( ! o->isSending );
   baAssert( ! o->sendTermPtr );
   baAssert( ! o->recTermPtr );
   baAssert( ! o->dataBits );
   baAssert( ! o->rtmo );
}


BA_API void
SoDispCon_zzCloseCon(SoDispCon* o, int mode)
{
   if(SoDispCon_recEvActive(o))
      SoDisp_deactivateRec(o->dispatcher,o);
   if(SoDispCon_sendEvActive(o))
      SoDisp_deactivateSend(o->dispatcher,o);
   if(SoDispCon_dispatcherHasCon(o))
      SoDisp_removeConnection(o->dispatcher,o);
   if(HttpSocket_isValid(&o->httpSocket))
   {
      if(o->exec != SoDispCon_invalidExecute)
      {
         o->exec(o,
                 SoDisp_getMutex(o->dispatcher),
                 SoDispCon_ExTypeClose,
                 0,
                 0);
      }
      /* A transport may have closed or detached its native socket. */
      if(!HttpSocket_isValid(&o->httpSocket))
      {
         o->dataBits=0;
         return;
      }
      if(mode)
      {
         if(mode == 2)
         {
            HttpSocket_hardClose(&o->httpSocket);
         }
         else
         {
            HttpSocket_shutdown(&o->httpSocket);
         }
      }
      else
      {
         HttpSocket_close(&o->httpSocket);
      }
      baAssert( ! HttpSocket_isValid(&o->httpSocket) );
   }
   o->dataBits=0;
}

#if BA_ENABLE_UDP
#ifndef SoDispCon_platPeekDgram
static int
SoDispCon_dgramExecute(SoDispCon* o, ThreadMutex* m,
                      SoDispCon_ExType type, void* data, int len)
{
   SoDispCon_DgramRead* read=(SoDispCon_DgramRead*)o->recTermPtr;
   SoDispCon_Execute exec=read->exec;
   if(type == SoDispCon_ExTypeClose)
   {
      int status;
      o->exec=exec;
      status=exec(o,m,type,data,len);
      /* Retain the descriptor until the readiness wait returns. No native
         shutdown/cancellation is needed, and the descriptor cannot be reused. */
      HttpSocket_invalidate(&o->httpSocket);
      return status;
   }
   return exec(o,m,type,data,len);
}
#endif

int
SoDispCon_beginDgramRead(SoDispCon* o, SoDispCon_DgramRead* read)
{
   if(o->recTermPtr || !SoDispCon_isValid(o))
      return E_SOCKET_READ_FAILED;
   read->terminated=FALSE;
#ifndef SoDispCon_platPeekDgram
   read->exec=o->exec;
   read->socket=o->httpSocket;
   o->exec=SoDispCon_dgramExecute;
#endif
   o->recTermPtr=&read->terminated;
   return 0;
}

void
SoDispCon_endDgramRead(SoDispCon* o, SoDispCon_DgramRead* read)
{
   if(!read->terminated)
   {
#ifndef SoDispCon_platPeekDgram
      o->exec=read->exec;
#endif
      o->recTermPtr=0;
   }
#ifndef SoDispCon_platPeekDgram
   else
      HttpSocket_close(&read->socket);
#endif
}

#ifndef SoDispCon_platPeekDgram
/* The descriptor is pinned by the read transaction. poll avoids fd_set limits
   on Linux and poll/epoll builds; other BSD ports use their existing select. */
static int
SoDispCon_waitDgram(HttpSocket* socket, int timeout)
{
   int status;
#if defined(__linux__) || BA_USE_POLL || BA_USE_EPOLL
   struct pollfd fd;
   fd.fd=socket->hndl;
   fd.events=POLLIN;
   fd.revents=0;
   status=poll(&fd,1,timeout);
   if(status > 0 && (fd.revents & POLLNVAL))
      return E_SOCKET_READ_FAILED;
#else
#ifdef BA_FD_ZERO
   baFdSet fds;
#else
   fd_set fds;
#endif
   struct timeval tv;
#ifdef BA_FD_ZERO
   BA_FD_ZERO(&fds);
   BA_FD_SET(socket->hndl,&fds);
#else
   FD_ZERO(&fds);
   FD_SET(socket->hndl,&fds);
#endif
   tv.tv_sec=timeout/1000;
   tv.tv_usec=(timeout%1000)*1000;
   status=socketSelect((int)(socket->hndl+1),&fds,0,0,&tv);
#endif
   if(status < 0)
   {
#if defined(EINTR) && !defined(WSAEMSGSIZE)
      if(socketErrno(socket->hndl) == EINTR)
         return 0; /* Recheck close and the original deadline. */
#endif
      return E_SOCKET_READ_FAILED;
   }
   return status;
}

int
SoDispCon_platPeekDgram(SoDispCon* o, ThreadMutex* m,
                       BaBool* isTerminated, void* data, int len)
{
   SoDispCon_DgramRead* read=(SoDispCon_DgramRead*)isTerminated;
   SoDisp* disp=0;
   U32 timeout=(U32)o->rtmo*50;
   U32 start=timeout ? baGetMsClock() : 0;
   int status;
   BaBool nonblocking=SoDispCon_isNonBlocking(o);
   if(m && (!ThreadMutex_isOwner(m) || nonblocking))
      m=0;
   o->rtmo=0;
   for(;;)
   {
      int modeStatus=0;
      /* Nonblocking I/O under the mutex avoids close/reuse races and does not
         require native UDP cancellation or socket receive-timeout options. */
      if(!nonblocking)
         HttpSocket_setNonblocking(&o->httpSocket,&modeStatus);
      if(modeStatus)
      {
         status=E_SOCKET_READ_FAILED;
         break;
      }
      status=HttpSocket_peekDgram(&o->httpSocket,data,len);
      if(!nonblocking)
      {
         HttpSocket_setBlocking(&o->httpSocket,&modeStatus);
         if(modeStatus)
            status=E_SOCKET_READ_FAILED;
      }
      if(status || nonblocking)
         break;
      if(m && SoDispCon_recEvActive(o))
      {
         disp=o->dispatcher;
         SoDisp_deactivateRec(disp,o);
      }
      /* Packets wake the native wait immediately. Only idle waits are sliced
         so close is noticed within 50 ms without native cancellation support. */
      do
      {
         int delay=50;
         if(timeout)
         {
            U32 elapsed=baGetMsClock()-start;
            if(elapsed >= timeout)
            {
               status=E_TIMEOUT;
               break;
            }
            if(timeout-elapsed < (U32)delay)
               delay=(int)(timeout-elapsed);
         }
         if(m)
            ThreadMutex_release(m);
         status=SoDispCon_waitDgram(&read->socket,delay);
         if(m)
            ThreadMutex_set(m);
         if(*isTerminated)
            return E_SOCKET_CLOSED;
      } while(status == 0);
      if(status < 0)
         break;
   }
   if(disp)
      SoDisp_activateRec(disp,o);
   if(!nonblocking)
      SoDispCon_clearSocketHasNonBlockData(o);
   return status;
}
#endif
#endif

#if BA_ENABLE_UDP && !BA_HAVE_SODISPCON_RECVFROM
int
SoDispCon_recvfrom(SoDispCon* o, void* data, int len,
                  HttpSockaddr* addr, U16* port)
{
   HttpSockaddr source;
   U16 sourcePort;
   int status;
   if(!addr)
   {
      addr=&source;
      port=&sourcePort;
   }
   addr->isIp6=SoDispCon_isIP6(o);
   do
   {
      HttpSocket_recvfrom(&o->httpSocket,data,len,addr,port,&status);
#if defined(EINTR) && !defined(WSAEMSGSIZE)
   } while(status < 0 && socketErrno(o->httpSocket.hndl) == EINTR);
#else
   } while(0);
#endif
   return status < 0 ? E_SOCKET_READ_FAILED : status;
}
#endif


BA_API int
SoDispCon_moveCon(SoDispCon* o,  SoDispCon* newCon)
{
   baAssert(SoDispCon_setDispatcherHasCon(o));
   if(SoDispCon_recEvActive(o))
      SoDisp_deactivateRec(o->dispatcher,o);
   if(SoDispCon_sendEvActive(o))
      SoDisp_deactivateSend(o->dispatcher,o);
   SoDisp_removeConnection(o->dispatcher, o);
   newCon->dataBits = o->dataBits;
   o->exec(o,0,SoDispCon_ExTypeMoveCon,newCon,0);
   HttpSocket_move(&o->httpSocket, &newCon->httpSocket);
   o->dataBits &= ~(U8)(SoDispCon_hasMoreDataDataBitMask |
                        SoDispCon_isNonBlockingDataBitMask);
   baAssert( ! SoDispCon_isValid(o) );
   return 0;
}

#ifdef HTTP_TRACE
static void
SoDispCon_traceBody(const void* data, int len)
{
   HttpTrace_write(9,(char*)data, len);
   HttpTrace_write(9,"\n",1);
}
#endif

BA_API int
SoDispCon_blockRead(SoDispCon* o, void* data, int len)
{
   U32 remainingMs=(U32)o->rtmo * 50;
   baAssert( ! SoDispCon_isNonBlocking(o) );
   for (;;)
   {
      int rlen;
      SoDispCon_setDispHasRecData(o); /* We want to block */
      rlen=SoDispCon_readData(o, data, len, TRUE);
      /* A secure read can consume part of a TLS record and return zero
         before any plaintext is ready. The native TLS reader also returns
         zero when a send owns the connection's TLS buffers. Retrying that
         case with the dispatcher mutex held can keep the writer from
         finishing, so give the transport a chance to wait before retrying. */
      if (rlen || !SoDispCon_isSecure(o))
      {
         return rlen;
      }
#if BA_ENABLE_SHARKSSL
      rlen=HttpSharkSslServCon_waitForSend(o,&remainingMs);
      if (rlen < 0)
      {
         /* A timeout consumes rtmo. After close or move, o may be gone. */
         if (rlen == E_TIMEOUT)
         {
            o->rtmo=0;
         }
         return rlen;
      }
#endif
      /* A socket read can consume rtmo. Rearm it for the retry, rounding
         up to 50 ms ticks so a positive remainder never becomes infinite. */
      o->rtmo=(U16)((remainingMs + 49) / 50);
   }
}


BA_API int
SoDispCon_sendData(SoDispCon* o, const void* data, int len)
{
   int retVal;
#ifdef HTTP_TRACE
   if(HttpTrace_doResponseBody())
      SoDispCon_traceBody(data,len);
#endif
   if( ! SoDispCon_isValid(o) )
      return -1;
   o->isSending=TRUE;
   retVal = o->exec(o,
                    SoDisp_getMutex(o->dispatcher),
                    SoDispCon_ExTypeWrite,
                    (void*)data,len) == len ?
      0 : E_SOCKET_WRITE_FAILED;
   o->isSending=FALSE;
   return retVal;
}


/* Same as above, but No Trace
 */
BA_API int
SoDispCon_sendDataNT(SoDispCon* o, const void* data, int len)
{
   int retVal;
   if( ! SoDispCon_isValid(o) )
      return -1;
   o->isSending=TRUE;
   retVal = o->exec(o,
                    SoDisp_getMutex(o->dispatcher),
                    SoDispCon_ExTypeWrite,
                    (void*)data,len) == len ?
      0 : E_SOCKET_WRITE_FAILED;
   o->isSending=FALSE;
   return retVal;
}


/* Sending without releasing mutex and using trace.
 */
BA_API int
SoDispCon_sendDataX(SoDispCon* o, const void* data, int len)
{
   int retVal;
   if( ! SoDispCon_isValid(o) )
      return -1;
   o->isSending=TRUE;
   retVal = o->exec(o,
                    0,
                    SoDispCon_ExTypeWrite,
                    (void*)data,len) == len ?
      0 : E_SOCKET_WRITE_FAILED;
   o->isSending=FALSE;
   return retVal;
}


/* Chunked-Body   = *chunk
 *                  "0" CRLF
 *
 * chunk          = chunk-size  CRLF
 *                  chunk-data CRLF
 */
BA_API int
SoDispCon_sendChunkData(SoDispCon* o, const void* data, int len)
{
   U8 buf[6];
   U8* start = buf;
   U8* end = buf;
   U8 highByte = (U8)(len >> 8);
   if(highByte)
   {
      baConvBin2Hex(end, highByte);
      end+=2;
   }
   baConvBin2Hex(end, (U8)len);
   end+=2;
   *end++ = '\r';
   *end = '\n';
   if(*start == '0') start++;
   if(!SoDispCon_sendDataNT(o, start, (int)(end-start+1)))
      if(!SoDispCon_sendData(o, data, len))
         if(!SoDispCon_sendDataNT(o, "\r\n", 2))
            return 0;
   return -1;
}


BA_API void*
SoDispCon_allocAsynchBuf(SoDispCon* o, int* size)
{
   AllocAsynchBufArgs args;
   args.size = *size;
   (o)->exec(o,0,SoDispCon_ExTypeAllocAsynchBuf,&args,0);
   *size = args.size;
   return args.retVal;
}


BA_API void
SoDispCon_setTCPNoDelay(SoDispCon* o, int enable)
{
   int status;
   (void)enable;
   HttpSocket_setTCPNoDelay(&o->httpSocket, enable, &status);
   if(status)
   {
#ifdef HTTP_TRACE
      SoDispCon_printSockErr(o, "setTCPNoDelay", &o->httpSocket, status);
#endif
   }
}

BA_API int
SoDispCon_setNonblocking(SoDispCon* o)
{
   int status;

   if( SoDispCon_isNonBlocking(o) )
   {
      TRPR(("SoDispCon::setNonblocking -> is already non blocking\n"));
      return -1;
   }

   HttpSocket_setNonblocking(&o->httpSocket, &status);
   if(status)
   {
#ifdef HTTP_TRACE
      SoDispCon_printSockErr(o, "setNonblocking", &o->httpSocket, status);
#endif
   }
   else
      o->dataBits |= SoDispCon_isNonBlockingDataBitMask;
   return status;
}


BA_API int
SoDispCon_setBlocking(SoDispCon* o)
{
   int status;

   if( ! SoDispCon_isNonBlocking(o) )
   {
      TRPR(("SoDispCon::setBlocking -> is already blocking\n"));
      return -1;
   }

   HttpSocket_setBlocking(&o->httpSocket, &status);
   if(status)
   {
#ifdef HTTP_TRACE
      SoDispCon_printSockErr(o, "setBlocking", &o->httpSocket, status);
#endif
   }
   else
      (o)->dataBits &= ~(U8)SoDispCon_isNonBlockingDataBitMask;
   return status;
}



BA_API int
SoDispCon_getPeerName(SoDispCon* o, HttpSockaddr* addr, U16* port)
{
   int status=0;
   BaBool isIp6 = SoDispCon_isIP6(o);
   HttpSocket_getPeerName(&o->httpSocket, addr, port, isIp6, &status);
   if(status)
   {
#ifdef HTTP_TRACE
      SoDispCon_printSockErr(o, "getPeerName", &o->httpSocket, status);
#endif
   }
   return status;
}


BA_API int
SoDispCon_getSockName(SoDispCon* o, HttpSockaddr* addr, U16* port)
{
   int status=0;
   BaBool isIp6 = SoDispCon_isIP6(o);
   HttpSocket_getSockName(&o->httpSocket, addr, port, isIp6, &status);
   if(status)
   {
#ifdef HTTP_TRACE
      SoDispCon_printSockErr(o, "getSockName", &o->httpSocket, status);
#endif
   }
   return status;
}


BA_API char*
SoDispCon_addr2String(SoDispCon* o,
                      HttpSockaddr* addr,
                      char* buf,
                      int len)
{
   int status;
   if( !buf )
      return 0;
   buf[0]=0;
   if(addr->isIp6 ? (len < 46) : (len < 16))
      return 0;
   if(SoDispCon_isIP6(o) != addr->isIp6)
      return 0;

   HttpSockaddr_addr2String(addr, buf, len, &status);
   return status ? 0 : buf;
}


static BaBool
cmpIp4MappedIp6(const char Ip6MappedIp4[16], const char ip4[16])
{
   return !memcmp(
      "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF", Ip6MappedIp4, 12) &&
      !memcmp(Ip6MappedIp4+12,ip4,4);
}


BA_API BaBool
SoDispCon_cmpAddr(SoDispCon* o, HttpSockaddr* addr2)
{
   HttpSockaddr addr1;
   if( !SoDispCon_getPeerName(o,&addr1,0) )
   {
#ifdef HttpSockaddr_scopeEqual
      if(!HttpSockaddr_scopeEqual(&addr1,addr2))
         return FALSE;
#endif
      if(addr1.isIp6 == addr2->isIp6)
      {
         int len = addr1.isIp6 ? 16 : 4;
         return memcmp(addr1.addr, addr2->addr, len) == 0;
      }
      if(addr1.isIp6 && addr1.addr[0] == 0)
         return cmpIp4MappedIp6((char*)addr1.addr, (char*)addr2->addr);
      if(addr2->isIp6 && addr2->addr[0] == 0)
         return cmpIp4MappedIp6((char*)addr2->addr, (char*)addr1.addr);
   }
   return FALSE;
}


BA_API int
SoDispCon_asyncReadyF(SoDispCon* o)
{
   return SoDispCon_asyncReady(o);
}


#ifdef HTTP_TRACE
BA_API void
SoDispCon_printSockErr(SoDispCon* o,const char* type,HttpSocket* s,int status)
{
   int eCode;
   (void)s; /* not used */
   HttpSocket_errno(s, status, &eCode);
   HttpTrace_printf(10,"Socket error, connection (%p) %s errno: %d\n",
                    o, type, eCode);
}
#endif

BA_API int
SoDispCon_upgrade(
   SoDispCon* o, struct SharkSsl* ssl, const char* alpn, const char* host, int port)
{
#if BA_ENABLE_SHARKSSL
   return HttpSharkSslServCon_bindExec(o, ssl, alpn, host, port);
#else
   return E_INCORRECT_USE;
#endif
}



/*************************************************************************
    Client Connection
*************************************************************************/

#if BA_USE_GETADDRINFO


static int SoDispCon_initConnect(SoDispCon* o, const char* host,
                                 U16 port,BaBool dgram, BaBool ipv6,
                                 BaAddrinfo** addr, char** errinfo)
{
   BaAddrinfo hints;
   int status;
   char service[8];
   char* enotused;
   if(dgram)
      o->dataBits |= SoDispCon_DGramBitMask;
   if(!errinfo)
      errinfo=&enotused;
   BaAddrinfo_hintsInit(&hints, dgram, ipv6);
   basprintf(service, "%d",(unsigned int)port);
   BaAddrinfo_get(host, service, &hints, addr, &status, errinfo);
   return status ? E_CANNOT_RESOLVE : 0;
}

BA_API int
SoDispCon_connect(SoDispCon* o,
                   const char* host,
                   U16 port,
                   const void* bindIntfName,
                   U16 bindPort,
                   U32 timeout,
                   BaBool dgram, BaBool ipv6,
                   char** errinfo)
{

   BaAddrinfo* addr;
   int status;
   ThreadMutex* m = SoDisp_getMutex(SoDispCon_getDispatcher(o));
   if(errinfo) *errinfo=0;
    /* 'm' can be zero if using dispatcher with no mutex */
   if( ! m || ! ThreadMutex_isOwner(m) )
      m=0;
   else
      ThreadMutex_release(m);
   baAssert(timeout);
   status = SoDispCon_initConnect(o,host,port,dgram,ipv6,&addr,errinfo);
   if( ! status )
   {
      BaAddrinfo* iter = addr;
      for(;;)
      {
         status=HttpSocket_create(&o->httpSocket, bindIntfName, bindPort,
                                  dgram, BaAddrinfo_isIp6(iter));
         if(status) break;
         status=BaAddrinfo_connect(iter, &o->httpSocket, timeout);
         if(status == 1) break;
         HttpSocket_close(&o->httpSocket);
         BaAddrinfo_next(&iter);
         if( ! iter ) break;
      }
      baAssert(status != 0); /* Invalid non block state */
      if(status == 1) /* OK and socket should be blocking */
      {
         /* Set the 'exec' virtual method. */
         SoDispCon_bindExec(o);
         if(BaAddrinfo_isIp6(iter))
            SoDispCon_setIP6((SoDispCon*)o);
         HttpSocket_setBlocking(&o->httpSocket, &status);
      }
      BaAddrinfo_free(addr);
   }
   if(m) ThreadMutex_set(m);
   return status;
}

typedef struct {
   BaAddrinfo* addr;
   BaAddrinfo* iter;
   char bindIntfName[1];
} SoDispConAsyncConnect;

static int
SoDispCon_asyncConnectX(SoDispCon* o, SoDispConAsyncConnect* ac)
{
   int status=HttpSocket_create(
      &o->httpSocket, *ac->bindIntfName ? ac->bindIntfName : 0, 
      0, FALSE, BaAddrinfo_isIp6(ac->addr));
   if( ! status )
   {
      status=BaAddrinfo_connect(ac->iter, &o->httpSocket, 0);
      if(status < 0)
         HttpSocket_close(&o->httpSocket);
   }
   return status;
}


BA_API int
SoDispCon_asyncConnect(SoDispCon* o,
                       const char* host,
                       U16 port,
                       const void* bindIntfName,
                       BaBool ipv6,
                       char** errinfo)
{
   BaAddrinfo* addr;
   int status;
   baAssert( ! o->sslData ); /* We use this for storing SoDispConAsyncConnect */
   if(errinfo) *errinfo=0;
   o->dataBits |= SoDispCon_isNonBlockingDataBitMask;
   status = SoDispCon_initConnect(o,host,port,FALSE,ipv6,&addr,errinfo);
   if( ! status )
   {
      SoDispConAsyncConnect* ac = baMalloc(
         sizeof(SoDispConAsyncConnect)+(bindIntfName ? strlen(bindIntfName):0));
      if(ac)
      {
         if(bindIntfName) strcpy(ac->bindIntfName,bindIntfName);
         else ac->bindIntfName[0]=0;
         ac->addr=ac->iter=addr;
         SoDispCon_bindExec(o);
         status = SoDispCon_asyncConnectX(o, ac);
         if(status == 0)
         {
            o->sslData = ac;
            return status;
         }
         baFree(ac);
         BaAddrinfo_free(addr);
      }
   }
   return status;
}


BA_API int
SoDispCon_asyncConnectNext(SoDispCon* o)
{
   SoDispConAsyncConnect* ac = (SoDispConAsyncConnect*)o->sslData;
   baAssert(ac);
   if(ac)
   {
      BaAddrinfo_next(&ac->iter);
      if(ac->iter)
      {
         int status;
         HttpSocket_close(&o->httpSocket);
         status = SoDispCon_asyncConnectX(o, ac);
         if(status >= 0) return status;
      }
   }
   return E_CANNOT_CONNECT;
}


BA_API void
SoDispCon_asyncConnectRelease(SoDispCon* o)
{
   SoDispConAsyncConnect* ac = (SoDispConAsyncConnect*)o->sslData;
   if(ac)
   {
      o->sslData=0;
      BaAddrinfo_free(ac->addr);
      baFree(ac);
   }
}


#else /* BA_USE_GETADDRINFO */

static int
SoDispCon_initConnect(SoDispCon* o,
                      HttpSockaddr* addr,
                      const char* host,
                      const void* bindIntfName,
                      U16 port,
                      BaBool dgram, BaBool ipv6)
{
   int status;
   if(dgram)
      o->dataBits |= SoDispCon_DGramBitMask;
   /* is "host" an IP address ? */
   HttpSockaddr_inetAddr(addr, host, ipv6, &status);
   if(status != 0)
   { /* Is "host" a hostname ? */
      HttpSockaddr_gethostbyname(addr, host, ipv6, &status);
      if(status != 0)
         return E_CANNOT_RESOLVE;
   }
   return HttpSocket_create(&o->httpSocket, bindIntfName, port, dgram, ipv6);
}


/* 
*/
BA_API int
SoDispCon_connect(SoDispCon* o,
                   const char* host,
                   U16 port,
                   const void* bindIntfName,
                   U16 bindPort,
                   U32 timeout,
                   BaBool dgram, BaBool ipv6,
                   char** errinfo)
{
   HttpSockaddr addr;
   int status;
   ThreadMutex* m = SoDisp_getMutex(SoDispCon_getDispatcher(o));
   (void)timeout;
   if(errinfo) *errinfo=0;
   if( ! ThreadMutex_isOwner(m) )
      m=0;
   else
      ThreadMutex_release(m);
   baAssert(timeout);
   status=SoDispCon_initConnect(o, &addr, host, bindIntfName, bindPort, dgram, ipv6);
   if( ! status )
   {
      HttpSocket_connect(&o->httpSocket, &addr, port, &status);
      if(status)
      {
         status = E_CANNOT_CONNECT;
         HttpSocket_close(&o->httpSocket);
      }
      else
      {
         /* Set the 'exec' virtual method. */
         SoDispCon_bindExec(o);
         if(addr.isIp6)
            SoDispCon_setIP6((SoDispCon*)o);
      }
   }
   if(m) ThreadMutex_set(m);
   return status;
}


#if BA_HAVE_SOCKET_WRITE_EVENTS

BA_API int
SoDispCon_asyncConnect(SoDispCon* o,
                       const char* host,
                       U16 port,
                       const void* bindIntfName,
                       BaBool ipv6,
                       char** errinfo)
{
   int status;
   HttpSockaddr addr;
   if(errinfo) *errinfo=0;
   o->dataBits |= SoDispCon_isNonBlockingDataBitMask;
   status=SoDispCon_initConnect(o, &addr, host, bindIntfName, 0, FALSE, ipv6);
   if( ! status )
   {
      SoDispCon_bindExec(o);
      HttpSocket_setNonblocking(&o->httpSocket, &status);
      HttpSocket_connect(&o->httpSocket, &addr, port, &status);
      if(status)
      {
         HttpSocket_wouldBlock(&o->httpSocket, &status);
         if( ! status )
         {
            HttpSocket_close(&o->httpSocket);
            status = E_CANNOT_CONNECT;
         }
         else
            status = 0; /* Wait for connect */ 
      }
      else
         status = 1; /* We are done */ 
   }
   return status;
}


BA_API int
SoDispCon_asyncConnectNext(SoDispCon* o)
{
   (void)o;
   return E_CANNOT_CONNECT;
}
#endif


#endif /* BA_USE_GETADDRINFO */
