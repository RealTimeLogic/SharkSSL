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
 *   $Id: HttpTrace.c 7038 2026-11-30 20:47:21Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2004 - 2018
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

#include <HttpTrace.h>
#include <ThreadLib.h>

#ifdef HTTP_TRACE

static BaBool HttpTrace_isInitialized=FALSE;
static HttpTrace_Flush httpTrace_flushCB=0;
static ThreadMutex HttpTrace_mutex;
static HttpTrace httpTrace;


/**************** Functions private to HttpTrace *********************/

static int
HttpTrace_flushData(BufPrint* print, int notUsed)
{
   (void)notUsed; /* not used */
   baAssert(httpTrace_flushCB);
   if(print->cursor)
   {
      static BaBool isRunning = FALSE;
      if( ! isRunning )
      {
         isRunning = TRUE;
         httpTrace_flushCB(print->buf, print->cursor);
         isRunning = FALSE;
      }
      print->cursor=0;
   }
   else
      return 0;
   return 0;
}


static void
flushIfNewLine(void)
{
   BufPrint* print=(BufPrint*)&httpTrace;
   if(print->cursor)
   {
      print->buf[print->cursor]=0;
      if(strchr(print->buf, '\n'))
         HttpTrace_flushData(print, 0);
   }
}


static void
HttpTrace_constructor(HttpTrace* o, HttpTrace_Flush fcb, int size)
{
   BufPrint* super = (BufPrint*)o;
   memset(o, 0, sizeof(HttpTrace));
   BufPrint_constructor(super, 0, HttpTrace_flushData);
   super->buf=baMalloc(size+8);
   super->bufSize=size;
   o->prio=5; /* Default value, see header file */
   httpTrace_flushCB = super->buf ? fcb : 0;
   ThreadMutex_constructor(&HttpTrace_mutex);
}


/**************** Public functions  *********************/

BA_API int
HttpTrace_setPrio(int prio)
{
   int oldPrio=httpTrace.prio;
   httpTrace.prio=prio;
   return oldPrio;
}


BA_API void
HttpTrace_setFLushCallback(HttpTrace_Flush fcb)
{
   if(HttpTrace_isInitialized && ((BufPrint*)&httpTrace)->buf)
      httpTrace_flushCB = fcb;
   else
   {
      HttpTrace_constructor(&httpTrace, fcb, 81);
      HttpTrace_isInitialized=TRUE;
   }
}

BA_API HttpTrace_Flush
HttpTrace_getFLushCallback(void)
{
   return httpTrace_flushCB;
}


BA_API void
HttpTrace_printf(int prio, const char* fmt, ...)
{
   if(httpTrace_flushCB)
   {
      va_list varg;
      va_start(varg, fmt);  
      HttpTrace_vprintf(prio, fmt, varg);
      va_end(varg);
   }
}


BA_API void
HttpTrace_vprintf(int prio, const char* fmt, va_list argList)
{
   if(prio <= httpTrace.prio && httpTrace_flushCB)
   {
      ThreadMutex_set(&HttpTrace_mutex);
      BufPrint_vprintf((BufPrint*)&httpTrace, fmt, argList);
      flushIfNewLine();
      ThreadMutex_release(&HttpTrace_mutex);
   }
}


BA_API BufPrint*
HttpTrace_getWriter(void)
{
   if(httpTrace_flushCB)
   {
      ThreadMutex_set(&HttpTrace_mutex);
      return (BufPrint*)&httpTrace;
   }
   return 0;
}


BA_API void
HttpTrace_releaseWriter(void)
{
   baAssert(httpTrace_flushCB);
   if(httpTrace_flushCB)
   {
      flushIfNewLine();
      ThreadMutex_release(&HttpTrace_mutex);
   }
}


BA_API void
HttpTrace_write(int prio, const char* buf, int len)
{
   if(prio <= httpTrace.prio && httpTrace_flushCB)
   {
      if(len < 0)
         len = iStrlen(buf);
      ThreadMutex_set(&HttpTrace_mutex);
      BufPrint_write((BufPrint*)&httpTrace, buf, len);
      flushIfNewLine();
      ThreadMutex_release(&HttpTrace_mutex);
   }
}

BA_API void
HttpTrace_flush(void)
{
   if(httpTrace_flushCB)
   {
      ThreadMutex_set(&HttpTrace_mutex);
      HttpTrace_flushData((BufPrint*)&httpTrace, 0);
      ThreadMutex_release(&HttpTrace_mutex);
   }
}

BA_API void
HttpTrace_setRequest(BaBool cmd)
{
   if(cmd)
      httpTrace.traceCmds |= HttpTrace_doRequestMask;
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doRequestMask;
}


BA_API void
HttpTrace_setRequestHeaders(BaBool cmd)
{
   if(cmd)
   {
      HttpTrace_setRequest(TRUE);
      httpTrace.traceCmds |= HttpTrace_doRequestHeadersMask;
   }
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doRequestHeadersMask;
}


BA_API void
HttpTrace_setResponseHeaders(BaBool cmd)
{
   if(cmd)
      httpTrace.traceCmds |= HttpTrace_doResponseHeadersMask;
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doResponseHeadersMask;
}


BA_API void
HttpTrace_setResponseBody(BaBool cmd)
{
   if(cmd)
      httpTrace.traceCmds |= HttpTrace_doResponseBodyMask;
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doResponseBodyMask;
}


BA_API void
HttpTrace_setHttp11State(BaBool cmd)
{
   if(cmd)
      httpTrace.traceCmds |= HttpTrace_doHttp11StateMask;
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doHttp11StateMask;
}

BA_API void
HttpTrace_setReqBufOverflow(BaBool cmd)
{
   if(cmd)
      httpTrace.traceCmds |= HttpTrace_doReqBufOverflowMask;
   else
      httpTrace.traceCmds &= ~(U8)HttpTrace_doReqBufOverflowMask;
}

BA_API U8
HttpTrace_getTraceCmds(void)
{
   return httpTrace.traceCmds;
}


BA_API int
HttpTrace_setBufSize(int size)
{
   BufPrint* super = (BufPrint*)&httpTrace;
   if(super->buf)
   {
      baFree(super->buf);
      super->buf=0;
   }
   if( !HttpTrace_isInitialized )
   {
      HttpTrace_constructor(&httpTrace, httpTrace_flushCB, size);
      HttpTrace_isInitialized=TRUE;
   }
   else
   {
      if(size < 81)
         size=81;
      super->buf=baMalloc(size);
      super->bufSize=size-1;/* -1 for zero terminating string */
   }
   if(!super->buf)
   {
      httpTrace_flushCB = 0; /* failed */
      return -1;
   }
   return 0;
}


/* Private Barracuda functions used by inline code */
BA_API HttpTrace*
HttpTrace_get(void)
{
   return &httpTrace;
}


BA_API void
HttpTrace_TRPR(const char* fmt, ...)
{
   if(httpTrace_flushCB)
   {
      va_list varg;
      va_start(varg, fmt);  
      HttpTrace_vprintf(0, fmt, varg);
      va_end(varg);
   }
}


BA_API void
HttpTrace_close(void)
{
   BufPrint* super = (BufPrint*)&httpTrace;
   if(super->buf)
      baFree(super->buf);
   super->buf=0;
   httpTrace_flushCB=0;
}


#else /* no HTTP_TRACE */


BA_API int
HttpTrace_setPrio(int prio)
{
   (void)prio;
   return 0;
}

BA_API void
HttpTrace_setFLushCallback(HttpTrace_Flush fcb)
{
   (void)fcb;
}


BA_API void
HttpTrace_printf(int prio, const char* fmt, ...)
{
   (void)prio;
   (void)fmt;
}


BA_API void
HttpTrace_vprintf(int prio, const char* fmt, va_list argList)
{
   (void)prio;
   (void)fmt;
   (void)argList;
}


BA_API void
HttpTrace_write(int prio, const char* buf, int len)
{
   (void)prio;
   (void)buf;
   (void)len;
}

BA_API void
HttpTrace_flush(void)
{
}

BA_API BufPrint*
HttpTrace_getWriter(void)
{
   return 0;
}


BA_API void
HttpTrace_releaseWriter(void)
{
}

BA_API void
HttpTrace_setRequest(BaBool cmd)
{
   (void)cmd;
}


BA_API void
HttpTrace_setRequestHeaders(BaBool cmd)
{
   (void)cmd;
}


BA_API void
HttpTrace_setResponseHeaders(BaBool cmd)
{
   (void)cmd;
}


BA_API void
HttpTrace_setResponseBody(BaBool cmd)
{
}


BA_API void
HttpTrace_setHttp11State(BaBool cmd)
{
   (void)cmd;
}

BA_API void
HttpTrace_setReqBufOverflow(BaBool cmd)
{
   (void)cmd;
}

BA_API U8
HttpTrace_getTraceCmds()
{
   return 0;
}

BA_API int
HttpTrace_setBufSize(int size)
{
   (void)size;
   return 0;
}


/* Private Barracuda functions */
HttpTrace*
HttpTrace_get(void)
{
   baAssert(0);
   return 0;
}

BA_API void
HttpTrace_TRPR(const char* fmt, ...)
{
   (void)fmt;
}

BA_API void
HttpTrace_close(void)
{
}


#endif /* HTTP_TRACE */
