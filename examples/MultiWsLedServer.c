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
 *   $Id: MultiWsLedServer.c 7050 2026-12-01 19:13:16Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2020 - 2026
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
 * Serve LED controls to concurrent WebSocket connections using host worker
 * threads.
 * Learn how connection ownership moves from the accept loop to a worker,
 * including the socket, TLS state and cleanup. Windows uses _beginthreadex
 * and POSIX uses pthreads. An RTOS port must supply its task API and
 * synchronize shared device callbacks.
 * Build and ownership overview: examples/doc/concurrent-led.md.
 */



#include <MSLib.h>
#include "ExampleRng.h"
#include "certificates/device_RSA_2048.h"
#include "ledctrl.h"

#include <stdio.h>
#include <stdlib.h>

/* Run each accepted WebSocket in a host thread. RTOS ports can use a task here. */
#ifdef _WIN32
#include <process.h>
#else
#include <pthread.h>
#endif

/****************************************************************************
 **************************-----------------------***************************
 **************************| BOARD SPECIFIC CODE |***************************
 **************************-----------------------***************************
 ****************************************************************************/

#if  HOST_PLATFORM

/* Include the simulated LED environment/functions */
#include "led-host-sim.ch"

#ifndef USE_ZIP_FILE
#include <sys/types.h> 
#include <sys/stat.h>
/*
 * Serve the LED browser resources from www/Led using the connection send
 * buffer. Return 1 for a found file or 0 for not found. Run the disk-backed
 * host program from examples/ so the relative path resolves.
 */
static int
fetchPage(void* hndl, MST* mst, U8* path)
{
   char* ptr;
   FILE* fp;
   struct stat fstat;
   /* Borrow the send buffer for the path, then for headers and file data.
    * MST_write with a NULL data pointer sends bytes already in this buffer.
    * Do not free the buffer or retain its contents across other I/O.
    */
   U8* sbuf=MST_getSendBufPtr(mst); /* Using zero copy SharkSSL API */
   int sblen=MST_getSendBufSize(mst);

   (void)hndl;

   /* Use shark buffer as temporary storage for file (string) location */
   strcpy((char*)sbuf, "www/Led");
   strcat((char*)sbuf,(char*)path);
   if( (ptr=strrchr((char*)path, '/')) !=0 && !ptr[1] )
      strcat((char*)sbuf, "index.html");
   /* Do we have this file ? */
   if((stat((char*)sbuf, &fstat) == 0) && 
      (fp = fopen((char*)sbuf, "rb")) != NULL)
   { /* Yes, send HTTP header (msRespCT) and send file */
      int len=sblen;
      if(msRespCT(sbuf, &len, fstat.st_size, 0) && 
         MST_write(mst, 0, sblen-len) > 0) /* MST_write: flush zero copy */
      {
         while((len=fread(sbuf, 1, sblen, fp)) > 0)
         {
            if(MST_write(mst, 0, len) < 0)
               break;
         }
      }
      fclose(fp);
      return 1; /* found */
   }
   xprintf(("Page not found: %s (%s)\n",path,sbuf));
   return 0; /* not found */
}
#endif




#ifndef NO_MAIN
/*
 * Initialize host networking and start the concurrent LED server. Worker
 * creation uses Windows or POSIX threads; an RTOS port must replace that
 * startup and synchronize shared device state.
 */
int
main()
{

   /* Info printed to the console when the program starts
    */
   static const char info[] = {
      "Concurrent Websocket LED server demo.\n"
      "\n"
      "See the following link for details:\n"
      "\thttp://realtimelogic.com/products/sharkssl/minnow-server/\n"
   };
   xprintf(("%s",info));

#ifdef _WIN32
   /* Windows specific: Start winsock library */
   { WSADATA wsaData; WSAStartup(MAKEWORD(1,1), &wsaData); }
#endif
   
   mainTask(0);
   xprintf(("Exiting...\n"));
   return 0;
}
#endif
#endif /* HOST_PLATFORM */


/****************************************************************************
 **************************----------------------****************************
 **************************| GENERIC CODE BELOW |****************************
 **************************----------------------****************************
 ****************************************************************************/

#ifdef USE_ZIP_FILE
#include "ZipFileSystem.h"
extern ZipReader* getLedZipReader(void);
#endif

/*
 * Send one WebSocket text message to the connected browser. Return zero on
 * success or the negative write result so initialization stops if the browser
 * disconnects.
 */
static int
sendString2Browser(MS* ms, const char* str)
{
   int rc;
   if((rc=MS_writeText(ms, (U8*)str, strlen(str))) < 0)
   {
      return rc;
   }
   return 0;
}


/*
 * Send an LED descriptor and its current state as a binary message, followed
 * by its name as a text message. The browser uses this pair to create one
 * control. Return zero on success or a negative send error.
 */
static int
sendLedInfo2Browser(MS* ms, U8 ledId,
                    LedColor color, const char* name)
{
   int rc;
   U8 cmd[2];
   cmd[0] = 0x40 | ((U8)color << 4) | ledId;
   cmd[1] = getLedState(ledId) ? 1 : 0;
   if( (rc=MS_writeBin(ms, &cmd, 2)) < 0 || 
       (rc = sendString2Browser(ms, name)) < 0)
   {
      return rc;
   }
   return 0;
}


/*
 * Send the device name, all LED descriptors and the end marker to a newly
 * connected browser. This gives the page enough information to build its
 * controls before exchanging commands. Propagate send failures to the
 * connection handler.
 */
static int
sendDevInfo2Browser(MS* ms)
{
   int i,rc,ledLen;
   const LedInfo* ledInfo = getLedInfo(&ledLen);
   U8 endCmd=0;

   if( (rc=sendString2Browser(ms,getDevName())) != 0 )
      return rc;

   for(i = 0 ; i < ledLen ; i++)
   {
      if( (rc=sendLedInfo2Browser(
              ms,(U8)ledInfo[i].id,ledInfo[i].color,ledInfo[i].name))
          != 0 )
      {
         return rc;
      }
   }
   return MS_writeBin(ms, &endCmd, 1);
}


/*
 * Decode the one-byte LED command: the low bits select the LED and the state
 * bit selects on or off. Return -1 for an unknown command type, otherwise
 * zero. This decoder does not propagate setLed() failures.
 */
static int
manageCommandFromBrowser(U8 cmd)
{
   if(0x20 & cmd) /* T */
      setLed(0x0F & cmd, 0x10 & cmd ? 1 : 0);
   else
      return -1; /* unknown */
   return 0;
}


/*
 * Bind the listener to the configured HTTP or HTTPS port. On a bind failure
 * reported as -3, try ports 9443 through 9459 so the host demo can run when
 * the default port is unavailable. Return the socket status; zero means
 * success.
 */
static int
openServerSock(SOCKET* sock)
{
   int status;
   U16 port;
   port=443;
   status = se_bind(sock, port);
   if(status)
   {
      port=9442;
      while(status == -3 && ++port < 9460)
         status = se_bind(sock, port);
   }
   if(!status)
   {
      xprintf(("WebSocket server listening on %d\n", (int)port));
   }
   return status;
}


typedef struct {
   MS ms;
   SOCKET sock;
   SharkSsl* sharkSsl;
   SharkSslCon* scon;
} WsArgs;


/*
 * Own one upgraded WebSocket session in a worker thread. On exit, close its
 * socket, terminate its TLS connection and free WsArgs. The shared SharkSsl
 * configuration must remain alive until all workers finish.
 */
#ifdef _WIN32
static unsigned __stdcall
#else
static void*
#endif
runWebSocketServer(void* args)
{
   int rc;
   WsArgs* wsArgs=(WsArgs*)args;
   if( (rc=sendDevInfo2Browser(&wsArgs->ms)) == 0 )
   {
      U8* buf;
      while((rc=MS_read(&wsArgs->ms,&buf,50)) >= 0)
      {
         if(rc) /* incomming data from server */
         {
            while (rc--)
            {
               int status=manageCommandFromBrowser(*buf++);
               if(status)
               {
                  rc=status;
                  break;
               }
            }
         }
         else /* timeout (Ref-D) */
         {
            int ledId,on;
            if(setLedFromDevice(&ledId,&on))
            {
               U8 T;
               /* Send command T: setLed(ledId, on) */
               T = 0x20 | (on ? 0x10 : 0) | (U8)ledId;
               if( (rc=MS_writeBin(&wsArgs->ms, &T, 1)) < 0)
                  break;
            }
         }
      }
   }
   se_close(&wsArgs->sock);
   SharkSsl_terminateCon(wsArgs->sharkSsl, wsArgs->scon);
   baFree(wsArgs);
   xprintf(("Closing WS connection: ecode = %d\n",rc));
   return 0;
}


/*
 * Start a detached worker and transfer ownership of args to it only on
 * success. Return 1 when the worker owns the connection, or 0 when the caller
 * must free args and close the connection.
 */
static int
startWebSocketThread(WsArgs* args)
{
#ifdef _WIN32
   uintptr_t thread = _beginthreadex(NULL, 0, runWebSocketServer, args, 0, NULL);
   if(!thread)
      return 0;
   /* Release the Windows thread handle without waiting for the worker.
    * The worker owns and releases its connection arguments.
    */
   CloseHandle((HANDLE)thread);
#else
   pthread_t thread;
   if(pthread_create(&thread, NULL, runWebSocketServer, args))
      return 0;
   pthread_detach(thread);
#endif
   return 1;
}

/*
 * Accept and upgrade connections, then transfer each successful WebSocket to
 * a worker. This loop retains the shared TLS configuration; workers own their
 * individual connection state. A shutdown design must wait for workers before
 * destroying shared state.
 */
void
mainTask(SeCtx* ctx)
{
   static SharkSsl sharkSsl;
   static WssProtocolHandshake wph={0};
   static SOCKET listenSock;
   static MS ms;
   static SOCKET* listenSockPtr = &listenSock;

   static SOCKET sock;
   static SOCKET* sockPtr = &sock;

#ifdef USE_ZIP_FILE
   // https://realtimelogic.com/ba/doc/en/C/shark/group__ZipFileSystem.html
   static ZipFileSystem zfs;
   wph.fetchPage = msInitZipFileSystem(&zfs, getLedZipReader());
   wph.fetchPageHndl=&zfs;
#else
   wph.fetchPage = fetchPage;
#endif

   /* Demonstration only. Replace with platform entropy in a product. */
   if (sharkssl_exampleSeed())
   {
      xprintf(("Cannot initialize example RNG.\n"));
      return;
   }

   MS_constructor(&ms);
   SOCKET_constructor(listenSockPtr, ctx);
   SOCKET_constructor(sockPtr, ctx);

   if(openServerSock(listenSockPtr))
   {
      return;
   }

   /* Start with a small receive buffer; actual TLS messages may require
    * it to grow. Size the fixed output buffer for the chosen server
    * identity and handshake, rather than treating these values as limits.
    */
   SharkSsl_constructor(&sharkSsl,
                        SharkSsl_Server,
                        10,   /* SSL cache size */
                        500,  /* inBuf size */
                        3500); /*outBuf size is fixed and must fit server cert*/

   /* At least one server certificate is required */
   SharkSsl_addCertificate(&sharkSsl, sharkSSL_RTL_device);

   while(se_accept(&listenSockPtr, INFINITE_TMO, &sockPtr) == 1)
   {
      SharkSslCon* scon = SharkSsl_createCon(&sharkSsl);
      if(scon)
      {

         MS_setSharkCon(&ms, scon, sockPtr);
         /* Zero means HTTP has upgraded to WebSocket. Only then may the
          * application use WebSocket frames on this connection.
          */
         if( ! MS_webServer(&ms, &wph) )
         {
            WsArgs* wsArgs = baMalloc(sizeof(WsArgs));
            if(wsArgs)
            {
               wsArgs->ms = ms;
               wsArgs->sock = *sockPtr;
               wsArgs->sharkSsl = &sharkSsl;
               wsArgs->scon = scon;
               /* Rebind the copied protocol state to the worker-owned socket.
                * The original pointer refers to accept-loop storage that will be reused.
                */
               MS_setSharkCon(&wsArgs->ms, scon, &wsArgs->sock);

               MS_constructor(&ms); /* reset */

               /* Transfer ownership only after the thread starts. On failure,
                * this loop still owns the socket and TLS connection.
               */
               if(startWebSocketThread(wsArgs))
                  continue; /* Back to accept */
               baFree(wsArgs);
            }
         }
         se_close(sockPtr);
         SharkSsl_terminateCon(&sharkSsl, scon);
      }
      else
      {
         xprintf(("Cannot create SharkSslCon object.\n"));
         se_close(sockPtr);
      }
   }
   /* Listener failure ends this loop; the platform owns restart policy. */
   se_close(listenSockPtr);
}
