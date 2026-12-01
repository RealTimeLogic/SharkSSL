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
 *   $Id: LED-JSON.c 7050 2026-12-01 19:13:16Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2014 - 2026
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
 * Exchange JSON device commands and state over a persistent TLS socket.
 * Learn streaming parsing, encoding through a send callback and separation of
 * LED hardware from the message protocol. This requires the Real Time Logic
 * JSON library; the original SDK Makefile expects JSON/ under the SharkSSL
 * root.
 * Build and service setup: examples/doc/json-led.md.
 */


#include <JParser.h>
#include "ExampleRng.h"
#include <JDecoder.h>
#include <JEncoder.h>
#include <string.h>
#include "ledctrl.h"


/* NOTE: change server name to the IP address where the M2M server
 * code runs.
 */
#define SERVERNAME "realtimelogic.info"
/* #define SERVERNAME "localhost" */



/****************************************************************************
 **************************-----------------------***************************
 **************************| BOARD SPECIFIC CODE |***************************
 **************************-----------------------***************************
 ****************************************************************************/

#if  HOST_PLATFORM

/* Include the simulated LED environment/functions */
#include "led-host-sim.ch"

void mainTask(SeCtx* ctx);
/*
 * Start the host LED simulator and run the JSON device task. On a board,
 * replace this entry point with network/task startup and implement the
 * callbacks declared in ledctrl.h.
 */
int
main()
{
#ifdef _WIN32
   /* Windows specific: Start winsock library */
   { WSADATA wsaData; WSAStartup(MAKEWORD(1,1), &wsaData); }
#endif
   
   mainTask(0);
   xprintf(("Exiting...\n"));
   return 0;
}

#ifdef _WIN32
#define millisleep(milliseconds) Sleep(milliseconds)
#else
#ifndef millisleep
#define millisleep(ms) do {                   \
      struct timespec tp;                       \
      tp.tv_sec = (ms)/1000;                    \
      tp.tv_nsec = ((ms) % 1000) * 1000000;     \
      nanosleep(&tp,0);                         \
   } while(0)
#endif
#endif

#else
#ifndef millisleep
#define millisleep(ms)
#endif
#endif /* HOST_PLATFORM */


/****************************************************************************
 **************************----------------------****************************
 **************************| GENERIC CODE BELOW |****************************
 **************************----------------------****************************
 ****************************************************************************/


/*
 * Map a supported LED color to the text used in device-description JSON. The
 * returned string is static storage and must not be freed.
 */
static const char*
ledType2String(LedColor t)
{
   switch(t)
   {
      case LedColor_red: return "red";
      case LedColor_yellow: return "yellow";
      case LedColor_green: return "green";
      case LedColor_blue: return "blue";
   }
   baAssert(0);
   return "";
}


/*                   sharkSslCAList (Ref-CA)

The data from the include file below is a CA (Certificate Authority)
Root Certificate. The CA enables SharkSSL to verify the identity of
realtimelogic.com. We include data for only one CA in this example
since only the signer of realtimelogi.com's certificate is required
for validation in this example. See the "certcheck" example for how to
validate any type of certificate and for more options on how to store
certificates, in addition to embedding the CA as it is done in this
example.

The Certification Authority Root Certificate was
converted to 'sharkSslCAList' as follows:
SharkSSLParseCAList CA_RTL_EC_256.pem > CA_RTL_EC_256.h

An introduction to certificate management can be found here:
https://realtimelogic.com/blog/2013/10/Certificate-Management-for-Embedded-Systems
*/
#include "certificates/CA_RTL_EC_256.h"


/* Validate that a function returns 0. Non zero indicates program
 * error i.e. incorrect use of a function.
 */
#ifdef NDEBUG
#define VALIDATE(x) x
#else
#define VALIDATE(x) baAssert( !x )
#endif


/* Sleep (tick time) and heartbeat timeouts in millisecs */

#define TICK_TMO 50
#define PING_TMO_IN_TICKS 10*60*1000/TICK_TMO /* 10 minutes */
#define PONG_TMO_IN_TICKS  (PING_TMO_IN_TICKS + 3*1000/TICK_TMO)

/* Parsed strings cannot be larger than the following:
 */
#define MAX_STRING_LEN (256)


/* Container for secure connection data.
 */
typedef struct
{
   SOCKET sock;
   SharkSslCon* ssl;
} SecCon;


/* The two message types sent from the server with payload data:
 */

/* Message 'S' */
typedef struct {
   int id; /* LED ID */
   U8 on; /* on=TRUE, off=FALSE */
} MsgS;

/* Message 'C' */
typedef struct {
   char msg[MAX_STRING_LEN];
} MsgC;


/* Static allocator for JParser.
   (C version of C++ code in StaticAllocatorEx.cpp)
*/
typedef struct
{
   AllocatorIntf super; /* Inherits from AllocatorIntf */
   U8 buf[MAX_STRING_LEN];
} JParserAllocator;

#define JParserAllocator_constructor(o)                                 \
   AllocatorIntf_constructor((AllocatorIntf*)o,                         \
                             JParserAllocator_malloc,                   \
                             JParserAllocator_realloc,                  \
                             JParserAllocator_free)

/*
 * Lend the parser its fixed string buffer when the requested size fits.
 * Returning NULL rejects an oversized string without allocating heap memory;
 * the containing object owns the buffer.
 */
static void*
JParserAllocator_malloc(AllocatorIntf* super, size_t* size)
{
   JParserAllocator* o = (JParserAllocator*)super;
   return *size <= MAX_STRING_LEN ? o->buf : 0;
}


/*
 * Accept a parser buffer-size request only when it still fits the fixed
 * storage. No allocation or movement occurs, so previously stored bytes
 * remain in place; NULL signals that the limit was exceeded.
 */
static void*
JParserAllocator_realloc(AllocatorIntf* super, void* memblock, size_t* size)
{
   JParserAllocator* o = (JParserAllocator*)super;
   (void)memblock;
   baAssert(memblock == o->buf);
   return *size <= MAX_STRING_LEN ? o->buf : 0;
}


/*
 * Satisfy the parser allocator interface without freeing the embedded buffer.
 * Its storage is part of the containing M2MLED object, not a separate heap
 * allocation.
 */
static void
JParserAllocator_free(AllocatorIntf* super, void* memblock)
{
   /* Do nothing */
   (void)super;
   (void)memblock;
}


/*
 * Flush the encoder output buffer to the TLS socket and reset its cursor.
 * Return zero on success or the negative socket error so JEncoder can stop
 * producing a message for a closed connection.
 */
static int
BufPrint_sockWrite(BufPrint* o, int sizeRequired)
{
   int status;
   SecCon* sc = (SecCon*)o->userData;
   (void)sizeRequired; /* Not used */
   /* Send JSON data to server */
   status = seSec_write(sc->ssl, &sc->sock, (U8*)o->buf, o->cursor);
   o->cursor = 0; /* Data flushed */
   if(status < 0)
   {
      xprintf(("Socket closed on write\n"));
      return status;
   }
   return 0; /* OK */
}

/* Parsed object member names cannot be larger than the following:
 */
#define MAX_MEMBER_NAME_LEN (10+1)


/* Size of buffer used by JDecoder and JEncoder */
#define IN_OUT_BUF_SIZE 256

/*
   M2MLED container object
 */
typedef struct
{
   JParserIntf super; /* Inherits from JParserIntf */
   BufPrint out; /* Used by JEncoder */
   JErr err;
   JEncoder encoder;
   JDecoder decoder;
   JParserAllocator pAlloc;
   JParser parser;
   SecCon* sc;
   /* Buffer used by JDecoder */
   U8 inBuf[IN_OUT_BUF_SIZE];

   /* The two message types sent from the server with payload data */
   union
   {
      MsgS S;
      MsgC C;
   } msg;
   int messageNumber;

   /* Buffer used by BufPrint via JEncoder */
   char outBuf[IN_OUT_BUF_SIZE];

   char memberName[MAX_MEMBER_NAME_LEN];
} M2MLED;


/*
 * Encode the device name and LED descriptions as the registration message.
 * Committing flushes the completed JSON to the server, which needs it before
 * presenting device controls. Return zero on success or -1 on encoding/send
 * failure.
 */
static int
M2MLED_sendDevInfo2Server(M2MLED* o)
{
   int i, ledLen;
   const LedInfo* ledInfo = getLedInfo(&ledLen);
   JEncoder_beginArray(&o->encoder);
   JEncoder_setInt(&o->encoder,'R');
   JEncoder_beginObject(&o->encoder);
   /* Member 1 */
   JEncoder_set(&o->encoder, "s", "devname", getDevName());
   /* Member 2 */
   JEncoder_setName(&o->encoder,"leds");
   JEncoder_beginArray(&o->encoder);
   for(i = 0 ; i < ledLen ; i++)
   {
      JEncoder_set(&o->encoder, "{dss}",
                    JE_MEMBER(&ledInfo[i], id),
                    "color", ledType2String(ledInfo[i].color),
                    JE_MEMBER(&ledInfo[i], name));
   }
   JEncoder_endArray(&o->encoder);
   JEncoder_endObject(&o->encoder);
   JEncoder_endArray(&o->encoder);
   return JErr_isError(&o->err) || JEncoder_commit(&o->encoder) ? -1 : 0;
}



/*
 * Encode a local LED change when no incoming JSON object is incomplete.
 * Return -1 on encoding/send failure; zero also covers an event skipped while
 * parsing is pending. Queue events in the application if every transition
 * must be delivered.
 */
static int
M2MLED_sendSetLED(M2MLED* o, int ledId, int on)
{
   /* This example sends local changes only between incoming JSON
    * messages. An event is skipped while parsing needs more data.
    * Queue events if every change must be delivered; input and output
    * already have separate buffers (inBuf and outBuf).
   */
   if(JParser_getStatus(&o->parser) != JParsStat_NeedMoreData)
   {
      JEncoder_set(&o->encoder, "[d{db}]",
                   'S', /* message number */
                   "id", ledId, /* Cannot use helper macro JE_MEMBER */
                   "on", on);
      return JErr_isError(&o->err) || JEncoder_commit(&o->encoder) ? -1 : 0;
   }
   return 0; /* OK */
}


/*
 * Send the application keepalive when idle so a silent peer can be detected.
 * An incomplete incoming JSON object is treated as a stalled exchange. Return
 * zero on success or -1 to close the connection.
 */
static int
M2MLED_sendPing(M2MLED* o)
{
   /* The following would indicate that the connection is stuck */
   if(JParser_getStatus(&o->parser) == JParsStat_NeedMoreData)
   {
      return -1;
   }      
   JEncoder_set(&o->encoder, "[d]", 'P');
   return JErr_isError(&o->err) || JEncoder_commit(&o->encoder) ? -1 : 0;
}


/*
 * Decode the outer [messageNumber, messageObject] envelope and delegate
 * payload fields to JDecoder. Adjust the nesting depth because the decoder
 * sees only the payload. Return zero to continue or -1 to reject an invalid
 * message.
 */
static int
M2MLED_parserCallback(JParserIntf* super, JParserVal* v, int nLevel)
{
   M2MLED* o = (M2MLED*)super;
   if(nLevel) /* outer '[' and ']' will be at level 0 */
   {  /* We get here for messageNumber and messageObject */
      if(o->messageNumber) /* State: get messageObject */
      {
         /* Delegate to the JDecoder parser callback.
            Notice how we adjust the nesting level by removing outer array.
          */
         return JParserIntf_serviceCB((JParserIntf*)&o->decoder,v,nLevel-1);
      }
      else /* State: get messageNumber */
      {
         if(v->t != JParserT_Int)
         {
            xprintf(("Expected type 'int' for messageNumber\n"));
            return -1; /* Incorrect data from server */
         }
         o->messageNumber = v->v.d; /* Get message number */
         switch(o->messageNumber)
         {
            case 'A': /* Server Accepted the HTTP connection */
               /* No messageObject i.e. no payload */
               break;

            case 'S': /* Turn LED on/off */
               VALIDATE(JDecoder_get(&o->decoder,"{db}",
                                     JD_MNUM(&o->msg.S, id),
                                     JD_MNUM(&o->msg.S, on)));
               break;

            case 'P': /* Pong (response to ping) */
               /* No messageObject */
               break;

            case 'C': /* Server wants client to Close the connection */
               VALIDATE(JDecoder_get(&o->decoder,"{s}",
                                     JD_MSTR(&o->msg.C, msg)));
               break;

            default:
               setProgramStatus(ProgramStatus_InvalidCommandError);
               xprintf(("Received unknown command\n"));
               return -1;
         }
      }
   }
   else /* Basic validation of outer array */
   {
      if(v->t != JParserT_BeginArray && v->t != JParserT_EndArray)
      {
         xprintf(("Expected '[' or ']'\n"));
         return -1; /* Incorrect data from server */
      }
   }
   return 0; /* OK */
}
/* end */



/*
 * Feed received bytes to the streaming parser and act only on completed
 * messages. A socket read can contain part of a message or several messages.
 * Return zero to continue, or nonzero when the caller must close the
 * connection.
 */
static int
M2MLED_manage(M2MLED* o, U8* data, U32 dsize)
{
   int status;
   do
   {
      /*Method 'parse' triggers 'M2MLED_parserCallback' */
      status = JParser_parse(&o->parser, data, dsize);
      if(status) /* Complete object or error */
      {
         if(status > 0) /* A complete object parsed */
         {
            switch(o->messageNumber)
            {
               case 'A': /* Server Accepted the HTTP connection */
                  if( (status = M2MLED_sendDevInfo2Server(o)) == 0)
                  {
                     xprintf(("Browse to: "
                              "https://" SERVERNAME "/IoT/led/json/\n"));
                  }
                  break;

               case 'S': /* Turn LED on/off */
                  setLed(o->msg.S.id, o->msg.S.on);
                  status = 0; /* OK */
                  break;

               case 'P': /* Pong */
                  status = 0; /* OK */
                  break;

               case 'C': /* Server wants client to Close the connection */
                  setProgramStatus(ProgramStatus_CloseCommandReceived);
                  xprintf(("Connection close request from server: %s\n",
                           o->msg.C.msg));
                  /* status is 1: exit program in mainTask */
                  break;
               
               default:
                  baAssert(0); /* Managed in M2MLED_parserCallback */
            }
            /* Reset state machine in M2MLED_parserCallback */
            o->messageNumber = 0;
         }
         else /* Error */
         {
            /* Check 'enum JParsStat' in doc for actual values */
            xprintf(("JParser or parser callback error: %d\n",
                     JParser_getStatus(&o->parser)));
         }
      }
      /* else: Parser needs more data */
   } while(status == 0 && JParser_getStatus(&o->parser) == JParsStat_Done);
   
   /* Status: anything but 0 indicates that the connection must be closed */
   return status;
}
/* end */


/*
 * Connect the parser, decoder, encoder and fixed buffers to one TLS
 * connection. The contained objects retain pointers to each other and to sc,
 * so both containers must outlive message processing.
 */
static void
M2MLED_constructor(M2MLED* o, SecCon* sc)
{
   JParserIntf_constructor((JParserIntf*)o,  /* cast to base class */
                           M2MLED_parserCallback);
   BufPrint_constructor2(
      &o->out, o->outBuf, IN_OUT_BUF_SIZE, sc, BufPrint_sockWrite);
   JErr_constructor(&o->err);
   JEncoder_constructor(&o->encoder, &o->err, &o->out);
   JDecoder_constructor(&o->decoder, o->inBuf, IN_OUT_BUF_SIZE, 0);
   JParserAllocator_constructor(&o->pAlloc);
   JParser_constructor(&o->parser, (JParserIntf*)o, o->memberName,
                       MAX_MEMBER_NAME_LEN, (AllocatorIntf*)&o->pAlloc, 0);
   o->sc = sc;
   o->messageNumber = 0;
}


/* Select the service with a small HTTP request (Ref-A). That service
 * takes over the connection and exchanges JSON directly instead of
 * returning a normal HTTP response (Ref-B). This is an application
 * protocol, not a general HTTP client.
 *
 * Device-Key is a public demonstration credential (Ref-C). TLS protects
 * it in transit; a product needs its own device authentication policy.
 */
static const char httpCmd[] = {
   "GET /IoT/led/json/ HTTP/1.0\r\n" /* Send HTTP GET and path 2 service */
   "Host:" SERVERNAME "\r\n" /* Required since server is multihomed */
   "Device-Key:37840-48cd-4za35-jks2\r\n" /* Password (Ref-C) */
   "\r\n" /* End HTTP header */
};


/*
 * Open and authenticate one TLS connection, send the service request, then
 * process JSON and device events. Release the TLS connection and socket
 * before returning. The result and retryConCounter control the bounded retry
 * loop in mainTask.
 */
static int
connect2Server(SeCtx* ctx, SharkSsl* sharkSsl, int* retryConCounter)
{
   int rc,status;

   /* M2MLED is large and we do not want this to be on the stack. */
   static SecCon sc;
   static M2MLED m2m;

   xprintf(("Connecting to " SERVERNAME "...\n"));
   /* Port 443 is the secure listen port for web servers */
   setProgramStatus(ProgramStatus_Connecting);
   SOCKET_constructor(&sc.sock, ctx);
   status=se_connect(&sc.sock,SERVERNAME, 443);
   if(status)
   {
      const char* msg;
      switch(status)
      {
         case -1:
            msg="Socket error!";
            setProgramStatus(ProgramStatus_SocketError);
            break;
         case -2:
            msg="Cannot resolve IP address for " SERVERNAME ".";
            setProgramStatus(ProgramStatus_DnsError);
            break;
         default:
            msg="Cannot connect to " SERVERNAME ".";
            setProgramStatus(ProgramStatus_ConnectionError);
            break;
      }
      xprintf(("%s\n%s",
               msg,
               *retryConCounter > 0 || status == -1 ? "" :
               "Note: this client is not designed to connect via a proxy.\n"));
      return 1;
   }
   M2MLED_constructor(&m2m, &sc);
   sc.ssl = SharkSsl_createCon(sharkSsl);
   if( ! sc.ssl )
   {
      xprintf(("Cannot create SharkSslCon object.\n"));
      setProgramStatus(ProgramStatus_MemoryError);
      status = 1;
   }
   else
   {
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE == 1
      /* (Ref-CA) Request ECDSA authentication to match this example's
       * configured ECC trust root. Cipher selection alone does not
       * authenticate the server; check the handshake trust result below.
      */
      SharkSslCon_selectCiphersuite(
         sc.ssl, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
#endif

      /* SSL is a client server protocol and we must initiate the
       * connection by sending SSL hello. The following function
       * (in selib.c) performs the initial SSL handshake.
       */
      setProgramStatus(ProgramStatus_SslHandshake);
      if((rc=seSec_handshake(sc.ssl, &sc.sock, 3000, SERVERNAME)) !=
#if SHARKSSL_CHECK_DATE
         SharkSslConTrust_CertCnDate
#else
         SharkSslConTrust_CertCn
#endif
         )
      {
         if(rc > 0)
         {
            xprintf(("Certificate received from %s not trusted!\n",SERVERNAME));
            setProgramStatus(ProgramStatus_CertificateNotTrustedError);
         }
         else
         {
            setProgramStatus(ProgramStatus_SslHandshakeError);
            xprintf(("SSL handshake failed\n"));
         }
         status = 1;
      }
      else
      {
         /* Send the initial HTTP header (Ref-A). */
         if(seSec_write(sc.ssl, &sc.sock,
                        (U8*)httpCmd, sizeof(httpCmd)-1) > 0)
         {  /* (Ref-B)
               The server does not send back a HTTP response. We
               * are at this point maintaining a persistent socket
               * connection with the web service at URL:
               * http://SERVERNAME/IoT/led/json/.
               */
            U8* buf;
            int pingTick=0; /* Ping server when idle */
            setProgramStatus(ProgramStatus_DeviceReady);
            while((rc=seSec_read(sc.ssl, &sc.sock,&buf,50)) >= 0)
            {
               if(rc) /* incomming data from server */
               {
                  /* Parse and manage data */
                  if( (status=M2MLED_manage(&m2m, buf, rc)) != 0)
                     break; /* Error */
                  pingTick=0;
                  *retryConCounter = 40;
               }
               else /* timeout (Ref-D) */
               {
                  int ledId,on;
                  if(setLedFromDevice(&ledId,&on)) /* LED button pressed */
                  {
                     if( (status=M2MLED_sendSetLED(&m2m, ledId, on)) != 0)
                        break; /* Error */
                  }
                  else if(++pingTick >= PING_TMO_IN_TICKS) /* 20 min */
                  {
                     if(pingTick == PING_TMO_IN_TICKS)
                     {
                        if( (status=M2MLED_sendPing(&m2m)) != 0)
                           break; /* Error */
                     }
                     else if(pingTick > PONG_TMO_IN_TICKS)
                     {
                        setProgramStatus(ProgramStatus_PongResponseError);
                        xprintf(("Timeout on expected pong msg\n"));
                        break;
                     }
                  }
               }
            }
         }
      }
      SharkSsl_terminateCon(sharkSsl, sc.ssl);
   }
   se_close(&sc.sock);
   xprintf(("\nServer connection closed!\n"));
   return status;
}


/*
 * Create the shared TLS configuration and try the JSON service, with bounded
 * reconnects after a working exchange. The outer owner destroys the TLS
 * configuration only after connect2Server has released its connection.
 */
void
mainTask(SeCtx* ctx)
{
   SharkSsl sharkSsl;
   int retryConCounter = 0;

   /* Demonstration only. Replace with platform entropy in a product. */
   if (sharkssl_exampleSeed())
   {
      xprintf(("Cannot initialize example RNG.\n"));
      return;
   }

   SharkSsl_constructor(&sharkSsl,
                        SharkSsl_Client, /* Two options: client or server */
                        0,      /* Not using SSL cache */
                        1400,   /* initial inBuf size: Can grow */
                        2000);   /* outBuf size: Fixed */
   SharkSsl_setCAList(&sharkSsl, sharkSSL_New_RTL_ECC_CA); /* Ref-CA */


   setProgramStatus(ProgramStatus_Starting);
   /* Connect and then reconnect, if possible. */
   while(connect2Server(ctx, &sharkSsl,&retryConCounter) != 1 &&
         retryConCounter > 0)
   {
      retryConCounter--;
      setProgramStatus(ProgramStatus_Restarting);
      millisleep(3000);
   }
   SharkSsl_destructor(&sharkSsl);
}
