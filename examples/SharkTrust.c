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
 *   $Id: SharkTrust.c 7050 2026-12-01 19:13:16Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2021 - 2026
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
 * Obtain and renew an HTTPS server identity through SharkTrust, then serve a
 * page showing the next renewal poll.
 * Learn device enrollment, persistent registration tokens, response framing
 * and safe identity replacement. A valid UTC clock is required. The demo
 * pauses server operation during certificate requests to bound simultaneous
 * TLS memory use.
 * Service introduction and setup: examples/doc/automatic-certificates.md.
 */



#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>

#include <MSLib.h>
#include "ExampleRng.h"

#if !SHARKSSL_CHECK_DATE
#error Build SharkSSL, selib, and this example with SHARKSSL_CHECK_DATE=1 and a valid UTC clock
#endif

/* The bundled header uses the shared st.sharkssl.com test zone.
   To use your own zone, replace getzkey.ch with its generated header:

    1: Navigate to https://your-domain/login
    2: Login using your credentials
    3: Open the zone-key download page and complete owner email verification
    4: Download getzkey.ch into the examples directory and rebuild.
       Keep your own zone's header private when sharing your application.

   (*) 'your-domain' is the domain (the zone name) you registered with the
   SharkTrust service.
*/
#ifndef SHARK_TRUST_ZONE_KEY_HEADER
#define SHARK_TRUST_ZONE_KEY_HEADER "getzkey.ch"
#endif
#include SHARK_TRUST_ZONE_KEY_HEADER


/* Default server cert. Used if SharkTrust interaction fails. */
#include "certificates/device_RSA_2048.h"

/* Replace both macros for a private portal's generated SharkSSL CA list. */
#ifndef SHARK_TRUST_CA_HEADER
#define SHARK_TRUST_CA_HEADER "certificates/CA_ISRG_Root_X1.h"
#define SHARK_TRUST_CA_LIST sharkSSL_CA_ISRG_Root_X1
#endif
#include SHARK_TRUST_CA_HEADER


/* The SharkTrust service instance name. Change this macro when you
   have your own SharkTrust service instance.
*/
#ifndef SHARK_TRUST_SERVICE_NAME
#define SHARK_TRUST_SERVICE_NAME "sharktrust.realtimelogic.com"
#endif


/* 
   Timeout (in milliseconds) used by select() and read(). The timeout
   bounds how long the main loop waits before checking the poll deadline.
*/
#define SLEEP_TMO 50


/*
  The following functions are available for non embedded use.
 */
#if  HOST_PLATFORM == 1

#ifdef _WIN32
#include <WS2tcpip.h>
#endif

/************************* Helper functions ******************************/


/*
 * Stop the host demo after an unrecoverable provisioning or storage error. A
 * device port implements its own fatal-error policy rather than continuing
 * with an unusable identity.
 */
static void terminate()
{
   exit(1);
}

/*
 * Return the connected socket's local IPv4 address for device registration.
 * The socket API owns the returned text buffer; use it immediately and do not
 * free it. Adapt this host-specific lookup for the device network stack.
 */
char* getIpAddr(SOCKET* sock)
{
   struct sockaddr_in in;
   socklen_t size=sizeof(struct sockaddr_in);
   int status=getsockname(*sock, (struct sockaddr *)&in, &size);
   if(status || in.sin_family!=AF_INET)
   {
      perror("getIpAddr");
      terminate();
   }
   return inet_ntoa(in.sin_addr);
}


/*
 * Return a stable, lowercase host label for registration, removing the domain
 * suffix. The static buffer is borrowed; a product must choose a name unique
 * within its zone.
 */
static const char*
deviceName(void)
{
   static char buf[64]={""};
   if(!buf[0])
   {
      unsigned i;
      if(gethostname(buf, sizeof(buf)-1)) terminate();
      buf[strcspn(buf, ".")]=0;
      for(i=0; buf[i]; ++i)
         if(buf[i]>='A' && buf[i]<='Z') buf[i]+='a'-'A';
   }
   return buf;
}

/*
 * Load the 20-byte registration token from DEVICE.KEY. Return zero only for a
 * complete token, otherwise -1 so enrollment can register the device. This
 * token is distinct from the TLS private key.
 */
static int
readDeviceKey(char deviceKey[20])
{
   FILE* fp = fopen("DEVICE.KEY", "rb");
   if(fp)
   {
      size_t items=fread(deviceKey, 20, 1, fp);
      fclose(fp);
      return items==1 ? 0 : -1;
   }
   return -1;
}

/*
 * Persist the registration token so a restart can reuse the device
 * enrollment. A write or close failure terminates this host demo; device
 * storage must also provide the required power-loss protection.
 */
static void
saveDeviceKey(char deviceKey[20])
{
   FILE* fp=fopen("DEVICE.KEY", "wb");
   int failed;
   if(!fp)
   {
      xprintf(("Cannot create DEVICE.KEY\n"));
      terminate();
      return;
   }
   failed=fwrite(deviceKey, 1, 20, fp)!=20;
   if(fclose(fp)) failed=1;
   if(failed) { xprintf(("Cannot save DEVICE.KEY\n")); terminate(); }
}



/*
 * Route example and socket-library diagnostics to the host console. A device
 * port can replace this output hook with its serial console or logging API.
 */
void _xprintf(const char* fmt, ...)
{
   va_list varg;
   va_start(varg, fmt);
   vprintf(fmt, varg);
   va_end(varg);
#ifndef _WIN32
   fflush(stdout);
#endif
}


#ifndef NO_MAIN
/*
 * Initialize host networking and start the certificate-managed HTTPS server.
 * Configure the zone, trust anchors and UTC clock before entering mainTask.
 */
int
main()
{

   /* Info printed to the console when the program starts
    */
   static const char info[] = {
      "SharkTrust and Minnow Server Demo.\n"
      "\n"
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
#endif /* NO_MAIN */

#else  /* HOST_PLATFORM */
/* You can run this example in an embedded system, but the following
 * must be implemented:
*/
extern void terminate();
extern char* getIpAddr(SOCKET* sock);
extern const char* deviceName(void);
extern int readDeviceKey(char deviceKey[20]);
extern void saveDeviceKey(char deviceKey[20]);
#endif /* HOST_PLATFORM */


/*********************** Generic Helper functions ***************************/

#if (BA_BYTE_ORDER == BA_BYTE_ORDER_LITTLE_ENDIAN)
/*
 * Reverse two bytes when converting between network byte order and this
 * little-endian host. Byte copies avoid alignment assumptions about fields in
 * the service response.
 */
static void
netConvU16(U8* out, const U8* in)
{
   out[0] = in[1];
   out[1] = in[0];
}
/*
 * Reverse four bytes between network byte order and this little-endian host.
 * The response fields may be unaligned, so copy bytes instead of
 * dereferencing a cast integer pointer.
 */
static void
netConvU32(U8* out, const U8* in)
{
   out[0] = in[3];
   out[1] = in[2];
   out[2] = in[1];
   out[3] = in[0];
}
#elif (BA_BYTE_ORDER == BA_BYTE_ORDER_BIG_ENDIAN)
#define netConvU16(out, in) memcpy(out,in,2)
#define netConvU32(out, in) memcpy(out,in,4)
#else
#error BA_BYTE_ORDER_must_select_a_supported_byte_order
#endif



/****************************************************************************
 **************************----------------------****************************
 *************************| SharkTrust Interface |****************************
 **************************----------------------****************************
 ****************************************************************************/

/* Container object used by the functions below
 */
typedef struct {
   SharkSsl ssl; /* SharkSsl client object */
   SOCKET sock; /* Connection to the SharkTrust service */
   SharkSslCon* scon; /* The secure part associated with sock */
   U8* sendBuf; /* index pointer into SharkSSL's zero copy API's send buf */
   U8* recBuf; /* owned complete response, freed before the next response */
   U8* chunk; /* borrowed decrypted TLS bytes */
   int chunkLen;
   int sendError;
} SharkTrustCon;


/* SharkTrust response codes
 */
#define RSP_SUCCESS     0
#define RSP_FORBIDDEN   1
#define RSP_UNKNOWN     2
#define RSP_PROCESSING  3
#define RSP_SERVERERROR 4
#define RSP_CLIENTERROR 5

/* Demo polling uses the same UTC clock as certificate validity checks.
 * Integrate renewal with your application's scheduler when porting.
 */
static U32 nextPoll;
/* The certificate and private key received from the SharkTrust service */
static U8* sharkCert=0;
static U16 sharkCertLen=0;

/*
 * Return seconds until the next service poll, or zero when it is due. Use the
 * same UTC clock as certificate validation so the renewal schedule follows
 * the certificate lifetime.
 */
static U32 pollRemaining(void)
{
   S32 remaining=(S32)(nextPoll-baGetUnixTime());
   return remaining>0 ? (U32)remaining : 0;
}



/* All HTTP SharkTrust commands start with:
 */
static const char sharkTrustRequestHeader[]={
   "GET /device/ HTTP/1.0\n"
   "X-Key: " /* Start of the header */
};

/* Register device */
static const char cmdRegister[]={
   "Register\n" /* X-Command: */
   "X-Info: SharkSSL SharkTrust Client Demo\n" /* Optional */
   "X-IpAddress: " /* Start of the header */
};

/* Download certificate */
static const char cmdGetCert[]={
   "GetCertificate\n" /* X-Command: */
   "X-CertType: Shark\n"
   "X-IpAddress: " /* Start of the header */
};


/*
 * Append to the bounded TLS send buffer without transmitting yet. A negative
 * len selects a C string. Latch an overflow in sendError so the completed
 * request is rejected instead of sending a truncated header.
 */
static void
pushData(SharkTrustCon* stcon, const char* data, int len)
{
   if(len < 0) len = strlen((char*)data);
   if(stcon->sendError) return;
   if((size_t)len > SharkSslCon_getEncBufSize(stcon->scon) -
      (size_t)(stcon->sendBuf-SharkSslCon_getEncBufPtr(stcon->scon)))
   {
      stcon->sendError=1;
      return;
   }
   memcpy(stcon->sendBuf, data, len);
   stcon->sendBuf+=len;
}


/*
 * Append a header line to the pending request. A NULL key means the caller
 * has already written the prefix; pushData handles capacity checks for every
 * part.
 */
static void
pushHttpHeader(SharkTrustCon* stcon, const char* key, const char* val)
{
   if(key)
   {
      pushData(stcon, key, strlen(key));
      pushData(stcon, ":", 1);
   }
   pushData(stcon, val, strlen(val));
   pushData(stcon, "\n", 1);
}


/*
 * Connect to and authenticate the certificate-management service, then begin
 * the request with the zone key. Return zero on success or -1 on failure.
 * Never transmit that key before the TLS trust checks pass.
 */
static int
openSharkTrustCon(SharkTrustCon* stcon)
{
   int status=se_connect(&stcon->sock,SHARK_TRUST_SERVICE_NAME,443);
   if(status)
   {
      const char* msg;
      switch(status)
      {
         case -1:
            msg="Socket error";
            break;
         case -2:
            msg="Cannot resolve IP address for " SHARK_TRUST_SERVICE_NAME;
            break;
         default:
            msg="Cannot connect to " SHARK_TRUST_SERVICE_NAME;
            break;
      }
      xprintf(("%s.\n",msg));
      return -1;
   }
   if(stcon->scon)
      SharkSsl_terminateCon(&stcon->ssl, stcon->scon);
   stcon->scon = SharkSsl_createCon(&stcon->ssl);
   if(!stcon->scon)
   {  /* alloc failed */
      se_close(&stcon->sock);
      return -1;
   }
   status=seSec_handshake(
      stcon->scon,&stcon->sock,3000,SHARK_TRUST_SERVICE_NAME);
   if(SharkSslConTrust_CertCnDate != status)
   {
      if(status > 0)
      {
         xprintf(("\nCertificate received from %s not trusted!\n\n",
                  SHARK_TRUST_SERVICE_NAME));
      }
      else
      {
         xprintf(("\nSSL handshake failed\n\n"));
      }
      se_close(&stcon->sock);
      return -1;
   }
   stcon->sendBuf = SharkSslCon_getEncBufPtr(stcon->scon); /*zero copy API*/
   stcon->sendError=0;
   stcon->chunkLen=0;
   pushData(stcon, sharkTrustRequestHeader, sizeof(sharkTrustRequestHeader)-1);
   {
      U8 key[64];
      getZoneKey(key);
      pushData(stcon, (const char*)key, 64);
   }
   pushData(stcon, "\nHost: ", 7);
   pushData(stcon, SHARK_TRUST_SERVICE_NAME, -1);
   pushData(stcon, "\nX-Command: ", 12);
   return 0;
}


/*
 * Copy exactly count bytes across TLS-record boundaries, retaining unread
 * bytes in the borrowed chunk. Return zero on success or -1 on
 * timeout/closure. This keeps response framing independent of socket read
 * sizes.
 */
static int
readResponseBytes(SharkTrustCon* stcon, U8* out, unsigned count)
{
   while(count)
   {
      unsigned n;
      /* seSec_read lends us TLS buffer storage. Consume the current chunk
       * before reading again, copying bytes into caller-owned response data.
       */
      if(!stcon->chunkLen)
      {
         stcon->chunkLen=seSec_read(stcon->scon,&stcon->sock,&stcon->chunk,5000);
         if(stcon->chunkLen<=0) { stcon->chunkLen=0; return -1; }
      }
      n=count<(unsigned)stcon->chunkLen ? count : (unsigned)stcon->chunkLen;
      memcpy(out,stcon->chunk,n);
      stcon->chunk+=n;
      stcon->chunkLen-=n;
      out+=n;
      count-=n;
   }
   return 0;
}

/*
 * Send the prepared request, validate the binary response framing and retain
 * a complete response in recBuf. prefix selects the command-specific header
 * size. Close the socket before returning zero on success or -1 on failure;
 * the next response or caller frees recBuf.
 */
static int
getSharkTrustResponse(SharkTrustCon* stcon, unsigned prefix)
{
   U8 header[26];
   U16 payload=0;
   int status=-1;
   int len;
   baFree(stcon->recBuf);
   stcon->recBuf=0;
   pushData(stcon,"\n",1);
   len=(int)(stcon->sendBuf-SharkSslCon_getEncBufPtr(stcon->scon));
   if(stcon->sendError || seSec_write(stcon->scon,&stcon->sock,0,len)!=len ||
      readResponseBytes(stcon,header,4)) goto done;
   if(header[0]!=0xFF || header[1]!=0x55 || header[3] ||
      header[2]>RSP_CLIENTERROR) goto done;
   if(header[2]==RSP_SUCCESS)
   {
      if(readResponseBytes(stcon,header+4,prefix-4)) goto done;
      netConvU16((U8*)&payload,header+prefix-2);
      if(!payload || (prefix==26 && payload>63) ||
         (prefix==6 && payload>253)) goto done;
   }
   else
      prefix=4;
   stcon->recBuf=(U8*)baMalloc(prefix+payload);
   if(!stcon->recBuf) goto done;
   memcpy(stcon->recBuf,header,prefix);
   if(readResponseBytes(stcon,stcon->recBuf+prefix,payload) || stcon->chunkLen)
      goto done;
   xprintf(("SharkTrust response %d\n",header[2]));
   status=0;
  done:
   se_close(&stcon->sock);
   if(status)
      xprintf(("SharkTrust request or response failed\n"));
   else if(header[2]==RSP_FORBIDDEN || header[2]==RSP_CLIENTERROR)
      terminate();
   return status;
}

/*
 * Register when needed and fetch a candidate identity without changing the
 * installed one. Return newly allocated certificate bytes, or NULL on
 * failure; certLen and remaining report byte length and remaining seconds on
 * success. The caller owns installation and release.
 */
static U8*
getCertificate(SharkTrustCon* stcon, U16* certLen, U32* remaining)
{
   char deviceKey[21];
   int registered=0;
   if(readDeviceKey(deviceKey))
   {
     L_mustRegister:
      if(registered++) return 0; /* Bound repeated Unknown/Register responses. */
      if(openSharkTrustCon(stcon)) return 0;
      xprintf(("Sending Command: Register\n"));
      pushData(stcon,cmdRegister,sizeof(cmdRegister)-1);
      pushHttpHeader(stcon,0,getIpAddr(&stcon->sock));
      pushHttpHeader(stcon,"X-Name",deviceName());
      if(getSharkTrustResponse(stcon,26) || stcon->recBuf[2]) return 0;
      memcpy(deviceKey,stcon->recBuf+4,20);
      saveDeviceKey(deviceKey);
      xprintf(("Device registered; key saved\n"));
   }
   deviceKey[20]=0;
   {
      static int printed=0;
      if(!printed || registered)
      {
         U16 len;
         if(openSharkTrustCon(stcon)) return 0;
         pushHttpHeader(stcon,0,"GetDN");
         pushHttpHeader(stcon,"X-Dev",deviceKey);
         if(getSharkTrustResponse(stcon,6)) return 0;
         if(stcon->recBuf[2]==RSP_UNKNOWN) goto L_mustRegister;
         if(stcon->recBuf[2]) return 0;
         netConvU16((U8*)&len,stcon->recBuf+4);
         xprintf(("Your server URL: https://%.*s (use the printed listening port)\n",
                  (int)len,stcon->recBuf+6));
         printed=1;
      }
   }
   if(openSharkTrustCon(stcon)) return 0;
   xprintf(("Sending Command: GetCertificate\n"));
   pushData(stcon,cmdGetCert,sizeof(cmdGetCert)-1);
   pushHttpHeader(stcon,0,getIpAddr(&stcon->sock));
   pushHttpHeader(stcon,"X-Dev",deviceKey);
   if(getSharkTrustResponse(stcon,10)) return 0;
   if(stcon->recBuf[2]==RSP_UNKNOWN) goto L_mustRegister;
   if(stcon->recBuf[2]) return 0;
   netConvU32((U8*)remaining,stcon->recBuf+4);
   netConvU16((U8*)certLen,stcon->recBuf+8);
   if(!*remaining) return 0;
   {
      /* The next request can replace recBuf. Keep a separate identity copy
       * alive for as long as the server configuration references it.
       */
      U8* candidate=(U8*)baMalloc(*certLen);
      if(candidate) memcpy(candidate,stcon->recBuf+10,*certLen);
      return candidate;
   }
}

/*
 * Fetch a candidate identity while no server connections are active, then
 * reconstruct the server configuration. Replace the installed identity only
 * after the new one is accepted, retaining the prior identity on failure.
 * This limits simultaneous client/server TLS memory use.
 */
static void
initiateCertReq(SeCtx* ctx, SharkSsl* sslServer)
{
   SharkTrustCon stcon;
   U8* candidate;
   U16 candidateLen=0;
   U32 remaining=0, bufferSize, delay=70;
   memset(&stcon,0,sizeof(stcon));
   SOCKET_constructor(&stcon.sock,ctx);
   SharkSsl_constructor(&stcon.ssl,SharkSsl_Client,0,4000,3000);
   if(!SharkSsl_setCAList(&stcon.ssl,SHARK_TRUST_CA_LIST))
   {
      xprintf(("Cannot install portal CA list\n"));
      SharkSsl_destructor(&stcon.ssl);
      terminate();
      return;
   }
   candidate=getCertificate(&stcon,&candidateLen,&remaining);
   if(se_sockValid(&stcon.sock)) se_close(&stcon.sock);
   if(stcon.scon) SharkSsl_terminateCon(&stcon.ssl,stcon.scon);
   baFree(stcon.recBuf);
   SharkSsl_destructor(&stcon.ssl);

   /* A Shark certificate includes its private key and chain. Allow additional
    * TLS handshake framing, retaining space for the old certificate on failure. */
   bufferSize=candidateLen>sharkCertLen ? candidateLen : sharkCertLen;
   bufferSize+=1024;
   if(bufferSize<3500) bufferSize=3500;
   if(bufferSize>65535) bufferSize=65535;
   SharkSsl_constructor(sslServer,SharkSsl_Server,10,500,(U16)bufferSize);
   if(candidate && SharkSsl_addCertificate(sslServer,candidate))
   {
      /* Commit only after installation succeeds. Until then, the old identity
       * must remain available so a failed renewal can fall back to it.
       */
      baFree(sharkCert);
      sharkCert=candidate;
      sharkCertLen=candidateLen;
      /* Poll well before expiry and at least twice a day, leaving time to
       * recover from temporary enrollment or network failures.
       */
      delay=remaining/3;
      if(delay>43200) delay=43200;
      if(!delay) delay=1;
      xprintf(("Installed certificate; expires in %u seconds\n",remaining));
   }
   else
   {
      baFree(candidate);
      if(!SharkSsl_addCertificate(sslServer,sharkCert ? sharkCert : sharkSSL_RTL_device))
      {
         xprintf(("Cannot install server certificate\n"));
         SharkSsl_destructor(sslServer);
         terminate();
         return;
      }
      xprintf((sharkCert ? "Retaining previous certificate\n" :
               "Using embedded development certificate until enrollment completes\n"));
   }
   nextPoll=baGetUnixTime()+delay;
   xprintf(("Next SharkTrust poll in %u seconds\n",delay));
}

/****************************************************************************
 **************************----------------------****************************
 *************************|  Minnow Server App  |****************************
 **************************----------------------****************************
 ****************************************************************************/


/* The web page opens a WebSocket connection to the origin server and
 * displays incoming WebSocket data in a <span> HTML element.
 */

static const char theOneAndOnlyPage[] = {
"<html><body><h1>SharkTrust Demo</h1>"
"<p>Next SharkTrust poll in <span>?</span> seconds.</p></body><script>"
"function connect(){"
"const ws=new WebSocket('wss://'+location.host);"
"ws.onmessage=e=>document.querySelector('span').textContent=e.data;"
"ws.onclose=()=>setTimeout(connect,2000);"
"}connect();"
"</script></html>"
};

/*
 * Serve the single demonstration page for any requested path. The page
 * displays the renewal countdown; returning 1 tells Minnow Server the request
 * was handled.
 */
static int
fetchPage(void* hndl, MST* mst, U8* path)
{
   U8* sbuf=MST_getSendBufPtr(mst); /* Using zero copy SharkSSL API */
   int blen=MST_getSendBufSize(mst);
   int len=blen;
   /* Copy HTTP header to sbuf */
   msRespCT(sbuf,&len, sizeof(theOneAndOnlyPage)-1, 0);
   /* Flush HTTP header (zero copy api) */
   MST_write(mst, 0, blen - len);
   /* Send the HTML page */
   MST_write(mst, (U8*)theOneAndOnlyPage, sizeof(theOneAndOnlyPage)-1);

   (void)hndl; /* not used */   
   (void)path; /* Ignore requested path (URL) */   
   return 1; /* Any URL is OK */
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
#ifdef MS_SEC
   port=443;
#else
   port=80;
#endif
   status = se_bind(sock, port);
   if(status)
   {
      port=9442;
      while(status == -3 && ++port < 9460)
         status = se_bind(sock, port);
   }
   if(status)
      xprintf(("Cannot open server listening port: %d\n", status));
   else
      xprintf(("WebSocket server listening on %d\n", (int)port));
   return status;
}


/*
 * Serve the countdown page and send remaining seconds over WebSocket until
 * renewal is due or the connection ends. Returning at the deadline lets
 * mainTask release this connection before certificate enrollment.
 */
static void
runWebSocketServer(MS* ms, WssProtocolHandshake* wph)
{
   U32 previous=~(U32)0;
   if(!MS_webServer(ms,wph))
   {
      U8* buf;
      while(pollRemaining() && MS_read(ms,&buf,SLEEP_TMO)>=0)
      {
         U32 seconds=pollRemaining();
         if(seconds!=previous)
         {
            char b[20];
            sprintf(b,"%u",seconds);
            if(MS_writeText(ms,b,strlen(b))<0) break;
            previous=seconds;
         }
      }
   }
   xprintf(("Closing WS connection\n"));
}


/*
 * Alternate between serving HTTPS and polling SharkTrust. Close active
 * connections before rebuilding the server TLS configuration, and keep the
 * certificate bytes alive while that configuration references them.
 */
void
mainTask(SeCtx* ctx)
{
   /* The main TLS object used by the WebSocket server.
      This object is initialized in initiateCertReq.
   */
   static SharkSsl sharkSsl;
   WssProtocolHandshake wph={0};
   static SOCKET listenSock;
   static SOCKET sock;
   static MS ms;
   SOCKET* listenSockPtr = &listenSock;
   SOCKET* sockPtr = &sock;
   int status;

   /* Demonstration only. Replace with platform entropy in a product. */
   if (sharkssl_exampleSeed())
   {
      xprintf(("Cannot initialize example RNG.\n"));
      return;
   }

   wph.fetchPage = fetchPage;
   se_disableTrace(TRUE); /* Less printouts */
   MS_constructor(&ms);
   SOCKET_constructor(listenSockPtr, ctx);
   SOCKET_constructor(sockPtr, ctx);

   if(openServerSock(listenSockPtr))
      return;


   /* Send a message to SharkTrust and initialize sharkSsl
    */
   initiateCertReq(ctx, &sharkSsl);

   xprintf(("Minnow Server is running and waiting for connections.\n"));
   for(;;)
   {
      if(!pollRemaining())
      {
         SharkSsl_destructor(&sharkSsl);
         initiateCertReq(ctx,&sharkSsl);
      }
      status=se_accept(&listenSockPtr, SLEEP_TMO, &sockPtr);
      if(status == 0)
         continue;
      else if(status == 1)
      {
         SharkSslCon* scon = SharkSsl_createCon(&sharkSsl);
         if(scon)
         {
            MS_setSharkCon(&ms, scon, sockPtr);
            runWebSocketServer(&ms, &wph);
            SharkSsl_terminateCon(&sharkSsl, scon);
         }
         else
            xprintf(("Cannot create SharkSslCon object.\n"));
         se_close(sockPtr);
      }
      else
      {
         /* Listener failure ends this loop; the platform owns restart policy. */
         se_close(listenSockPtr);
         SharkSsl_destructor(&sharkSsl);
         baFree(sharkCert);
         sharkCert=0;
         sharkCertLen=0;
         break;
      }
   }
}
