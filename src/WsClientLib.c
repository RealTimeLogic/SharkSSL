/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 WebSocket Client Library
 *                 SharkSSL Embedded SSL/TLS Stack
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: WsClientLib.c 7039 2026-11-30 20:47:43Z wini $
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

#include "WsClientLib.h"
#if !SHARKSSL_USE_SHA1 && !SE_SHA1
#error The WebSocket opening handshake requires SHARKSSL_USE_SHA1=1
#endif
#include "WsHandshake.ch"

static U8*
wscPrepareSendBuf(WscState* wss)
{
   U8* buf;
#ifdef WSC_DUAL
   if(!wss->scon) return wss->sendBuf;
#endif
   buf = seSec_prepareSendBuf(wss->scon, wss->sock);
   if(!buf && se_sockValid(wss->sock)) se_close(wss->sock);
   return buf;
}

/* The frame is already in the TLS or plain send buffer. */
static int
wscWriteAll(WscState* wss, U8* buf, int len)
{
   int sent;
#ifdef WSC_DUAL
   sent = wss->scon ? seSec_write(wss->scon, wss->sock, 0, len) :
      se_sendAll(wss->sock, buf, len);
#else
   (void)buf;
   sent = seSec_write(wss->scon, wss->sock, 0, len);
#endif
   if(sent != len)
   {
      if(se_sockValid(wss->sock)) se_close(wss->sock);
      return sent < 0 ? sent : -1;
   }
   return sent;
}
#include <ctype.h>
#include <stddef.h>


/* The WS HTTP Header:

The HTTP header sent to the WS server. You can use this HTTP header
when connecting to any WS enabled server.

The following is a short explanation on the HTTP headers used.

Host:
   Identifies the server's host name for the HTTP/1.1 request.

Origin:
   A security related header required when using WebSocket from
   browsers. This header is not required for non-browser clients;
   however, some servers may require this header. The header is
   commented out in this example.

Sec-WebSocket-Key:
   The value of this header field MUST be a nonce consisting of a
   randomly selected 16-byte value that has been base64-encoded.

Sec-WebSocket-Version:
   The WebSocket version. We use the version specified in RFC6455.

Connection and Upgrade:
  These headers tell the server that this is a WebSocket request.
*/

static const U8 httpCmd[] = {
/* The following is filled in by the code below. It is just shown here
   so you can see what the data sent on the wire looks like.

   "GET /the/path HTTP/1.1\r\n"
   "Host: www.websocket.org"
   "\r\nOrigin: https://www.websocket.org"
*/
   "\r\n"
   "Sec-WebSocket-Version: 13\r\n"
   "Connection: Upgrade\r\n"
   "Upgrade: websocket\r\n"
   "\r\n" /* End HTTP header */
};


/************************* Helper functions ******************************/

/* strstrn:
  Similar to the standard ANSI function strstr, except for that it
  does not rely on str being a zero terminated string. The compare is
  also case insensitive.

  str: String to search.
  slen: str len
  substr: Substring to try to find in str.
*/
static U8*
strstrn(U8* str, int slen, const U8* substr)
{
   const U8 *a, *b, *e;
   b = substr;
   e=str+slen;
   for ( ; str < e; str++)
   {
      if (tolower(*str) != tolower(*b))
         continue;
      a = str;
      while(a < e)
      {
         if (*b == 0)
            return str;
         if (tolower(*a++) != tolower(*b++))
            break;
      }
      if (*b == 0)
         return str;
      b = substr;
   }
   return 0;
}


static U8*
msCpAndInc(U8* dest, int* dlen, const U8* src, int slen)
{
   if(!dest) return 0;
   if(!slen) slen=strlen((char*)src);
   if(slen > *dlen) return 0;
   *dlen -= slen;
   memcpy(dest,src,slen);
   return dest+slen;
}



/************************ End helper functions ***************************/

/* RFC 6455 section 4.1. Both Base64 fields are fixed-width on the wire. */
static int
wscChallenge(U8 key[24], U8 accept[28])
{
   U32 nonce[4];
   U8 digest[SHARKSSL_SHA1_HASH_LEN];
   int space = 24;
   if(sharkssl_rng((U8*)nonce, sizeof(nonce))) return -1;
   wsBase64Encode(key, &space, (const U8*)nonce, sizeof(nonce));
   if(wsAcceptDigest(key, digest)) return -1;
   space = 28;
   wsBase64Encode(accept, &space, digest, sizeof(digest));
   return 0;
}

static int
wscToken(U8* value, int len, const char* token)
{
   int n=(int)strlen(token);
   U8* limit=value+len;
   while(value<limit)
   {
      U8* end;
      U8* next;
      while(value<limit && (*value==' ' || *value=='\t')) value++;
      end=value;
      while(end<limit && *end!=',') end++;
      next=end<limit ? end+1 : end;
      while(end>value && (end[-1]==' ' || end[-1]=='\t')) end--;
      if(end-value==n && strstrn(value,n,(const U8*)token)==value) return TRUE;
      value=next;
   }
   return FALSE;
}

static int
wscResponse(U8* buf, int len, const U8 accept[28])
{
   U8* end=buf+len;
   U8* line;
   unsigned flags=0;
   if(len<13 || memcmp(buf,"HTTP/1.1 101 ",13)) return FALSE;
   line=strstrn(buf,len,(const U8*)"\r\n");
   if(!line) return FALSE;
   for(line+=2; line<end && *line!='\r';)
   {
      U8* next=strstrn(line,(int)(end-line),(const U8*)"\r\n");
      U8* value;
      int n;
      if(!next) return FALSE;
      value=(U8*)memchr(line,':',next-line);
      if(!value) return FALSE;
      n=(int)(value-line)+1;
      value++;
      while(value<next && (*value==' ' || *value=='\t')) value++;
      if(n==21 && strstrn(line,n,(const U8*)"Sec-WebSocket-Accept:")==line)
      {
         U8* last=next;
         while(last>value && (last[-1]==' ' || last[-1]=='\t')) last--;
         if((flags&1) || last-value!=28 ||
            memcmp(value,accept,28)) return FALSE;
         flags|=1;
      }
      else if(n==8 && strstrn(line,n,(const U8*)"Upgrade:")==line)
         flags|=wscToken(value,(int)(next-value),"websocket") ? 2 : 0;
      else if(n==11 && strstrn(line,n,(const U8*)"Connection:")==line)
         flags|=wscToken(value,(int)(next-value),"Upgrade") ? 4 : 0;
      line=next+2;
   }
   return flags==7;
}

/* wscProtocolHandshake: WS HTTP request/response handshake.
 *
 * This function sends the HTTP header and validates the server's HTTP
 * response header -- the function simulates a very basic HTTP client
 * library. The function is designed to be as simple as possible and
 * the code is, for this reason, making a few assumptions that could
 * fail when used with a non traditional HTTP server. Most HTTP
 * servers will send a complete HTTP response as one chunk, and the
 * call to function seSec_read below assumes that we read the complete
 * HTTP response when in secure mode (Ref-Underflow). The function
 * will fail and return a negative value if it does not receive the
 * complete HTTP response.
 */
int
wscProtocolHandshake(WscState* wss, U32 tmo, const char* host,
                     const char* path, const char* origin)
{
   int rc=1; /* Status or len */
   int hs=-1; /* handshake status */
   U8* ptr;

   if(!wss->sock)
      return -100;

   /* The caller must configure a trusted CA list on the SharkSsl object.
    * The reference name is checked before sending the WebSocket request.
    */
   if( 
#ifdef WSC_DUAL
      wss->scon &&
#endif
      (rc = seSec_handshake(wss->scon, wss->sock, tmo, host)) != SharkSslConTrust_CertCnDate )
   {
      xprintf(("SSL peer authentication failed\n"));
      if(rc > 0)
      {
         rc = WSC_TLS_AUTH_FAILED;
      }
   }
   else
   {
      static const U8 xg[] = {"GET "};
      static const U8 xp[] = {" HTTP/1.1\r\n"};
      static const U8 xh[] = {"Host: "};
      static const U8 xo[] = {"\r\nOrigin: "};
      static const U8 keyHeader[] = "\r\nSec-WebSocket-Key: ";
      U8 key[24], accept[28];
      int sblen;
      U8* sbuf;
#ifdef WSC_DUAL
      if(!wss->scon)
      {
         sblen=wss->sendBufLen;
         if(!sblen || !wss->sendBuf || !wss->recBufLen || !wss->recBuf)
            return -101;
      }
      else
#endif
         sblen=SharkSslCon_getEncBufSize(wss->scon);
      if(wscChallenge(key, accept)) return -1;
      sbuf=wscPrepareSendBuf(wss);
      if(!sbuf) return -1;
      ptr=msCpAndInc(sbuf,&sblen,xg,sizeof(xg)-1);
      hs=rc;
      ptr=msCpAndInc(ptr,&sblen,(U8*)path,0);
      ptr=msCpAndInc(ptr,&sblen,xp,sizeof(xp)-1);
      ptr=msCpAndInc(ptr,&sblen,xh,sizeof(xh)-1);
      ptr=msCpAndInc(ptr,&sblen,(U8*)host,0);
      if(origin)
      {
         ptr=msCpAndInc(ptr,&sblen,xo,sizeof(xo)-1);
         ptr=msCpAndInc(ptr,&sblen,(U8*)origin,0);
      }
      ptr=msCpAndInc(ptr,&sblen,keyHeader,sizeof(keyHeader)-1);
      ptr=msCpAndInc(ptr,&sblen,key,sizeof(key));
      ptr=msCpAndInc(ptr,&sblen,httpCmd,sizeof(httpCmd)-1);
      if(!ptr)
         return -102; /* The send buffer is too small */
      /* Send the WebSocket HTTP header */
      if((rc=wscWriteAll(wss, sbuf, (int)(ptr-sbuf))) < 0)
      {
         xprintf(("Sending HTTP header failed\n"));
      }
      else
      {
         U8* buf;
#ifdef WSC_DUAL
         if(wss->scon)
         {
            /* We assume a complete HTTP response is received within
             * the TLS frame received.
             */ 
            rc=seSec_read(wss->scon,wss->sock,&buf,tmo);
         }
         else
         {
            /* Keep reading until the complete HTTP response has been
             * received.
             */
            int rcx=0;
            int len=wss->recBufLen;
            ptr=buf=wss->recBuf;
            for(;;)
            {
               if( (rc = se_recv(wss->sock,ptr,len,tmo)) <= 0)
                  break;
               rcx+=rc;
               if(strstrn(buf, rcx, (U8*)"\r\n\r\n"))
               {
                  rc=rcx;
                  break;
               }
               len-=rc;
               ptr+=rc;
               if(len <=0)
                  return -103;/* recBuf must be larger */
            }
         }
#else
         if( ! wss->scon )
            return -104;
         rc = seSec_read(wss->scon,wss->sock,&buf,tmo);
#endif
         if( rc <= 0 )
         {
            xprintf(("HTTP response header error: %s.\n",
                     rc == 0 ? "timeout" : "connection closed"));
            rc=-1;
         }
         else
         {  /* Parse (validate) server's HTTP response */
            int len=rc;
            ptr=strstrn(buf,len,(const U8*)"\r\n\r\n");
            if(!ptr || !wscResponse(buf,(int)(ptr-buf)+4,accept))
               rc=-2;
            else
            {
                  rc=ptr-buf+4;
                  if(rc < len)
                  {
                     wss->overflowPtr=ptr+4;
                     wss->overflowLen=len-rc;
                  }
                  rc=0; /* Success */
            }
         }
      }
   }
   wss->frameHeaderIx = 0;
   return rc ? rc : hs; /*Status on sock error, otherwise return SSL handshake*/
}


/* wscRawWrt: Send binary/text frame or control frames to server.
 *
 * The function appends the WS frame header, masks the payload data
 * 'buf', and sends the data securely to the WS server by calling
 * seSec_write. See RFC6455: "5.1. Overview" for an introduction
 * to masking.
 *
 * Note: this function is using the zero copy SharkSSL API. The
 * masked data is inserted directly into the SharkSSL buffer and the
 * 'buf' parameter in seSec_write is set to zero to signal that
 * we are using the zero copy API.
 *
 * Note: this is an internal function. You should use wscSendBin.
 */
static int
wscRawWrt(WscState* wss, U8 opCode,const U8* buf,int len)
{
   int i, frameLen;
   U8* sbuf;
   U8* ptr;
   U8* maskPtr;
   U32 mask;
   if(len<0 || len>0xFFFF || (len && !buf)) return -1;
   frameLen = len + (len <= 125 ? 6 : 8);
#ifdef WSC_DUAL
   if(!wss->scon)
   {
      if(frameLen > wss->sendBufLen)
         return -1;
   }
   else
#endif
   if(frameLen > SharkSslCon_getEncBufSize(wss->scon))
      return -1; /* Crank up the SharkSSL buffer size or use smaller messages */
   /* Aligned RNG output; mask offsets need not be word aligned. */
   if(sharkssl_rng((U8*)&mask, sizeof(mask))) return -1;
   sbuf=wscPrepareSendBuf(wss);
   if(!sbuf) return -1;
   sbuf[0] = opCode;
   if(len <= 125) /* Standard "Payload len" */
   {
         sbuf[1] = 0x80 | (U8)len; /* Mask bit set + len */
         maskPtr=sbuf+2;
         frameLen=len+6;
   }
   else /* Extended payload */
   {
      sbuf[1] = 0x80 | 126; /* 126 -> 16 bit extended payload */
      sbuf[2] = (U8)((unsigned)len >> 8); /* high */
      sbuf[3] = (U8)len; /* low */
      maskPtr=sbuf+4;
      frameLen=len+8;
   }

   memcpy(maskPtr, &mask, sizeof(mask));
   ptr=maskPtr+4; /* ptr: Payload start */

   /* Mask payload data: RFC6455 5.3.  Client-to-Server Masking */
   for(i=0 ; i < len; i++,ptr++,buf++)
   {
      /* orig-octet-i = masked-octet-i XOR (maskPtr[i MOD 4]) */
      *ptr = *buf ^ maskPtr[i&3];
   }

   return wscWriteAll(wss, sbuf, frameLen);
}


/* wscSendBin: send binary data to server.
 *
 */
int
wscSendBin(WscState* wss, U8* buf, int len)
{
   return wscRawWrt(wss, WSOP_Binary, buf, len);
}


/* wscSendCtrl: send a WebSocket control frame.
 * 
 */
int
wscSendCtrl(WscState* wss, U8 opCode, const U8* buf,int len)
{
   if(len > 125) return -1; /* Max control frame payload is 125 */
   return wscRawWrt(wss, opCode, buf, len);
}


/* wscClose: Sends a WS close control frame to the server.
 * statusCode values: RFC6455 7.4.1
 */
int
wscClose(WscState* wss, int statusCode)
{
   U8 ctrlBuf[2]; /* 2 byte status code RFC6455 5.5.1 */
   ctrlBuf[0] = (U8)((unsigned)statusCode >> 8); /* high */
   ctrlBuf[1] = (U8)statusCode; /* low */
   wscSendCtrl(wss, WSOP_Close,ctrlBuf, statusCode > 0 ? 2 : 0);
   se_close(wss->sock);
   return statusCode < 0 ? statusCode : -statusCode;
}


/* wscRawRead: Reads and decodes WebSocket frames received
 * from the server.
 *
 * This function reads socket data by calling seSec_read. The
 * function decodes the WebSocket frame from the data on the TCP stream and
 * keeps track of the frame payload cursor. The frame information is
 * stored in WscState.
 *
 * Note: this is an internal function. You should use wscRead.
 */
static int
wscRawRead(WscState* wss,U8 **buf,U32 timeout)
{
   U8* ptr;
   int len;
   int newFrame=FALSE;
   if(wss->overflowPtr) /* Previous frame: Consumed more than frame length */
   {
      len = wss->overflowLen;
      ptr = wss->overflowPtr;
      wss->overflowPtr=0;
   }
   else
   {
     L_readMore:
#ifdef WSC_DUAL
      *buf=wss->recBuf;
      if( (len=(wss->scon ? seSec_read(wss->scon, wss->sock, buf, timeout) :
           se_recv(wss->sock, *buf, wss->recBufLen, timeout)) ) <= 0 )
#else
      if( (len=seSec_read(wss->scon, wss->sock, buf, timeout)) <= 0 )
#endif
      {
         if(len == 0)
            wss->isTimeout = TRUE;
         else
            wss->frameHeaderIx = 0;
         return len;
      }
      ptr = *buf;
   }
   wss->isTimeout=0;
   while(wss->frameHeaderIx<2)
   {
      if(!len) goto L_readMore;
      newFrame=TRUE;
      wss->frameHeader[wss->frameHeaderIx++]=*ptr++;
      len--;
   }
   if((wss->frameHeader[1]&0x80) || (wss->frameHeader[0]&0x70) ||
      ((wss->frameHeader[0]&8) &&
       (!(wss->frameHeader[0]&0x80) || (wss->frameHeader[1]&0x7F)>125)))
      return wscClose(wss,1002);
   if((wss->frameHeader[1]&0x7F)==127) return wscClose(wss,1009);
   /* Do we have a complete frame header ? */
   while(wss->frameHeaderIx < 2 ||
         (wss->frameHeaderIx < 4 && (wss->frameHeader[1] & 0x7F) > 125))
   {
      if(len == 0)
         goto L_readMore; /* Read from socket */
      newFrame=TRUE;
      wss->frameHeader[wss->frameHeaderIx++] = *ptr++;
      len--;
   }
   if(newFrame) /* Start of new frame */
   {
      wss->bytesRead=0;
      if(wss->frameHeaderIx == 2)
      {
         wss->frameLen = wss->frameHeader[1];
      }
      else
      {
         baAssert(wss->frameHeaderIx == 4);
         wss->frameLen = (int)(((U16)wss->frameHeader[2]) << 8);
         wss->frameLen |= wss->frameHeader[3];
         if(wss->frameLen<126) return wscClose(wss,1002);
      }
   }
   *buf = ptr; /* Adjust payload for consumed header (rec or overflow data) */
   wss->bytesRead += len;
   if(wss->bytesRead >= wss->frameLen)
   {
      if(wss->bytesRead > wss->frameLen) /* Read overflow */
      {
         wss->overflowLen = wss->bytesRead - wss->frameLen;
         wss->bytesRead = wss->frameLen;
         len -= wss->overflowLen;
         baAssert(len >= 0);
         wss->overflowPtr = ptr + len;
      }
      wss->frameHeaderIx=0; /* Prepare for next frame */
   }
   return len;
}


/* wscRead: 
 * Use this function to read WebSocket frames sent from the server.
 *
 * The function calls wscRawRead and decodes the frame
 * information. Control frames are managed internally. The function
 * returns the length of text and binary frames or -1 on socket close,
 * including WebSocket close messages received from server.
 *
 * Note: larger WebSocket frames may be split into chunks. The member
 * values 'bytesRead' and 'frameLen' in struct WscState notifies
 * you on the total frame length and how much data you have read from
 * the socket for the current frame. See the example code for how to
 * use this function.
 */
int
wscRead(WscState* wss, U8 **buf, U32 timeout)
{
   int len;
   U8 ctrlBuf[125]; /* max control frame payload */
  L_readMore:
   len = wscRawRead(wss, buf, timeout);
   /* The control scratch buffer belongs to this read call. */
   if(!len && wss->isTimeout && wss->frameHeaderIx &&
      (wss->frameHeader[0]&8))
      return wscClose(wss,1001);
   if(len >= 0 && !wss->isTimeout)
   {
      switch(wss->frameHeader[0])
      {
         case WSOP_Text:
         case WSOP_Binary:
            break;

         /* Control frames below */

         case WSOP_Close:
         case WSOP_Ping:
         case WSOP_Pong: /* RFC allows unsolicited pongs */
            if(wss->frameLen)
            {
               /* Cursor is bytesRead - len */
               if(wss->frameLen > 125) /* not allowed */
                  return wscClose(wss, 1002);
               memcpy(ctrlBuf + wss->bytesRead - len, *buf, len);
               if(wss->bytesRead < wss->frameLen)
                  goto L_readMore;
            }
            if(wss->frameHeader[0]==WSOP_Close)
            {
               int code;
               if(wss->frameLen==1) return wscClose(wss,1002);
               if(wss->frameLen>=2)
               {
                  code=((int)ctrlBuf[0]<<8)|ctrlBuf[1];
                  if(!((code>=1000 && code<=1014 && code!=1004 &&
                        code!=1005 && code!=1006) || (code>=3000 && code<5000)))
                     return wscClose(wss,1002);
               }
               return wscClose(wss,1000);
            }
            if(wss->frameHeader[0] == WSOP_Ping)
            {
               int sent = wscSendCtrl(wss,WSOP_Pong,ctrlBuf,wss->frameLen);
               if(sent < 0) return sent;
            }
            goto L_readMore;

         default:  /* Unkown opcode (rsp 1002) or FIN=0 (rsp 1008) */
            return wscClose(wss, 0x80 & wss->frameHeader[0] ? 1002 : 1008);
      }
   }
   return len;
}
