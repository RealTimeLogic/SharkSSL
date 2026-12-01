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
 *   $Id: HttpSocket.c 7038 2026-11-30 20:47:21Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2004 - 2026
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

#include <HttpCfg.h>
#include <BaServerLib.h>
#include <BaErrorCodes.h>
#include <BufPrint.h>
#include <string.h>


#define IN6ADDRSZ 16
#define	INADDRSZ   4
#define U16Z       2

#if BA_ENABLE_UDP && defined(_gBsdSock_h)
#ifdef BA_BSD_DGRAM_PEEK
int
HttpSocket_bsdPeekDgram(HttpSocket* o, void* data, int len)
{
   int status;
   do
   {
#if defined(__linux__) && defined(MSG_TRUNC)
      /* Linux can report the exact length without copying the payload. */
      (void)data;
      (void)len;
      status=(int)socketRecv(o->hndl,0,0,MSG_PEEK | MSG_TRUNC);
#else
      status=(int)socketRecv(o->hndl,data,len,MSG_PEEK);
#endif
#if defined(EINTR) && !defined(WSAEMSGSIZE)
   } while(status < 0 && socketErrno(o->hndl) == EINTR);
#else
   } while(0);
#endif
#if !defined(__linux__) || !defined(MSG_TRUNC)
#ifndef WSAEMSGSIZE
   /* BSD may truncate a peek silently. Winsock reports WSAEMSGSIZE instead. */
   if(status == len)
      return E_TOO_MUCH_DATA;
#endif
#endif
   if(status < 0)
   {
#ifdef WSAEMSGSIZE
      if(socketErrno(o->hndl) == WSAETIMEDOUT)
         return E_TIMEOUT;
      if(socketErrno(o->hndl) == WSAEMSGSIZE)
         return E_TOO_MUCH_DATA;
#elif defined(EMSGSIZE)
      if(socketErrno(o->hndl) == EMSGSIZE)
         return E_TOO_MUCH_DATA;
#endif
#if defined(EAGAIN) && !defined(WSAEMSGSIZE)
      if(socketErrno(o->hndl) == EAGAIN)
         return 0;
#endif
      return socketWouldBlock(o->hndl) ? 0 : E_SOCKET_READ_FAILED;
   }
   return status+1;
}
#endif
#endif


BA_API int
HttpSocket_create(HttpSocket* o,
                  const char* bindIntfName,
                  U16 port,
                  BaBool dgram,
                  BaBool ipv6)

{
   int status;
   if(dgram)
   {
#if BA_ENABLE_UDP
      HttpSocket_sockUdp(o, bindIntfName, ipv6, &status);
#else
      status = E_INVALID_SOCKET_CON;
#endif
   }
   else
   {
      HttpSocket_sockStream(o, bindIntfName, ipv6, &status);
   }
   if(status == 0)
   {
      if(bindIntfName || port)
      {
         HttpSockaddr sockAddr;
         HttpSockaddr_gethostbyname(&sockAddr, bindIntfName, ipv6, &status); 
         if(status == 0)
         {
            HttpSocket_soReuseaddr(o, &status);
            HttpSocket_bind(o, &sockAddr, port, &status);
            if(status != 0)
            {
               HttpSocket_close(o);
               status=E_BIND;
            }
         }
         else
         {
            HttpSocket_close(o);
            status=E_GETHOSTBYNAME;
         }
      }
   }
   else
   {
      status = E_INVALID_SOCKET_CON;
      HttpSocket_invalidate(o);
   }
   return status; 
}

#if BA_ENABLE_UDP
#ifndef HttpSocket_setmembership
BA_API int
HttpSocket_setmembership(HttpSocket* o,
                         BaBool enable,
                         BaBool ipv6,
                         const char* multiAddrName,
                         const char* intfName)
{
   int status;
   HttpSockaddr intfAddr, multiAddr;
   HttpSockaddr_gethostbyname(&multiAddr, multiAddrName, ipv6, &status);
   if( ! status )
   {
#if BA_ENABLE_IPV6 && BA_HAVE_IPV6_MULTICAST_MEMBERSHIP
      if(ipv6)
      {
         struct ipv6_mreq mreq;
         memcpy(&mreq.ipv6mr_multiaddr, multiAddr.addr, 16);
         if(intfName)
         {
            ba_nametoindex(intfName,&mreq.ipv6mr_interface,&status);
         }
         else
         {
            mreq.ipv6mr_interface=0;
         }
         if( ! status )
         {
            status = socketSetsockopt(
               o->hndl, IPPROTO_IPV6, 
               enable ? IPV6_ADD_MEMBERSHIP : IPV6_DROP_MEMBERSHIP,
               (char *) &mreq, sizeof(mreq));
         }
      }
      else
#endif
      {
         HttpSockaddr_gethostbyname(&intfAddr, intfName, FALSE, &status);
         if( ! status )
         {
            struct ip_mreq mreq;
            memcpy(&mreq.imr_multiaddr.s_addr, multiAddr.addr, 4);
            memcpy(&mreq.imr_interface.s_addr, intfAddr.addr, 4);
            status = socketSetsockopt(
               o->hndl, IPPROTO_IP,
               enable ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP,
               (char *) &mreq, sizeof(mreq));
         }
      }
   }
   return status;
}
#endif
#endif

#if BA_USE_GETADDRINFO
#ifndef BaAddrinfo_connect
/* Used with blocking socket calls */
static int
HttpSocket_waitForConResp(HttpSocket* s, U32 timeout)
{
   struct timeval tv;
   fd_set fds;
   FD_ZERO(&fds);
   FD_SET(s->hndl, &fds);
   tv.tv_sec = timeout / 1000;
   tv.tv_usec = (timeout % 1000) * 1000;
   if(socketSelect(s->hndl + 1, 0, &fds, 0, &tv)==1)
   {
      struct sockaddr_storage addr;
      socklen_t size=sizeof(struct sockaddr_storage);
      if(!socketGetPeerName(s->hndl, (struct sockaddr*)&addr, &size))
         return 1;
   }
   HttpSocket_close(s);
   return E_CANNOT_CONNECT;
}

int
BaAddrinfo_connect(BaAddrinfo* addr, HttpSocket* s, U32 timeout)
{
   int status;
   HttpSocket_setNonblocking(s, &status);
   status = socketConnect(s->hndl, addr->ai_addr, addr->ai_addrlen);
   if(status)
   {
      HttpSocket_wouldBlock(s, &status);
      if( ! status )
      {
         HttpSocket_close(s);
         status = E_CANNOT_CONNECT;
      }
      else if(timeout)
         status = HttpSocket_waitForConResp(s, timeout);
      else
         status = 0; /* pending */
   }
   else
      status = 1; /* We are done */
   return status;
}
#endif
#endif /* BA_USE_GETADDRINFO */


#ifndef HttpSockaddr_addr2String

static int
addr2StringV4(U8* ptr, char* buf, int bufLen)
{
   return
      basnprintf(buf, bufLen,
                  "%u.%u.%u.%u",
                  (unsigned int)ptr[0],
                  (unsigned int)ptr[1],
                  (unsigned int)ptr[2],
                  (unsigned int)ptr[3])
      < 0 ? -1 : 0;
}

#if BA_ENABLE_IPV6
static int
addr2StringV6(U8* ptr, char* buf, int bufLen)
{
   U8 *tp, *ep;
   struct { int base, len; } best, cur;
   U16 words[IN6ADDRSZ / U16Z];
   U8 tmp[sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")];
   int i;
   int advance;

   memset(words, 0, sizeof words);
   for (i = 0; i < IN6ADDRSZ; i++)
      words[i / 2] |= (ptr[i] << ((1 - (i % 2)) << 3));
   best.base = -1;
   best.len  = 0;
   cur.base = -1;
   cur.len  = 0;
   for (i = 0; i < (IN6ADDRSZ / U16Z); i++) 
   {
      if (words[i] == 0) 
      {
         if (cur.base == -1)
            cur.base = i, cur.len = 1;
         else
            cur.len++;
      }
      else 
      {
         if (cur.base != -1) 
         {
            if (best.base == -1 || cur.len > best.len)
               best = cur;
            cur.base = -1;
         }
      }
   }
   if (cur.base != -1) 
   {
      if (best.base == -1 || cur.len > best.len)
         best = cur;
   }
   if (best.base != -1 && best.len < 2)
      best.base = -1;
   tp = tmp;
   ep = tmp + sizeof(tmp);
   for (i = 0; i < (IN6ADDRSZ / U16Z) && tp < ep; i++) 
   {
      if (best.base != -1 && i >= best.base &&
          i < (best.base + best.len)) 
      {
         if (i == best.base) 
         {
            if (tp + 1 >= ep)
               return -1;
            *tp++ = ':';
         }
         continue;
      }
      if (i != 0) 
      {
         if (tp + 1 >= ep)
            return -1;
         *tp++ = ':';
      }
      if (i == 6 && best.base == 0 &&
          (best.len == 6 || (best.len == 5 && words[5] == 0xffff))) 
      {
         if (addr2StringV4(ptr+12, (char*)tp, (int)(ep - tp)))
            return -1;
         tp += strlen((char*)tp);
         break;
      }
      advance = basnprintf((char*)tp, (int)(ep - tp), "%x", words[i]);
      if (advance <= 0 || advance >= ep - tp)
         return -1;
      tp += advance;
   }
   if (best.base != -1 && (best.base + best.len) == (IN6ADDRSZ / U16Z)) 
   {
      if (tp + 1 >= ep)
         return -1;
      *tp++ = ':';
   }
   if (tp + 1 >= ep)
      return -1;
   *tp++ = 0;

   if ((tp - tmp) > bufLen) 
   {
      return -1;
   }
   strncpy(buf, (char*)tmp, bufLen);
   return 0;
}
#endif

BA_API void
HttpSockaddr_addr2String(HttpSockaddr* o, char* buf, int bufLen, int* status)
{
#if BA_ENABLE_IPV6
   *status = o->isIp6 ?
      addr2StringV6((U8*)o->addr, buf, bufLen) :
      addr2StringV4((U8*)o->addr, buf, bufLen);
#else
   *status = addr2StringV4((U8*)o->addr, buf, bufLen);
#endif
}

#endif

#ifndef HttpSockaddr_inetAddr
static int
inetAddr4(const char* src, void* dest)
{
   U32 ipAddr=0;
   int i;
   char buf[4];
   char* end;
   for(i = 0 ; i < 4 ; i++)
   {
      ipAddr <<= 8;
      end = (char*)(i < 3 ? strchr(src, '.') : src+strlen(src));
      if( ! end || (end - src) > 3)
         break; /* Failed */
      memmove(buf, src, end - src);
      buf[end - src] = 0;
      ipAddr += U32_atoi(buf);
      if(i == 3)
      {
#if BA_BYTE_ORDER == BA_BYTE_ORDER_LITTLE_ENDIAN
         ipAddr=baHtonl(ipAddr);
#endif
         memcpy(dest, &ipAddr, INADDRSZ);
         return 0;
      }
      src = end+1;
   }
   return -1;
}


BA_API void HttpSockaddr_inetAddr(
   HttpSockaddr* o, const char* host, BaBool useIp6, int* status)
{
   *status = -1;
   if( ! bIsxdigit(*host) && *host != ':')
      return; /*Hopefully speeds up this function when host is not an IP addr*/
   if( ! useIp6 )
   {
      if( ! inetAddr4(host,o->addr) )
      {
         o->isIp6=FALSE;
         *status=0;
         return;
      }
   }
#if BA_ENABLE_IPV6
   {
      static const char xdigitsL[] = "0123456789abcdef";
      static const char xdigitsU[] = "0123456789ABCDEF";
      U8 *tp, *endp, *colonp;
      const char *xdigits, *curtok;
      int ch, foundDigit;
      U32 val;
      tp = (U8*)o->addr;
      memset(o->addr, 0, IN6ADDRSZ);
      endp = tp + IN6ADDRSZ;
      colonp = NULL;
      /* Leading :: requires some special handling. */
      if (*host == ':')
         if (*++host != ':')
            return;
      curtok = host;
      foundDigit = 0;
      val = 0;
      while ((ch = *host++) != '\0')
      {
         const char *pch;
         if ((pch = strchr((xdigits = xdigitsL), ch)) == NULL)
            pch = strchr((xdigits = xdigitsU), ch);
         if (pch)
         {
            val <<= 4;
            val |= (pch - xdigits);
            if (val > 0xffff)
               return;
            foundDigit = 1;
            continue;
         }
         if (ch == ':')
         {
            curtok = host;
            if (!foundDigit)
            {
               if (colonp)
                  return;
               colonp = tp;
               continue;
            }
            if (tp + U16Z > endp)
               return;
            *tp++ = (U8) (val >> 8) & 0xff;
            *tp++ = (U8) val & 0xff;
            foundDigit = 0;
            val = 0;
            continue;
         }
         if (ch == '.' && ((tp + INADDRSZ) <= endp) && !inetAddr4(curtok, tp))
         {
            tp += INADDRSZ;
            foundDigit = 0;
            break;
         }
         return;
      }
      if (foundDigit)
      {
         if (tp + U16Z > endp)
            return;
         *tp++ = (U8) (val >> 8) & 0xff;
         *tp++ = (U8) val & 0xff;
      }
      if (colonp)
      {
         /*
          * Since some memmove()'s erroneously fail to handle
          * overlapping regions, we'll do the shift by hand.
          */
         const int n = (int)(tp - colonp);
         int i;

         for (i = 1; i <= n; i++)
         {
            endp[- i] = colonp[n - i];
            colonp[n - i] = 0;
         }
         tp = endp;
      }
      if (tp != endp)
         return;
      o->isIp6=TRUE;
      *status=0;
   }
#endif
}
#endif

