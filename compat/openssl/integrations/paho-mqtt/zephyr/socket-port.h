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
 *   $Id$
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

/* Included only when compiling Paho v1.3.14 Socket.c.
   Paho uses a positional BSD addrinfo initializer, sin_zero and sin6_flowinfo.
   Keep those layouts private and pass Zephyr addresses to the actual socket API. */
#pragma once
#include "Socket.h"
#include <stdlib.h>
#include <string.h>

struct PahoIPv4
{
   sa_family_t sin_family;
   uint16_t sin_port;
   struct in_addr sin_addr;
   unsigned char sin_zero[8];
};

struct PahoIPv6
{
   sa_family_t sin6_family;
   uint16_t sin6_port;
   struct in6_addr sin6_addr;
   uint32_t sin6_scope_id;
   uint32_t sin6_flowinfo;
};

union PahoAddress
{
   struct PahoIPv4 v4;
   struct PahoIPv6 v6;
};

struct PahoAddrInfo
{
   int ai_flags, ai_family, ai_socktype, ai_protocol;
   socklen_t ai_addrlen;
   void* ai_addr;
   char* ai_canonname;
   struct PahoAddrInfo* ai_next;
   union PahoAddress address;
};

static socklen_t pahoCopyAddress(union PahoAddress* to, const struct sockaddr* from)
{
   if (from->sa_family == AF_INET)
   {
      const struct sockaddr_in* v4 = (const struct sockaddr_in*)from;
      to->v4.sin_family = AF_INET;
      to->v4.sin_port = v4->sin_port;
      to->v4.sin_addr = v4->sin_addr;
      return sizeof(to->v4);
   }
   if (from->sa_family == AF_INET6)
   {
      const struct sockaddr_in6* v6 = (const struct sockaddr_in6*)from;
      to->v6.sin6_family = AF_INET6;
      to->v6.sin6_port = v6->sin6_port;
      to->v6.sin6_addr = v6->sin6_addr;
      to->v6.sin6_scope_id = v6->sin6_scope_id;
      return sizeof(to->v6);
   }
   return 0;
}

static int pahoGetAddrInfo(const char* host, const char* service,
                           const struct PahoAddrInfo* hints, struct PahoAddrInfo** result)
{
   struct zsock_addrinfo nativeHints = { .ai_family = hints->ai_family,
      .ai_flags = hints->ai_flags, .ai_socktype = hints->ai_socktype,
      .ai_protocol = hints->ai_protocol };
   struct zsock_addrinfo *addresses, *selected;
   int status = zsock_getaddrinfo(host, service, &nativeHints, &addresses);
   *result = NULL;
   if (status)
      return status;
   /* Socket_new uses the first IPv4 result, or the last address otherwise. */
   selected = addresses;
   while (selected && selected->ai_family != AF_INET && selected->ai_next)
      selected = selected->ai_next;
   if (selected && (selected->ai_family == AF_INET || selected->ai_family == AF_INET6))
   {
      struct PahoAddrInfo* entry = calloc(1, sizeof(*entry));
      if (entry)
      {
         entry->ai_family = selected->ai_family;
         entry->ai_addrlen = pahoCopyAddress(&entry->address, selected->ai_addr);
         entry->ai_addr = &entry->address;
         *result = entry;
      }
      else
         status = EAI_MEMORY;
   }
   else
      status = EAI_FAMILY;
   if (addresses)
      zsock_freeaddrinfo(addresses);
   return status;
}

static int pahoConnect(int fd, const struct sockaddr* address, socklen_t size)
{
   sa_family_t family;
   memcpy(&family, address, sizeof(family));
   if (family == AF_INET && size == sizeof(struct PahoIPv4))
   {
      const struct PahoIPv4* addr = (const struct PahoIPv4*)address;
      struct sockaddr_in native = { .sin_family = AF_INET, .sin_port = addr->sin_port,
                                    .sin_addr = addr->sin_addr };
      return zsock_connect(fd, (const struct sockaddr*)&native, sizeof(native));
   }
   if (family == AF_INET6 && size == sizeof(struct PahoIPv6))
   {
      const struct PahoIPv6* addr = (const struct PahoIPv6*)address;
      struct sockaddr_in6 native = { .sin6_family = AF_INET6, .sin6_port = addr->sin6_port,
         .sin6_addr = addr->sin6_addr, .sin6_scope_id = addr->sin6_scope_id };
      return zsock_connect(fd, (const struct sockaddr*)&native, sizeof(native));
   }
   errno = EAFNOSUPPORT;
   return -1;
}

static int pahoGetPeerName(int fd, struct sockaddr* address, socklen_t* length)
{
   /* Zephyr sizes sockaddr_storage for the configured IP families. Paho
      can request either address format even in an IPv4-only build. */
   union { struct sockaddr_in v4; struct sockaddr_in6 v6; } native;
   socklen_t size = sizeof(native);
   union PahoAddress converted = {0};
   if (zsock_getpeername(fd, (struct sockaddr*)&native, &size) < 0)
      return -1;
   size = pahoCopyAddress(&converted, (const struct sockaddr*)&native);
   if (!size)
   {
      errno = EAFNOSUPPORT;
      return -1;
   }
   memcpy(address, &converted, *length < size ? *length : size);
   *length = size;
   return 0;
}

#undef sockaddr_in
#undef sockaddr_in6
#undef addrinfo
#define sockaddr_in PahoIPv4
#define sockaddr_in6 PahoIPv6
#define addrinfo PahoAddrInfo
#define getaddrinfo pahoGetAddrInfo
#define freeaddrinfo free
#define connect pahoConnect
#define getpeername pahoGetPeerName
