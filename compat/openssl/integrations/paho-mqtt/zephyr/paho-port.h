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
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

/* Forced include for upstream Paho sources only. */
#pragma once
#include <sys/time.h>
#include <strings.h>
#include <zephyr/sys/byteorder.h>
#include "Socket.h"

#ifndef timersub
static inline void timersub(const struct timeval* a, const struct timeval* b,
                           struct timeval* result)
{
   result->tv_sec = a->tv_sec - b->tv_sec;
   result->tv_usec = a->tv_usec - b->tv_usec;
   if (result->tv_usec < 0)
   {
      --result->tv_sec;
      result->tv_usec += 1000000;
   }
}
#endif
#ifndef be32toh
#define be32toh(x) sys_be32_to_cpu(x)
#define htobe32(x) sys_cpu_to_be32(x)
#endif
#ifndef htobe64
#define htobe64(x) sys_cpu_to_be64(x)
#define be64toh(x) sys_be64_to_cpu(x)
#endif

#ifdef PAHO_WITH_SSL
/* Select Paho's portable SHA-1 helper for WebSocket framing. Keep its
   packet bitfield typedef separate from the system stdbool macro. */
#include "SHA1.h"
#define OPENSSL 1
#include "../SharkSslOsslPaho.h"
#undef bool
#define bool paho_packet_bool
#include "MQTTPacket.h"
#undef bool
#define bool _Bool
#endif

/* Messages.c and MQTTProperties.c each define their own ARRAY_SIZE. */
#undef ARRAY_SIZE
