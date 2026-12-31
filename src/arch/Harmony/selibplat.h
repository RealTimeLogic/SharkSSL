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
 *   $Id: selibplat.h 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2017 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#define SharkSSLHarmony
#define NO_BSD_SOCK
#define SECTX_EX TCP_SOCKET htcp;int state

#define SOCKET MCSOCKET
#include <tcpip/tcpip.h>
#include <tcpip/tcp.h>
#undef SOCKET
#include "../../SeCtx.h"


typedef struct SOCKET
{
   SeCtx* ctx;
   TCP_SOCKET htcp;
   int state;
} SOCKET;

#define SELIB_INVALID          0
#define SELIB_DNS_PENDING      1
#define SELIB_CONNECT_PENDING  2
#define SELIB_SEND_PENDING     3
#define SELIB_RECV             4

#define SOCKET_constructor(o, ctxMA) \
  memset(o,0,sizeof(SOCKET)),(o)->htcp=INVALID_SOCKET,(o)->ctx=ctxMA

int SeCtx_run(SeCtx* ctx);
