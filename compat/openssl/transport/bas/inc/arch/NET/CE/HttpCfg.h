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
 *   $Id: HttpCfg.h 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2002 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

/*
 *  Windows
 */

#ifndef _HttpConfig_h
#define _HttpConfig_h

#include <windows.h>
#include <winsock.h>
#if BA_ENABLE_IPV6
#include <WS2tcpip.h>
#endif
#include <TargConfig.h>
#include <gBsdDspO.h>
#include <NetConv.h>

/* Settings for Lua: lstate.h: Atomic type
 */
#define l_signalT int


/***********************************************************************
 *  The HttpSocket API
 ***********************************************************************/

/* Overload the following default functions */
#define socketErrno(s) WSAGetLastError()
#define socketWouldBlock(s) (WSAEWOULDBLOCK == WSAGetLastError())
#define socketClose closesocket
#define socketIoctl ioctlsocket
#define HttpSocket_soReuseaddr(o,status)

/* Include the default HttpSocket functions */
#include <gBsdSock.h>


#endif
