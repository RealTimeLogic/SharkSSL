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
 *   $Id: HttpServer.h 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

/*
 *  Minnow Server: SharkSSL WebSocket Server
 */

/* Barracuda Server stub header used by the Zip File System */

#ifndef _HttpServer_h
#define _HttpServer_h

#define SharkSslStandalone
#ifndef FALSE
#define FALSE 0
#define TRUE 1
#endif

#ifndef BA_API
#define BA_API
#endif

#define baFatalE(ecode1,ecode2) baAssert(0)
#define FE_INVALID_CSPREADER 1


#include <selib.h>


#endif
