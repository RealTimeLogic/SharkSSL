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
 *   COPYRIGHT:  Real Time Logic LLC, 2014 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */


#define SharkSSLNetX
#define NO_BSD_SOCK

#include <nx_api.h>
#include <nx_dns.h>
 
typedef struct {
   NX_TCP_SOCKET nxSock;
   NX_PACKET* nxFirstPacket;
   NX_PACKET* nxPacket;
   UCHAR* nxPktOffs;
} SOCKET;


#ifdef __cplusplus
extern "C" {
#endif

void seNetX_init(NX_IP* ip, NX_DNS* dns);
#define se_getSockName seNetX_getSockName
void seNetX_getSockName(SOCKET* sock, char* buf, int* status);

#ifdef __cplusplus
}
#endif

