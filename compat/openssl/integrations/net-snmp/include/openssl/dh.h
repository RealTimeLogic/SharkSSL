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
 *   $Id: dh.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef NETSNMP_SHARKSSL_DH_H
#define NETSNMP_SHARKSSL_DH_H
#include <stdlib.h>
/* This read-only client never allocates the agent's DH key-change fields.
   Exclude Net-SNMP's fallbacks for obsolete non-opaque OpenSSL structures. */
#define HAVE_DH_GET0_PQG 1
#define HAVE_DH_GET0_KEY 1
#define HAVE_DH_SET0_PQG 1
static inline void DH_free(void *unused)
{
   if(unused) abort();
}
#endif
