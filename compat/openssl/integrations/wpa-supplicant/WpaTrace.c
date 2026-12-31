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
 *   $Id: WpaTrace.c 7280 2026-12-30 21:45:56Z wini $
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

#include "WpaPrivate.h"

void SSL_set_msg_callback(SSL* ssl, SharkSslEapMsgCb cb)
{
   if (ssl)
   {
      ssl->trace.message = cb;
   }
}


void SSL_set_msg_callback_arg(SSL* ssl, void* arg)
{
   if (ssl)
   {
      ssl->trace.messageArg = arg;
   }
}


size_t SSL_get_finished(const SSL* ssl, void* data, size_t capacity)
{
   return SharkSslOsslTrace_finished(ssl, data, capacity, 1);
}


size_t SSL_get_peer_finished(const SSL* ssl, void* data, size_t capacity)
{
   return SharkSslOsslTrace_finished(ssl, data, capacity, 0);
}
