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
 *   $Id: WpaTrace.c 7111 2026-12-06 22:04:33Z wini $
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
