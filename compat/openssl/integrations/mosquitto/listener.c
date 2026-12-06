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
 *   $Id: listener.c 7075 2026-12-03 03:26:20Z wini $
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

/* Reject unsupported identity mappings before opening the upstream listener. */
#include "config.h"
#include "mosquitto_broker_internal.h"
int __real_net__socket_listen(struct mosquitto__listener* listener);
int __wrap_net__socket_listen(struct mosquitto__listener* listener)
{
   if (listener && listener->use_subject_as_username)
   {
      fputs("SharkSSL profile does not support use_subject_as_username\n", stderr);
      return MOSQ_ERR_NOT_SUPPORTED;
   }
   if (listener && (listener->tls_engine || listener->tls_engine_kpass_sha1 ||
                    listener->tls_keyform == mosq_k_engine))
   {
      fputs("SharkSSL profile requires PEM key files\n", stderr);
      return MOSQ_ERR_NOT_SUPPORTED;
   }
   if (listener && (listener->security_options.password_file || db.config->security_options.password_file))
   {
      fputs("SharkSSL certificate profile does not load password files\n", stderr);
      return MOSQ_ERR_NOT_SUPPORTED;
   }
   return __real_net__socket_listen(listener);
}
