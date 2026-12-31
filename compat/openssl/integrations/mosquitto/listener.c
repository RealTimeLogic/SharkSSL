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
 *   $Id: listener.c 7280 2026-12-30 21:45:56Z wini $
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
