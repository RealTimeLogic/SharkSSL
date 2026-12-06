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
 *   $Id: SharkPlugin.c 7111 2026-12-06 22:04:33Z wini $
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

/* Register only the upstream X25519 exchange against the SharkSSL EVP adapter. */
#include <plugins/plugin.h>
#include "openssl_x_diffie_hellman.h"
#include <openssl/crypto.h>

static char* pluginName(plugin_t* plugin)
{
   (void)plugin;
   return "sharkssl";
}


static int pluginFeatures(plugin_t* plugin, plugin_feature_t** features)
{
   static plugin_feature_t list[] = {
      PLUGIN_REGISTER(KE, openssl_x_diffie_hellman_create),
      PLUGIN_PROVIDE(KE, CURVE_25519)
   };
   (void)plugin;
   *features = list;
   return countof(list);
}


static void destroyPlugin(plugin_t* plugin)
{
   free(plugin);
}


__attribute__((visibility("default"))) plugin_t* sharkssl_plugin_create(void)
{
   plugin_t* plugin;
   if (!OPENSSL_init_crypto(0, NULL))
   {
      return NULL;
   }
   plugin = calloc(1, sizeof(*plugin));
   if (plugin)
   {
      plugin->get_name = pluginName;
      plugin->get_features = pluginFeatures;
      plugin->destroy = destroyPlugin;
   }
   return plugin;
}
