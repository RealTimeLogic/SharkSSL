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
 *   $Id: SharkPlugin.c 7280 2026-12-30 21:45:56Z wini $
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
