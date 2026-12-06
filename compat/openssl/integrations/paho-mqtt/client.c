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
 *   $Id$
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

/* Publish a numbered MQTT 3.1.1 message every two seconds over verified TLS. */
#include <MQTTClient.h>
#include "MQTTTime.h"
#ifdef __ZEPHYR__
#include "Log.h"
#endif
#include <openssl/rand.h>
#include "SharkSslOsslExample.h"
#include "CA-list.h" /* Default trust anchors shared with native SharkSSL examples. */
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#include <unistd.h>
#endif

static volatile sig_atomic_t stopRequested;

#ifndef __ZEPHYR__
static void requestStop(int signalNumber)
{
   (void)signalNumber;
   stopRequested = 1;
}
#endif

static int mqttOK(const char* operation, int status)
{
   if(status == MQTTCLIENT_SUCCESS)
      return 1;
   fprintf(stderr, "%s failed (%d): %s\n", operation, status, MQTTClient_strerror(status));
   return 0;
}

static int tlsError(const char* text, size_t length, void* context)
{
   (void)context;
   return fwrite(text, 1, length, stderr) == length;
}

int main(int argc, char** argv)
{
   const char* broker = argc > 1 ? argv[1] : "ssl://broker.emqx.io:8883";
   MQTTClient_init_options init = MQTTClient_init_options_initializer;
   MQTTClient_connectOptions options = MQTTClient_connectOptions_initializer;
   MQTTClient_SSLOptions tls = MQTTClient_SSLOptions_initializer;
   MQTTClient client = NULL;
   unsigned long sequence = 1;
   MQTTClient_deliveryToken token;
   uint64_t nonce;
   char clientId[24], topic[48], payload[64];

   if(argc > 3 || strncmp(broker, "ssl://", 6) || !broker[6])
   {
      fprintf(stderr, "Usage: %s [ssl://broker:port [ca.pem]]\n", argv[0]);
      return 2;
   }
   /* Seed SharkSSL before Paho starts. Use a fresh ID and topic for each run. */
   if(!SharkSslOsslExample_startup() || RAND_bytes((unsigned char*)&nonce, sizeof(nonce)) != 1)
   {
      fprintf(stderr, "Cannot initialize TLS randomness\n");
      return 1;
   }
   snprintf(clientId, sizeof(clientId), "shark-%016" PRIx64, nonce);
   snprintf(topic, sizeof(topic), "sharkssl/example/%s", clientId);

#ifdef __ZEPHYR__
   /* Paho v1.3.14 allocates this ring even in high-performance builds. */
   trace_settings.max_trace_entries = 1;
#else
   signal(SIGINT, requestStop);
#endif
   MQTTClient_global_init(&init);
   if(!mqttOK("Create client", MQTTClient_create(&client, broker, clientId,
                                                 MQTTCLIENT_PERSISTENCE_NONE, NULL)))
      return 1;
   options.MQTTVersion = MQTTVERSION_3_1_1;
   options.connectTimeout = 10;
   options.ssl = &tls;
   tls.enableServerCertAuth = 1;
   tls.verify = 1; /* Check the broker hostname as well as its certificate chain. */
   tls.trustStore = argc == 3 ? argv[2] : NULL;
   tls.ssl_error_cb = tlsError;

   if(!mqttOK("Connect", MQTTClient_connect(client, &options)))
   {
      MQTTClient_destroy(&client);
      return 1;
   }
   printf("Connected to %s\nTopic: %s\n", broker, topic);
   while(!stopRequested)
   {
      START_TIME_TYPE started = MQTTTime_start_clock();
      int length = snprintf(payload, sizeof(payload), "Hello from Paho and SharkSSL #%lu", sequence);
      if(mqttOK("Publish", MQTTClient_publish(client, topic, length, payload, 1, 0, &token)) &&
         mqttOK("Wait for PUBACK", MQTTClient_waitForCompletion(client, token, 10000)))
      {
         printf("Published: %s\n", payload);
         fflush(stdout);
         ++sequence;
         /* Service the synchronous client until the next publish is due. */
         while(!stopRequested && MQTTTime_elapsed(started) < 2000)
            MQTTClient_yield();
         continue;
      }

      /* A lost acknowledgement can mean the broker already has this message.
         Keep its number when retrying after a connection loss. */
      if(MQTTClient_isConnected(client))
         MQTTClient_disconnect(client, 1000);
      do
      {
#ifdef _WIN32
         Sleep(2000);
#else
         sleep(2);
#endif
      } while(!stopRequested && !mqttOK("Reconnect", MQTTClient_connect(client, &options)));
   }
   if(MQTTClient_isConnected(client))
      MQTTClient_disconnect(client, 1000);
   MQTTClient_destroy(&client);
   return 0;
}
