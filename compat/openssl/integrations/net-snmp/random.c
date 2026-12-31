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
 *   $Id: random.c 7280 2026-12-30 21:45:56Z wini $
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

/* sc_random assumes RAND_bytes succeeds and ignores its return value.
   End the client if system seeding or generation fails. */
#include "SharkSslOsslExample.h"
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int seeded;

static void seed(void)
{
   seeded = SharkSslOsslExample_startup();
}

int NetSnmp_random(unsigned char *out, size_t length)
{
   if(pthread_once(&once, seed) || !seeded ||
      !SharkSslOssl_RAND_bytes_ex(NULL, out, length, 0))
   {
      fputs("snmpget: SharkSSL random generation failed\n", stderr);
      exit(EXIT_FAILURE);
   }
   return 1;
}
