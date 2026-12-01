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
 *   $Id: runtime.c 7039 2026-11-30 20:47:43Z wini $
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
#include "selib.h"
#include "example-runtime.h"
#include <psa/crypto.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/sntp.h>
#include <zephyr/sys/printk.h>

static U32 utcBase;
static int64_t utcUptime;

U32 baGetUnixTime(void)
{
   baAssert(utcBase != 0);
   return utcBase + (U32)((k_uptime_get() - utcUptime) / 1000);
}

static int initClock(void)
{
   const char* servers[] = {
      "time.cloudflare.com", "pool.ntp.org"
   };
   struct sntp_time now;
#ifdef CERTCHECK_TEST_HOST
   struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(9123) };
   zsock_inet_pton(AF_INET, CERTCHECK_TEST_HOST, &addr.sin_addr);
   if (!sntp_simple_addr((struct sockaddr*)&addr, sizeof(addr), 5000, &now) &&
       now.seconds > 1767225600ULL && now.seconds < UINT32_MAX)
   {
      utcBase = (U32)now.seconds;
      utcUptime = k_uptime_get();
      printk("CLOCK PASS server=local-test unix=%u\n", utcBase);
      return 0;
   }
#endif
   for (size_t i = 0; i < ARRAY_SIZE(servers); ++i)
   {
      int rc = sntp_simple(servers[i], 10000, &now);
      if (!rc && now.seconds > 1767225600ULL && now.seconds < UINT32_MAX)
      {
         utcBase = (U32)now.seconds;
         utcUptime = k_uptime_get();
         printk("CLOCK PASS server=%s unix=%u\n", servers[i], utcBase);
         return 0;
      }
      printk("Clock source %s failed: %d\n", servers[i], rc);
   }
   return -1;
}

int sharksslExampleInit(void)
{
   uint8_t random[32];
   psa_status_t status;
   status = psa_crypto_init();
   printk("PSA_INIT %s status=%d\n", status ? "FAIL" : "PASS", (int)status);
   if (status != PSA_SUCCESS)
      return 1;
   status = psa_generate_random(random, sizeof(random));
   printk("PSA_RANDOM %s status=%d\n", status ? "FAIL" : "PASS", (int)status);
   if (status != PSA_SUCCESS)
      return 1;
   if (initClock())
   {
      printk("No initialized UTC clock\n");
      return 1;
   }
   return 0;
}
