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

/*
 * Seed the native SharkSSL random-number generator for the Windows and Linux
 * TLS examples. This shared startup file has no main function.
 *
 * What you learn: obtain unpredictable bytes from the operating system,
 * check that SharkSSL accepts them, and erase the temporary seed. The desktop
 * port uses the host clock for certificate dates; this function does not set
 * the clock. A board application supplies its own entropy and clock setup.
 */
#include "SharkSslOsslExample.h"
#include <SharkSSL.h>
#ifdef _WIN32
#include <bcrypt.h>
#else
#include <errno.h>
#include <sys/random.h>
#endif

/* Collect 48 bytes of operating-system entropy before any native TLS use.
   Return 1 only if collection and seeding succeed, otherwise 0. Erase the
   temporary seed on either path so it is not left on the application stack. */
int
SharkSslOsslExample_startup(void)
{
   U8 seed[48];
   int ok = 0;
#ifdef _WIN32
   if(BCryptGenRandom(NULL, seed, sizeof(seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
#else
   size_t used = 0;
   while(used < sizeof(seed))
   {
      ssize_t count = getrandom(seed + used, sizeof(seed) - used, 0);
      if(count < 0 && errno == EINTR)
      {
         continue;
      }
      if(count <= 0)
      {
         break;
      }
      used += (size_t)count;
   }
   if(used == sizeof(seed))
#endif
   {
      ok = sharkssl_entropyEx(seed, sizeof(seed)) == 0;
   }
   sharkssl_clear(seed, sizeof(seed));
   return ok;
}
