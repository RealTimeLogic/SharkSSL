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
 *   $Id: SharkSslOsslRand.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Native RNG compatibility wrapper.
 */

#include "SharkSslOsslHash.h"
#include <openssl/rand.h>

int
RAND_bytes_ex(OSSL_LIB_CTX* library, unsigned char* output, size_t size, unsigned int strength)
{
   U8 tail[4];
   size_t offset = 0;
   if (library || strength > 256 || (!output && size))
   {
      ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   /* Native seeding/reseeding is application-owned. Never manufacture entropy
      or treat uninitialized output as success. Generate only multiples of 4. */
   while (size - offset >= 4)
   {
      size_t count = size - offset;
      if (count > 65532)
      {
         count = 65532;
      }
      count &= ~(size_t)3;
      if (sharkssl_rng(output + offset, (U16)count))
      {
         SharkSslOsslHash_clear(output, size);
         ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
         return 0;
      }
      offset += count;
   }
   if (offset < size)
   {
      int rc = sharkssl_rng(tail, sizeof(tail));
      if (!rc)
      {
         memcpy(output + offset, tail, size - offset);
      }
      SharkSslOsslHash_clear(tail, sizeof(tail));
      if (rc)
      {
         SharkSslOsslHash_clear(output, size);
         ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
         return 0;
      }
   }
   return 1;
}

int
RAND_bytes(unsigned char* output, int size)
{
   if (size < 0)
   {
      ERR_raise(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   return RAND_bytes_ex(NULL, output, (size_t)size, 0);
}
