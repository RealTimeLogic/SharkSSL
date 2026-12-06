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
 *   $Id: aes.h 7111 2026-12-06 22:04:33Z wini $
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

#ifndef SHARKSSL_OPENSSL_AES_H
#define SHARKSSL_OPENSSL_AES_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#include <SharkSslCrypto.h>
typedef SharkSslAesCtx AES_KEY;
static inline int AES_set_encrypt_key(const unsigned char* input, int bits, AES_KEY* key)
{
   if (!input || !key)
   {
      return -1;
   }
   if (bits != 128 && bits != 256
#if SHARKSSL_USE_AES_192
       && bits != 192
#endif
      )
   {
      return -2;
   }
   SharkSslAesCtx_constructor(key, SharkSslAesCtx_Encrypt, input, (U8)(bits / 8));
   return 0;
}
static inline void AES_encrypt(const unsigned char* input, unsigned char* output, const AES_KEY* key)
{
   SharkSslAesCtx_encrypt((SharkSslAesCtx*)key, (U8*)input, output);
}
#endif
#endif
