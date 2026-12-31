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
 *   $Id: aes.h 7280 2026-12-30 21:45:56Z wini $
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
