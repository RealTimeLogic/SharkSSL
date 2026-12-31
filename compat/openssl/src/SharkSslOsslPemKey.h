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
 *   $Id: SharkSslOsslPemKey.h 7280 2026-12-30 21:45:56Z wini $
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

/*
 *   Shared PEM private-key password handling.
 */

#ifndef _SharkSslOsslPemKey_h
#define _SharkSslOsslPemKey_h
#include "SharkSslOsslPort.h"
#include <openssl/types.h>
#include <SharkSSL.h>
#include <SharkSslCrypto.h>

/* Shared by the independently selectable TLS and EVP key loaders. Only a
   PKCS#8 encrypted envelope may obtain a password. With a callback, the
   returned bytes need no terminator and may contain embedded NULs. */
static sharkssl_PEM_RetVal
SharkSslOsslPem_readKey(const char* pem, pem_password_cb* cb, void* arg,
                        SharkSslCert* key)
{
#if SHARKSSL_ENABLE_ENCRYPTED_PKCS8_SUPPORT
   static const char encrypted[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
   const char* begin = strstr(pem, "-----BEGIN ");
   if (begin && !strncmp(begin, encrypted, sizeof(encrypted) - 1) &&
       (begin[sizeof(encrypted) - 1] == '\r' || begin[sizeof(encrypted) - 1] == '\n'))
   {
      *key = NULL;
      if (cb)
      {
         enum { capacity = 1024 };
         char* password = (char*)SHARKSSL_OSSL_MALLOC(capacity);
         sharkssl_PEM_RetVal result = SHARKSSL_PEM_KEY_PASSPHRASE_REQUIRED;
         int length;
         if (!password)
         {
            return SHARKSSL_PEM_ALLOCATION_ERROR;
         }
         length = cb(password, capacity, 0, arg);
         if (length >= 0 && length <= capacity)
         {
            result = sharkssl_PEMEx(NULL, begin, password, key, (U16)length);
         }
         sharkssl_clear(password, capacity);
         SHARKSSL_OSSL_FREE(password);
         return result;
      }
      return sharkssl_PEM(NULL, begin, (const char*)arg, key);
   }
#else
   (void)cb;
   (void)arg;
#endif
   return sharkssl_PEM(NULL, pem, NULL, key);
}
#endif
