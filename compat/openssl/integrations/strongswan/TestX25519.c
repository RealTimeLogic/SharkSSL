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
 *   $Id: TestX25519.c 7108 2026-12-06 13:55:16Z gianluca $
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

/* The same program also builds with system OpenSSL as the independent peer. */
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

enum { KEY_LEN = 32 };


static int readHex(const char* hex, unsigned char bytes[KEY_LEN])
{
   unsigned int value;
   if (!hex || strlen(hex) != 2 * KEY_LEN)
   {
      return 0;
   }
   for (size_t i = 0; i < KEY_LEN; i++)
   {
      if (sscanf(hex + i * 2, "%2x", &value) != 1)
      {
         return 0;
      }
      bytes[i] = (unsigned char)value;
   }
   return 1;
}


static void printHex(const unsigned char bytes[KEY_LEN])
{
   for (size_t i = 0; i < KEY_LEN; i++)
   {
      printf("%02x", bytes[i]);
   }
   puts("");
   fflush(stdout);
}


#if defined(SHARKSSL_OSSL_ENABLE_X25519) && SHARKSSL_OSSL_ENABLE_X25519
static int checkErrors(void)
{
   unsigned char raw[KEY_LEN] = {9}, output[KEY_LEN], sentinel[KEY_LEN];
   EVP_PKEY *key = NULL, *peer = NULL, *invalid = NULL;
   EVP_PKEY_CTX* ctx = NULL;
   size_t size = sizeof(output) - 1;
   int ok = 0;
   memset(sentinel, 0x5a, sizeof(sentinel));
   memcpy(output, sentinel, sizeof(output));
   key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, raw, sizeof(raw));
   peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, raw, sizeof(raw));
   ctx = EVP_PKEY_CTX_new(key, NULL);
   invalid = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, raw, size);
   if (!key || !peer || !ctx || invalid || EVP_PKEY_derive_set_peer(ctx, peer) ||
       EVP_PKEY_get_raw_public_key(key, output, &size) || EVP_PKEY_sign_init(ctx) ||
       !EVP_PKEY_derive_init(ctx) || EVP_PKEY_derive(ctx, output, &size) ||
       !EVP_PKEY_derive_set_peer(ctx, peer) || !EVP_PKEY_derive_set_peer(ctx, peer) ||
       EVP_PKEY_derive(ctx, output, &size) || memcmp(output, sentinel, sizeof(output)))
   {
      goto done;
   }
   size = sizeof(output);
   if (!EVP_PKEY_derive(ctx, output, &size) || size != sizeof(output))
   {
      goto done;
   }
   memset(raw, 0, sizeof(raw));
   EVP_PKEY_free(peer);
   peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, raw, sizeof(raw));
   memcpy(output, sentinel, sizeof(output));
   ok = peer && EVP_PKEY_derive_set_peer(ctx, peer) && !EVP_PKEY_derive(ctx, output, &size) &&
        !memcmp(output, sentinel, sizeof(output));
done:
   EVP_PKEY_CTX_free(ctx);
   EVP_PKEY_free(invalid);
   EVP_PKEY_free(peer);
   EVP_PKEY_free(key);
   return ok;
}
#endif


int main(int argc, char** argv)
{
   EVP_PKEY *key = NULL, *peer = NULL;
   EVP_PKEY_CTX *gen = NULL, *derive = NULL;
   unsigned char bytes[KEY_LEN], pub[KEY_LEN], secret[KEY_LEN];
   char line[2 * KEY_LEN + 2];
   size_t size = 0;
   int ok = 0;
   if (!OPENSSL_init_crypto(0, NULL))
   {
      goto done;
   }
   #if defined(SHARKSSL_OSSL_ENABLE_X25519) && SHARKSSL_OSSL_ENABLE_X25519
   if (argc == 2 && !strcmp(argv[1], "--check-errors"))
   {
      return checkErrors() ? 0 : 1;
   }
   #endif
   if (argc == 1)
   {
      gen = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
      if (!gen || EVP_PKEY_keygen_init(gen) != 1 || EVP_PKEY_keygen(gen, &key) != 1)
      {
         goto done;
      }
   }
   else if (argc == 3 && readHex(argv[1], bytes))
   {
      key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, bytes, sizeof(bytes));
   }
   if (!key || !EVP_PKEY_get_raw_public_key(key, NULL, &size) || size != KEY_LEN ||
       !EVP_PKEY_get_raw_public_key(key, pub, &size) || size != KEY_LEN)
   {
      goto done;
   }
   printHex(pub);
   if (argc == 1)
   {
      if (!fgets(line, sizeof(line), stdin))
      {
         goto done;
      }
      line[strcspn(line, "\n")] = 0;
   }
   if (!readHex(argc == 1 ? line : argv[2], bytes))
   {
      goto done;
   }
   peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, bytes, sizeof(bytes));
   derive = EVP_PKEY_CTX_new(key, NULL);
   if (!peer || !derive || EVP_PKEY_derive_init(derive) != 1 || EVP_PKEY_derive_set_peer(derive, peer) != 1)
   {
      goto done;
   }
   EVP_PKEY_free(key);
   key = NULL;
   EVP_PKEY_free(peer);
   peer = NULL;
   size = 0;
   if (EVP_PKEY_derive(derive, NULL, &size) != 1 || size != KEY_LEN ||
       EVP_PKEY_derive(derive, secret, &size) != 1 || size != KEY_LEN)
   {
      goto done;
   }
   printHex(secret);
   ok = 1;
done:
   OPENSSL_cleanse(secret, sizeof(secret));
   OPENSSL_cleanse(bytes, sizeof(bytes));
   EVP_PKEY_CTX_free(derive);
   EVP_PKEY_CTX_free(gen);
   EVP_PKEY_free(peer);
   EVP_PKEY_free(key);
   return ok ? 0 : 1;
}
