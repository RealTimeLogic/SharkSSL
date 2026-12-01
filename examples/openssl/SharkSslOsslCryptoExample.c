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
 *   $Id: SharkSslOsslCryptoExample.c 7050 2026-12-01 19:13:16Z wini $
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

/* [crypto-example] */
/*
 * Hash a message with SHA-256, authenticate it with a hash-based message
 * authentication code (HMAC), and derive key bytes with the HMAC-based key
 * derivation function (HKDF). EVP is the OpenSSL-style high-level interface
 * used for these operations.
 *
 * What you learn: select an algorithm, configure its working context, check
 * output lengths and release both objects. The examples distinguish a hash
 * from authentication with a shared secret and a key derived for one purpose.
 * Fixed keys and printed results are demonstration data, not application keys.
 */
/* OpenSSL compatibility guide for SharkSSL
 * https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html
 */
#include "SharkSslOsslExample.h"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <string.h>

/* Calculate and display three results from fixed demonstration inputs.
   Return 0 when all operations succeed, or report the failed operation and
   return 1. A common cleanup path also releases partially created objects. */
int main(void)
{
   const unsigned char message[] = "abc";
   /* Fixed inputs make this demonstration repeatable. A real application
      needs a secret key; the salt and purpose label need not be secret. */
   unsigned char key[] = "example key";
   unsigned char salt[] = "example salt";
   unsigned char info[] = "example context";
   char digestName[] = "SHA256";
   /* SHA-256 and its HMAC produce 32 bytes. HKDF can derive other lengths;
      this example requests 32 bytes so all three operations reuse a buffer. */
   unsigned char output[32];
   unsigned int digestSize = 0;
   size_t macSize = 0;
   OSSL_PARAM params[5];
   EVP_MD* digest = NULL;
   EVP_MD_CTX* digestCtx = NULL;
   EVP_MAC* mac = NULL;
   EVP_MAC_CTX* macCtx = NULL;
   EVP_KDF* kdf = NULL;
   EVP_KDF_CTX* kdfCtx = NULL;
   const char* operation = "SHA-256";
   int result = 1;

   /* The descriptor selects SHA-256; the context holds the running hash.
      They are separate objects because many operations can use the same
      algorithm. NULL selects the adapter's built-in algorithm lookup, with
      no custom library context or properties. Fetch gives us a reference
      that we must release later.
      Hash only the message bytes, excluding the C string terminator. */
   digest = EVP_MD_fetch(NULL, digestName, NULL);
   digestCtx = EVP_MD_CTX_new();
   if (!digest || !digestCtx || !EVP_DigestInit_ex2(digestCtx, digest, NULL) ||
       !EVP_DigestUpdate(digestCtx, message, sizeof(message) - 1) ||
       !EVP_DigestFinal_ex(digestCtx, output, &digestSize) || digestSize != sizeof(output))
   {
      goto done;
   }
   SharkSslOsslExample_hex("SHA256", output, digestSize);

   /* A plain hash has no secret: anyone can recompute it after changing a
      message. HMAC also requires the shared key, so a receiver with that
      key can detect unauthorized changes. It does not encrypt the message. */
   operation = "HMAC-SHA256";
   mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
   macCtx = mac ? EVP_MAC_CTX_new(mac) : NULL;
   /* Select the hash explicitly so both ends calculate the same HMAC.
      A string length of zero means digestName is null-terminated. The end
      marker is required because the API receives no parameter-array length. */
   params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digestName, 0);
   params[1] = OSSL_PARAM_construct_end();
   /* Supply the key for this operation instead of relying on saved state
      from an earlier message. Check the output length before displaying it. */
   if (!macCtx || !EVP_MAC_init(macCtx, key, sizeof(key) - 1, params) ||
       !EVP_MAC_update(macCtx, message, sizeof(message) - 1) ||
       !EVP_MAC_final(macCtx, output, &macSize, sizeof(output)) || macSize != sizeof(output))
   {
      goto done;
   }
   SharkSslOsslExample_hex("HMAC", output, macSize);

   /* HKDF derives key bytes from a secret. Its default mode first mixes the
      input secret with the salt, then expands the result to the requested
      length. The info label separates uses: choose different labels when
      deriving keys for different purposes from the same secret. */
   operation = "HKDF-SHA256";
   kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
   kdfCtx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
   params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digestName, 0);
   /* Keys, salt and info are byte sequences, so supply explicit lengths.
      Their storage must stay valid while the derivation uses this list. */
   params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, sizeof(key) - 1);
   params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt) - 1);
   params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(info) - 1);
   params[4] = OSSL_PARAM_construct_end();
   if (!kdfCtx || !EVP_KDF_derive(kdfCtx, output, sizeof(output), params))
   {
      goto done;
   }
   /* Printing makes this fixed-input demonstration visible. A production
      derived key is secret and must not be written to diagnostic output. */
   SharkSslOsslExample_hex("HKDF", output, sizeof(output));
   result = 0;
done:
   if (result)
   {
      SharkSslOsslExample_error(operation);
   }
   /* One cleanup path handles success and partial setup. Release each
      working context, then our algorithm reference, to avoid leaks when
      these operations are reused in a long-running application. These free
      functions accept NULL for objects that were never created. */
   EVP_KDF_CTX_free(kdfCtx);
   EVP_KDF_free(kdf);
   EVP_MAC_CTX_free(macCtx);
   EVP_MAC_free(mac);
   EVP_MD_CTX_free(digestCtx);
   EVP_MD_free(digest);
   return result;
}
/* [crypto-example] */
