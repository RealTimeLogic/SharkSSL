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
 *   $Id: VerifyBundle.c 7105 2026-12-06 07:48:19Z gianluca $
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
/* Compare the detached CMS and the validated certificate path using either
   SharkSSL or OpenSSL. Run with a plain RAUC bundle and a local PEM keyring. */
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

static int codeSigning(const X509_PURPOSE* purpose, const X509* cert, int ca)
{
   X509* x = (X509*)cert;
   uint32_t flags = X509_get_extension_flags(x);
   uint32_t eku = X509_get_extended_key_usage(x);
   (void)purpose;
   if (ca)
   {
      return X509_check_ca(x) && (!(flags & EXFLAG_XKUSAGE) || (eku & XKU_CODE_SIGN));
   }
   return (flags & EXFLAG_XKUSAGE) && (eku & XKU_CODE_SIGN) &&
          (!(flags & EXFLAG_KUSAGE) || (X509_get_key_usage(x) & KU_DIGITAL_SIGNATURE));
}

static int verify(const unsigned char* bytes, int length, int signature, X509_STORE* store)
{
   BIO* encoded = BIO_new_mem_buf(bytes + length, signature);
   BIO* content = BIO_new_mem_buf(bytes, length);
   CMS_ContentInfo* cms = encoded ? d2i_CMS_bio(encoded, NULL) : NULL;
   STACK_OF(X509)* signers = NULL;
   STACK_OF(X509)* untrusted = NULL;
   STACK_OF(X509)* path = NULL;
   X509_STORE_CTX* ctx = X509_STORE_CTX_new();
   int result = 1;
   if (!cms || !content || !ctx || CMS_is_detached(cms) != 1 ||
       CMS_verify(cms, NULL, store, content, NULL, CMS_BINARY | CMS_DETACHED) != 1)
   {
      goto done;
   }
   signers = CMS_get0_signers(cms);
   untrusted = CMS_get1_certs(cms);
   if (sk_X509_num(signers) != 1 || !untrusted ||
       X509_STORE_CTX_init(ctx, store, sk_X509_value(signers, 0), untrusted) != 1 ||
       X509_verify_cert(ctx) != 1)
   {
      goto done;
   }
   path = X509_STORE_CTX_get1_chain(ctx);
   if (sk_X509_num(path) < 1 || X509_cmp(sk_X509_value(signers, 0), sk_X509_value(path, 0)))
   {
      goto done;
   }
   result = 0;
done:
   X509_STORE_CTX_free(ctx);
   sk_X509_pop_free(untrusted, X509_free);
   sk_X509_free(signers);
   CMS_ContentInfo_free(cms);
   BIO_free(content);
   BIO_free(encoded);
   /* get1_chain must own its references after releasing the CMS and context. */
   for (int i = 0; result == 0 && i < sk_X509_num(path); i++)
   {
      unsigned char digest[32];
      unsigned int n = 0;
      if (!X509_digest(sk_X509_value(path, i), EVP_sha256(), digest, &n) || n != sizeof(digest))
      {
         result = 2;
         break;
      }
      for (unsigned int j = 0; j < n; j++)
      {
         printf("%02x", digest[j]);
      }
      putchar('\n');
   }
   sk_X509_pop_free(path, X509_free);
   return result;
}

int main(int argc, char** argv)
{
   X509_STORE* store = NULL;
   unsigned char* bytes = NULL;
   FILE* file = NULL;
   int result = 2;
   long size;
   uint64_t signature = 0;
   if (argc != 4 || (strcmp(argv[3], "codesign") && strcmp(argv[3], "default")))
   {
      return 2;
   }
   file = fopen(argv[1], "rb");
   store = X509_STORE_new();
   if (!file || !store || !X509_STORE_load_locations(store, argv[2], NULL) || fseek(file, 0, SEEK_END) ||
       (size = ftell(file)) <= 8 || size > INT_MAX || fseek(file, 0, SEEK_SET))
   {
      goto done;
   }
   if (!strcmp(argv[3], "codesign"))
   {
      int id = X509_PURPOSE_get_count() + 1;
      if (!X509_PURPOSE_add(id, X509_TRUST_OBJECT_SIGN, 0, codeSigning, "Code signing", "codesign-rauc",
                            NULL) ||
          !X509_STORE_set_purpose(store, id))
      {
         goto done;
      }
   }
   bytes = malloc((size_t)size);
   if (!bytes || fread(bytes, 1, (size_t)size, file) != (size_t)size)
   {
      goto done;
   }
   for (long i = size - 8; i < size; i++)
   {
      signature = (signature << 8) | bytes[i];
   }
   if (signature && signature < (uint64_t)size - 8)
   {
      result = verify(bytes, (int)size - 8 - (int)signature, (int)signature, store);
   }
done:
   X509_STORE_free(store);
   free(bytes);
   if (file)
   {
      fclose(file);
   }
   return result;
}
