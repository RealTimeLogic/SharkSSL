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
 *   $Id: SharkSslOsslSshRsa.c 7111 2026-12-06 22:04:33Z wini $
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

#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#include "SharkSslOsslSshRsa.h"
#include "SharkSslOsslDer.h"
#include "SharkSslOsslTls.h"
#include "SharkSslCert.h"
#include "psa/SharkSslPSAInternal.h"
#include <SharkSslASN1.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

enum
{
   SSH_RSA_EXPONENT_BYTES = 4,
   SSH_RSA_VECTOR_HEADER = 8 + SSH_RSA_EXPONENT_BYTES
};

RSA* RSA_new(void)
{
   RSA* rsa = OPENSSL_zalloc(sizeof(*rsa));
   if (rsa)
   {
      rsa->references = 1;
   }
   return rsa;
}


void RSA_free(RSA* rsa)
{
   if (rsa && SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, -1) == 0)
   {
      for (int i = 0; i < SSH_RSA_COMPONENTS; i++)
      {
         BN_clear_free(rsa->field[i]);
      }
      OPENSSL_clear_free(rsa, sizeof(*rsa));
   }
}


static void replace(RSA* rsa, int index, BIGNUM* value)
{
   if (value && value != rsa->field[index])
   {
      BN_clear_free(rsa->field[index]);
      rsa->field[index] = value;
      rsa->revision++;
   }
}


int RSA_set0_key(RSA* rsa, BIGNUM* n, BIGNUM* e, BIGNUM* d)
{
   if (!rsa || (!n && !rsa->field[SSH_RSA_N]) || (!e && !rsa->field[SSH_RSA_E]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_N, n);
   replace(rsa, SSH_RSA_E, e);
   replace(rsa, SSH_RSA_D, d);
   return 1;
}


int RSA_set0_factors(RSA* rsa, BIGNUM* p, BIGNUM* q)
{
   if (!rsa || (!p && !rsa->field[SSH_RSA_P]) || (!q && !rsa->field[SSH_RSA_Q]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_P, p);
   replace(rsa, SSH_RSA_Q, q);
   return 1;
}


int RSA_set0_crt_params(RSA* rsa, BIGNUM* dp, BIGNUM* dq, BIGNUM* iq)
{
   if (!rsa || (!dp && !rsa->field[SSH_RSA_DP]) || (!dq && !rsa->field[SSH_RSA_DQ]) ||
       (!iq && !rsa->field[SSH_RSA_QINV]))
   {
      return 0;
   }
   replace(rsa, SSH_RSA_DP, dp);
   replace(rsa, SSH_RSA_DQ, dq);
   replace(rsa, SSH_RSA_QINV, iq);
   return 1;
}


void RSA_get0_key(const RSA* rsa, const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
{
   if (n)
   {
      *n = rsa ? rsa->field[SSH_RSA_N] : NULL;
   }
   if (e)
   {
      *e = rsa ? rsa->field[SSH_RSA_E] : NULL;
   }
   if (d)
   {
      *d = rsa ? rsa->field[SSH_RSA_D] : NULL;
   }
}


void RSA_get0_factors(const RSA* rsa, const BIGNUM** p, const BIGNUM** q)
{
   if (p)
   {
      *p = rsa ? rsa->field[SSH_RSA_P] : NULL;
   }
   if (q)
   {
      *q = rsa ? rsa->field[SSH_RSA_Q] : NULL;
   }
}


void RSA_get0_crt_params(const RSA* rsa, const BIGNUM** dp, const BIGNUM** dq, const BIGNUM** iq)
{
   if (dp)
   {
      *dp = rsa ? rsa->field[SSH_RSA_DP] : NULL;
   }
   if (dq)
   {
      *dq = rsa ? rsa->field[SSH_RSA_DQ] : NULL;
   }
   if (iq)
   {
      *iq = rsa ? rsa->field[SSH_RSA_QINV] : NULL;
   }
}


int RSA_blinding_on(RSA* rsa, BN_CTX* ctx)
{
   (void)ctx;
   /* The native private operation blinds every operation with the public exponent. */
   return rsa && rsa->field[SSH_RSA_E] && BN_num_bits(rsa->field[SSH_RSA_E]) > 1 && RAND_status();
}


static int componentWidth(int index, int modulus)
{
   if (index == SSH_RSA_E)
   {
      return SSH_RSA_EXPONENT_BYTES;
   }
   return index == SSH_RSA_N || index == SSH_RSA_D ? modulus : modulus / 2;
}


/* Validate the complete PKCS#1 tuple before building the native CRT vector.
   The native representation deliberately omits d. OpenSSH needs d again
   when it shields and unshields a key, so RSA retains its owned components. */
SharkSslKey SharkSslOsslRsa_native(const RSA* rsa, U16* size)
{
   static const U8 zero = 0;
   const int priv = rsa && rsa->field[SSH_RSA_D] != NULL;
   const int count = priv ? SSH_RSA_COMPONENTS : 2;
   int width = rsa ? BN_num_bytes(rsa->field[SSH_RSA_N]) : 0;
   if (!rsa ||
       (width != SHARKSSL_PSA_RSA_MIN_MODULUS_LENGTH && width != SHARKSSL_PSA_RSA_MAX_MODULUS_LENGTH &&
        (priv || width != SHARKSSL_PSA_RSA_PUBLIC_MAX_MODULUS_LENGTH)))
   {
      return NULL;
   }
   size_t capacity = 32, bits = 0;
   for (int i = 0; i < count; i++)
   {
      const BIGNUM* v = rsa->field[i];
      if (!v || !v->length || v->length > componentWidth(i, width))
      {
         return NULL;
      }
      capacity += (size_t)v->length + 5;
   }
   U8* der = OPENSSL_malloc(capacity);
   if (!der)
   {
      return NULL;
   }
   SharkSslASN1Create seq;
   SharkSslASN1Create_constructor(&seq, der, (int)capacity);
   int ok = 1;
   for (int i = count - 1; i >= 0 && ok; --i)
   {
      const BIGNUM* v = rsa->field[i];
      ok = !SharkSslASN1Create_int(&seq, v->data, v->length);
   }
   if (priv && ok)
   {
      ok = !SharkSslASN1Create_int(&seq, &zero, 1);
   }
   psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
   attributes.type = priv ? PSA_KEY_TYPE_RSA_KEY_PAIR : PSA_KEY_TYPE_RSA_PUBLIC_KEY;
   ok = ok && !SharkSslASN1Create_length(&seq, SharkSslASN1Create_getLen(&seq)) &&
        !SharkSslASN1Create_sequence(&seq) &&
        sharkssl_psa_RSA_validate(seq.ptr, &bits, &attributes,
                                  (size_t)SharkSslASN1Create_getLen(&seq)) == PSA_SUCCESS;
   OPENSSL_clear_free(der, capacity);
   if (!ok)
   {
      return NULL;
   }
   *size = (U16)(SSH_RSA_VECTOR_HEADER + width + (priv ? (SSH_RSA_COMPONENTS - SSH_RSA_P) * (width / 2) : 0));
   U8* key = baMalloc(*size);
   if (!key)
   {
      return NULL;
   }
   memset(key, 0, *size);
   key[0] = 0x30;
   key[1] = 0x82;
   key[4] = priv ? 0 : SHARKSSL_EXPLEN_PUBLIC_KEY;
   key[5] = SSH_RSA_EXPONENT_BYTES;
   key[6] = (U8)(width >> 8);
   key[7] = (U8)width;
   memcpy(key + SSH_RSA_VECTOR_HEADER - rsa->field[SSH_RSA_E]->length, rsa->field[SSH_RSA_E]->data,
          (size_t)rsa->field[SSH_RSA_E]->length);
   memcpy(key + SSH_RSA_VECTOR_HEADER, rsa->field[SSH_RSA_N]->data, (size_t)width);
   U8* end = key + SSH_RSA_VECTOR_HEADER + width;
   for (int i = SSH_RSA_P; priv && i < SSH_RSA_COMPONENTS; i++)
   {
      end += width / 2;
      memcpy(end - rsa->field[i]->length, rsa->field[i]->data, (size_t)rsa->field[i]->length);
   }
   return key;
}


RSA* SharkSslOsslRsa_readPem(const char* pem)
{
   BIO* bio = BIO_new_mem_buf(pem, -1);
   char *name = NULL, *header = NULL;
   U8* der = NULL;
   long length = 0;
   RSA* rsa = NULL;
   if (!PEM_read_bio(bio, &name, &header, &der, &length))
   {
      goto done;
   }
   DerView data = {der, (size_t)length}, seq, version;
   if (!takeElement(&data, 0x30, &seq) || data.len || !takeElement(&seq, 2, &version) || version.len != 1 ||
       version.data[0])
   {
      goto done;
   }
   if (!strcmp(name, "PRIVATE KEY"))
   {
      DerView alg, oid, param, inner;
      if (!takeElement(&seq, 0x30, &alg) || !takeElement(&alg, 6, &oid) ||
          oid.len != sizeof(sharkssl_oid_rsaEncryption) ||
          memcmp(oid.data, sharkssl_oid_rsaEncryption, oid.len) ||
          (alg.len && (!takeElement(&alg, 5, &param) || param.len || alg.len)) ||
          !takeElement(&seq, 4, &inner) || seq.len || !takeElement(&inner, 0x30, &seq) || inner.len ||
          !takeElement(&seq, 2, &version) || version.len != 1 || version.data[0])
      {
         goto done;
      }
   }
   else if (strcmp(name, "RSA PRIVATE KEY"))
   {
      goto done;
   }
   rsa = RSA_new();
   for (int i = 0; rsa && i < SSH_RSA_COMPONENTS; i++)
   {
      DerView integer;
      if (!takeElement(&seq, 2, &integer) || !integer.len ||
          integer.len > SHARKSSL_PSA_RSA_PUBLIC_MAX_MODULUS_LENGTH + 1 || (integer.data[0] & 0x80))
      {
         goto invalid;
      }
      if (integer.len > 1 && !integer.data[0])
      {
         if (!(integer.data[1] & 0x80))
         {
            goto invalid;
         }
         integer.data++;
         integer.len--;
      }
      rsa->field[i] = BN_bin2bn(integer.data, (int)integer.len, NULL);
      if (!rsa->field[i])
      {
         goto invalid;
      }
   }
   if (!seq.len)
   {
      goto done;
   }
invalid:
   RSA_free(rsa);
   rsa = NULL;
done:
   BIO_free(bio);
   OPENSSL_free(name);
   OPENSSL_free(header);
   OPENSSL_clear_free(der, (size_t)length);
   return rsa;
}
#endif
