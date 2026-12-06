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
 *   $Id: SharkSslOsslSshBn.c 7111 2026-12-06 22:04:33Z wini $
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
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include "SharkSslBigInt.h"
#include <string.h>

#define SSH_BN_MAX_BYTES 2048
struct SharkSslOsslBnCtx
{
   int reserved;
};

BIGNUM* BN_new(void)
{
   return OPENSSL_zalloc(sizeof(BIGNUM));
}


void BN_clear_free(BIGNUM* value)
{
   if (value)
   {
      OPENSSL_clear_free((void*)value->data, (size_t)value->length);
      OPENSSL_clear_free(value, sizeof(*value));
   }
}


static void replaceBytes(BIGNUM* value, unsigned char* bytes, int length)
{
   OPENSSL_clear_free((void*)value->data, (size_t)value->length);
   value->data = bytes;
   value->length = length;
}


BIGNUM* BN_bin2bn(const unsigned char* bytes, int length, BIGNUM* out)
{
   if (length < 0 || length > SSH_BN_MAX_BYTES || (!bytes && length))
   {
      return NULL;
   }
   while (length && *bytes == 0)
   {
      bytes++;
      length--;
   }
   unsigned char* copy = length ? OPENSSL_memdup(bytes, (size_t)length) : NULL;
   if (length && !copy)
   {
      return NULL;
   }
   if (!out)
   {
      out = BN_new();
   }
   if (!out)
   {
      OPENSSL_clear_free(copy, (size_t)length);
      return NULL;
   }
   replaceBytes(out, copy, length);
   return out;
}


BIGNUM* BN_copy(BIGNUM* out, const BIGNUM* value)
{
   return out && value ? BN_bin2bn(value->data, value->length, out) : NULL;
}


BIGNUM* BN_dup(const BIGNUM* v)
{
   return v ? BN_bin2bn(v->data, v->length, NULL) : NULL;
}


const BIGNUM* BN_value_one(void)
{
   static const unsigned char byte = 1;
   static const BIGNUM one = {&byte, 1, 0};
   return &one;
}


int BN_set_word(BIGNUM* v, unsigned long word)
{
   unsigned char bytes[sizeof(word)];
   for (size_t i = sizeof(word); i > 0; --i)
   {
      bytes[i - 1] = (unsigned char)word;
      word >>= 8;
   }
   return v && BN_bin2bn(bytes, (int)sizeof(bytes), v);
}


int BN_num_bits(const BIGNUM* v)
{
   for (int i = 0; v && i < v->length; ++i)
   {
      unsigned byte = v->data[i];
      if (byte)
      {
         int bits = (v->length - i - 1) * 8;
         while (byte)
         {
            bits++;
            byte >>= 1;
         }
         return bits;
      }
   }
   return 0;
}


int BN_bn2bin(const BIGNUM* v, unsigned char* out)
{
   int n = BN_num_bytes(v);
   if (n && out)
   {
      memcpy(out, v->data + v->length - n, (size_t)n);
   }
   return n;
}


int BN_cmp(const BIGNUM* a, const BIGNUM* b)
{
   int an = BN_num_bytes(a), bn = BN_num_bytes(b);
   if (an != bn)
   {
      return an > bn ? 1 : -1;
   }
   int order = an ? memcmp(a->data + a->length - an, b->data + b->length - bn, (size_t)an) : 0;
   return (order > 0) - (order < 0);
}


int BN_is_bit_set(const BIGNUM* v, int bit)
{
   return v && bit >= 0 && bit / 8 < v->length && (v->data[v->length - 1 - bit / 8] & (1u << (bit % 8)));
}


BN_CTX* BN_CTX_new(void)
{
   return OPENSSL_zalloc(sizeof(BN_CTX));
}
void BN_CTX_free(BN_CTX* ctx)
{
   OPENSSL_free(ctx);
}
void BN_set_flags(BIGNUM* v, int flags)
{
   if (v)
   {
      v->type |= (unsigned char)(flags & BN_FLG_CONSTTIME);
   }
}


int BN_sub(BIGNUM* out, const BIGNUM* a, const BIGNUM* b)
{
   if (!out || !a || !b)
   {
      return 0;
   }
   int n = a->length > b->length ? a->length : b->length;
   unsigned char* bytes = n ? OPENSSL_malloc((size_t)n) : NULL;
   if (n && !bytes)
   {
      return 0;
   }
   unsigned borrow = 0;
   for (int i = 0; i < n; i++)
   {
      unsigned x = i < a->length ? a->data[a->length - 1 - i] : 0;
      unsigned y = i < b->length ? b->data[b->length - 1 - i] : 0;
      bytes[n - 1 - i] = (unsigned char)(x - y - borrow);
      borrow = x < y + borrow;
   }
   if (borrow)
   {
      OPENSSL_clear_free(bytes, (size_t)n);
      return 0;
   }
   replaceBytes(out, bytes, n);
   return 1;
}


static void loadWords(SharkSslBigInt* n, SharkSslBigIntWord* words, int width, const BIGNUM* value)
{
   SharkSslBigInt_constructor_w(n, (U16)width, words);
   for (int i = 0; i < value->length; i++)
   {
      words[width - 1 - i / SHARKSSL__M] |= (SharkSslBigIntWord)value->data[value->length - 1 - i]
                                            << ((i % SHARKSSL__M) * 8);
   }
}


int BN_mod(BIGNUM* out, const BIGNUM* value, const BIGNUM* mod, BN_CTX* ctx)
{
   if (!out || !value || !mod || !ctx || !mod->length)
   {
      return 0;
   }
   unsigned nonzero = 0;
   for (int i = 0; i < mod->length; i++)
   {
      nonzero |= mod->data[i];
   }
   if (!nonzero)
   {
      return 0;
   }
   int m = (mod->length + SHARKSSL__M - 1) / SHARKSSL__M;
   int n = (value->length + SHARKSSL__M - 1) / SHARKSSL__M;
   /* The SSH private exponent uses the full two-prime modulus width. */
   int minimum = (value->type & BN_FLG_CONSTTIME) ? 2 * m : m;
   if (n < minimum)
   {
      n = minimum;
   }
   size_t size = (size_t)(n + 3 * m + 2) * sizeof(SharkSslBigIntWord);
   SharkSslBigIntWord* work = OPENSSL_zalloc(size);
   unsigned char* bytes = OPENSSL_malloc((size_t)mod->length);
   if (!work || !bytes)
   {
      OPENSSL_free(work);
      OPENSSL_free(bytes);
      return 0;
   }
   SharkSslBigInt dividend, divisor;
   loadWords(&dividend, work, n, value);
   loadWords(&divisor, work + n, m, mod);
   SharkSslBigInt_moduloRSACT(&dividend, &divisor, work + n + m, work + n + 2 * m + 1);
   for (int i = 0; i < mod->length; i++)
   {
      bytes[mod->length - 1 - i] = (unsigned char)(work[n - 1 - i / SHARKSSL__M] >> ((i % SHARKSSL__M) * 8));
   }
   OPENSSL_clear_free(work, size);
   replaceBytes(out, bytes, mod->length);
   return 1;
}


static int hexDigit(char c)
{
   if (c >= '0' && c <= '9')
   {
      return c - '0';
   }
   if (c >= 'a' && c <= 'f')
   {
      return c - 'a' + 10;
   }
   if (c >= 'A' && c <= 'F')
   {
      return c - 'A' + 10;
   }
   return -1;
}


int BN_hex2bn(BIGNUM** out, const char* text)
{
   int digits = 0;
   while (text && digits < 2 * SSH_BN_MAX_BYTES && hexDigit(text[digits]) >= 0)
   {
      digits++;
   }
   if (!digits || hexDigit(text[digits]) >= 0)
   {
      return 0;
   }
   if (!out)
   {
      return digits;
   }
   int size = (digits + 1) / 2;
   unsigned char* bytes = OPENSSL_zalloc((size_t)size);
   if (!bytes)
   {
      return 0;
   }
   for (int i = 0; i < digits; i++)
   {
      int pos = i + (digits & 1);
      bytes[pos / 2] |= (unsigned char)(hexDigit(text[i]) << ((pos & 1) ? 0 : 4));
   }
   BIGNUM* v = BN_bin2bn(bytes, size, *out);
   OPENSSL_clear_free(bytes, (size_t)size);
   if (!v)
   {
      return 0;
   }
   *out = v;
   return digits;
}
#endif
