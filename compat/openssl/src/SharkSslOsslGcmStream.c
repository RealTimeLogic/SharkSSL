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
 *   $Id: SharkSslOsslGcmStream.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Native streaming GCM.
 */

#include "SharkSslOsslGcmStream.h"
#include <string.h>

/* Existing private common-native hooks, also used by SharkSslPSAAead.c.
   Keep these declarations local until a shared public API is accepted. */
void SharkSslAesGcmCtx_encryptBlock(SharkSslAesGcmCtx*, U8[16], U8[16]);
void SharkSslAesGcmCtx_authBlocks(SharkSslAesGcmCtx*, U8[16], const U8*, U32);
void SharkSslAesGcmCtx_cryptBlocks(SharkSslAesGcmCtx*, U8[16], U8[16],
                                const U8*, U8*, U32, SharkSslAesCtx_Type);

void
SharkSslOsslGcmStream_abort(SharkSslOsslGcmStream* ctx)
{
   if (ctx)
   {
      sharkssl_clear(ctx, sizeof(*ctx));
   }
}

static int
fail(SharkSslOsslGcmStream* ctx)
{
   SharkSslOsslGcmStream_abort(ctx);
   return 0;
}

int
SharkSslOsslGcmStream_init(SharkSslOsslGcmStream* ctx, const U8* key, size_t keyLength,
                       const U8 nonce[12], int encrypt)
{
   if (!ctx)
   {
      return 0;
   }
   SharkSslOsslGcmStream_abort(ctx);
   if (!key || !nonce || (encrypt != 0 && encrypt != 1) ||
       !((SHARKSSL_USE_AES_128 && keyLength == 16) ||
         (SHARKSSL_USE_AES_256 && keyLength == 32)))
   {
      return 0;
   }
   SharkSslAesGcmCtx_constructor(&ctx->cipher, key, (U8)keyLength);
   memcpy(ctx->counter, nonce, 12);
   ctx->counter[15] = 1;
   ctx->encrypt = (U8)encrypt;
   ctx->phase = 1;
   return 1;
}

static void
pad(SharkSslOsslGcmStream* ctx)
{
   if (ctx->used)
   {
      memset(ctx->pending + ctx->used, 0, 16 - ctx->used);
      SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, ctx->pending, 16);
      sharkssl_clear(ctx->pending, 16);
      ctx->used = 0;
   }
}

int
SharkSslOsslGcmStream_aad(SharkSslOsslGcmStream* ctx, const U8* data, size_t size)
{
   if (!ctx || ctx->phase != 1 || (!data && size) ||
       (U64)size > SHARKSSL_OSSL_GCM_STREAM_AAD_MAX - ctx->aadLength)
   {
      return fail(ctx);
   }
   ctx->aadLength += (U64)size;
   while (size)
   {
      if (!ctx->used && size >= 16)
      {
         U32 count = size > 0xfffffff0u ? 0xfffffff0u : (U32)size & ~15u;
         SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, data, count);
         data += count;
         size -= count;
      }
      else
      {
         size_t count = 16u - ctx->used;
         if (count > size)
         {
            count = size;
         }
         memcpy(ctx->pending + ctx->used, data, count);
         ctx->used += (U8)count;
         data += count;
         size -= count;
         if (ctx->used == 16)
         {
            pad(ctx);
         }
      }
   }
   return 1;
}

int
SharkSslOsslGcmStream_update(SharkSslOsslGcmStream* ctx, const U8* input, U8* output, size_t size)
{
   if (!ctx || !ctx->phase || (!input && size) || (!output && size) ||
       (U64)size > SHARKSSL_OSSL_GCM_STREAM_TEXT_MAX - ctx->textLength)
   {
      return fail(ctx);
   }
   if (!size)
   {
      return 1;
   }
   if (ctx->phase == 1)
   {
      pad(ctx);
      ctx->phase = 2;
   }
   ctx->textLength += (U64)size;
   while (size)
   {
      if (!ctx->used && size >= 16)
      {
         U32 count = size > 0xfffffff0u ? 0xfffffff0u : (U32)size & ~15u;
         SharkSslAesGcmCtx_cryptBlocks(&ctx->cipher, ctx->counter, ctx->hash,
                                     input, output, count,
                                     ctx->encrypt ? SharkSslAesCtx_Encrypt : SharkSslAesCtx_Decrypt);
         input += count;
         output += count;
         size -= count;
      }
      else
      {
         U8 value;
         if (!ctx->used)
         {
            unsigned i = 16;
            /* Increment only the last 32 bits; the checked payload limit
               prevents counter wrap for this fixed 96-bit nonce contract. */
            while (i > 12 && ++ctx->counter[--i] == 0)
            {
            }
            SharkSslAesGcmCtx_encryptBlock(&ctx->cipher, ctx->counter, ctx->stream);
         }
         value = *input++;
         *output = value ^ ctx->stream[ctx->used];
         ctx->pending[ctx->used++] = ctx->encrypt ? *output : value;
         ++output;
         --size;
         if (ctx->used == 16)
         {
            pad(ctx);
            sharkssl_clear(ctx->stream, 16);
         }
      }
   }
   return 1;
}

static void
putLength(U8* output, U64 bytes)
{
   unsigned i = 8;
   U64 bits = bytes << 3;
   while (i)
   {
      output[--i] = (U8)bits;
      bits >>= 8;
   }
}

int
SharkSslOsslGcmStream_finish(SharkSslOsslGcmStream* ctx, U8 tag[16], const U8 expected[16])
{
   U8 block[16];
   U8 calculated[16];
   unsigned i;
   int success;
   if (!ctx || !ctx->phase || (ctx->encrypt ? !tag : !expected))
   {
      return fail(ctx);
   }
   pad(ctx);
   putLength(block, ctx->aadLength);
   putLength(block + 8, ctx->textLength);
   SharkSslAesGcmCtx_authBlocks(&ctx->cipher, ctx->hash, block, 16);
   memcpy(block, ctx->counter, 12);
   memset(block + 12, 0, 4);
   block[15] = 1;
   SharkSslAesGcmCtx_encryptBlock(&ctx->cipher, block, calculated);
   for (i = 0; i < 16; ++i)
   {
      calculated[i] ^= ctx->hash[i];
   }
   if (ctx->encrypt)
   {
      memcpy(tag, calculated, 16);
      success = 1;
   }
   else
   {
      success = sharkssl_kmemcmp(calculated, expected, 16) == 0;
   }
   sharkssl_clear(block, sizeof(block));
   sharkssl_clear(calculated, sizeof(calculated));
   SharkSslOsslGcmStream_abort(ctx);
   return success;
}
