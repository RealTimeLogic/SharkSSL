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
 *   $Id: SharkSslOsslRustRsa.c 7118 2026-12-07 20:04:35Z gianluca $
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

/* OpenSSL 1.1 binary entry points used by the pinned Rust RSA binding.
   The hosted C interface normally maps names at preprocessing time. */
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include "SharkSslOsslHash.h"
#include <stdint.h>

#undef BN_bin2bn
BIGNUM* BN_bin2bn(const unsigned char* bytes, int length, BIGNUM* out)
{
   return SharkSslOssl_BN_bin2bn(bytes, length, out);
}


#undef BN_bn2bin
int BN_bn2bin(const BIGNUM* value, unsigned char* out)
{
   return SharkSslOssl_BN_bn2bin(value, out);
}


#undef BN_free
void BN_free(BIGNUM* value)
{
   SharkSslOssl_BN_free(value);
}


#undef BN_num_bits
int BN_num_bits(const BIGNUM* value)
{
   return SharkSslOssl_BN_num_bits(value);
}


#undef RSA_new
RSA* RSA_new(void)
{
   return SharkSslOssl_RSA_new();
}


#undef RSA_free
void RSA_free(RSA* rsa)
{
   SharkSslOssl_RSA_free(rsa);
}


#undef RSA_set0_key
int RSA_set0_key(RSA* rsa, BIGNUM* n, BIGNUM* e, BIGNUM* d)
{
   return SharkSslOssl_RSA_set0_key(rsa, n, e, d);
}


#undef RSA_get0_key
void RSA_get0_key(const RSA* rsa, const BIGNUM** n, const BIGNUM** e, const BIGNUM** d)
{
   SharkSslOssl_RSA_get0_key(rsa, n, e, d);
}


#undef EVP_PKEY_new
EVP_PKEY* EVP_PKEY_new(void)
{
   return SharkSslOssl_EVP_PKEY_new();
}


#undef EVP_PKEY_free
void EVP_PKEY_free(EVP_PKEY* key)
{
   SharkSslOssl_EVP_PKEY_free(key);
}


#undef EVP_PKEY_size
int EVP_PKEY_size(const EVP_PKEY* key)
{
   return SharkSslOssl_EVP_PKEY_get_size(key);
}


#undef EVP_PKEY_set1_RSA
int EVP_PKEY_set1_RSA(EVP_PKEY* key, RSA* rsa)
{
   return SharkSslOssl_EVP_PKEY_set1_RSA(key, rsa);
}


#undef EVP_PKEY_CTX_new
EVP_PKEY_CTX* EVP_PKEY_CTX_new(EVP_PKEY* key, ENGINE* engine)
{
   return SharkSslOssl_EVP_PKEY_CTX_new(key, engine);
}


#undef EVP_PKEY_CTX_free
void EVP_PKEY_CTX_free(EVP_PKEY_CTX* ctx)
{
   SharkSslOssl_EVP_PKEY_CTX_free(ctx);
}


#undef EVP_PKEY_verify_init
int EVP_PKEY_verify_init(EVP_PKEY_CTX* ctx)
{
   return SharkSslOssl_EVP_PKEY_verify_init(ctx);
}


#undef EVP_PKEY_verify
int EVP_PKEY_verify(EVP_PKEY_CTX* ctx, const unsigned char* sig, size_t sigLen,
                    const unsigned char* digest, size_t digestLen)
{
   return SharkSslOssl_EVP_PKEY_verify(ctx, sig, sigLen, digest, digestLen);
}


#undef EVP_MD_CTX_new
EVP_MD_CTX* EVP_MD_CTX_new(void)
{
   return SharkSslOssl_EVP_MD_CTX_new();
}


#undef EVP_MD_CTX_free
void EVP_MD_CTX_free(EVP_MD_CTX* ctx)
{
   SharkSslOssl_EVP_MD_CTX_free(ctx);
}


#undef EVP_DigestInit_ex
int EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* md, ENGINE* engine)
{
   return SharkSslOssl_EVP_DigestInit_ex(ctx, md, engine);
}


#undef EVP_DigestUpdate
int EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* input, size_t length)
{
   return SharkSslOssl_EVP_DigestUpdate(ctx, input, length);
}


#undef EVP_DigestFinal_ex
int EVP_DigestFinal_ex(EVP_MD_CTX* ctx, unsigned char* digest, unsigned int* length)
{
   return SharkSslOssl_EVP_DigestFinal_ex(ctx, digest, length);
}


#undef EVP_MD_type
int EVP_MD_type(const EVP_MD* md)
{
   return SharkSslOssl_EVP_MD_get_type(md);
}


#undef EVP_get_digestbyname
const EVP_MD* EVP_get_digestbyname(const char* name)
{
   return SharkSslOssl_EVP_get_digestbyname(name);
}


#undef OBJ_nid2sn
const char* OBJ_nid2sn(int nid)
{
   const EVP_MD* md = EVP_get_digestbynid(nid);
   return md ? EVP_MD_get0_name(md) : SharkSslOssl_OBJ_nid2sn(nid);
}


enum
{
   OSSL11_OP_SIGN = 1 << 3,
   OSSL11_OP_VERIFY = 1 << 4,
   OSSL11_CTRL_MD = 1,
   OSSL11_CTRL_RSA_PADDING = 0x1000 + 1,
   OSSL11_INIT_NO_ATEXIT = 0x00080000,
   OSSL11_INIT_LOAD_SSL_STRINGS = 0x00200000,
   OSSL11_LIBRARY_SHIFT = 24,
   OSSL11_REASON_MASK = 0xfff
};


int EVP_PKEY_CTX_ctrl(EVP_PKEY_CTX* ctx, int type, int operations, int command, int arg, void* data)
{
   if (!ctx || !ctx->key || ctx->signing < 0 ||
       (type != -1 && type != EVP_PKEY_get_base_id(ctx->key)) ||
       !(operations & (ctx->signing ? OSSL11_OP_SIGN : OSSL11_OP_VERIFY)))
   {
      return -1;
   }
   switch (command)
   {
      case OSSL11_CTRL_MD:
         return EVP_PKEY_CTX_set_signature_md(ctx, data);
      case OSSL11_CTRL_RSA_PADDING:
         return EVP_PKEY_CTX_set_rsa_padding(ctx, arg);
      default:
         ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
         return -2;
   }
}


int OPENSSL_init_ssl(uint64_t flags, const void* settings)
{
   /* The hosted adapter has static error strings and no atexit handler. */
   flags &= ~(uint64_t)(OSSL11_INIT_LOAD_SSL_STRINGS | OSSL11_INIT_NO_ATEXIT);
   if (flags & ~(uint64_t)(OPENSSL_INIT_LOAD_CRYPTO_STRINGS | OPENSSL_INIT_LOAD_CONFIG))
   {
      return 0;
   }
   return OPENSSL_init_crypto((unsigned long)flags, settings);
}


/* Rust decodes the 1.1 library and reason fields itself. The adapter stores
   errors in the 3.x layout. Its queues do not record function numbers. */
#undef ERR_get_error_line_data
unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags)
{
   unsigned long code = SharkSslOssl_ERR_get_error_line_data(file, line, data, flags);
   return ((unsigned long)ERR_GET_LIB(code) << OSSL11_LIBRARY_SHIFT) |
          (ERR_GET_REASON(code) & OSSL11_REASON_MASK);
}


static unsigned long nativeError(unsigned long code)
{
   unsigned long reason = code & OSSL11_REASON_MASK;
   switch (reason)
   {
      case ERR_R_MALLOC_FAILURE & OSSL11_REASON_MASK:
      case ERR_R_PASSED_NULL_PARAMETER & OSSL11_REASON_MASK:
      case ERR_R_INTERNAL_ERROR & OSSL11_REASON_MASK:
         reason |= ERR_R_FATAL;
         break;
      case ERR_R_UNSUPPORTED & OSSL11_REASON_MASK:
         reason |= ERR_RFLAG_COMMON;
         break;
   }
   return (((code >> OSSL11_LIBRARY_SHIFT) & 255UL) << 23) | reason;
}


#undef ERR_lib_error_string
const char* ERR_lib_error_string(unsigned long code)
{
   return SharkSslOssl_ERR_lib_error_string(nativeError(code));
}


#undef ERR_reason_error_string
const char* ERR_reason_error_string(unsigned long code)
{
   return SharkSslOssl_ERR_reason_error_string(nativeError(code));
}


const char* ERR_func_error_string(unsigned long code)
{
   (void)code;
   return NULL;
}
