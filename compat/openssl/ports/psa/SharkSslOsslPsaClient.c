/* Copyright 2026 Real Time Logic LLC. */
#include "../../src/SharkSslOsslTls.h"
#include <openssl/rand.h>
#include <psa/crypto.h>

#if !SHARKSSL_OSSL_PSA_CLIENT
#error Select the PSA client profile for this credential and random backend
#endif

extern const U8 sharkSslCAList[];

/* The native client owns its PSA operations. Its firmware CA list is borrowed
   for the lifetime of the application. This profile has no local identity. */
SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role)
{
   return role == SharkSsl_Client ? ctx->native : NULL;
}

void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx)
{
   (void)ctx;
}

int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   if (!ctx || ctx->connections || !SharkSsl_setCAList(ctx->native, sharkSslCAList))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->caList = sharkSslCAList;
   return 1;
}

/* Paho references the optional file loaders even for embedded trust. Fail
   explicit file/identity requests so a configuration error is visible. */
int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* path, int type)
{
   (void)ctx;
   (void)path;
   (void)type;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* path, int type)
{
   return SSL_CTX_use_certificate_file(ctx, path, type);
}

int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* path, const char* directory)
{
   (void)directory;
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_load_verify_locations(ctx, path, NULL);
}

int SSL_CTX_check_private_key(const SSL_CTX* ctx)
{
   (void)ctx;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* callback)
{
   (void)ctx;
   (void)callback;
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data)
{
   (void)ctx;
   (void)data;
}

int RAND_bytes_ex(OSSL_LIB_CTX* library, unsigned char* output, size_t size, unsigned int strength)
{
   if (library || strength > 256 || (!output && size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size && psa_generate_random(output, size) != PSA_SUCCESS)
   {
      while (size)
      {
         U32 count = size > UINT32_MAX ? UINT32_MAX : (U32)size;
         sharkssl_clear(output, count);
         output += count;
         size -= count;
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
   }
   return 1;
}

int RAND_bytes(unsigned char* output, int size)
{
   if (size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return RAND_bytes_ex(NULL, output, (size_t)size, 0);
}
