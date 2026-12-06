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
 *   $Id: SharkSslOsslLinkAliases.c 7111 2026-12-06 22:04:33Z wini $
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

/* Some upstream configuration tests link a standard symbol without including
   its OpenSSL header. Keep those entry points opt-in for source adapter builds. */
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#ifdef RAND_add
#undef RAND_add
void RAND_add(const void* data, int len, double entropy)
{
   SharkSslOssl_RAND_add(data, len, entropy);
}
#endif

#ifdef OpenSSL_version
#undef OpenSSL_version
const char* OpenSSL_version(int type)
{
   return SharkSslOssl_OpenSSL_version(type);
}
#endif

#ifdef OpenSSL_version_num
#undef OpenSSL_version_num
unsigned long OpenSSL_version_num(void)
{
   return SharkSslOssl_OpenSSL_version_num();
}
#endif

#ifdef EVP_sha256
#undef EVP_sha256
const EVP_MD* EVP_sha256(void)
{
   return SharkSslOssl_EVP_sha256();
}
#endif

#ifdef EVP_sha384
#undef EVP_sha384
const EVP_MD* EVP_sha384(void)
{
   return SharkSslOssl_EVP_sha384();
}
#endif

#ifdef EVP_sha512
#undef EVP_sha512
const EVP_MD* EVP_sha512(void)
{
   return SharkSslOssl_EVP_sha512();
}
#endif

#ifdef EVP_DigestSign
#undef EVP_DigestSign
int EVP_DigestSign(EVP_MD_CTX* ctx, unsigned char* sig, size_t* len, const unsigned char* msg, size_t size)
{
   return SharkSslOssl_EVP_DigestSign(ctx, sig, len, msg, size);
}
#endif

#ifdef EVP_DigestVerify
#undef EVP_DigestVerify
int EVP_DigestVerify(EVP_MD_CTX* ctx, const unsigned char* sig, size_t len, const unsigned char* msg,
                     size_t size)
{
   return SharkSslOssl_EVP_DigestVerify(ctx, sig, len, msg, size);
}
#endif

#ifdef EVP_CIPHER_CTX_get_iv
#undef EVP_CIPHER_CTX_get_iv
int EVP_CIPHER_CTX_get_iv(const EVP_CIPHER_CTX* ctx, unsigned char* iv, size_t len)
{
   return SharkSslOssl_EVP_CIPHER_CTX_get_iv(ctx, iv, len);
}
#endif

#ifdef EVP_CIPHER_CTX_set_iv
#undef EVP_CIPHER_CTX_set_iv
int EVP_CIPHER_CTX_set_iv(EVP_CIPHER_CTX* ctx, const unsigned char* iv, size_t len)
{
   return SharkSslOssl_EVP_CIPHER_CTX_set_iv(ctx, iv, len);
}
#endif

#ifdef SSL_CTX_new
#undef SSL_CTX_new
SSL_CTX* SSL_CTX_new(const SSL_METHOD* method)
{
   return SharkSslOssl_SSL_CTX_new(method);
}
#endif

#ifdef EVP_CIPHER_CTX_new
#undef EVP_CIPHER_CTX_new
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new(void)
{
   return SharkSslOssl_EVP_CIPHER_CTX_new();
}
#endif

#ifdef EVP_aes_256_gcm
#undef EVP_aes_256_gcm
const EVP_CIPHER* EVP_aes_256_gcm(void)
{
   return SharkSslOssl_EVP_aes_256_gcm();
}
#endif
#endif
