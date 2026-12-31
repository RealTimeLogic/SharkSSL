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
 *   $Id: SharkSslOsslPem.h 7280 2026-12-30 21:45:56Z wini $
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
 *   PEM buffer extension.
 */

#ifndef SHARKSSL_OSSL_PEM_H
#define SHARKSSL_OSSL_PEM_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS && !SHARKSSL_OSSL_PSA_CLIENT
#include <openssl/ssl.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SharkSSL extensions, not OpenSSL aliases. All four functions:
   - require an idle SSL_CTX (no live SSL objects) and caller serialization;
   - borrow pem only during the call and retain their own required copies;
   - accept 1..65536 bytes, excluding any terminating NUL; reject NUL bytes;
   - return 1 on success, 0 with an ERR entry on rejection;
   - preserve the previous configuration on failure.
   PEM framing, native parsing and limits match the file loaders. */

/* Load the first certificate. A different certificate clears an incompatible
   old key. Use the chain form to validate and retain every certificate. */
int SharkSslOssl_SSL_CTX_use_certificate_pem(SSL_CTX* ctx, const void* pem, size_t size);

/* Load an ordered leaf-first certificate chain, at most 16 certificates. */
int SharkSslOssl_SSL_CTX_use_certificate_chain_pem(SSL_CTX* ctx, const void* pem, size_t size);

/* Load one private key. For encrypted PKCS#8, the context supplies the password.
   A mismatch with the configured certificate preserves the current identity. */
int SharkSslOssl_SSL_CTX_use_PrivateKey_pem(SSL_CTX* ctx, const void* pem, size_t size);

/* Append a CA bundle, at most 16 certificates per call. Existing combined
   limits are 128 certificates and 262144 bytes of accumulated CA text. */
int SharkSslOssl_SSL_CTX_load_verify_pem(SSL_CTX* ctx, const void* pem, size_t size);

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#endif
