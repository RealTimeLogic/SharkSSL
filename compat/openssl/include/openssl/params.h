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
 *   $Id: params.h 7280 2026-12-30 21:45:56Z wini $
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
 *   Supported OpenSSL parameter interfaces.
 */

#ifndef SHARKSSL_EXPERIMENT_OSSL_PARAMS_H
#define SHARKSSL_EXPERIMENT_OSSL_PARAMS_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_PARAMS
#include <stddef.h>
#include <openssl/types.h>
#define OSSL_PARAM_INTEGER 1
#define OSSL_PARAM_UNSIGNED_INTEGER 2
#define OSSL_PARAM_UTF8_STRING 4
#define OSSL_PARAM_OCTET_STRING 5
#define OSSL_PARAM_UNMODIFIED ((size_t)-1)
struct SharkSslOsslParam
{
   const char* key;
   unsigned int data_type;
   void* data;
   size_t data_size;
   size_t return_size;
};
#define OSSL_PARAM_END {NULL,0,NULL,0,0}
#define OSSL_PARAM_int(k,p) {k,OSSL_PARAM_INTEGER,p,sizeof(int),OSSL_PARAM_UNMODIFIED}
#define OSSL_PARAM_size_t(k,p) {k,OSSL_PARAM_UNSIGNED_INTEGER,p,sizeof(size_t),OSSL_PARAM_UNMODIFIED}
#define OSSL_PARAM_octet_string(k,p,n) {k,OSSL_PARAM_OCTET_STRING,p,n,OSSL_PARAM_UNMODIFIED}
#define OSSL_PARAM_utf8_string(k,p,n) {k,OSSL_PARAM_UTF8_STRING,p,n,OSSL_PARAM_UNMODIFIED}
#define OSSL_PARAM_construct_utf8_string SharkSslOssl_OSSL_PARAM_construct_utf8_string
#define OSSL_PARAM_construct_int SharkSslOssl_OSSL_PARAM_construct_int
#define OSSL_PARAM_construct_size_t SharkSslOssl_OSSL_PARAM_construct_size_t
#define OSSL_PARAM_construct_octet_string SharkSslOssl_OSSL_PARAM_construct_octet_string
#define OSSL_PARAM_construct_end SharkSslOssl_OSSL_PARAM_construct_end
#ifdef __cplusplus
extern "C" {
#endif
OSSL_PARAM OSSL_PARAM_construct_int(const char*, int*);
OSSL_PARAM OSSL_PARAM_construct_size_t(const char*, size_t*);
OSSL_PARAM OSSL_PARAM_construct_octet_string(const char*, void*, size_t);
OSSL_PARAM OSSL_PARAM_construct_end(void);
OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char*, char*, size_t);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_PARAMS */
#endif
