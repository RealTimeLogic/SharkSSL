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
 *   $Id: err.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   OpenSSL-compatible error queue.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_ERR_H
#define SHARKSSL_EXPERIMENT_OPENSSL_ERR_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_ERR
#include <stddef.h>

#if SHARKSSL_OSSL_HAS_BIO
#include <openssl/types.h>
#define ERR_print_errors SharkSslOssl_ERR_print_errors
#endif
#if SHARKSSL_OSSL_HAS_PEM_FILES
#include <stdio.h>
#define ERR_print_errors_fp SharkSslOssl_ERR_print_errors_fp
#endif

#define ERR_LIB_EVP 6
#define ERR_LIB_ASN1 13
#define ERR_LIB_PEM 9
#define ERR_LIB_X509 11
#if SHARKSSL_OSSL_ENABLE_CMS
#define ERR_LIB_CMS 46
#endif
#define ERR_LIB_CRYPTO 15
#define ERR_LIB_SSL 20
#define ERR_LIB_SYS 2
#define ERR_LIB_BIO 32
#define ERR_LIB_RAND 36
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define ERR_LIB_RSA 4
#define ERR_LIB_EC 16
#define ERR_R_EC_LIB ERR_LIB_EC
#define SHARKSSL_OSSL_111_R_FATAL 64
#define SHARKSSL_OSSL_111_R_MALLOC_FAILURE (1 | SHARKSSL_OSSL_111_R_FATAL)
#define SHARKSSL_OSSL_111_R_PASSED_NULL_PARAMETER (3 | SHARKSSL_OSSL_111_R_FATAL)
#define SHARKSSL_OSSL_111_R_INTERNAL_ERROR (4 | SHARKSSL_OSSL_111_R_FATAL)
#if !SHARKSSL_OSSL_API_1_1
#define ERR_LIB_PROV 57
#endif
#endif
#define ERR_LIB_USER 128
#define ERR_RFLAG_FATAL (1 << 18)
#define ERR_RFLAG_COMMON (2 << 18)
#if defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL) && SHARKSSL_OSSL_API_1_1
#define ERR_R_FATAL SHARKSSL_OSSL_111_R_FATAL
#define ERR_R_MALLOC_FAILURE SHARKSSL_OSSL_111_R_MALLOC_FAILURE
#define ERR_R_PASSED_NULL_PARAMETER SHARKSSL_OSSL_111_R_PASSED_NULL_PARAMETER
#define ERR_R_INTERNAL_ERROR SHARKSSL_OSSL_111_R_INTERNAL_ERROR
#else
#define ERR_R_FATAL (ERR_RFLAG_FATAL | ERR_RFLAG_COMMON)
#define ERR_R_MALLOC_FAILURE (256 | ERR_R_FATAL)
#define ERR_R_PASSED_NULL_PARAMETER (258 | ERR_R_FATAL)
#define ERR_R_INTERNAL_ERROR (259 | ERR_R_FATAL)
#endif
#define ERR_R_UNSUPPORTED (268 | ERR_RFLAG_COMMON)
#define ERR_GET_LIB(e) ((int)(((unsigned long)(e) >> 23) & 255UL))
#define ERR_GET_REASON(e) ((int)((unsigned long)(e) & 0x7FFFFFUL))

#define ERR_print_errors_cb SharkSslOssl_ERR_print_errors_cb
#define ERR_get_error SharkSslOssl_ERR_get_error
#define ERR_peek_error SharkSslOssl_ERR_peek_error
#define ERR_peek_last_error SharkSslOssl_ERR_peek_last_error
#define ERR_clear_error SharkSslOssl_ERR_clear_error
#define ERR_set_mark SharkSslOssl_ERR_set_mark
#define ERR_pop_to_mark SharkSslOssl_ERR_pop_to_mark
#define ERR_clear_last_mark SharkSslOssl_ERR_clear_last_mark
#define ERR_load_crypto_strings() ((void)0)
#define ERR_free_strings() ((void)0)
#define ERR_raise SharkSslOssl_ERR_raise
#define ERR_error_string SharkSslOssl_ERR_error_string
#define ERR_error_string_n SharkSslOssl_ERR_error_string_n
#define ERR_reason_error_string SharkSslOssl_ERR_reason_error_string
#define ERR_lib_error_string SharkSslOssl_ERR_lib_error_string

#ifdef __cplusplus
extern "C" {
#endif
void ERR_print_errors_cb(int (*callback)(const char*, size_t, void*), void* data);
#if SHARKSSL_OSSL_HAS_BIO
void ERR_print_errors(BIO* bio);
#endif
#if SHARKSSL_OSSL_HAS_PEM_FILES
void ERR_print_errors_fp(FILE* file);
#endif
unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
unsigned long ERR_peek_last_error(void);
void ERR_clear_error(void);
int ERR_set_mark(void);
int ERR_pop_to_mark(void);
int ERR_clear_last_mark(void);
void ERR_raise(int library, int reason);
char* ERR_error_string(unsigned long code, char* buffer);
void ERR_error_string_n(unsigned long code, char* buffer, size_t size);
const char* ERR_reason_error_string(unsigned long code);
const char* ERR_lib_error_string(unsigned long code);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define ERR_TXT_STRING 2
#define ERR_R_SYS_LIB ERR_R_INTERNAL_ERROR
#define ERR_R_PEM_LIB ERR_R_INTERNAL_ERROR
#define SSLerr(func,reason) ERR_raise(ERR_LIB_SSL,reason)
#define ERR_get_error_line_data SharkSslOssl_ERR_get_error_line_data
unsigned long ERR_get_error_line_data(const char **file, int *line, const char **data, int *flags);
#define SHARKSSL_OSSL_UNAVAILABLE(type) (ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED), (type)0)
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_ERR */
#endif
