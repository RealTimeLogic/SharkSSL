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
 *   $Id: SharkSslOsslWheelErr.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef SHARKSSL_OSSL_WHEEL_ERR_H
#define SHARKSSL_OSSL_WHEEL_ERR_H
#include <openssl/err.h>

/* OpenSSL 1.1.1 EVP error identifiers and packed-code accessors. */
#define EVP_F_EVP_ENCRYPTFINAL_EX 127
#define EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH 138
#undef ERR_GET_LIB
#undef ERR_GET_REASON
#define ERR_GET_LIB(e) ((int)(((unsigned long)(e) >> 24) & 255UL))
#define ERR_GET_FUNC(e) ((int)(((unsigned long)(e) >> 12) & 0xFFFUL))
#define ERR_GET_REASON(e) ((int)((unsigned long)(e) & 0xFFFUL))

#undef ERR_get_error
#undef ERR_clear_error
#undef ERR_peek_error
#undef ERR_peek_last_error
#undef ERR_get_error_line_data
#undef ERR_lib_error_string
#undef ERR_reason_error_string
#ifdef __cplusplus
extern "C" {
#endif
void ERR_put_error(int library, int function, int reason, const char* file, int line);
unsigned long ERR_peek_error(void);
unsigned long ERR_peek_last_error(void);
unsigned long ERR_get_error(void);
void ERR_clear_error(void);
unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags);
const char* ERR_lib_error_string(unsigned long code);
const char* ERR_func_error_string(unsigned long code);
const char* ERR_reason_error_string(unsigned long code);
#ifdef __cplusplus
}
#endif
#endif
