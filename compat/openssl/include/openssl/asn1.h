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
 *   $Id: asn1.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   Read-only metadata bytes.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_ASN1_H
#define SHARKSSL_EXPERIMENT_OPENSSL_ASN1_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define V_ASN1_UTCTIME 23
#define V_ASN1_GENERALIZEDTIME 24
#include <openssl/crypto.h>
#endif
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/types.h>
/* Read-only certificate metadata. The owning X509 retains the bytes. */
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* CFFI checks this layout against OpenSSL's asn1_string_st, including the
   total size, so the field order and types must match it exactly. */
struct SharkSslOsslAsn1String
{
   int length;
   int type; /* The OpenSSL sign flag occupies bit 8. */
   unsigned char* data; /* Writable in the OpenSSL layout; see the flag below. */
   long flags;
};
/* Private flag: data is borrowed from the owning certificate or CMS object
   and must be neither written nor released through this string. */
#define SHARKSSL_OSSL_ASN1_BORROWED 0x40000000L
#define SharkSslOssl_asn1Borrowed(s) (((s)->flags & SHARKSSL_OSSL_ASN1_BORROWED) != 0)
#else
struct SharkSslOsslAsn1String
{
   const unsigned char* data;
   int length;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   unsigned char type;
#endif
};
#endif
#define ASN1_STRING_length SharkSslOssl_ASN1_STRING_length
#define ASN1_STRING_get0_data SharkSslOssl_ASN1_STRING_get0_data
#ifdef __cplusplus
extern "C" {
#endif
int ASN1_STRING_length(const ASN1_STRING* value);
const unsigned char* ASN1_STRING_get0_data(const ASN1_STRING* value);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
struct stack_st_ASN1_OBJECT;
#define ASN1_STRFLGS_UTF8_CONVERT 0x10
#define V_ASN1_BIT_STRING 3
#define ASN1_STRING_type SharkSslOssl_ASN1_STRING_type
#define ASN1_OCTET_STRING_free SharkSslOssl_ASN1_OCTET_STRING_free
int ASN1_STRING_type(const ASN1_STRING* value);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define V_ASN1_UNDEF (-1)
#define MBSTRING_UTF8 0x1000
#define V_ASN1_INTEGER 2
#define V_ASN1_NEG 0x100
#define V_ASN1_NEG_INTEGER (V_ASN1_INTEGER | V_ASN1_NEG)
#define V_ASN1_ENUMERATED 10
#define V_ASN1_NEG_ENUMERATED (V_ASN1_ENUMERATED | V_ASN1_NEG)
typedef ASN1_STRING ASN1_ENUMERATED;
ASN1_ENUMERATED* ASN1_ENUMERATED_new(void);
int ASN1_ENUMERATED_set(ASN1_ENUMERATED* value, long number);
void ASN1_ENUMERATED_free(ASN1_ENUMERATED* value);
int ASN1_INTEGER_set(ASN1_INTEGER* value, long number);
void ASN1_INTEGER_free(ASN1_INTEGER* value);
ASN1_INTEGER* BN_to_ASN1_INTEGER(const BIGNUM* number, ASN1_INTEGER* out);
typedef ASN1_STRING ASN1_GENERALIZEDTIME;
ASN1_TIME* ASN1_TIME_new(void);
void ASN1_TIME_free(ASN1_TIME* value);
int ASN1_TIME_set_string(ASN1_TIME* value, const char* text);
ASN1_GENERALIZEDTIME* ASN1_TIME_to_generalizedtime(const ASN1_TIME* value, ASN1_GENERALIZEDTIME** out);
void ASN1_GENERALIZEDTIME_free(ASN1_GENERALIZEDTIME* value);
#endif
#define i2a_ASN1_INTEGER SharkSslOssl_i2a_ASN1_INTEGER
int i2a_ASN1_INTEGER(BIO* bio, const ASN1_INTEGER* value);
void ASN1_OCTET_STRING_free(ASN1_OCTET_STRING* value);
#define ASN1_STRFLGS_ESC_CTRL 2
#define ASN1_OBJECT_free SharkSslOssl_ASN1_OBJECT_free
#define ASN1_STRING_to_UTF8 SharkSslOssl_ASN1_STRING_to_UTF8
#define ASN1_INTEGER_to_BN SharkSslOssl_ASN1_INTEGER_to_BN
#define ASN1_BIT_STRING_get_bit SharkSslOssl_ASN1_BIT_STRING_get_bit
#define sk_ASN1_OBJECT_num SharkSslOssl_sk_ASN1_OBJECT_num
#define sk_ASN1_OBJECT_value SharkSslOssl_sk_ASN1_OBJECT_value
#define sk_ASN1_OBJECT_pop_free SharkSslOssl_sk_ASN1_OBJECT_pop_free
void ASN1_OBJECT_free(ASN1_OBJECT *object);
int ASN1_STRING_to_UTF8(unsigned char **out, const ASN1_STRING *value);
BIGNUM *ASN1_INTEGER_to_BN(const ASN1_INTEGER *value, BIGNUM *out);
int ASN1_BIT_STRING_get_bit(const ASN1_BIT_STRING *bits, int index);
int sk_ASN1_OBJECT_num(const STACK_OF(ASN1_OBJECT) *list);
ASN1_OBJECT *sk_ASN1_OBJECT_value(const STACK_OF(ASN1_OBJECT) *list, int i);
void sk_ASN1_OBJECT_pop_free(STACK_OF(ASN1_OBJECT) *list, void (*release)(ASN1_OBJECT *));
#define ASN1_BIT_STRING_free OPENSSL_free
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#if SHARKSSL_OSSL_ENABLE_CMS_READER
typedef struct { union { ASN1_TIME* utctime; } value; } ASN1_TYPE;
#define ASN1_TIME_print SharkSslOssl_ASN1_TIME_print
#ifdef __cplusplus
extern "C" {
#endif
int ASN1_TIME_print(BIO* bio, const ASN1_TIME* value);
#ifdef __cplusplus
}
#endif

#endif

#endif
