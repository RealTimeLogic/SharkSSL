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
 *   $Id: types.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   Supported OpenSSL source interfaces.
 */

#ifndef SHARKSSL_EXPERIMENT_OSSL_TYPES_H
#define SHARKSSL_EXPERIMENT_OSSL_TYPES_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_BIO
typedef struct SharkSslOsslBio BIO;
typedef struct SharkSslOsslBioMethod BIO_METHOD;
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
typedef void OSSL_LIB_CTX;
#else
typedef struct SharkSslOsslLibCtx OSSL_LIB_CTX;
#endif
typedef struct SharkSslOsslEngine ENGINE;
typedef struct SharkSslOsslCipher EVP_CIPHER;
typedef struct SharkSslOsslCipherCtx EVP_CIPHER_CTX;
typedef struct SharkSslOsslParam OSSL_PARAM;
typedef struct SharkSslOsslMd EVP_MD;
typedef struct SharkSslOsslMdCtx EVP_MD_CTX;
typedef struct SharkSslOsslPkey EVP_PKEY;
typedef struct SharkSslOsslPkeyCtx EVP_PKEY_CTX;
typedef int pem_password_cb(char*, int, int, void*);
typedef struct SharkSslOsslMac EVP_MAC;
typedef struct SharkSslOsslHmacCtx HMAC_CTX;
typedef struct SharkSslOsslMacCtx EVP_MAC_CTX;
typedef struct SharkSslOsslKdf EVP_KDF;
typedef struct SharkSslOsslKdfCtx EVP_KDF_CTX;
typedef struct SharkSslOsslVerifyParam X509_VERIFY_PARAM;
typedef struct SharkSslOsslX509StoreCtx X509_STORE_CTX;
typedef struct SharkSslOsslX509 X509;
typedef struct SharkSslOsslX509Pubkey X509_PUBKEY;
#ifdef _WIN32
/* wincrypt.h also defines X509_NAME when Winsock is included first. */
#undef X509_NAME
#endif
typedef struct SharkSslOsslX509Name X509_NAME;
typedef struct SharkSslOsslX509NameEntry X509_NAME_ENTRY;
typedef struct SharkSslOsslAsn1Object ASN1_OBJECT;
typedef struct SharkSslOsslAsn1String ASN1_STRING;
typedef ASN1_STRING ASN1_OCTET_STRING;
typedef ASN1_STRING ASN1_IA5STRING;
typedef struct SharkSslOsslAsn1String ASN1_INTEGER;
typedef struct SharkSslOsslAsn1String ASN1_TIME;

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
typedef struct SharkSslOsslSession SSL_SESSION;
#endif
typedef struct SharkSslOsslCtx X509_STORE;
typedef struct SharkSslOsslCrl X509_CRL;
typedef struct SharkSslOsslDh DH;
typedef struct SharkSslOsslP12 PKCS12;
typedef struct SharkSslOsslXObj X509_OBJECT;
typedef struct SharkSslOsslLookup X509_LOOKUP;
typedef struct SharkSslOsslExtension X509_EXTENSION;
typedef ASN1_STRING ASN1_BIT_STRING;
typedef ASN1_STRING BIGNUM;
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
typedef struct SharkSslOsslDsa DSA;
typedef struct SharkSslOsslEcKey EC_KEY;
typedef struct SharkSslOsslRsa RSA;
typedef struct SharkSslOsslBnCtx BN_CTX;
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* Opaque in the cryptography 44 CFFI binding. */
typedef struct SharkSslOsslX509Req X509_REQ;
typedef struct SharkSslOsslX509Revoked X509_REVOKED;
typedef struct SharkSslOsslConf CONF;
typedef struct SharkSslOsslBnGencb BN_GENCB;
/* OpenSSL's word type on LP64 and ILP32 POSIX targets. */
typedef unsigned long BN_ULONG;
#endif
#ifndef STACK_OF
#define STACK_OF(type) struct stack_st_##type
#endif
#endif

#endif
