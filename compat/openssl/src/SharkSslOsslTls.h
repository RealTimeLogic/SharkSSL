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
 *   $Id: SharkSslOsslTls.h 7050 2026-12-01 19:13:16Z wini $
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
 *   Private TLS object internals.
 */

#ifndef _SharkSslOsslTls_h
#define _SharkSslOsslTls_h
#include <openssl/ssl.h>
#if !SHARKSSL_OSSL_HAS_TLS
#error This source requires the TLS component
#endif
#include "SharkSslOsslBio.h"
#include "SharkSslOsslErr.h"
#include <SharkSSL.h>

#if SHARKSSL_OSSL_PSA_CLIENT
#if !SHARKSSL_PSA_CONSUMER || !SHARKSSL_SSL_CLIENT_CODE || SHARKSSL_SSL_SERVER_CODE || SHARKSSL_ENABLE_CLIENT_AUTH || !SHARKSSL_ENABLE_CA_LIST
#error The PSA client requires a PSA consumer, client-only TLS, embedded trust and no local identity
#endif
#elif SHARKSSL_PSA_CONSUMER
#error Select the PSA client profile when using an external PSA provider
#endif
#if !(SHARKSSL_SSL_CLIENT_CODE || SHARKSSL_SSL_SERVER_CODE)
#error The TLS object layer requires a native TLS role
#endif
#if !SHARKSSL_ENABLE_INFO_API
#error The TLS control layer requires native protocol and cipher information
#endif
#if !SHARKSSL_OSSL_PSA_CLIENT && !(SHARKSSL_ENABLE_PEM_API && SHARKSSL_ENABLE_CA_LIST && SHARKSSL_ENABLE_CERTSTORE_API && SHARKSSL_ENABLE_CERT_CHAIN)
#error The TLS PEM interfaces require native PEM, CA store and chains
#endif

struct SharkSslOsslMethod
{
   SharkSsl_Role role;
};

/* Native TLS currently has at most nine TLS 1.2 and three TLS 1.3 suites.
   Fixed storage avoids allocation and makes setting replacement atomic. */
typedef struct
{
   int minVersion;
   int maxVersion;
   U16 ciphers12[9];
   U16 ciphers13[3];
   U8 count12;
   U8 count13;
   U8 selected;
} SharkSslOsslTlsControls;

struct SharkSslOsslVerifyParam
{
   char* hostname;
   unsigned int hostflags;
   U8 ip[16];
   U8 ipLen;
   U8 numericHostAsIp; /* SSL_set1_host also accepts IP literals. */
};

struct SharkSslOsslCtx
{
   SharkSsl* alternate; /* Created only when TLS_method uses the other role. */
   unsigned int connections;
   int flexible;
   SharkSsl* native;
   SharkSsl_Role role;
   char* certificate;
   SharkSslCert key; /* Owned key-only vector for either credential load order. */
   pem_password_cb* passwordCallback;
   void* passwordArg;
   char* authorities;
   SharkSslCert identity;
   struct SharkSslCertStore* store;
   SharkSslCAList caList; /* Borrowed from store or the firmware image. */
   SharkSslOsslTlsControls controls;
   U8* alpnList;
   U16 alpnListLen;
   SSL_CTX_alpn_select_cb_func alpnSelect;
   void* alpnArg;
   long mode;
   int verifyMode;
   X509_VERIFY_PARAM verifyParam;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   SSL_verify_cb verifyCallback;
#endif
   int invalidSettings;
   volatile long references;
};

struct ssl_st
{
#if SHARKSSL_OSSL_EX_DATA_SLOTS
   void* exData[SHARKSSL_OSSL_EX_DATA_SLOTS];
#endif
   SharkSsl_Role role;
   SSL_CTX* ctx;
   X509* peerCertificate;
   SharkSslOsslTlsControls controls;
   SharkSslCon* native;
   BIO* rbio;
   BIO* wbio;
   X509_VERIFY_PARAM verifyParam;
   char* servername;
   U8* alpnList;
   U16 alpnListLen;
   const U8* plaintext;
   const void* writeBuffer;
   size_t plaintextSize;
   size_t writeSize;
   size_t writeOffset;
   size_t recordPlainSize;
   size_t outputOffset;
   int outputKind;
   int needInput;
   int started;
   int ready;
   int writeActive;
   int shutdown;
   int closeFlushed;
   int lastError;
   int fatalError;
   long mode;
   int verifyMode;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   SSL_verify_cb verifyCallback;
   SharkSslCertVerifyHook verifyHook;
   int policyChecked;
   int policyRejected;
#endif
   long verifyResult;
   volatile long references;
};

#define SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT 65536U
#define SHARKSSL_OSSL_TLS_CA_LIMIT 262144U

typedef enum
{
   SharkSslOsslPem_Certificate,
   SharkSslOsslPem_Chain,
   SharkSslOsslPem_Key,
   SharkSslOsslPem_Authorities
} SharkSslOsslPemType;

SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role);
void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx);
int SharkSslOsslTls_loadPem(SSL_CTX* ctx, const char* pem, SharkSslOsslPemType type);
int SharkSslOsslTls_applyControls(SSL* ssl);
int SharkSslOsslTls_checkControls(const SSL* ssl);
int SharkSslOsslTls_applyALPN(SSL* ssl);
#if SHARKSSL_OSSL_ENABLE_SOCKET
int SharkSslOsslTls_readInput(SSL* ssl, U8* data, size_t size, size_t* received);
#else
#define SharkSslOsslTls_readInput(ssl, data, size, received) \
   BIO_read_ex((ssl)->rbio, (data), (size), (received))
#endif
#endif
