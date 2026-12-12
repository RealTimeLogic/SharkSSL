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
 *   $Id: SharkSslOsslTls.h 7156 2026-12-12 08:46:15Z gianluca $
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
#include <SharkSSL_cfg.h>
#include <openssl/ssl.h>
#if !SHARKSSL_OSSL_HAS_TLS
#error This source requires the TLS component
#endif
#include "SharkSslOsslBio.h"
#include "SharkSslOsslErr.h"
#include <SharkSSL.h>
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
#include <pthread.h>
#if !SHARKSSL_RNG_MULTITHREADED
#error The threaded adapter requires a thread-safe native RNG
#endif
#define SharkSslOsslTls_lock(ctx) pthread_mutex_lock(&(ctx)->lock)
#define SharkSslOsslTls_unlock(ctx) pthread_mutex_unlock(&(ctx)->lock)
#else
#define SharkSslOsslTls_lock(ctx) ((void)(ctx))
#define SharkSslOsslTls_unlock(ctx) ((void)(ctx))
#endif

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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   int verifyDepth;
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   uint64_t options;
   int securityLevel;
#endif
   U16 ciphers12[9];
   U16 ciphers13[3];
   U8 count12;
   U8 count13;
   U8 selected;
} SharkSslOsslTlsControls;

struct SharkSslOsslVerifyParam
{
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   time_t verifyTime;
   unsigned long verifyFlags;
   int useVerifyTime;
#endif
   char* hostname;
   unsigned int hostflags;
   U8 ip[16];
   U8 ipLen;
   U8 numericHostAsIp; /* SSL_set1_host also accepts IP literals. */
};

#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
typedef void (*SharkSslOsslMsgCallback)(int, int, int, const void*, size_t, SSL*, void*);
typedef struct SharkSslOsslRecord
{
   struct SharkSslOsslRecord* next;
   U32 length;
   U8 type;
} SharkSslOsslRecord;

typedef struct
{
   U8 header[4];
   unsigned used;
   size_t length;
   U8* message;
} SharkSslOsslFragment;

typedef struct
{
   SharkSslOsslMsgCallback message;
   void* messageArg;
   int protectedWrite, traceError;
   SharkSslOsslRecord* first;
   SharkSslOsslRecord* last;
   SharkSslOsslFragment fragment[2];
   U8 finished[2][64];
   U8 finishedLen[2];
} SharkSslOsslTrace;
void SharkSslOsslTrace_protocol(void* arg, U8 sending, U8 type, const U8* data, U32 length);
void SharkSslOsslTrace_sent(SSL* ssl, const U8* data, size_t length);
void SharkSslOsslTrace_reset(SharkSslOsslTrace* trace);
size_t SharkSslOsslTrace_finished(const SSL* ssl, void* out, size_t cap, int sending);
#endif

struct SharkSslOsslCtx
{
#if SHARKSSL_ENABLE_KEYLOG && (!SHARKSSL_PSA_CONSUMER)
   SSL_CTX_keylog_cb_func keyLog;
#endif
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   SharkSslOsslMsgCallback message;
   void* messageArg;
   void (*infoCallback)(const SSL*, int, int);
#endif
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
   pthread_mutex_t lock;
   struct stack_st_X509_OBJECT* storeObjects;
#endif
#if SHARKSSL_OSSL_ENABLE_EAP
   void* appData;
   struct SharkSslEapStore* eapStore;
   struct SharkSslEapSession* sessions;
   void (*removeSession)(SSL_CTX*, struct SharkSslEapSession*);
   int quietShutdown;
   long cacheMode;
   unsigned long eapOptions;
#endif
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   volatile long connects, connectsGood;
   int requirePostAuth;
#endif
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
   long sessionTimeout;
   U8 preferServerCiphers;
   int verifyMode;
   X509_VERIFY_PARAM verifyParam;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   SSL_verify_cb verifyCallback;
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509* localCertificate;
   int unsupportedPolicy;
#if SHARKSSL_OSSL_ENABLE_CMS
   int cmsPurpose;
#endif
#endif
   int invalidSettings;
   volatile long references;
};

struct SharkSslOsslX509StoreCtx
{
   SSL* ssl;
   X509* current;
   int depth;
   int error;
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   X509* leaf; /* X509_STORE_CTX_get0_cert */
#endif
#if SHARKSSL_OSSL_ENABLE_CMS
   X509_STORE* store;
   STACK_OF(X509)* untrusted;
   STACK_OF(X509)* verified;
#endif
};

struct ssl_st
{
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   SharkSslOsslTrace trace;
#endif
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   unsigned char sessionId[32];
   unsigned int sessionIdLen;
   long sessionTime, sessionTimeout;
   STACK_OF(X509)* presented;
   STACK_OF(X509)* verified;
   int chainError, requirePostAuth;
#endif
#if SHARKSSL_OSSL_EX_DATA_SLOTS
   void* exData[SHARKSSL_OSSL_EX_DATA_SLOTS + SHARKSSL_OSSL_ENABLE_POSIX_THREADS];
#endif
#if SHARKSSL_OSSL_ENABLE_EAP
   struct SharkSslEapState* eap;
#endif
   SharkSsl_Role role;
   SSL_CTX* ctx;
   X509* peerCertificate;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   STACK_OF(SSL_CIPHER)* configuredCiphers;
   U8 readAhead;
#endif
   SharkSslOsslTlsControls controls;
   SharkSslCon* native;
   BIO* rbio;
   BIO* wbio;
   X509_VERIFY_PARAM verifyParam;
   char* servername;
   char* peername; /* DNS name from the peer certificate that passed verification. */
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   SSL_SESSION* session; /* SSL_get_session result, owned by the connection. */
#endif
};

#if SHARKSSL_OSSL_ENABLE_EAP
int SharkSslEap_begin(SSL* ssl);
void SharkSslEap_release(SSL* ssl);
void SharkSslEap_offerSession(SSL* ssl);
void SharkSslEap_handshakeDone(SSL* ssl);
X509* SharkSslEap_verifyCert(SSL* ssl, const SharkSslCertInfo* leaf, int depth);
void SharkSslEap_releaseCtx(SSL_CTX* ctx);
int SharkSslEap_clear(SSL* ssl);
int SharkSslEap_quiet(const SSL* ssl);
SharkSsl* SharkSslEap_owner(SSL* ssl);
int SharkSslEap_resumedPolicy(SSL* ssl);
#endif

#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
void SharkSslOsslTrace_attach(SSL* ssl);
void SharkSslOsslTls_observeHandshake(SSL* ssl, int version, const U8* data, size_t length);
int SharkSslOsslTls_verifiedChain(SSL* ssl, const SharkSslCertInfo* leaf);
#endif

#define SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT 65536U
#define SHARKSSL_OSSL_TLS_CA_LIMIT 262144U
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#define SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT SHARKSSL_OSSL_TLS_CA_LIMIT
#define SHARKSSL_OSSL_TLS_CA_COUNT 65535U /* Native U16 count. The byte limit applies first. */
#define SHARKSSL_OSSL_TLS_CA_INPUT_COUNT SHARKSSL_OSSL_TLS_CA_COUNT
#else
#define SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT
#define SHARKSSL_OSSL_TLS_CA_COUNT 128U
#define SHARKSSL_OSSL_TLS_CA_INPUT_COUNT 16U
#endif

typedef enum
{
   SharkSslOsslPem_Certificate,
   SharkSslOsslPem_Chain,
   SharkSslOsslPem_Key,
   SharkSslOsslPem_Authorities
} SharkSslOsslPemType;

#if SHARKSSL_OSSL_ENABLE_COMPAT11
BIO* SharkSslOsslPem11_frame(BIO* bio);
SharkSslCert SharkSslOssl_privateKey(const EVP_PKEY* key);
int SharkSslOsslTls_copyKey(SSL_CTX* ctx, SharkSslCert key);
int SharkSslOsslX509_security(X509* cert, int level, int leaf, int anchor);
#endif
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
