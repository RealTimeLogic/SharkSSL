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
 *   $Id: WpaPrivate.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef SHARKSSL_WPA_PRIVATE_H
#define SHARKSSL_WPA_PRIVATE_H
#include "SharkSslOsslTls.h"
#include "SharkSslCon.h"
#include "SharkSslOsslX509.h"
#include <SharkSslOsslPem.h>
#define SHARKSSL_EAP_IMPLEMENTATION
#include "WpaTls.h"

struct stack_st_X509
{
   X509** certs;
   int count;
};

struct SharkSslEapStore
{
   SSL_CTX* trust;
   unsigned long generation;
   unsigned refs;
   int unsupportedFlags;
};

struct SharkSslEapSession
{
   SSL_SESSION* next;
   SSL_CTX* context;
   SSL_CTX* owner;
   SharkSslSession* native;
   void* data[SHARKSSL_OSSL_EX_DATA_SLOTS];
   SharkSslOsslTlsControls controls;
   BaTime created;
   unsigned refs;
   int resumable;
};

typedef struct SharkSslEapState
{
   void* appData;
   SSL_CTX* identity;
   SSL_CTX* active;
   X509* localCert;
   X509_STORE* trust;
   unsigned long generation;
   unsigned long options;
   SharkSslOsslTlsControls configured;
   int quiet, changed;
   SSL_SESSION* session;
   STACK_OF(X509)* chain;
} SharkSslEapState;

SharkSslEapState* SharkSslEap_state(SSL* ssl);
SharkSslCert SharkSslOssl_privateKey(const EVP_PKEY* key);
int SharkSslOsslTls_copyKey(SSL_CTX* ctx, SharkSslCert key);
int SharkSslEap_credentials(SSL* ssl);
X509* SharkSslEap_verifyCert(SSL* ssl, const SharkSslCertInfo* leaf, int depth);

#endif
