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
 *   $Id: WpaPrivate.h 7111 2026-12-06 22:04:33Z wini $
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
