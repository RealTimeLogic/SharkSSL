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
 *   $Id: NtpsecTls.h 7089 2026-12-04 02:51:11Z gianluca $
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

/* Supplemental OpenSSL interfaces used by the NTPsec 1.2.3 Linux build. */
#ifndef SHARKSSL_NTPSEC_TLS_H
#define SHARKSSL_NTPSEC_TLS_H
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <stdlib.h>

#define OPENSSL_INIT_LOAD_CRYPTO_STRINGS   0x00000002L
#define OPENSSL_INIT_ADD_ALL_CIPHERS       0x00000004L
#define OPENSSL_INIT_ADD_ALL_DIGESTS       0x00000008L
#define OPENSSL_INIT_LOAD_SSL_STRINGS      0x00200000L
#define OPENSSL_init_ssl                   SharkSslNtpsec_init
#define SSL_CTX_set1_groups_list           SharkSslNtpsec_setGroups
#define SSL_CTX_get_security_level         SharkSslNtpsec_securityLevel
int OPENSSL_init_ssl(uint64_t options, const void* settings);
int SSL_CTX_set1_groups_list(SSL_CTX* ctx, const char* names);
int SSL_CTX_get_security_level(const SSL_CTX* ctx);
#endif
