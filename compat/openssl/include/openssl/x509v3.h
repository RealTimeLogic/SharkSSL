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
 *   $Id: x509v3.h 7039 2026-11-30 20:47:43Z wini $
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
 *   Certificate identity checks.
 */

#ifndef _SharkSslOsslX509v3_h
#define _SharkSslOsslX509v3_h
#include <openssl/x509.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/crypto.h>
#include <stddef.h>
#define X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT    0x01
#define X509_CHECK_FLAG_NO_WILDCARDS            0x02
#define X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS    0x04
#define X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS   0x08
#define X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS 0x10
#define X509_CHECK_FLAG_NEVER_CHECK_SUBJECT     0x20
#define X509_check_host SharkSslOssl_X509_check_host
#define X509_check_ip SharkSslOssl_X509_check_ip
#define X509_check_ip_asc SharkSslOssl_X509_check_ip_asc
#ifdef __cplusplus
extern "C" {
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
/* Immutable DNS and IP subject alternative names, owned by the X509 snapshot. */
typedef struct SharkSslOsslPeerName
{
   int type;
   ASN1_STRING value; /* DNS data also has a trailing NUL. */
} SharkSslOsslPeerName;
#define SHARKSSL_OSSL_PEER_DNS 2
#define SHARKSSL_OSSL_PEER_IP 7
int SharkSslOssl_X509_peer_name_count(const X509* cert);
const SharkSslOsslPeerName* SharkSslOssl_X509_peer_name(const X509* cert, int index);
#endif
int X509_check_host(X509* cert, const char* name, size_t length,
                    unsigned int flags, char** peername);
int X509_check_ip(X509* cert, const unsigned char* address, size_t length,
                  unsigned int flags);
int X509_check_ip_asc(X509* cert, const char* address, unsigned int flags);
#ifdef __cplusplus
}
#endif
#endif
#endif
