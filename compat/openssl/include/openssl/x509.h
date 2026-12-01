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
 *   $Id: x509.h 7039 2026-11-30 20:47:43Z wini $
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
 *   Metadata-only certificate inspection.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_X509_H
#define SHARKSSL_EXPERIMENT_OPENSSL_X509_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/asn1.h>
#include <openssl/x509_vfy.h>
#include <openssl/obj_mac.h>
#define X509_up_ref SharkSslOssl_X509_up_ref
#define X509_free SharkSslOssl_X509_free
#define X509_get_X509_PUBKEY SharkSslOssl_X509_get_X509_PUBKEY
#define i2d_X509_PUBKEY SharkSslOssl_i2d_X509_PUBKEY
#define X509_get_version SharkSslOssl_X509_get_version
#define X509_get0_serialNumber SharkSslOssl_X509_get0_serialNumber
#define X509_get0_notBefore SharkSslOssl_X509_get0_notBefore
#define X509_get0_notAfter SharkSslOssl_X509_get0_notAfter
#define X509_get_subject_name SharkSslOssl_X509_get_subject_name
#define X509_get_issuer_name SharkSslOssl_X509_get_issuer_name
#define X509_NAME_entry_count SharkSslOssl_X509_NAME_entry_count
#define X509_NAME_get_index_by_NID SharkSslOssl_X509_NAME_get_index_by_NID
#define X509_NAME_get_entry SharkSslOssl_X509_NAME_get_entry
#define X509_NAME_ENTRY_get_data SharkSslOssl_X509_NAME_ENTRY_get_data
#ifdef __cplusplus
extern "C" {
#endif
/* Objects and all returned fields are immutable. See compat/x509.md for the
   retained-field, ordering, encoding and serial-number limitations. */
int X509_up_ref(X509* cert);
void X509_free(X509* cert);
X509_PUBKEY* X509_get_X509_PUBKEY(const X509* cert);
int i2d_X509_PUBKEY(const X509_PUBKEY* key, unsigned char** out);
long X509_get_version(const X509* cert);
const ASN1_INTEGER* X509_get0_serialNumber(const X509* cert);
const ASN1_TIME* X509_get0_notBefore(const X509* cert);
const ASN1_TIME* X509_get0_notAfter(const X509* cert);
X509_NAME* X509_get_subject_name(const X509* cert);
X509_NAME* X509_get_issuer_name(const X509* cert);
int X509_NAME_entry_count(const X509_NAME* name);
int X509_NAME_get_index_by_NID(const X509_NAME* name, int nid, int lastpos);
X509_NAME_ENTRY* X509_NAME_get_entry(const X509_NAME* name, int position);
ASN1_STRING* X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY* entry);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#endif
