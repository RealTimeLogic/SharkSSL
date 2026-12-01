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
 *   $Id: asn1.h 7039 2026-11-30 20:47:43Z wini $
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
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/types.h>
/* Read-only certificate metadata. The owning X509 retains the bytes. */
struct SharkSslOsslAsn1String
{
   const unsigned char* data;
   int length;
};
#define ASN1_STRING_length SharkSslOssl_ASN1_STRING_length
#define ASN1_STRING_get0_data SharkSslOssl_ASN1_STRING_get0_data
#ifdef __cplusplus
extern "C" {
#endif
int ASN1_STRING_length(const ASN1_STRING* value);
const unsigned char* ASN1_STRING_get0_data(const ASN1_STRING* value);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#endif
