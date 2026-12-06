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
 *   $Id: SharkSslOsslX509.h 7105 2026-12-06 07:48:19Z gianluca $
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
 *   Private snapshot constructor.
 */

#ifndef _SharkSslOsslX509_h
#define _SharkSslOsslX509_h
#include <SharkSSL.h>
#include <openssl/x509.h>
#ifdef __cplusplus
extern "C" {
#endif
#if SHARKSSL_OSSL_ENABLE_CMS
#include <SharkSslCSR.h>
SharkSslCertDER SharkSslOsslX509_der(const X509* cert);
#endif
X509* SharkSslOsslX509_fromCertInfo(const SharkSslCertInfo* info, int leaf);
/* Return X509_V_OK or the identity error for the peer's leaf certificate. */
int SharkSslOsslX509_checkPeerIdentity(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param, char** peername);
#ifdef __cplusplus
}
#endif
#endif
