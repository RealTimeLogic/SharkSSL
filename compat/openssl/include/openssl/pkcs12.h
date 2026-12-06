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
 *   $Id: pkcs12.h 7105 2026-12-06 07:48:19Z gianluca $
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

#ifndef SHARKSSL_OPENSSL_PKCS12_H
#define SHARKSSL_OPENSSL_PKCS12_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/crypto.h>
#include <openssl/types.h>
#define d2i_PKCS12_bio(b,out) SHARKSSL_OSSL_UNAVAILABLE(PKCS12*)
#define d2i_PKCS12_fp(f,out) SHARKSSL_OSSL_UNAVAILABLE(PKCS12*)
#define PKCS12_parse(p,password,key,cert,ca) SHARKSSL_OSSL_UNAVAILABLE(int)
#define PKCS12_free(p) OPENSSL_free(p)
#endif
#endif
