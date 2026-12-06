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
 *   $Id: WpaConfig.h 7091 2026-12-04 12:03:40Z gianluca $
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

#ifndef SHARKSSL_WPA_CONFIG_H
#define SHARKSSL_WPA_CONFIG_H
#define SHARKSSL_SSL_SERVER_CODE                          0
#define SHARKSSL_ENABLE_EXPORTER                          1
#define SHARKSSL_ENABLE_SESSION_CACHE                     1
#define SHARKSSL_ENABLE_PQC                               0
#define SHARKSSL_ECC_USE_SECP256R1                        1
#define SHARKSSL_ECC_USE_SECP384R1                        0
#define SHARKSSL_ECC_USE_SECP521R1                        0
#define SHARKSSL_ECC_USE_BRAINPOOLP256R1                  0
#define SHARKSSL_ECC_USE_BRAINPOOLP384R1                  0
#define SHARKSSL_ECC_USE_BRAINPOOLP512R1                  0
#define SHARKSSL_ECC_USE_CURVE25519                       0
#define SHARKSSL_ECC_USE_CURVE448                         0
#define SHARKSSL_ENABLE_INFO_API                          1
#define SHARKSSL_ENABLE_CERT_VERIFY_HOOK                  1
#define SHARKSSL_ENABLE_CERT_X509_METADATA                1
#define SHARKSSL_ENABLE_CERT_COMMON_NAMES                 1
#define SHARKSSL_ENABLE_CERT_SPKI                         1
#define SHARKSSL_ENABLE_CERTINFO_PARSE_API                1
#define SHARKSSL_ENABLE_CERT_DER                          1
#define SHARKSSL_ENABLE_PROTOCOL_MESSAGE_HOOK             1
#define SHARKSSL_ENABLE_PEM_API                           1
#define SHARKSSL_ENABLE_CERT_CHAIN                        1
#define SHARKSSL_ENABLE_CA_LIST                           1
#define SHARKSSL_ENABLE_CERTSTORE_API                     1
#define SHARKSSL_CHECK_DATE                               1
#define SHARKSSL_ENABLE_CLIENT_AUTH                       1
#define SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH               0
#define SHARKSSL_ENABLE_SECURE_RENEGOTIATION              0
#define SHARKSSL_OSSL_COMPONENTS                          0x17f
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES                   1
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS                  1
#define SHARKSSL_OSSL_ENABLE_EAP                          1
#define SHARKSSL_OSSL_EX_DATA_SLOTS                       4
/* Owned by one EAP peer, including a replacement ticket on reauthentication. */
#define SHARKSSL_EAP_CACHE_SLOTS                          4
#endif
