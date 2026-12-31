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
 *   $Id: WpaConfig.h 7280 2026-12-30 21:45:56Z wini $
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
