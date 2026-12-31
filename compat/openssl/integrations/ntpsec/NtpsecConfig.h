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
 *   $Id: NtpsecConfig.h 7280 2026-12-30 21:45:56Z wini $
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

/* Linux NTS-KE and authenticated NTPv4 with the upstream NTPsec daemon. */
#ifndef SHARKSSL_NTPSEC_CONFIG_H
#define SHARKSSL_NTPSEC_CONFIG_H
#include <openssl/opensslv.h>
#define SHARKSSL_OSSL_COMPONENTS               (SHARKSSL_OSSL_COMPONENT_ERR | SHARKSSL_OSSL_COMPONENT_PARAMS | \
                                                SHARKSSL_OSSL_COMPONENT_BIO | SHARKSSL_OSSL_COMPONENT_EVP_GCM | \
                                                SHARKSSL_OSSL_COMPONENT_EVP_HASH | SHARKSSL_OSSL_COMPONENT_TLS | \
                                                SHARKSSL_OSSL_COMPONENT_PEM_FILES)
#define SHARKSSL_OSSL_ENABLE_CMAC              1
#define SHARKSSL_OSSL_ENABLE_SOCKET            1
#define SHARKSSL_OSSL_DEFAULT_CA_FILE          "/etc/ssl/certs/ca-certificates.crt"
#define SHARKSSL_OSSL_TRUST_GETENV             getenv
#define SHARKSSL_ENABLE_EXPORTER               1
#define SHARKSSL_ENABLE_CERT_X509_METADATA     1
#define SHARKSSL_ENABLE_INFO_API               1
#define SHARKSSL_ENABLE_PEM_API                1
#define SHARKSSL_ENABLE_CERT_CHAIN             1
#define SHARKSSL_ENABLE_CA_LIST                1
#define SHARKSSL_ENABLE_CERTSTORE_API          1
#define SHARKSSL_CHECK_DATE                    1
#define SHARKSSL_ENABLE_SESSION_CACHE          0
#define SHARKSSL_ENABLE_PQC                    0
#define SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH    0
#define SHARKSSL_ENABLE_SECURE_RENEGOTIATION   0
#define SHARKSSL_USE_AES_192                   1

/* addr2refid() requests EVP_md5() directly for an IPv6 address (RFC 5905). */
#define SHARKSSL_USE_MD5                       1
#define SHARKSSL_OSSL_NTPSEC_REFID             1

/* This NTS profile negotiates TLS 1.3 and P-256. A request to change its
 * group policy must fail unless the resulting list still selects P-256. */
#define SHARKSSL_TLS_1_2                       0
#define SHARKSSL_TLS_1_3                       1
#define SHARKSSL_ECC_USE_SECP256R1             1
#define SHARKSSL_ECC_USE_SECP384R1             0
#define SHARKSSL_ECC_USE_SECP521R1             0
#define SHARKSSL_ECC_USE_BRAINPOOLP256R1       0
#define SHARKSSL_ECC_USE_BRAINPOOLP384R1       0
#define SHARKSSL_ECC_USE_BRAINPOOLP512R1       0
#define SHARKSSL_ECC_USE_CURVE25519            0
#define SHARKSSL_ECC_USE_CURVE448              0
#endif
