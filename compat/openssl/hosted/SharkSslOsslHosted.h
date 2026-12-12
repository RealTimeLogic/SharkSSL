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
 *   $Id: SharkSslOsslHosted.h 7156 2026-12-12 08:46:15Z gianluca $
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
/* Hosted Linux OpenSSL 1.1 source-compatibility configuration. */
#ifndef SHARKSSL_OSSL_HOSTED_CONFIG_H
#define SHARKSSL_OSSL_HOSTED_CONFIG_H
#define SHARKSSL_SSL_SERVER_CODE 0
#define SHARKSSL_ENABLE_EXPORTER 1
#define SHARKSSL_ENABLE_SESSION_CACHE 0
#define SHARKSSL_ENABLE_PQC 0
#define SHARKSSL_ECC_USE_SECP256R1 1
/* Hosted Linux trust bundles include ECDSA P-384 authorities. */
#define SHARKSSL_ECC_USE_SECP384R1 1
#define SHARKSSL_ECC_USE_SECP521R1 0
#define SHARKSSL_ECC_USE_BRAINPOOLP256R1 0
#define SHARKSSL_ECC_USE_BRAINPOOLP384R1 0
#define SHARKSSL_ECC_USE_BRAINPOOLP512R1 0
#define SHARKSSL_ECC_USE_CURVE25519 1
#define SHARKSSL_ECC_USE_CURVE448 0
#define SHARKSSL_ENABLE_INFO_API 1
#define SHARKSSL_ENABLE_CERT_VERIFY_HOOK 1
#define SHARKSSL_ENABLE_CERT_X509_METADATA 1
#define SHARKSSL_ENABLE_CERT_COMMON_NAMES 1
#define SHARKSSL_ENABLE_CERT_SPKI 1
#define SHARKSSL_ENABLE_CERTINFO_PARSE_API 1
#define SHARKSSL_ENABLE_CERT_DER 1
#define SHARKSSL_ENABLE_PROTOCOL_MESSAGE_HOOK 1
#define SHARKSSL_ENABLE_PEM_API 1
#define SHARKSSL_ENABLE_CERT_CHAIN 1
#define SHARKSSL_ENABLE_CA_LIST 1
#define SHARKSSL_ENABLE_CERTSTORE_API 1
#define SHARKSSL_CHECK_DATE 1
#define SHARKSSL_ENABLE_CLIENT_AUTH 1
#define SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH 0
#define SHARKSSL_ENABLE_SECURE_RENEGOTIATION 0
#define SHARKSSL_ENABLE_X25519_API 1
#define SHARKSSL_ENABLE_SIGNER_CHAIN 1
#define SHARKSSL_ENABLE_RSA_API 1
#define SHARKSSL_ENABLE_ASN1_KEY_CREATION 1
#define SHARKSSL_USE_AES_192 1
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define SHARKSSL_ENABLE_AES_CBC 1
#define SHARKSSL_ENABLE_RSAKEY_CREATE 1
#define SHARKSSL_ENABLE_ECCKEY_CREATE 1
/* PBKDF2 for PBES2 private keys, written and read. */
#define SHARKSSL_ENABLE_ENCRYPTED_PKCS8_SUPPORT 1
#endif
#define SHARKSSL_USE_MD5 1
#define SHARKSSL_USE_SHA_512 1
#define SHARKSSL_OSSL_ENABLE_MD5 1
#define SHARKSSL_OSSL_ENABLE_CMAC 1
#define SHARKSSL_OSSL_ENABLE_X25519 1
#define SHARKSSL_OSSL_ENABLE_CMS 1
#define SHARKSSL_OSSL_ENABLE_CMS_READER 1
#define SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO 1
#define SHARKSSL_OSSL_COMPONENTS 0x17f
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES 1
#define SHARKSSL_OSSL_EX_DATA_SLOTS 4
#define SHARKSSL_OSSL_ENABLE_SHA1 1
#define SHARKSSL_USE_SHA1 1
#define SHARKSSL_ENABLE_CERT_KEYUSAGE 1
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS 1
#define SHARKSSL_OSSL_ENABLE_COMPAT11 1
#define SHARKSSL_OSSL_ENABLE_LINK_ALIASES 1
#define SHARKSSL_OSSL_ENABLE_FILE_BIO 1
#define SHARKSSL_OSSL_ENABLE_SOCKET 1
#define SHARKSSL_OSSL_ENABLE_POSIX_THREADS 1
#define SHARKSSL_OSSL_ENABLE_TLS_INSPECTION 1
#ifndef SHARKSSL_OSSL_DEFAULT_CA_FILE
#define SHARKSSL_OSSL_DEFAULT_CA_FILE "/etc/ssl/certs/ca-certificates.crt"
#endif
#define SHARKSSL_OSSL_TRUST_GETENV getenv
#endif
