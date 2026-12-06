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
 *   $Id: SharkSslOsslConfig.h 7111 2026-12-06 22:04:33Z wini $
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
 *   Component selection.
 */

#ifndef SHARKSSL_OSSL_CONFIG_H
#define SHARKSSL_OSSL_CONFIG_H

/* Pass the same mask to adapter objects and application callers. The manifest
   resolves dependencies and emits SHARKSSL_OSSL_COMPONENTS for the selection.
   Without an explicit mask, the default is 0xFF; public-key APIs are opt-in. */
#define SHARKSSL_OSSL_COMPONENT_ERR        0x01
#define SHARKSSL_OSSL_COMPONENT_PARAMS     0x02
#define SHARKSSL_OSSL_COMPONENT_BIO        0x04
#define SHARKSSL_OSSL_COMPONENT_EVP_GCM    0x08
#define SHARKSSL_OSSL_COMPONENT_EVP_HASH   0x10
#define SHARKSSL_OSSL_COMPONENT_TLS        0x20
#define SHARKSSL_OSSL_COMPONENT_PEM_FILES  0x40
#define SHARKSSL_OSSL_COMPONENT_DISPATCHER 0x80
#define SHARKSSL_OSSL_COMPONENT_PKEY       0x100
#define SHARKSSL_OSSL_COMPONENT_ALL        0x1FF

/* Enable the CMAC interface for native AES key sizes in the EVP cipher component. */
#ifndef SHARKSSL_OSSL_ENABLE_CMAC
#define SHARKSSL_OSSL_ENABLE_CMAC 0
#endif

/* Opt in to legacy SHA-1 digests on builds with native SHA-1 support. */
#ifndef SHARKSSL_OSSL_ENABLE_SHA1
#define SHARKSSL_OSSL_ENABLE_SHA1 0
#endif

/* NTPv4 uses the first four MD5 bytes of an IPv6 address as its reference ID. */
#ifndef SHARKSSL_OSSL_NTPSEC_REFID
#define SHARKSSL_OSSL_NTPSEC_REFID 0
#endif
#ifndef SHARKSSL_OSSL_ENABLE_MD5
#define SHARKSSL_OSSL_ENABLE_MD5 SHARKSSL_OSSL_NTPSEC_REFID
#endif

/* Hosted read-only file BIOs. Leave disabled on targets without stdio. */
#ifndef SHARKSSL_OSSL_ENABLE_FILE_BIO
#define SHARKSSL_OSSL_ENABLE_FILE_BIO 0
#endif

/* Enable SSL_set_fd for a hosted POSIX or Winsock build. */
#ifndef SHARKSSL_OSSL_ENABLE_SOCKET
#define SHARKSSL_OSSL_ENABLE_SOCKET 0
#endif

/* Accept message/info trace registrations without
   retaining or invoking their callbacks. TLS processing is unaffected. */
/* Optional per-connection application pointers and decoded DNS/IP SAN views. */
#ifndef SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#define SHARKSSL_OSSL_ENABLE_TLS_INSPECTION 0
#endif
#ifndef SHARKSSL_OSSL_ENABLE_POSIX_THREADS
#define SHARKSSL_OSSL_ENABLE_POSIX_THREADS 0
#endif
#ifndef SHARKSSL_OSSL_EX_DATA_SLOTS
#define SHARKSSL_OSSL_EX_DATA_SLOTS 0
#endif
#if SHARKSSL_OSSL_EX_DATA_SLOTS < 0 || SHARKSSL_OSSL_EX_DATA_SLOTS > 256
#error Select between 0 and 256 SSL extra-data slots
#endif
#ifndef SHARKSSL_OSSL_ENABLE_PEER_NAMES
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES 0
#endif

#ifndef SHARKSSL_OSSL_ENABLE_TRACE_STUBS
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS 0
#endif

/* Hide newer aliases when a 1.1 application supplies its own OpenSSL 3 fallbacks. */
#ifndef SHARKSSL_OSSL_API_1_1
#define SHARKSSL_OSSL_API_1_1 0
#endif

/* Raw X25519 keys and EVP key agreement. */
#ifndef SHARKSSL_OSSL_ENABLE_X25519
#define SHARKSSL_OSSL_ENABLE_X25519 0
#endif
/* Low-level 1.1 BN/RSA key components, cipher and random compatibility. */
#ifndef SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef SHARKSSL_OSSL_ENABLE_SSH
#define SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO SHARKSSL_OSSL_ENABLE_SSH
#else
#define SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO 0
#endif
#endif

/* Read-only CMS SignedData with native offline signer paths. */
#ifndef SHARKSSL_OSSL_ENABLE_CMS
#define SHARKSSL_OSSL_ENABLE_CMS 0
#endif

/* Extended SignedData inspection, certificate stores and large memory BIOs. */
#ifndef SHARKSSL_OSSL_ENABLE_CMS_READER
#ifdef SHARKSSL_OSSL_RAUC_READER
#define SHARKSSL_OSSL_ENABLE_CMS_READER 1
#else
#define SHARKSSL_OSSL_ENABLE_CMS_READER 0
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER && !SHARKSSL_OSSL_ENABLE_CMS
#error CMS reader support requires CMS
#endif

/* Export selected unprefixed symbols for headerless configure/link checks. */
#ifndef SHARKSSL_OSSL_ENABLE_LINK_ALIASES
#define SHARKSSL_OSSL_ENABLE_LINK_ALIASES 0
#endif

/* Hosted OpenSSL 1.1 compatibility. */
#ifndef SHARKSSL_OSSL_ENABLE_COMPAT11
#define SHARKSSL_OSSL_ENABLE_COMPAT11 0
#endif
/* The hosted EAP peer supplies the per-connection credential and session adapter. */
#ifndef SHARKSSL_OSSL_ENABLE_EAP
#define SHARKSSL_OSSL_ENABLE_EAP 0
#endif

/* Outbound TLS with TF-M/PSA cryptography and a compiled trust list. */
#ifndef SHARKSSL_OSSL_PSA_CLIENT
#define SHARKSSL_OSSL_PSA_CLIENT 0
#endif

#ifndef SHARKSSL_OSSL_COMPONENTS
/* Existing manual builds select their previous sources. PKEY adds native
   PEM and signature dependencies and must be selected explicitly. */
#define SHARKSSL_OSSL_COMPONENTS 0xFF
#endif
#if (SHARKSSL_OSSL_COMPONENTS < 0) || (SHARKSSL_OSSL_COMPONENTS & ~SHARKSSL_OSSL_COMPONENT_ALL)
#error Invalid SHARKSSL_OSSL_COMPONENTS mask
#endif

#define SHARKSSL_OSSL_HAS_ERR ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_ERR) != 0)
#define SHARKSSL_OSSL_HAS_PARAMS ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_PARAMS) != 0)
#define SHARKSSL_OSSL_HAS_BIO ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_BIO) != 0)
#define SHARKSSL_OSSL_HAS_EVP_GCM ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_EVP_GCM) != 0)
#define SHARKSSL_OSSL_HAS_EVP_HASH ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_EVP_HASH) != 0)
#define SHARKSSL_OSSL_HAS_TLS ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_TLS) != 0)
#define SHARKSSL_OSSL_HAS_PEM_FILES ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_PEM_FILES) != 0)
#define SHARKSSL_OSSL_HAS_DISPATCHER ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_DISPATCHER) != 0)
#define SHARKSSL_OSSL_HAS_PKEY ((SHARKSSL_OSSL_COMPONENTS & SHARKSSL_OSSL_COMPONENT_PKEY) != 0)
#if SHARKSSL_OSSL_ENABLE_CMAC && !SHARKSSL_OSSL_HAS_EVP_GCM
#error CMAC requires the EVP cipher component
#endif
#if SHARKSSL_OSSL_HAS_PKEY && (!SHARKSSL_OSSL_HAS_BIO || !SHARKSSL_OSSL_HAS_EVP_HASH)
#error PKEY requires the BIO and EVP_HASH components
#endif
#if SHARKSSL_OSSL_ENABLE_X25519 && !SHARKSSL_OSSL_HAS_PKEY
#error X25519 requires the PKEY component
#endif

/* Embedded clients link the sharkSslCAList defined by the shipped
   CA-list.h once. This default also works without the PEM_FILES component. */
#ifndef SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
#define SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST 0
#endif
#if (SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST) || \
    (SHARKSSL_OSSL_HAS_PEM_FILES && (defined(SHARKSSL_OSSL_DEFAULT_CA_FILE) || defined(SHARKSSL_OSSL_TRUST_GETENV)))
#define SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS 1
#else
#define SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS 0
#endif

#if SHARKSSL_OSSL_PSA_CLIENT && (!SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST || \
    SHARKSSL_OSSL_COMPONENTS != (SHARKSSL_OSSL_COMPONENT_ERR | SHARKSSL_OSSL_COMPONENT_BIO | SHARKSSL_OSSL_COMPONENT_TLS))
#error Select ERR, BIO, TLS and embedded trust for the PSA client profile
#endif

#if (SHARKSSL_OSSL_HAS_BIO || SHARKSSL_OSSL_HAS_EVP_GCM || SHARKSSL_OSSL_HAS_EVP_HASH) && !SHARKSSL_OSSL_HAS_ERR
#error Selected components require the ERR component
#endif
#if (SHARKSSL_OSSL_HAS_EVP_GCM || SHARKSSL_OSSL_HAS_EVP_HASH) && !SHARKSSL_OSSL_HAS_PARAMS
#error Selected EVP components require the PARAMS component
#endif
#if (SHARKSSL_OSSL_HAS_TLS || SHARKSSL_OSSL_HAS_DISPATCHER) && !SHARKSSL_OSSL_HAS_BIO
#error Selected components require the BIO component
#endif
#if SHARKSSL_OSSL_HAS_PEM_FILES && !SHARKSSL_OSSL_HAS_TLS
#error PEM_FILES requires the TLS component
#endif
#endif
