/**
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
 *   $Id: SharkSslCon.h 7238 2026-12-20 18:43:41Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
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
#ifndef _SharkSslCon_h
#define _SharkSslCon_h

#define SHARKSSL_LIB 1
#include "SharkSSL.h"
#include "SharkSslCert.h"
#if SHARKSSL_ENABLE_PQC
#include "SharkSslCryptoMLKEM.h"
#endif
#if SHARKSSL_PSA_CONSUMER
#include <psa/crypto.h>
#endif
#if (SHARKSSL_ENABLE_PQC && SHARKSSL_PSA_CONSUMER)
#if ((!defined(PSA_ALG_ML_KEM)) || (!defined(PSA_KEY_TYPE_ML_KEM_KEY_PAIR)) || (!defined(PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY)))
#error SHARKSSL_ENABLE_PQC requires a PSA provider with ML-KEM
#endif
#endif

#if (SHARKSSL_TLS_1_3 && SHARKSSL_USE_ECC)  /* SharkSslHSParam */
#include "SharkSslECC.h"
#endif


#if (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_SSL_CLIENT_CODE)
/* dual-role stack */
#define            SharkSsl_isServer(o) (o->role == SharkSsl_Server)
#define            SharkSsl_isClient(o) (o->role == SharkSsl_Client)

#elif SHARKSSL_SSL_SERVER_CODE
/* server-only stack */
#define            SharkSsl_isServer(o) (1)
#define            SharkSsl_isClient(o) (0)

#elif SHARKSSL_SSL_CLIENT_CODE
/* client-only stack */
#define            SharkSsl_isServer(o) (0)
#define            SharkSsl_isClient(o) (1)

#elif ((!SHARKSSL_ENABLE_RSA_API) && (!SHARKSSL_ENABLE_ECDSA_API) && (!SHARKSSL_ENABLE_PEM_API))
/* none selected, no RSA/ECDSA/PEM API either */
#error NEITHER SERVER NOR CLIENT CODE SELECTED
#endif

#define SHARKSSL_CONTENT_TYPE_CHANGE_CIPHER_SPEC         20
#define SHARKSSL_CONTENT_TYPE_ALERT                      21
#define SHARKSSL_CONTENT_TYPE_HANDSHAKE                  22
#define SHARKSSL_CONTENT_TYPE_APPLICATION_DATA           23

#define SHARKSSL_HANDSHAKETYPE_HELLO_REQUEST             0
#define SHARKSSL_HANDSHAKETYPE_CLIENT_HELLO              1
#define SHARKSSL_HANDSHAKETYPE_SERVER_HELLO              2
#define SHARKSSL_HANDSHAKETYPE_NEW_SESSION_TICKET        4
#define SHARKSSL_HANDSHAKETYPE_ENCRYPTED_EXTENSIONS      8
#define SHARKSSL_HANDSHAKETYPE_CERTIFICATE               11
#define SHARKSSL_HANDSHAKETYPE_SERVER_KEY_EXCHANGE       12
#define SHARKSSL_HANDSHAKETYPE_CERTIFICATE_REQUEST       13
#define SHARKSSL_HANDSHAKETYPE_SERVER_HELLO_DONE         14
#define SHARKSSL_HANDSHAKETYPE_CERTIFICATE_VERIFY        15
#define SHARKSSL_HANDSHAKETYPE_CLIENT_KEY_EXCHANGE       16
#define SHARKSSL_HANDSHAKETYPE_FINISHED                  20
#define SHARKSSL_HANDSHAKETYPE_KEY_UPDATE                24
#define SHARKSSL_HANDSHAKETYPE_MESSAGE_HASH              0xFE
#define SHARKSSL_HANDSHAKETYPE_COMPLETE                  0xFF

#define SHARKSSL_CLIENTCERTTYPE_RSA                      0x01
#define SHARKSSL_CLIENTCERTTYPE_DSA                      0x02
#define SHARKSSL_CLIENTCERTTYPE_ECDSA                    0x40
#define SHARKSSL_CLIENTCERTTYPE_EDDSA                    0x80
#define SHARKSSL_CLIENTCERTTYPE_MLDSA                    0x20

#define SHARKSSL_SIGNATURESCHEME_ECDSA_SECP256R1_SHA256             0x0403
#define SHARKSSL_SIGNATURESCHEME_ECDSA_SECP384R1_SHA384             0x0503
#define SHARKSSL_SIGNATURESCHEME_ECDSA_SECP521R1_SHA512             0x0603
#define SHARKSSL_SIGNATURESCHEME_ECDSA_BRAINPOOLP256R1TLS13_SHA256  0x081A
#define SHARKSSL_SIGNATURESCHEME_ECDSA_BRAINPOOLP384R1TLS13_SHA384  0x081B
#define SHARKSSL_SIGNATURESCHEME_ECDSA_BRAINPOOLP512R1TLS13_SHA512  0x081C
#define SHARKSSL_SIGNATURESCHEME_RSA_PKCS1_SHA256                   0x0401
#define SHARKSSL_SIGNATURESCHEME_RSA_PKCS1_SHA384                   0x0501
#define SHARKSSL_SIGNATURESCHEME_RSA_PKCS1_SHA512                   0x0601
#define SHARKSSL_SIGNATURESCHEME_RSA_PSS_RSAE_SHA256                0x0804
#define SHARKSSL_SIGNATURESCHEME_RSA_PSS_RSAE_SHA384                0x0805
#define SHARKSSL_SIGNATURESCHEME_RSA_PSS_RSAE_SHA512                0x0806
#define SHARKSSL_SIGNATURESCHEME_ED25519                            0x0807
#define SHARKSSL_SIGNATURESCHEME_ED448                              0x0808
#define SHARKSSL_SIGNATURESCHEME_MLDSA44                            0x0904
#define SHARKSSL_SIGNATURESCHEME_MLDSA65                            0x0905
#define SHARKSSL_SIGNATURESCHEME_MLDSA87                            0x0906

#define TLS_EMPTY_RENEGOTIATION_INFO_SCSV                0x00FF

#define TLS_COMPRESSION_METHOD_NULL                      0

/**
 * TLS extensions
 */
#define TLS_EXTENSION_SERVER_NAME                        0
#define TLS_EXTENSION_MAX_FRAGMENT_LENGTH                1
#define TLS_EXTENSION_CLIENT_CERTIFICATE_URL             2
#define TLS_EXTENSION_TRUSTED_CA_KEYS                    3
#define TLS_EXTENSION_TRUNCATED_HMAC                     4
#define TLS_EXTENSION_STATUS_REQUEST                     5
#define TLS_EXTENSION_USER_MAPPPING                      6
#define TLS_EXTENSION_CLIENT_AUTHZ                       7
#define TLS_EXTENSION_SERVER_AUTHZ                       8
#define TLS_EXTENSION_CERT_TYPE                          9
#define TLS_EXTENSION_ELLIPTIC_CURVES                    10
#define TLS_EXTENSION_SUPPORTED_GROUPS                   10
#define TLS_EXTENSION_EC_POINT_FORMATS                   11
#define TLS_EXTENSION_SRP                                12
#define TLS_EXTENSION_SIGNATURE_ALGORITHM                13
#define TLS_EXTENSION_SIGNATURE_ALGORITHMS               13
#define TLS_EXTENSION_USE_SRTP                           14
#define TLS_EXTENSION_HEARTBEAT                          15
#define TLS_EXTENSION_APPL_LAYER_PROT_NEGOTIATION        16
#define TLS_EXTENSION_STATUS_REQUEST_V2                  17
#define TLS_EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP       18
#define TLS_EXTENSION_PADDING                            21
#define TLS_EXTENSION_EXTENDED_MASTER_SECRET             23
#define TLS_EXTENSION_SESSION_TICKET                     35
#define TLS_EXTENSION_PRE_SHARED_KEY                     41
#define TLS_EXTENSION_EARLY_DATA                         42
#define TLS_EXTENSION_SUPPORTED_VERSIONS                 43
#define TLS_EXTENSION_COOKIE                             44
#define TLS_EXTENSION_PSK_KEY_EXCHANGE_MODES             45
#define TLS_EXTENSION_CERTIFICATE_AUTHORITIES            47
#define TLS_EXTENSION_POST_HANDSHAKE_AUTH                49
#define TLS_EXTENSION_SIGNATURE_ALGORITHMS_CERT          50
#define TLS_EXTENSION_KEY_SHARE                          51
#define TLS_EXTENSION_RENEGOTIATION_INFO                 0xFF01

/**
 * enum NamedCurve (TLS_EXTENSION_ELLIPTIC_CURVES)
 * these values MUST be the same as SHARKSSL_EC_CURVE_ID_SECPXXXR1
 * in SharkSsl.h -- see RFC 4492 sect. 5.1.1
 * called NAMEDGROUP in TLS 1.3 -- see RFC 8446 sect. 4.2.7
 */
#define TLS_NAMEDCURVE_SECP256R1                         23
#define TLS_NAMEDGROUP_SECP256R1                         23
#define TLS_NAMEDCURVE_SECP384R1                         24
#define TLS_NAMEDGROUP_SECP384R1                         24
#define TLS_NAMEDCURVE_SECP521R1                         25
#define TLS_NAMEDGROUP_SECP521R1                         25
/**
 * RFC 7027 section 2: TLS 1.2 Brainpool curve IDs. RFC 8734 assigns
 * different group IDs to these curves for TLS 1.3.
 */
#define TLS_NAMEDCURVE_BRAINPOOLP256R1                   26
#define TLS_NAMEDGROUP_BRAINPOOLP256R1                   26
#define TLS_NAMEDCURVE_BRAINPOOLP384R1                   27
#define TLS_NAMEDGROUP_BRAINPOOLP384R1                   27
#define TLS_NAMEDCURVE_BRAINPOOLP512R1                   28
#define TLS_NAMEDGROUP_BRAINPOOLP512R1                   28
/**
 * see RFC 8446 sect. 4.2.7
 */
#define TLS_NAMEDCURVE_CURVE25519                        29
#define TLS_NAMEDGROUP_CURVE25519                        29
#define TLS_NAMEDCURVE_CURVE448                          30
#define TLS_NAMEDGROUP_CURVE448                          30

/**
 * RFC 8734 section 3: TLS 1.3 Brainpool key exchange group IDs
 */
#define TLS_NAMEDGROUP_BRAINPOOLP256R1TLS13              31
#define TLS_NAMEDGROUP_BRAINPOOLP384R1TLS13              32
#define TLS_NAMEDGROUP_BRAINPOOLP512R1TLS13              33


#if SHARKSSL_ENABLE_PQC
#define TLS_NAMEDGROUP_SECP256R1MLKEM512                 SHARKSSL_GROUP_SECP256R1MLKEM512
#define TLS_NAMEDGROUP_X25519MLKEM768                    SHARKSSL_GROUP_X25519MLKEM768
#define TLS_NAMEDGROUP_SECP256R1MLKEM768                 SHARKSSL_GROUP_SECP256R1MLKEM768
#define TLS_NAMEDGROUP_SECP384R1MLKEM1024                SHARKSSL_GROUP_SECP384R1MLKEM1024
#define TLS_NAMEDGROUP_MLKEM768                          SHARKSSL_GROUP_MLKEM768
#define TLS_NAMEDGROUP_MLKEM1024                         SHARKSSL_GROUP_MLKEM1024
#define SHARKSSL_TLS13_HYBRID_GROUPS                     ((!SHARKSSL_PQC_ONLY) && ((!SHARKSSL_PSA_CONSUMER_NO_SECRET_EXPORT) || SHARKSSL_PSA_CONSUMER_HYBRID_HANDLES))
#define SHARKSSL_HAS_X25519MLKEM768                      (SHARKSSL_TLS13_HYBRID_GROUPS && SHARKSSL_ECC_USE_CURVE25519 && SHARKSSL_USE_MLKEM768)
#define SHARKSSL_HAS_SECP256R1MLKEM768                   (SHARKSSL_TLS13_HYBRID_GROUPS && SHARKSSL_ECC_USE_SECP256R1 && SHARKSSL_USE_MLKEM768)
#define SHARKSSL_HAS_SECP384R1MLKEM1024                  (SHARKSSL_TLS13_HYBRID_GROUPS && SHARKSSL_ECC_USE_SECP384R1 && SHARKSSL_USE_MLKEM1024)
#define SHARKSSL_HAS_SECP256R1MLKEM512                   (SHARKSSL_TLS13_HYBRID_GROUPS && SHARKSSL_ECC_USE_SECP256R1 && SHARKSSL_ENABLE_SECP256R1MLKEM512)
#define SHARKSSL_HYBRID_GROUP_COUNT                      (SHARKSSL_HAS_X25519MLKEM768 + SHARKSSL_HAS_SECP256R1MLKEM768 + SHARKSSL_HAS_SECP384R1MLKEM1024 + SHARKSSL_HAS_SECP256R1MLKEM512)
#define SHARKSSL_PQC_GROUP_COUNT                         (SHARKSSL_HYBRID_GROUP_COUNT + !!SHARKSSL_ENABLE_MLKEM_STANDALONE * (!!SHARKSSL_USE_MLKEM768 + !!SHARKSSL_USE_MLKEM1024))
#if (!SHARKSSL_PQC_GROUP_COUNT)
#error SHARKSSL_ENABLE_PQC requires at least one enabled TLS PQC group
#endif

typedef struct SharkSslHybridGroup
{
   U16 kemBits, kemEkLen, kemCtLen;
   U16 id;
   U16 clientEcOffset, serverEcOffset;
   U8  curve;
   U8  ecShareLen;
   U8  kemOffset;  /* zero for ML-KEM first, otherwise the size of the leading EC share */
   U8  ecSecretOffset, kemSecretOffset;
   U8  ecLen;
} SharkSslHybridGroup;

extern const SharkSslHybridGroup sharkssl_hybridGroups[SHARKSSL_PQC_GROUP_COUNT];
const SharkSslHybridGroup *sharkssl_getHybridGroup(U16 id);
const SharkSslHybridGroup *sharkssl_getPQCGroup(U16 id);
#define sharkssl_hybridClientShareLen(g) ((g)->kemEkLen + (g)->ecShareLen)
#define sharkssl_hybridServerShareLen(g) ((g)->kemCtLen + (g)->ecShareLen)
#define sharkssl_hybridSecretLen(g)      ((g)->ecLen + SHARKSSL_MLKEM_SECRET_LEN)
#define SharkSslCon_initialHybrid(o) (&sharkssl_hybridGroups[(o)->initialHybridIndex])

typedef struct SharkSslHybridShare
{
   const SharkSslHybridGroup *group;
   U16 phase;
   U16 allocationSize;
   #if SHARKSSL_PSA_CONSUMER
   psa_key_id_t kemKey, ecdhKey;
   #endif
} SharkSslHybridShare;
#endif


/**
 * enum ECPointFormat (TLS_EXTENSION_EC_POINT_FORMATS)
 */
#define TLS_ECPOINTFORMAT_UNCOMPRESSED                   0
#define TLS_ECPOINTFORMAT_ANSIX962_COMP_PRIME            1
#define TLS_ECPOINTFORMAT_ANSIX962_COMP_CHAR2            2


/**
 * enum ECCurveType (Server Key Exchange message, RFC 4492 sect. 5.4
 */
#define TLS_ECCURVETYPE_EXPLICIT_PRIME                   1
#define TLS_ECCURVETYPE_EXPLICIT_CHAR2                   2
#define TLS_ECCURVETYPE_NAMED_CURVE                      3


/**
 * RSA - coherency checks
 */
#if (!SHARKSSL_ENABLE_RSA)
#if SHARKSSL_ENABLE_DHE_RSA
#error SHARKSSL_ENABLE_RSA must be selected when SHARKSSL_ENABLE_DHE_RSA is enabled
#endif
#if SHARKSSL_ENABLE_ECDHE_RSA
#error SHARKSSL_ENABLE_RSA must be selected when SHARKSSL_ENABLE_ECDHE_RSA is enabled
#endif
#endif

/**
 * ECC - coherency checks
 */
#if SHARKSSL_USE_ECC
#if ((!SHARKSSL_ECC_USE_SECP256R1) && (!SHARKSSL_ECC_USE_SECP384R1) && (!SHARKSSL_ECC_USE_SECP521R1) && \
     (!SHARKSSL_ECC_USE_BRAINPOOLP256R1) && (!SHARKSSL_ECC_USE_BRAINPOOLP384R1) && (!SHARKSSL_ECC_USE_BRAINPOOLP512R1))
#error no elliptic curve selected
#endif
#if (SHARKSSL_TLS_1_3 && (!SHARKSSL_ECC_USE_SECP256R1) && (!SHARKSSL_ECC_USE_SECP384R1) && (!SHARKSSL_ECC_USE_EDWARDS))
#error SHARKSSL_TLS_1_3 requires SECP256R1, SECP384R1, CURVE25519, or CURVE448
#endif
#if (SHARKSSL_ECDSA_ONLY_VERIFY && (SHARKSSL_SSL_CLIENT_CODE || SHARKSSL_SSL_SERVER_CODE))
#error SHARKSSL_ECDSA_ONLY_VERIFY must be 0 when SSL/TLS is enabled
#endif
#else
#if SHARKSSL_ENABLE_ECDHE_RSA
#error SHARKSSL_USE_ECC must be selected when SHARKSSL_ENABLE_ECDHE_RSA is enabled
#endif
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#error SHARKSSL_USE_ECC must be selected when SHARKSSL_ENABLE_ECDHE_ECDSA is enabled
#endif

#if (!SHARKSSL_ENABLE_RSA)
#if SHARKSSL_ENABLE_ECDHE_RSA
#error SHARKSSL_ENABLE_RSA must be selected when SHARKSSL_ENABLE_ECDHE_RSA is enabled
#endif
#endif  /* (!SHARKSSL_ENABLE_RSA) */

#if SHARKSSL_ENABLE_ECDSA
#error SHARKSSL_USE_ECC must be selected when SHARKSSL_ENABLE_ECDSA is enabled
#else
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#error SHARKSSL_ENABLE_ECDSA must be selected when SHARKSSL_ENABLE_ECDHE_ECDSA is enabled
#endif
#endif  /* SHARKSSL_ENABLE_ECDSA */
#endif  /* SHARKSSL_USE_ECC */


/**
 * CIPHERSUITES
 */
#if SHARKSSL_ENABLE_AES_GCM

#if (SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256)
#if SHARKSSL_TLS_1_3
#define SHARKSSL_AES_128_GCM_SHA256  TLS_AES_128_GCM_SHA256
#endif  /* SHARKSSL_TLS_1_3 */
#if SHARKSSL_TLS_1_2
#if SHARKSSL_ENABLE_DHE_RSA
#define SHARKSSL_DHE_RSA_WITH_AES_128_GCM_SHA256   TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
#endif  /* SHARKSSL_ENABLE_DHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_RSA
#define SHARKSSL_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
#endif  /* SHARKSSL_ENABLE_ECDHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#define SHARKSSL_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
#endif  /* SHARKSSL_ENABLE_ECDHE_ECDSA */
#endif  /* SHARKSSL_TLS_1_2 */
#endif  /* (SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256) */

#if (SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384)
#if SHARKSSL_TLS_1_3
#define SHARKSSL_AES_256_GCM_SHA384  TLS_AES_256_GCM_SHA384
#endif  /* SHARKSSL_TLS_1_3 */
#if SHARKSSL_TLS_1_2
#if SHARKSSL_ENABLE_DHE_RSA
#define SHARKSSL_DHE_RSA_WITH_AES_256_GCM_SHA384   TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
#endif  /* SHARKSSL_ENABLE_DHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_RSA
#define SHARKSSL_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
#endif  /* SHARKSSL_ENABLE_ECDHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#define SHARKSSL_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
#endif  /* SHARKSSL_ENABLE_ECDHE_ECDSA */
#endif  /* SHARKSSL_TLS_1_2 */
#endif  /* (SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384) */

#endif  /* SHARKSSL_ENABLE_AES_GCM */


#if (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305)
#if SHARKSSL_TLS_1_3
#define SHARKSSL_CHACHA20_POLY1305_SHA256  TLS_CHACHA20_POLY1305_SHA256
#endif  /* SHARKSSL_TLS_1_3 */
#if SHARKSSL_TLS_1_2
#if SHARKSSL_ENABLE_DHE_RSA
#define SHARKSSL_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256         TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
#endif  /* SHARKSSL_ENABLE_DHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_RSA
#define SHARKSSL_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256       TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
#endif  /* SHARKSSL_ENABLE_ECDHE_RSA */
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#define SHARKSSL_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256     TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
#endif  /* SHARKSSL_ENABLE_ECDHE_ECDSA */
#endif  /* SHARKSSL_TLS_1_2 */
#endif  /* (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305) */


#define SHARKSSL_MD5_MAC_LEN                       SHARKSSL_MD5_HASH_LEN  /* see SharkSslCrypto.h */
#define SHARKSSL_SHA1_MAC_LEN                      SHARKSSL_SHA1_HASH_LEN
#define SHARKSSL_SHA256_MAC_LEN                    SHARKSSL_SHA256_HASH_LEN
#define SHARKSSL_SHA384_MAC_LEN                    SHARKSSL_SHA384_HASH_LEN
#define SHARKSSL_SHA512_MAC_LEN                    SHARKSSL_SHA512_HASH_LEN
#define SHARKSSL_POLY1305_MAC_LEN                  SHARKSSL_POLY1305_HASH_LEN

#define SHARKSSL_FINISHED_MSG_LEN_TLS_1_2          12  /* TLS1.2 */

#define SHARKSSL_RECORD_HEADER_SIZE                5    
#define SHARKSSL_HANDSHAKE_HEADER_SIZE             4 
#define SHARKSSL_MAX_SESSION_ID_LEN                32  /* TLS 1.2 */
#define SHARKSSL_TLS13_SERVER_TICKET_LEN           16  /* TLS 1.3 */
#define SHARKSSL_TLS12_SESSION_LIFETIME            21600UL  /* TLS 1.2, six hours */
#define SHARKSSL_TLS13_TICKET_LIFETIME             21600UL  /* TLS 1.3, six hours */
#define SHARKSSL_SEQ_NUM_LEN                       8    
#define SHARKSSL_TLS_1_3_AES_GCM_RECORD_LIMIT      0x016A09E6UL  /* floor(2^24.5), RFC 9846 section 5.5 */
#define SHARKSSL_AES_GCM_EXPLICIT_IV_LEN           SHARKSSL_SEQ_NUM_LEN   /* RFC 5288 sect. 3 */
#define SHARKSSL_TLS_1_2_AES_GCM_FIXED_IV_LEN      4
#define SHARKSSL_TLS_AEAD_NONCE_LEN                12
#define SHARKSSL_TLS_1_3_STATIC_IV_LEN             SHARKSSL_TLS_AEAD_NONCE_LEN
#define SHARKSSL_RANDOM_LEN                        32
#define SHARKSSL_MASTER_SECRET_LEN                 48   
#define SHARKSSL_CERT_LENGTH_LEN                   3   /* see also comment of SharkSslCert_outCert,  SharkSslCert_certMsgLen */
#define SHARKSSL_CERT_REQ_CONTEXT_LEN              16  /* TLS 1.3, post-handshake authentication - can be modified */
#define SHARKSSL_MAX_SIGALG_EXT_SIZE               (38 + 6 * SHARKSSL_ENABLE_MLDSA_CERT)  /* signature_algorithms */
#define SHARKSSL_MAX_SIGALG_CERT_EXT_SIZE          (34 + 6 * SHARKSSL_ENABLE_MLDSA_CERT)  /* signature_algorithms_cert */

#if (SHARKSSL_AES_GCM_EXPLICIT_IV_LEN != SHARKSSL_SEQ_NUM_LEN)
#error SHARKSSL_AES_GCM_EXPLICIT_IV_LEN MUST BE = SHARKSSL_SEQ_NUM_LEN
#endif

#if   SHARKSSL_USE_SHA_512
#define SHARKSSL_MAX_DIGEST_LEN                    SHARKSSL_SHA512_MAC_LEN
#define SHARKSSL_MAX_DIGEST_BLOCK_LEN              SHARKSSL_SHA512_BLOCK_LEN
#elif SHARKSSL_USE_SHA_384
#define SHARKSSL_MAX_DIGEST_LEN                    SHARKSSL_SHA384_MAC_LEN
#define SHARKSSL_MAX_DIGEST_BLOCK_LEN              SHARKSSL_SHA384_BLOCK_LEN
#else
#define SHARKSSL_MAX_DIGEST_LEN                    SHARKSSL_SHA256_MAC_LEN
#define SHARKSSL_MAX_DIGEST_BLOCK_LEN              SHARKSSL_SHA256_BLOCK_LEN
#endif  /* SHARKSSL_USE_SHA_384 */

#define SHARKSSL_TLS12_NATIVE_EXPORTER             (SHARKSSL_ENABLE_EXPORTER && SHARKSSL_TLS_1_2 && (!SHARKSSL_PSA_CONSUMER))
#define SHARKSSL_TLS13_NATIVE_EXPORTER             (SHARKSSL_ENABLE_EXPORTER && SHARKSSL_TLS_1_3 && (!SHARKSSL_PSA_CONSUMER))

#if SHARKSSL_TLS_1_3
#define SHARKSSL_TLS13_MAX_LABEL_LEN               (0xFF - 6)  /* uint8 length includes "tls13 " */
/* no TLS 1.3 ciphersuites with SHA512 defined */
#if SHARKSSL_USE_SHA_384
#define SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH         SHARKSSL_SHA384_MAC_LEN
#else
#define SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH         SHARKSSL_SHA256_MAC_LEN
#endif
#endif

#define SHARKSSL_MAX_DIGEST_PAD_LEN                48     /* MD5 PAD */
#define SHARKSSL_MAX_REC_LEN                       (16384 + 2048) /* TLS 1.2 encrypted record */
#define SHARKSSL_MAX_DECRYPTED_REC_LEN             16384  /* TLS 1.2 - 1.3 content */
#define SHARKSSL_TLS_1_3_MAX_INNER_PLAINTEXT_LEN   (SHARKSSL_MAX_DECRYPTED_REC_LEN + 1)
#define SHARKSSL_TLS_1_3_MAX_CIPHERTEXT_LEN        (SHARKSSL_MAX_DECRYPTED_REC_LEN + 256)
#define SHARKSSL_MAX_REC_PAD_LEN                   SHARKSSL_MAX_BLOCK_LEN

/* Leave room for key shares and other extensions in the ClientHello record. */
#if (SHARKSSL_TLS_1_3 && SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_SESSION_CACHE && \
     ((SHARKSSL_MAX_SESSION_TICKET_LEN < 1) || (SHARKSSL_MAX_SESSION_TICKET_LEN > (SHARKSSL_MAX_DECRYPTED_REC_LEN / 2))))
#error SHARKSSL_MAX_SESSION_TICKET_LEN must be in the range 1..8192
#endif

#if ((SHARKSSL_MAX_HANDSHAKE_LENGTH > SHARKSSL_MAX_DECRYPTED_REC_LEN) && SHARKSSL_DISABLE_INBUF_EXPANSION)
#error SHARKSSL_DISABLE_INBUF_EXPANSION must be 0 when SHARKSSL_MAX_HANDSHAKE_LENGTH exceeds 16384
#endif

/**
 * Reassembly may hold one complete handshake message plus the next plaintext
 * record. An incomplete following record also needs four private metadata bytes,
 * its TLS header, and the maximum encrypted payload.
 */
#define SHARKSSL_MAX_HANDSHAKE_REASSEMBLY          (SHARKSSL_MAX_HANDSHAKE_LENGTH  + \
                                                    SHARKSSL_HANDSHAKE_HEADER_SIZE + \
                                                    SHARKSSL_MAX_DECRYPTED_REC_LEN)
#if (SHARKSSL_MAX_HANDSHAKE_LENGTH > SHARKSSL_MAX_DECRYPTED_REC_LEN)
#define SHARKSSL_MAX_INTERNAL_BUF_SIZE              (SHARKSSL_MAX_HANDSHAKE_LENGTH +      \
                                                     SHARKSSL_HANDSHAKE_HEADER_SIZE + 4 + \
                                                     SHARKSSL_RECORD_HEADER_SIZE +        \
                                                     SHARKSSL_MAX_REC_LEN)
#else
#define SHARKSSL_MAX_INTERNAL_BUF_SIZE              0x0000FFFFUL
#endif

#define SHARKSSL_MAX_TLS_DIGEST_LEN                16   /* len of TLS digest in GCM mode and also Poly1305 */
#if SHARKSSL_ENABLE_AES_GCM
#define SHARKSSL_MAX_TLS_IV_LEN                    SHARKSSL_SEQ_NUM_LEN
#else
#define SHARKSSL_MAX_TLS_IV_LEN                    0
#endif

#if   (SHARKSSL_USE_AES_256 || (SHARKSSL_USE_POLY1305 && SHARKSSL_USE_CHACHA20))
#define SHARKSSL_MAX_KEY_LEN                       32   /* AES-256 or POLY1305 */
#elif (SHARKSSL_USE_AES_128)
#define SHARKSSL_MAX_KEY_LEN                       16   /* AES-128 */
#else
#error At least one cipher must be selected in SharkSSL_cfg.h
#endif

#if   (SHARKSSL_USE_AES_128 || SHARKSSL_USE_AES_256)
#define SHARKSSL_MAX_BLOCK_LEN                     16   /* AES */
#else
#define SHARKSSL_MAX_BLOCK_LEN                     0    /* stream cipher only */
#endif


/**
 * SharkSSL internals
 * SHARKSSL_BUF_HEADROOM_SIZE is SHARKSSL_AES_GCM_EXPLICIT_IV_LEN if TLS 1.2
 * is enabled and AES-GCM is enabled
 * (this simplifies the management of explicit IV length in out
 *  records, per RFC 5246 par 6.2.3.3)
 *
 * Alignment to 32/64-bit boundary required for RISC machines
 */
#define SHARKSSL_BUF_EXPANDSIZE                    1024
#if (SHARKSSL_TLS_1_2 && SHARKSSL_ENABLE_AES_GCM)
#define SHARKSSL_BUF_HEADROOM_SIZE                 SHARKSSL_AES_GCM_EXPLICIT_IV_LEN  
#else
#define SHARKSSL_BUF_HEADROOM_SIZE                 0
#endif


/**
 * TLS 1.3 MAX record padding length per RFQ 8446 par 5.4
 * the value is the maximum padding length, actually a random 
 * number of zeros beween 0 and this [value - 1] is calculated 
 * per each encrypted record. 
 * PLEASE NOTICE: This value must be a power of 2, or 0 if 
 * padding is not desired
 * *** This value could be defined in SharkSsl_cfg.h ***
 */
#ifndef SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH        
#define SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH        0x10
#endif

/**
 * Random bytes kept per connection for the TLS 1.3 padding lengths, one
 * byte per encrypted record: one sharkssl_rng call serves this many records.
 * Must be a multiple of 4 (sharkssl_rng) and lower than 256.
 */
#if (SHARKSSL_TLS_1_3 && (SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH > 0) && (SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH <= 0x100))
#define SHARKSSL_TLS13_PAD_RAND_LEN                16
#else
#define SHARKSSL_TLS13_PAD_RAND_LEN                0
#endif


/**
 * keep room for
 *   Change Cipher Spec message (HEADER_SIZE + 1)
 *   +
 *   Finished message : maximum of
 *      TLS 1.2 : HEADER_SIZE + MAX_BLOCK + SHARKSSL_FINISHED_MSG_LEN_TLS_1_2 + MAX_DIGEST + MAX PAD
 *      TLS 1.3 : 0
 *
 *   Change Cipher here for "False Start" (Google Chrome 8)
 */
#define SHARKSSL_HS_PARAM_OFFSET_1_3               0

#define SHARKSSL_HS_PARAM_OFFSET_1_2               SHARKSSL_ALIGN_SIZE(SHARKSSL_RECORD_HEADER_SIZE + 1 + \
                                                                       SHARKSSL_RECORD_HEADER_SIZE + \
                                                                       SHARKSSL_MAX_BLOCK_LEN + \
                                                                       SHARKSSL_FINISHED_MSG_LEN_TLS_1_2 + \
                                                                       SHARKSSL_MAX_DIGEST_LEN + \
                                                                       SHARKSSL_MAX_REC_PAD_LEN)

#if SHARKSSL_TLS_1_2
#define SHARKSSL_HS_PARAM_OFFSET                   SHARKSSL_HS_PARAM_OFFSET_1_2
#else
#define SHARKSSL_HS_PARAM_OFFSET                   SHARKSSL_HS_PARAM_OFFSET_1_3
#endif

/* session flags */
#define SHARKSSL_FLAG_HAS_MORE_DATA                0x00000001
#define SHARKSSL_FLAG_SPLIT_ENCRYPT                0x00000002
#define SHARKSSL_FLAG_CHANGECIPHERSPEC_RECEIVED    0x00000004
#define SHARKSSL_FLAG_TMPBUF_CREATED               0x00000008
#define SHARKSSL_FLAG_FRAGMENTED_HS_RECORD         0x00000010
#define SHARKSSL_FLAG_INVALID_CON                  0x00000020
#define SHARKSSL_FLAG_ALERTED_CON                  0x00000040
#define SHARKSSL_FLAG_ZERO_LEN_APPLI               0x00000080
#define SHARKSSL_FLAG_CREATE_CLIENT_HELLO          0x00000100
#define SHARKSSL_FLAG_RESUMED_SESSION              0x00000200
#define SHARKSSL_FLAG_CERTIFICATE_REQUEST          0x00000400
#define SHARKSSL_FLAG_CERTIFICATE_REQUESTED        0x00000800
#define SHARKSSL_FLAG_EMPTY_CERTIFICATE            0x00001000
#define SHARKSSL_FLAG_TRUSTED_CA                   0x00002000
#define SHARKSSL_FLAG_SECURE_RENEGOTIATION         0x00004000
#define SHARKSSL_FLAG_RENEGOTIATION_REQUESTED      0x00008000
#define SHARKSSL_FLAG_RENEGOTIATION_SUBMITTED      0x00010000
#define SHARKSSL_FLAG_RENEGOTIATION_ONGOING        0x00020000
#define SHARKSSL_FLAG_HANDSHAKE_DATA_IN_OUTBUF     0x00040000
#define SHARKSSL_FLAG_CACHED_SESSION               0x00080000
#define SHARKSSL_FLAG_HANDSHAKE_FINISHED           0x00100000
#define SHARKSSL_FLAG_FAVOR_RSA                    0x00200000
#define SHARKSSL_FLAG_CA_EXTENSION_REQUEST         0x00400000
#define SHARKSSL_FLAG_HANDSHAKE_DATA_PENDING       0x00800000
#define SHARKSSL_FLAG_FORCE_SERVER_PROTOCOL        0x01000000
#define SHARKSSL_FLAG_POST_HANDSHAKE_AUTH          0x02000000
#define SHARKSSL_FLAG_POST_HANDSHAKE_CERT_REQ      0x04000000
#define SHARKSSL_FLAG_REJECT_EARLY_DATA            0x08000000
#define SHARKSSL_FLAG_KEY_UPDATE_REQUEST_PENDING   0x10000000
#define SHARKSSL_FLAG_TLS13_CCS_WINDOW             0x20000000
#define SHARKSSL_FLAG_CLOSE_NOTIFY_RECEIVED        0x40000000
#define SHARKSSL_FLAG_CLOSE_NOTIFY_SENT            0x80000000


/**
 * Operation flags passed to SharkSslCon_cipherFunc. INITIALIZE and FINALIZE
 * control the cipher context lifetime; ENCRYPT and DECRYPT select its use.
 */
#define SHARKSSL_OP_INITIALIZE                     0x01
#define SHARKSSL_OP_FINALIZE                       0x02
#define SHARKSSL_OP_CONSTRUCTOR_FLAG               0x10
#define SHARKSSL_OP_ENCRYPT                        0x20
#define SHARKSSL_OP_DECRYPT                        0x40
#define SHARKSSL_OP_DESTRUCTOR                     (SHARKSSL_OP_INITIALIZE | SHARKSSL_OP_FINALIZE)
#define SHARKSSL_OP_CONSTRUCTOR                    (SHARKSSL_OP_INITIALIZE | SHARKSSL_OP_CONSTRUCTOR_FLAG)


/**
 * flags to be used in SharkSslCipherSuite.flags (SharkSslCon.c)
 * ==============================================----==========================
 *         SHARKSSL_CS_DHE/_CS_EC/_CS_DSA/_CS_RSA    Key Exchange Algorithm
 * ----------------------------------------------------------------------------
 *                       0      0       0       1    RSA
 *                       1      0       0       1    DHE_RSA
 *                       0      1       0       1    ECDH_RSA (removed)
 *                       1      1       0       1    ECDHE_RSA
 *                       0      1       1       0    ECDH_ECDSA (removed)
 *                       1      1       1       0    ECDHE_ECDSA
 *                       0      0       1       0    DH_DSS   --not implemented
 *                       1      0       1       0    DHE_DSS  --not implemented
 */
#define SHARKSSL_CS_DHE                            0x0001
#define SHARKSSL_CS_EC                             0x0002
#define SHARKSSL_CS_DSA                            0x0004
#define SHARKSSL_CS_RSA                            0x0008
#define SHARKSSL_CS_SHA256                         0x0010
#define SHARKSSL_CS_AEAD                           0x0020  /* AES-GCM */
#define SHARKSSL_CS_CHAPOLY                        0x0040  /* CHACHA20-POLY1305 AEAD */
#define SHARKSSL_CS_TLS13                          0x0080
#define SHARKSSL_CS_TLS12                          0x0100
#define SHARKSSL_CS_SHA384                         0x0200
#define SHARKSSL_CS_SHA512                         0x0400
#define SHARKSSL_CS_SUITE_B                        0x0800
#define SHARKSSL_CS_NULL                           0x1000


/* Preserve the compact embedded layout unless large handshakes are enabled. */
#if (SHARKSSL_MAX_HANDSHAKE_LENGTH > SHARKSSL_MAX_DECRYPTED_REC_LEN)
typedef U32 SharkSslBufLen;
#else
typedef U16 SharkSslBufLen;
#endif

typedef struct SharkSslBuf
{
   #if SHARKSSL_UNALIGNED_MALLOC
   U8  *mem;     /* where the allocated memory begins in this case */
   #endif
   U8  *buf;     /* where the allocated memory begins */
   U8  *data;    /* where the data begins */
   SharkSslBufLen size;    /* number of bytes in the buffer available to the user */
   SharkSslBufLen dataLen; /* length of the data to be processed */
   SharkSslBufLen temp;
} SharkSslBuf;

U32     SharkSslBuf_available(const SharkSslBuf*, const U8*);
void    SharkSslBuf_constructor(SharkSslBuf*, U16);
void    SharkSslBuf_destructor(SharkSslBuf*);
#if (!SHARKSSL_DISABLE_INBUF_EXPANSION)
U8     *SharkSslBuf_expand(SharkSslBuf*, U32);
#endif
void    SharkSslBuf_leftAlignData(SharkSslBuf*);
#define SharkSslBuf_notAllocated(o) (!((o)->buf))
#define SharkSslBuf_dataPtrLeftAligned(o) \
   ((o)->buf + SHARKSSL_BUF_HEADROOM_SIZE)
#define SharkSslBuf_isLeftAligned(o) \
   ((o)->data == SharkSslBuf_dataPtrLeftAligned(o))
#define SharkSslBuf_leftAlignDataPtr(o) do {\
   (o)->data = SharkSslBuf_dataPtrLeftAligned(o); \
   } while (0)
#if SHARKSSL_ENABLE_SECURE_RENEGOTIATION
#define SharkSslBuf_cloneHeader(dest, src) \
   memcpy((U8*)((dest)->buf), (U8*)((src)->buf), SHARKSSL_BUF_HEADROOM_SIZE)
#endif



typedef int (*SharkSslCon_cipherFunc)(SharkSslCon*, U8, U8*, U16);

typedef struct SharkSslCipherSuite
{
   SharkSslCon_cipherFunc cipherFunc;
   U16 id;
   U16 flags;
   U8  keyLen;
   U8  digestLen;
   U8  hashID;
} SharkSslCipherSuite;

#if SHARKSSL_TLS_1_2
U16 SharkSslCipherSuite_calcSharedSecretLen(SharkSslCipherSuite*);
#endif


#if SHARKSSL_HAS_X509
typedef struct SharkSslCertParsed
{
   SharkSslCert cert;
   #if SHARKSSL_RX_TSIP_ECDSA
   const void *tsipSignKey;
   #endif
   #if (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_SNI)
   const U8 *commonName;
   U8 *subjectAltNamesPtr;
   #endif
   #if SHARKSSL_PSA_CONSUMER
   psa_key_id_t psaSignKey;
   #endif
   #if (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_SNI)
   SharkSslSANLen subjectAltNamesLen;
   #endif
   U16 msgLen;   /* certificate message length */
   U8  keyType;
   U8  keyOID;
   U8  signatureAlgo;
   U8  hashAlgo;
   #if (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_SNI)
   U8  commonNameLen;      /** length in bytes of the field "commonName" */
   #endif
} SharkSslCertParsed;


typedef struct SharkSslCertList
{
   SingleLink link;
   SharkSslCertParsed certP;
   #if SHARKSSL_UNALIGNED_MALLOC
   U8 *mem;
   #endif
} SharkSslCertList;
#endif  /* SHARKSSL_HAS_X509 */


/**
 * pskFlags records the state of the TLS 1.3 psk_key_exchange_modes extension:
 *
 *   0
 *      Extension not present.
 *
 *   SHARKSSL_PSK_FLAG_MODES_SEEN
 *      Extension present, but psk_dhe_ke not offered.
 *
 *   SHARKSSL_PSK_FLAG_MODES_SEEN | SHARKSSL_PSK_FLAG_DHE_KE
 *      Extension present and psk_dhe_ke offered.
 *
 * The MODES_SEEN bit is required to distinguish a missing extension
 * from an extension that does not offer the supported PSK mode.
 */
#define SHARKSSL_PSK_FLAG_MODES_SEEN   0x01
#define SHARKSSL_PSK_FLAG_DHE_KE       0x02

typedef struct SharkSslHSParam
{
   union
   {
      #if SHARKSSL_TLS_1_2
      struct
      {
         U8 clientRandom[SHARKSSL_RANDOM_LEN];
         U8 serverRandom[SHARKSSL_RANDOM_LEN];
         #if SHARKSSL_PSA_CONSUMER
         /* Derived before ChangeCipherSpec; transferred to the active record contexts. */
         psa_key_id_t nextRRecordKey;
         psa_key_id_t nextWRecordKey;
         #if (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305)
         U8 nextRIV[SHARKSSL_TLS_AEAD_NONCE_LEN];
         U8 nextWIV[SHARKSSL_TLS_AEAD_NONCE_LEN];
         #else
         U8 nextRIV[SHARKSSL_TLS_1_2_AES_GCM_FIXED_IV_LEN];
         U8 nextWIV[SHARKSSL_TLS_1_2_AES_GCM_FIXED_IV_LEN];
         #endif
         #else
         U8 masterSecret[SHARKSSL_MASTER_SECRET_LEN];
         U8 sharedSecret[2 * (SHARKSSL_MAX_DIGEST_LEN + SHARKSSL_MAX_KEY_LEN + SHARKSSL_MAX_BLOCK_LEN) + SHARKSSL_MAX_DIGEST_LEN];
         #endif
         #if SHARKSSL_USE_SHA_512
         SharkSslSha512Ctx sha512Ctx;
         #endif
         #if SHARKSSL_ENABLE_DHE_RSA
         SharkSslDHParam dhParam;
         #endif
      } tls12;
      #endif
      #if SHARKSSL_TLS_1_3
      struct
      {
         #if (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES)
         U8 HSSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
         #endif
         U8 srvHSTraffic[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
         #if (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES)
         U8 cliHSTraffic[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
         #endif
         #if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
         psa_key_id_t psaHSSecret;
         psa_key_id_t psaSrvHSTraffic;
         psa_key_id_t psaCliHSTraffic;
         #endif
         #if SHARKSSL_USE_ECC
         #if (!SHARKSSL_PSA_CONSUMER)
         #if SHARKSSL_ECC_USE_CURVE448
         U8 privKeyCURVE448[SHARKSSL_CURVE448_POINTLEN];
         #endif
         #if SHARKSSL_ECC_USE_CURVE25519
         U8 privKeyCURVE25519[SHARKSSL_CURVE25519_POINTLEN];
         #endif
         #if SHARKSSL_ECC_USE_SECP384R1
         U8 privKeySECP384R1[SHARKSSL_SECP384R1_POINTLEN];
         #endif
         #if SHARKSSL_ECC_USE_SECP256R1
         U8 privKeySECP256R1[SHARKSSL_SECP256R1_POINTLEN];
         #endif
         #if SHARKSSL_ECC_USE_BRAINPOOLP512R1
         U8 privKeyBRAINPOOL[SHARKSSL_BRAINPOOLP512R1_POINTLEN];
         #elif SHARKSSL_ECC_USE_BRAINPOOLP384R1
         U8 privKeyBRAINPOOL[SHARKSSL_BRAINPOOLP384R1_POINTLEN];
         #elif SHARKSSL_ECC_USE_BRAINPOOLP256R1
         U8 privKeyBRAINPOOL[SHARKSSL_BRAINPOOLP256R1_POINTLEN];
         #endif
         #endif  /* !SHARKSSL_PSA_CONSUMER */
         #endif  /* SHARKSSL_USE_ECC */
         #if SHARKSSL_SSL_SERVER_CODE
         U8 *grpPtr;
         #if SHARKSSL_ENABLE_SESSION_CACHE
         U8 *pskBinder;  /* first PskBinderEntry length byte */
         #endif
         #endif
         #if (SHARKSSL_ENABLE_CLIENT_AUTH || (SHARKSSL_SSL_SERVER_CODE && (SHARKSSL_ENABLE_MLDSA_SIGN || (SHARKSSL_ENABLE_EDDSA && SHARKSSL_PSA_CONSUMER))))
         U16 signatureScheme;
         #endif
         #if SHARKSSL_ENABLE_HELLO_RETRY_REQUEST
         U16 hrrGroup;  /* group requested in HelloRetryRequest */
         #endif
         #if SHARKSSL_SSL_SERVER_CODE
         U16 grpLen;
         #if SHARKSSL_ENABLE_SESSION_CACHE
         U16 pskIdentity;
         U8  pskBinderLen;
         U8  pskFlags;
         #endif
         #endif
         #if SHARKSSL_SSL_CLIENT_CODE
         U8 offeredExtensions;  /* TLS 1.3 ClientHello extensions which can solicit a server response */
         #endif
         #if SHARKSSL_ENABLE_HELLO_RETRY_REQUEST
         #if SHARKSSL_SSL_SERVER_CODE
         U8  hrrClientHelloHash[SHARKSSL_SHA256_HASH_LEN];  /* immutable ClientHello fields */
         #endif
         U8  hrrState;  /* 0 before HRR; server: 1 after message_hash; client: 1 pending CH2, 2 sent */
         #endif
      } tls13;
      #endif
   } prot;
   #if SHARKSSL_PSA_CONSUMER
   psa_hash_operation_t *psaTranscript;
   #if SHARKSSL_USE_SHA_384
   psa_hash_operation_t *psaTranscript384;
   #endif
   #else
   SharkSslSha256Ctx sha256Ctx;
   #if SHARKSSL_USE_SHA_384
   SharkSslSha384Ctx sha384Ctx;
   #endif
   #endif
   #if SHARKSSL_HAS_X509
   SharkSslCertParsed *certParsed;  /* the selected cert */
   SharkSslCertKey     certKey;     /* points to cert's key */
   SharkSslCertParam   certParam;   /* peer's cert */
   SharkSslSignParam   signParam;
   #endif
   #if (SHARKSSL_ENABLE_ECDHE_RSA || SHARKSSL_ENABLE_ECDHE_ECDSA)
   SharkSslECDHParam   ecdhParam;
   #endif
   SharkSslCipherSuite *cipherSuite;
   #if SHARKSSL_RANDOMIZE_EXTENSIONS
   #define SHARKSSL_MAX_EXTENSIONS 8  /* multiple of 4 to keep alignment */
   U32 extState;
   U8  extIndex[SHARKSSL_MAX_EXTENSIONS];
   #endif
   #if SHARKSSL_PSA_CONSUMER
   U8 psaHashFailed;
   #endif
   #if SHARKSSL_ENABLE_SNI
   U8 SNI_match:1;
   #endif

   /* TO BE KEPT AT THE END OF THE STRUCT! */
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH && (!SHARKSSL_PSA_CONSUMER))
   union
   {
      SharkSslSha256Ctx sha256Ctx;
      #if SHARKSSL_USE_SHA_384
      SharkSslSha384Ctx sha384Ctx;
      #endif
   } phaCtx;
   #endif
} SharkSslHSParam;


int     SharkSslHSParam_constructor(SharkSslHSParam*, SharkSslCon*);
void    SharkSslHSParam_destructor(SharkSslHSParam*);
int     SharkSslHSParam_add(SharkSslHSParam*, U8*, U32);
int     SharkSslHSParam_finish(SharkSslHSParam*, U8*, U8);
#if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_HELLO_RETRY_REQUEST)
int     SharkSslHSParam_beginHelloRetryRequest(SharkSslHSParam*);
#endif
#define hsParam(o) ((SharkSslHSParam*)(SharkSslBuf_dataPtrLeftAligned(&(o)->outBuf) + SHARKSSL_HS_PARAM_OFFSET))


#if SHARKSSL_ENABLE_SESSION_CACHE
struct SharkSslSession
{
   SharkSslCipherSuite *cipherSuite;
   #if SHARKSSL_PSA_CONSUMER
   SharkSslCertParsed *psaIdentityCert;
   #endif
   #if (SHARKSSL_SSL_CLIENT_CODE || (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH))
   SharkSslClonedCertInfo *clonedCertInfo;
   #endif
   U32 firstAccess;
   U16 nUse;
   U8  flags;
   #if (SHARKSSL_TLS_1_2 && SHARKSSL_TLS_1_3)
   U8  major_minor;
   #endif
   union
   {
      #if SHARKSSL_TLS_1_2
      struct 
      {
         U32 latestAccess;
         U8  id[SHARKSSL_MAX_SESSION_ID_LEN];
         #if SHARKSSL_PSA_CONSUMER
         psa_key_id_t masterKey;
         #else
         U8  masterSecret[SHARKSSL_MASTER_SECRET_LEN];
         #endif
         U8  idLen;
         #if SHARKSSL_TLS12_NATIVE_EXPORTER
         U8  ems;  /* EMS negotiation result from the original full handshake */
         #endif
      } tls12;
      #endif
      #if SHARKSSL_TLS_1_3
      struct
      {
         #if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
         psa_key_id_t PSK;
         #else
         U8  PSK[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
         #endif
         union
         {
            #if SHARKSSL_SSL_CLIENT_CODE
            struct
            {
               U8 *ticket;
               U32 lifetime;
               U32 ticketAgeAdd;
               U16 ticketLen;
            } client;
            #endif
            #if SHARKSSL_SSL_SERVER_CODE
            struct
            {
               #if SHARKSSL_HAS_X509
               SharkSslCertParsed *serverCert;
               #endif
               U32 lifetime;
               U8 ticket[SHARKSSL_TLS13_SERVER_TICKET_LEN];
            } server;
            #endif
         } role;
      } tls13;
      #endif
   } prot;
};

#if (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH)
U8 SharkSslSession_matchesClientAuthPolicy(const SharkSslSession*, const SharkSslCon*);
#endif

#if (SHARKSSL_SSL_CLIENT_CODE || (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH))
void SharkSslSession_copyClonedCertInfo(SharkSslSession*, SharkSslCon*);
#endif

#if (SHARKSSL_TLS_1_2 && SHARKSSL_TLS_1_3)
#define SharkSslSession_isProtocol(o, prot)      ((o)->major_minor == (prot))
#define SharkSslSession_cmpMajMin(o, maj, min)   ((o)->major_minor == ((((maj) & 0x0F) << 4) | ((min) & 0x0F)))
#define SharkSslSession_getMaj(o)                SHARKSSL_PROTOCOL_MAJOR((o)->major_minor)
#define SharkSslSession_getMin(o)                SHARKSSL_PROTOCOL_MINOR((o)->major_minor)
#define SharkSslSession_setMajMin(o, maj, min)   do {                 \
   baAssert(((maj) <= 0x0F) && ((min) <= 0x0F));                      \
   (o)->major_minor = (U8)((((maj) & 0x0F) << 4) | ((min) & 0x0F));   \
} while (0)

#elif SHARKSSL_TLS_1_3
#define SharkSslSession_isProtocol(o, prot)      ((void)(o), ((prot) == SHARKSSL_PROTOCOL_TLS_1_3))
#define SharkSslSession_cmpMajMin(o, maj, min)   ((void)(o), ((maj) == SHARKSSL_PROTOCOL_MAJOR(SHARKSSL_PROTOCOL_TLS_1_3)) && ((min) == SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3)))
#define SharkSslSession_getMaj(o)                ((void)(o), SHARKSSL_PROTOCOL_MAJOR(SHARKSSL_PROTOCOL_TLS_1_3))
#define SharkSslSession_getMin(o)                ((void)(o), SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3))
#define SharkSslSession_setMajMin(o, maj, min)   do {                 \
   (void)(o);                                                         \
   (void)(maj);                                                       \
   (void)(min);                                                       \
   baAssert(SharkSslSession_cmpMajMin((o), (maj), (min)));            \
} while (0)

#else /* TLS 1.2-only */
#define SharkSslSession_isProtocol(o, prot)      ((void)(o), ((prot) == SHARKSSL_PROTOCOL_TLS_1_2))
#define SharkSslSession_cmpMajMin(o, maj, min)   ((void)(o), ((maj) == SHARKSSL_PROTOCOL_MAJOR(SHARKSSL_PROTOCOL_TLS_1_2)) && ((min) == SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_2)))
#define SharkSslSession_getMaj(o)                ((void)(o), SHARKSSL_PROTOCOL_MAJOR(SHARKSSL_PROTOCOL_TLS_1_2))
#define SharkSslSession_getMin(o)                ((void)(o), SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_2))
#define SharkSslSession_setMajMin(o, maj, min)   do {                 \
   (void)(o);                                                         \
   (void)(maj);                                                       \
   (void)(min);                                                       \
   baAssert(SharkSslSession_cmpMajMin((o), (maj), (min)));            \
} while (0)

#endif


/**
 * flags for SharkSslSession.flags
 */
#define SHARKSSL_SESSION_FLAG_TRUSTED_CA             0x80
#define SHARKSSL_SESSION_FLAG_TLS12_READY            0x10
#define SHARKSSL_SESSION_FLAG_STALE_CA               0x20
#if SHARKSSL_TLS_1_3
#if (SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_SSL_SERVER_CODE)
#define SHARKSSL_SESSION_FLAG_TLS13_SERVER           0x40
#define SharkSslSession_isTLS13Server(s)             (0 != ((s)->flags & SHARKSSL_SESSION_FLAG_TLS13_SERVER))
#elif SHARKSSL_SSL_SERVER_CODE
#define SharkSslSession_isTLS13Server(s)             ((void)(s), 1)
#else
#define SharkSslSession_isTLS13Server(s)             ((void)(s), 0)
#endif
#endif  /* SHARKSSL_TLS_1_3 */


void    SharkSslSessionCache_constructor(SharkSslSessionCache*, U16);
void    SharkSslSessionCache_destructor(SharkSslSessionCache*);
#if SHARKSSL_ENABLE_CA_LIST
void    SharkSslSessionCache_invalidateCA(SharkSslSessionCache*);
#endif
#define SharkSslSessionCache_lock(o)   ThreadMutex_set(&((o)->cacheMutex))
#define SharkSslSessionCache_unlock(o) ThreadMutex_release(&((o)->cacheMutex))
SharkSslSession *SharkSslSessionCache_newSession(SharkSslSessionCache*, SharkSslCon*, U8*, U16);
SharkSslSession *SharkSslSessionCache_findSession(SharkSslSessionCache*, SharkSslCon*, U8*, U16);
#if (SHARKSSL_PSA_CONSUMER_SECRET_HANDLES && SHARKSSL_SSL_SERVER_CODE)
void SharkSslSessionCache_destroyExpiredTLS13PSKs(SharkSslSessionCache*);
#endif
#endif


#if SHARKSSL_RX_TSIP_TLS
typedef struct SharkSslRxTsip SharkSslRxTsip;
int  sharkssl_tsipKeyShare(SharkSslCon *o, const U8 *peer, U8 *pub);
int  sharkssl_tsipHandshakeKeys(SharkSslCon *o, U8 *digest);
int  sharkssl_tsipApplicationKeys(SharkSslCon *o, U8 *digest);
void sharkssl_tsipReadApplication(SharkSslCon *o);
int  sharkssl_tsipFinished(SharkSslCon *o, U8 *digest, U8 *verifyData, U8 verify);
int  sharkssl_tsipRecord(SharkSslCon *o, U8 *data, U16 plainLen, U8 decrypt);
int  sharkssl_tsipUpdateKey(SharkSslCon *o, U8 decrypt);
void sharkssl_tsipRelease(SharkSslCon *o);
#if SHARKSSL_RX_TSIP_HYBRID_GCM
int  sharkssl_tsipHybridInit(SharkSslCon *o);
int  sharkssl_tsipImportKey(SharkSslCon *o, U8 decrypt);
#define SharkSslCon_tsipRecords(o) ((o)->tsip || (o)->tsipHybrid)
#else
#define SharkSslCon_tsipRecords(o) ((o)->tsip)
#endif
#endif


struct SharkSslCon   /* typedef'd in SharkSsl.h */
{
   #if SHARKSSL_ENABLE_PROTOCOL_MESSAGE_HOOK
   void (*protocolMessage)(void *arg, U8 sending, U8 type, const U8 *data, U32 len);
   void *protocolMessageArg;
   #endif
   #if SHARKSSL_RX_TSIP_TLS
   SharkSslRxTsip *tsip;
   #if SHARKSSL_RX_TSIP_HYBRID_GCM
   struct SharkSslRxTsipHybrid *tsipHybrid;
   #endif
   #endif
   #if SHARKSSL_MAX_BLOCK_LEN
   #if ((SHARKSSL_MAX_BLOCK_LEN < 16) && (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305))
   U8 rIV[16];
   #else
   U8 rIV[SHARKSSL_MAX_BLOCK_LEN];
   #endif
   #elif (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305)
   U8 rIV[16];
   #endif
   #if (SHARKSSL_MAX_KEY_LEN && (!SHARKSSL_PSA_CONSUMER))
   U8 rKey[SHARKSSL_MAX_KEY_LEN];
   #endif

   #if SHARKSSL_MAX_BLOCK_LEN
   #if ((SHARKSSL_MAX_BLOCK_LEN < 16) && ((SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305) || SHARKSSL_ENABLE_AES_GCM))
   U8 wIV[16];
   #else
   U8 wIV[SHARKSSL_MAX_BLOCK_LEN];
   #endif
   #elif  ((SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305) || SHARKSSL_ENABLE_AES_GCM)
   U8 wIV[16];
   #endif
   #if (SHARKSSL_MAX_KEY_LEN && (!SHARKSSL_PSA_CONSUMER))
   U8 wKey[SHARKSSL_MAX_KEY_LEN];
   #endif

   U8 rSeqNum[SHARKSSL_SEQ_NUM_LEN];
   #if (SHARKSSL_TLS_1_3 || (SHARKSSL_TLS_1_2 && (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305)))
   U8 wSeqNum[SHARKSSL_SEQ_NUM_LEN];  /* not used by AES-GCM in TLS 1.2 */
   #endif

   #if (SHARKSSL_ENABLE_KEYLOG && (!SHARKSSL_PSA_CONSUMER))
   SharkSslKeyLogCallback keyLog;
   void *keyLogArg;
   #if SHARKSSL_TLS_1_3
   U8 keyLogRandom[SHARKSSL_RANDOM_LEN];
   #endif
   #endif
   #if SHARKSSL_TLS12_NATIVE_EXPORTER
   U8  exporterRandoms[2 * SHARKSSL_RANDOM_LEN];    /* client_random followed by server_random  */
   U8  exporterSecret[SHARKSSL_MASTER_SECRET_LEN];  /* shared storage with the TLS 1.3 exporter */
   #elif SHARKSSL_TLS13_NATIVE_EXPORTER
   U8  exporterSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
   #endif
   #if SHARKSSL_TLS_1_3
   #if (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES)
   U8  masterSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
   #endif
   #if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
   #if SHARKSSL_ENABLE_SESSION_CACHE
   psa_key_id_t psaEarlySecret;
   #endif
   psa_key_id_t psaMasterSecret;
   #if (SHARKSSL_ENABLE_KEY_UPDATE || SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH)
   psa_key_id_t psaRAppTrafficSecret;
   #endif
   #if SHARKSSL_ENABLE_KEY_UPDATE
   psa_key_id_t psaWAppTrafficSecret;
   #endif
   #if SHARKSSL_ENABLE_SESSION_CACHE
   psa_key_id_t psaResumptionMasterSecret;
   #endif
   #endif
   #if ((SHARKSSL_ENABLE_KEY_UPDATE || SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH) && (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES))
   U8  rAppTrafficSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
   #endif
   #if (SHARKSSL_ENABLE_KEY_UPDATE && (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES))
   U8  wAppTrafficSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
   #endif
   #endif

   SharkSsl *sharkSsl;
   #if SHARKSSL_PSA_CONSUMER
   SharkSslCertParsed *psaIdentityCert;
   #endif
   SharkSslCipherSuite *rCipherSuite, *wCipherSuite;
   #if SHARKSSL_ENABLE_SESSION_CACHE
   #if SHARKSSL_TLS_1_3
   #if (!SHARKSSL_PSA_CONSUMER_SECRET_HANDLES)
   U8  resumptionMasterSecret[SHARKSSL_TLS_1_3_MAX_DIGEST_LENGTH];
   #endif
   #endif
   SharkSslSession *session;
   #endif

   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH)
   U8 certReqContext[SHARKSSL_CERT_REQ_CONTEXT_LEN];
   #if SHARKSSL_PSA_CONSUMER
   psa_hash_operation_t phaBaseCtx;
   #else
   union
   {
      SharkSslSha256Ctx sha256Ctx;
      #if SHARKSSL_USE_SHA_384
      SharkSslSha384Ctx sha384Ctx;
      #endif
   } phaBaseCtx;
   #endif
   #endif

   #if SHARKSSL_PSA_CONSUMER
   psa_hash_operation_t psaTranscript;
   #if SHARKSSL_USE_SHA_384
   psa_hash_operation_t psaTranscript384;
   #endif
   psa_key_id_t psaECDHKey;
   psa_key_id_t psaRRecordKey;
   psa_key_id_t psaWRecordKey;
   #if SHARKSSL_TLS_1_2
   psa_key_id_t psaTLS12MasterKey;
   #endif
   #endif
   void *rCtx, *wCtx;
   #if SHARKSSL_UNALIGNED_MALLOC
   SharkSslCon *mem;
   #endif

   #if SHARKSSL_ENABLE_ALPN_EXTENSION
   const char  *pALPN;
   const char  *rALPN;
   #if SHARKSSL_SSL_SERVER_CODE
   ALPNFunction fALPN;
   ALPNFunctionEx fALPNEx;
   U8 *selectedALPN;  /* owned length-prefixed result for the new selector */
   #endif
   #endif

   #if SHARKSSL_ENABLE_SECURE_RENEGOTIATION
   U8 clientVerifyData[SHARKSSL_FINISHED_MSG_LEN_TLS_1_2];
   U8 serverVerifyData[SHARKSSL_FINISHED_MSG_LEN_TLS_1_2];
   #endif

   #if SHARKSSL_HAS_X509
   SharkSslClonedCertInfo *clonedCertInfo;
   #if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   const SharkSslCertVerifyHook *certVerifyHook;
   #endif
   #endif

   #if (SHARKSSL_ENABLE_CA_EXTENSION && SHARKSSL_ENABLE_CA_LIST)
   SharkSslCAList caListCertReq;
   #endif

   SharkSslBuf inBuf, outBuf;
   #if SHARKSSL_ENABLE_SECURE_RENEGOTIATION
   SharkSslBuf tmpBuf;
   #endif

   #if SHARKSSL_ENABLE_PQC
   struct SharkSslHybridShare *hybridShare;
   #endif
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_HELLO_RETRY_REQUEST)
   #if SHARKSSL_SSL_CLIENT_CODE
   U8 *hrrClientHello;  /* immutable ClientHello1, retained until ServerHello or ClientHello2 */
   U8 *hrrCookie;       /* complete cookie extension received in HelloRetryRequest */
   #endif
   #if SHARKSSL_SSL_SERVER_CODE
   U8 *hrrPSK;  /* ClientHello1 PSK extension body, retained until ClientHello2 */
   #endif
   #endif

   U32 flags;
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_KEY_UPDATE)
   /* Number of KeyUpdate messages sent, represented as a 48-bit epoch. */
   U32 wTrafficEpochLo;
   U16 wTrafficEpochHi;
   #endif
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_HELLO_RETRY_REQUEST)
   #if SHARKSSL_SSL_CLIENT_CODE
   U16 hrrClientHelloLen;
   U16 hrrCookieLen;
   #endif
   #if SHARKSSL_SSL_SERVER_CODE
   U16 hrrPSKLen;
   #endif
   #endif
   U16 padLen;
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_INFO_API)
   U16 negotiatedGroup;
   #endif
   #if SHARKSSL_ENABLE_ALPN_EXTENSION
   U16 pALPNLen;  /* nonzero for a binary client list */
   U8 rALPNLen;
   #endif
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH)
   U8 phaReqCounter;
   #endif
   #if (SHARKSSL_TLS_1_2 && SHARKSSL_PSA_CONSUMER)
   U8 psaTLS12OwnMasterKey;  /* 0 after the session cache takes ownership */
   #endif
   #if (SHARKSSL_TLS_1_3 && SHARKSSL_PSA_CONSUMER_SECRET_HANDLES)
   U8 psaTLS13HSKeysActive;
   #endif
   U8  state;
   #if SHARKSSL_ENABLE_PQC
   U8  pqcPolicy;  /* zero keeps the configured group and protocol defaults */
   #if SHARKSSL_SSL_CLIENT_CODE
   U8  initialHybridIndex;
   #endif
   #endif
   U8  controlFlags;  /* SHARKSSL_CON_* flags */
   U8  reqMajor, reqMinor;
   U8  major, minor;
   U8  alertLevel, alertDescr;
   #if (SHARKSSL_TLS13_PAD_RAND_LEN > 0)
   U8  wPadRandLeft;  /* unused bytes at the start of wPadRand */
   U8  wPadRand[SHARKSSL_TLS13_PAD_RAND_LEN];
   #endif
   #if ((SHARKSSL_SSL_SERVER_CODE || SHARKSSL_SSL_CLIENT_CODE) && SHARKSSL_ENABLE_SELECT_CIPHERSUITE)
   #if (SHARKSSL_SELECT_CIPHERSUITE_LIST_DEPTH > 0xFF)
   #error SHARKSSL_SELECT_CIPHERSUITE_LIST_DEPTH must be lower than 256
   #endif
   U8  cipherSelCtr;
   U8  cipherSelection[SHARKSSL_SELECT_CIPHERSUITE_LIST_DEPTH];
   #endif

   #if SHARKSSL_ERRORLINE_DEBUG
   int errLine;
   #endif
};


/**
 * flags for SharkSslCon.controlFlags
 */
#define SHARKSSL_CON_DECRYPT_ACTIVE                  0x01
#define SHARKSSL_CON_TERMINATE_PENDING               0x02
#define SHARKSSL_CON_HRR_OCCURRED                    0x04
#define SHARKSSL_CON_EXPORTER_READY                  0x08
#define SHARKSSL_CON_TLS12_EMS                       0x10


typedef enum
{
  SharkSslCon_SenderIsClient,
  SharkSslCon_SenderIsServer
} SharkSslCon_SendersRole;


/* alternate SharkSsl_createCon for pre-allocated sharkSslCon object */
#define SharkSsl_createCon2(o, sharkSslCon) do {\
   (o)->nCon++;\
   SharkSslCon_constructor(sharkSslCon, o);\
} while (0)


/* public member-function prototypes in SharkSsl.h */
void               SharkSslCon_constructor(SharkSslCon *o, SharkSsl *sharkSsl);
void               SharkSslCon_destructor(SharkSslCon *o);
#if SHARKSSL_PSA_CONSUMER
int                SharkSslCon_destroyPSAECDHKey(SharkSslCon *o);
#if (SHARKSSL_TLS_1_3 && SHARKSSL_USE_ECC)
int                SharkSslCon_derivePSAHandshakeSecret(SharkSslCon *o, const U8 *peerXY, U16 group);
#endif
#if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
int                SharkSslCon_destroyTLS13HSKeys(SharkSslCon *o);
#endif
#if SHARKSSL_TLS_1_2
int                SharkSslCon_deriveTLS12Keys(SharkSslCon *o);
#endif
#endif
#if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_HELLO_RETRY_REQUEST)
#if SHARKSSL_SSL_CLIENT_CODE
void               SharkSslCon_clearHRRClientData(SharkSslCon *o);
#endif
#if SHARKSSL_SSL_SERVER_CODE
void               SharkSslCon_clearHRRServerPSK(SharkSslCon *o);
#endif
#endif

/* private member-function prototypes */
#if SHARKSSL_ENABLE_PQC
/**
 * Share operations return zero on success or a TLS alert description.
 * The server share and the ready secret are borrowed until clearHybridShare.
 */
#if SHARKSSL_SSL_CLIENT_CODE
U8 SharkSslCon_makeHybridClientShare(SharkSslCon*, const SharkSslHybridGroup*, U8 *out, U16 capacity);
U8 SharkSslCon_acceptHybridServerShare(SharkSslCon*, const U8 *share, U16 len);
#endif
#if SHARKSSL_SSL_SERVER_CODE
U8 SharkSslCon_acceptHybridClientShare(SharkSslCon*, const SharkSslHybridGroup*, const U8 *share, U16 len);
const U8 *SharkSslCon_hybridServerShare(const SharkSslCon*);
#if (SHARKSSL_PSA_CONSUMER_SECRET_HANDLES && SHARKSSL_ENABLE_MLKEM_STANDALONE)
U8 SharkSslCon_prepareMLKEMServerShare(SharkSslCon*);
#endif
#endif
U8 SharkSslCon_hasPQCSecret(const SharkSslCon*);
U8 SharkSslCon_clearHybridShare(SharkSslCon*);
#endif
SharkSslCon_RetVal SharkSslCon_buildFatalMessage(SharkSslCon*, U8);
SharkSslCon_RetVal SharkSslCon_buildAlertMessage(SharkSslCon*, U8, U8);
SharkSslCon_RetVal SharkSslCon_processHandshake(SharkSslCon*, U8*, SharkSslBufLen);
SharkSslCon_RetVal SharkSslCon_processChangeCipherSpec(SharkSslCon*, U8*, U16);
U8                *SharkSslCon_writeSslHeader(SharkSslCon*, U8, U8*, U16);
#if SHARKSSL_TLS_1_3
#if (SHARKSSL_SSL_SERVER_CODE || (SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_MLDSA_SIGN))
void               SharkSslSeqNum_inc(U8*);
#endif
int                SharkSslCon_calcMACAndEncryptHS(SharkSslCon*, U8*);
int                SharkSslCon_calcAppTrafficSecretSend(SharkSslCon*, U8*);
int                SharkSslCon_calcAppTrafficSecretRecv(SharkSslCon*, U8*);
#if SHARKSSL_ENABLE_KEY_UPDATE
int                SharkSslCon_updateAppTrafficSecretRecv(SharkSslCon*);
int                SharkSslCon_isKeyUpdateEpochMax(SharkSslCon*);
#endif
int                SharkSslCon_calcHandshakeTrafficSecret(SharkSslCon*);
#define SharkSslCon_disablewCipherSuite(o) (o)->wCipherSuite = (void*)0
#define SharkSslCon_disablerCipherSuite(o) (o)->rCipherSuite = (void*)0
#define SharkSslCon_enablewCipherSuite(o) (o)->wCipherSuite = (o)->rCipherSuite
#define SharkSslCon_enablerCipherSuite(o) (o)->rCipherSuite = (o)->wCipherSuite
#if SHARKSSL_ENABLE_SESSION_CACHE
int                SharkSslCon_calcResumptionSecret(SharkSslCon*, U8*);
int                SharkSslCon_calcTicketPSK(SharkSslCon*, SharkSslSession*, U8*, U8);
int                SharkSslCon_calcEarlySecret(SharkSslCon*, SharkSslSession*, U8);
#if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
int                SharkSslCon_calcBinder(SharkSslCon*, U8*, U8);
#endif
#endif
#endif
#if SHARKSSL_TLS_1_2
#if (!SHARKSSL_PSA_CONSUMER)
int                SharkSslCon_calcCryptoParam(SharkSslCon*, U8*, U16, U8*, U16, U8[32], U8[32]);
#endif
int                SharkSslCon_buildFinished(SharkSslCon *o, SharkSslCon_SendersRole, U8*);
#endif
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE
int                sharkssl_protocol_ciphersuite(U8, U8);
#endif
int                SharkSslCon_calcFinishedHash(SharkSslCon*, SharkSslCon_SendersRole, U8*);
#if SHARKSSL_PSA_CONSUMER_SECRET_HANDLES
int                SharkSslCon_finishedPSA(SharkSslCon*, SharkSslCon_SendersRole, U8*, U8);
#endif
int                SharkSslCon_calcMACAndEncrypt(SharkSslCon*);

#define SHARKSSL_ENABLE_SIGALG_CERT_EXT (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSA_PKCS1)
#if (SHARKSSL_TLS_1_2 && SHARKSSL_TLS_1_3)                        
U8 *sharkssl_writeSignatureAlgoExt(U8 *tp, U8 protocolMinor);
#else
U8 *sharkssl_writeSignatureAlgoExt(U8 *tp);
#endif
#if SHARKSSL_ENABLE_SIGALG_CERT_EXT
#if SHARKSSL_TLS_1_2
U8 *sharkssl_writeSignatureAlgoCertExt(U8 *tp, U8 protocolMinor);
#else
U8 *sharkssl_writeSignatureAlgoCertExt(U8 *tp);
#endif
#endif  /* SHARKSSL_ENABLE_SIGALG_CERT_EXT */

#if (SHARKSSL_ENABLE_CA_LIST && SHARKSSL_ENABLE_CA_EXTENSION && \
     (SHARKSSL_SSL_CLIENT_CODE || (SHARKSSL_SSL_SERVER_CODE && SHARKSSL_ENABLE_CLIENT_AUTH)))
U32 sharkssl_certificateAuthoritiesExtSize(SharkSslCAList caList);
U8 *sharkssl_writeCertificateAuthoritiesExt(U8 *tp, SharkSslCAList caList, U32 capacity);
#endif
#if SHARKSSL_ENABLE_SESSION_CACHE
void SharkSslClonedCertInfo_free(SharkSslClonedCertInfo *c, SharkSslSessionCache *s);
#else
void SharkSslClonedCertInfo_free(SharkSslClonedCertInfo *c);
#endif
/* ----------------------------------------------------------------------------------------------------------------- */
#if SHARKSSL_TLS_1_3
/* the final + 1 is added to cover the case of SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH = 0 */
#define            SharkSslCon_ccLen13(o) SHARKSSL_ALIGN_SIZE(SHARKSSL_RECORD_HEADER_SIZE + SHARKSSL_MAX_TLS_DIGEST_LEN + SHARKSSL_TLS_1_3_PADDING_MAX_LENGTH + 1)
#endif
#if SHARKSSL_TLS_1_2
#define            SharkSslCon_ccLen12(o) SHARKSSL_ALIGN_SIZE(SHARKSSL_RECORD_HEADER_SIZE + SHARKSSL_MAX_TLS_DIGEST_LEN + SHARKSSL_MAX_TLS_IV_LEN)
#endif
#ifndef            SharkSslCon_ccLen13
#define            SharkSslCon_ccLen13(o) 0
#endif
#ifndef            SharkSslCon_ccLen12
#define            SharkSslCon_ccLen12(o) 0
#endif
#if (SharkSslCon_ccLen13(0) >= SharkSslCon_ccLen12(0))
#define SharkSslCon_ccLen(o) SharkSslCon_ccLen13(o)
#else
#define SharkSslCon_ccLen(o) SharkSslCon_ccLen12(o)
#endif
/* ----------------------------------------------------------------------------------------------------------------- */
void               SharkSslCon_invalidateCon(SharkSslCon*);

#if SHARKSSL_ERRORLINE_DEBUG
#define            SharkSslCon_getErrorLine(o)      (o)->errLine
#define            SharkSslCon_setErrorLine(o)      (SharkSslCon_getErrorLine(o) = (int)__LINE__)
#else
#define            SharkSslCon_getErrorLine(o)      0
#define            SharkSslCon_setErrorLine(o)      
#endif

#if ((SHARKSSL_USE_AES_128 || SHARKSSL_USE_AES_256) && SHARKSSL_ENABLE_AES_GCM)
int  SharkSslCon_aes_gcm(SharkSslCon*, U8, U8*, U16);
#endif
#if (SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305)
int SharkSslCon_chacha20_poly1305(SharkSslCon*, U8, U8*, U16);
#endif

/**
 * Check the complete handshake record before its first write. Handshake fields
 * retain pointers into the buffers, therefore growing either buffer here is unsafe.
 */
#define SHARKSSL_HS_SPACE(o,b,p,n) do                                             \
{                                                                                 \
   if (SharkSslBuf_available(&(o)->b, (const U8*)(p)) < (U32)(n))                 \
   {                                                                              \
      SharkSslCon_invalidateCon(o);                                               \
      SharkSslCon_setErrorLine(o);                                                \
      return SharkSslCon_AllocationError;                                         \
   }                                                                              \
} while (0)

#endif
