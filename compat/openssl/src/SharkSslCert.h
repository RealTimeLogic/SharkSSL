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
 *   $Id: SharkSslCert.h 7206 2026-12-16 21:54:06Z gianluca $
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
#ifndef _SharkSslCert_h
#define _SharkSslCert_h

#include "SharkSSL.h"
#include "SharkSslCrypto.h"
#include "SharkSslEndian.h"


#define SHARKSSL_OP_PUBLIC                           0x40  /* RSA                 */
#define SHARKSSL_OP_PRIVATE                          0x80  /* RSA                 */
#define SHARKSSL_OP_CALC_Y                           0x04  /* DH                  */
#define SHARKSSL_OP_CALC_XY                          0x04  /* ECDH                */
#define SHARKSSL_OP_CALC_KEY                         0x08  /* DH, ECDH            */
#define SHARKSSL_OP_SIGN                             0x10  /* ECDSA               */
#define SHARKSSL_OP_VERIFY                           0x20  /* ECDSA               */

#define SHARKSSL_RSA_PKCS1_MIN_PADDING_LENGTH         8
#define SHARKSSL_RSA_PKCS1_OVERHEAD                   (SHARKSSL_RSA_PKCS1_MIN_PADDING_LENGTH + 3)
#define SHARKSSL_RSA_NONZERO_RANDOM_CANDIDATES         64

/**
 * INTERNAL SHARKSSL CERTIFICATE + KEY FORMAT
 * ------------------------------------------
 * 30 82 xx yy - xx yy are the length (xx = MSB, yy = LSB) of the 1st certificate
 * followed by the bytes of the 1st certificate ("subject") in DER format (number of bytes = xx yy)
 * followed by 0..3 0xFF bytes to pad to a 32-bit boundary
 * followed by:
 * 
 * 1 byte
 *  - the  4 MSbits are chainLen (0 = single cert, 1 = child + parent, 2 = c + p + gp, ...)
 *    (that is, the number of certificates following the "subject" certificate)
 *  - then 4 bits are the format:  X X X X
 *                                 | | | |
 *                                 | | | +--> not used
 *                                 | +-+----> 11, 10 = not used, 01 = EC key, 00 = RSA key
 *                                 +--------> 0 = private key, 1 = public key
 * 
 * 1 byte: exponent length (RSA) or private key length (EC) expressed in words
 *         (if zero, the key is public - valid for EC only)
 *         words are 32 bits (SHARKSSL_BIGINT_WORDSIZE, see SharkSslBigInt.h)
 * 
 * 2 bytes: the meaning depends on the key format (RSA or EC)
 *          RSA key: modulus length in words
 *          EC key : the 8 MSbits are the OID
 *                   the 8 LSbits are the length of each EC public key's coordinate (in words)
 * 
 * followed by the RSA or EC key
 * RSA: exponent in big-endian format, left-padded with zeros to 32-bit boundary
 *      (e.g. 65537 as common RSA exponent is 00 01 00 01)
 *      private key: public modulus n followed by
 *                   p, q, dp, dq, u coefficients (each one's length is half of
 *                                                 modulus length)
 * 
 * EC:  private key followed by X, Y coordinates of the public key
 *      (each coordinate has the same length of private key)
 * 
 * (all the key lengths are left-padded with zeros to 32-bit boundary)
 * 
 * possibly followed by:
 * 
 * FOR EACH CHAINED CERTIFICATE (if any)
 * 30 82 xx yy - xx yy are the length (xx = MSB, yy = LSB) of the Nth certificate
 * followed by "certlenN" bytes of the "Nth" certificate in DER format
 * NO PADDING BETWEEN CERTIFICATES
 * 
 * AFTER THE LAST CERTIFICATE: 
 * FINAL PADDING of 0..4 0xFF bytes (some generated chains use four)
 *
 * the 2nd certificate is expected to be the parent of the 1st certificate
 * (issuer of 1st certificate = subject of 2nd certificate),
 * the 3th certificate is expected to be the parent of the 2nd certificate
 * (issuer of 2nd certificate = subject of 3th certificate), and so on.
 *
 *============================================================================= 
 * THE FORMAT OF A KEY WITHOUT CERTIFICATE IS THE VERY SAME WITH "certlen1" = 0
 * e.g.
 * 30 82 00 00 (no padding with 0xFF needed)
 * followed by
 * 1 byte : (chainlen is zero)
 *          0000 0000 (0x00) : private RSA key
 *          0000 1000 (0x08) : public RSA key
 *          0000 0010 (0x02) : private EC key
 *          0000 1010 (0x0A) : public EC key
 * followed by 1 byte (exponent length/private key length)
 * followed by 2 bytes (modulus length/OID+EC coordinate length)
 * followed by the key: (always big endian format)
 * RSA: 
 *      public key: public exponent e, left-padded with zeros to 32-bit boundary
 *                  (e.g. 65537 as common RSA exponent is 00 01 00 01)
 *                  followed by the public modulus n (length must be a multiple of 8)
 *                  optional final padding of 0..3 0xFF bytes to pad to a 32-bit boundary 
 *      private key: see above
 * EC:
 *      private key: see above
 *      public key: X, Y coordinates (see also above)
 *=============================================================================
 */

/**
 * Class: SharkSslCertEnum
 * ----------------------------------------------------------------------------
 * Description : iterator thru a SharkSslCert chain
 * Usage example: 
 * SharkSslCertEnum c;
 * SharkSslCertEnum_constructor(cert);
 * for (SharkSslCert cert = SharkSslCertEnum_getCert(c); 
 *      cert; 
 *      cert = SharkSslCertEnum_nextCert(c))
 */
typedef struct SharkSslCertEnum
{
   SharkSslCert cert;
   U16 certLen;
   U8  priv_notFirstCertFlag;
   U8  priv_chainLen;        
} SharkSslCertEnum;

#define SharkSslCertEnum_constructor(o, c) do {           \
   (o)->cert = c;                                         \
   (o)->certLen = SharkSslCert_len(c);                    \
   (o)->priv_notFirstCertFlag = (o)->priv_chainLen = 0;   \
} while (0)

#define SharkSslCertEnum_getCert(o) ((o)->cert)

#define SharkSslCertEnum_getCertLength(o) ((o)->certLen)

SharkSslCert SharkSslCertEnum_nextCert(SharkSslCertEnum *o);

#if (SHARKSSL_HAS_X509 || (SHARKSSL_ENABLE_EDDSA && SHARKSSL_PSA_CONSUMER))
U8 SharkSslCert_validateBlob(SharkSslCert cert, U32 len);
#endif

 
/**
 * macros to split expLen values into real expLen and chainLen
 * expLen is a 16-bit value
 *  - the  4 MSbits are chainLen (see above)
 *  - then 4 bits are the format:  see above
 *  - the 8 LSbits are, in words, the exponent length (RSA) or the private key length (EC)
 */
#if SHARKSSL_ENABLE_MLDSA_COMPOSITE_CERT
/* A composite key stores both components in mod and has no separate exponent. */
#define SHARKSSL_EXPLEN_LENGTH_BYTE(e)             ((SHARKSSL_EXPLEN_GET_FORMAT(e) == SHARKSSL_EXPLEN_COMPOSITE_PUB_FORMAT) ? 0 : ((e) & 0x00FF))
#else
#define SHARKSSL_EXPLEN_LENGTH_BYTE(e)             ((e) & 0x00FF)
#endif
#if SHARKSSL_ENABLE_MLDSA_SIGN
/**
 * Private ML-DSA: 32 denotes a seed as before; the larger lengths
 * encode the expanded key in 32-byte units (80, 126 or 153).
 */
#define SHARKSSL_EXPLEN_GET_EXPLEN(e) ((U16)((SHARKSSL_EXPLEN_GET_FORMAT(e) == SHARKSSL_EXPLEN_KEYTYPE_MLDSA && \
   SHARKSSL_EXPLEN_LENGTH_BYTE(e) > 32) ? SHARKSSL_EXPLEN_LENGTH_BYTE(e) * 32 : SHARKSSL_EXPLEN_LENGTH_BYTE(e)))
#else
#define SHARKSSL_EXPLEN_GET_EXPLEN(e)              ((U16)SHARKSSL_EXPLEN_LENGTH_BYTE(e))
#endif
#if SHARKSSL_ENABLE_MLDSA_CERT
U8 SharkSslCertKey_validMldsaLengths(U16 expLen, U16 publicLen);
#endif
#define SHARKSSL_EXPLEN_GET_FORMAT(e)              (U16)(((U16)(e) & 0x0F00) >> 8)
#define SHARKSSL_EXPLEN_GET_CHAINLEN(e)            (U16)(((U16)(e) & 0xF000) >> 12)

#define SHARKSSL_EXPLEN_KEYTYPE_RSA                0x0
#define SHARKSSL_EXPLEN_KEYTYPE_EC                 0x2
#define SHARKSSL_EXPLEN_KEYTYPE_EDDSA              0x4
#define SHARKSSL_EXPLEN_KEYTYPE_MLDSA              0x6
#if SHARKSSL_ENABLE_MLDSA_COMPOSITE_CERT
/**
 * For parsed composite public keys the low byte stores the SPKI profile ID.
 * Profiles with identical key encodings can specify different signatures.
 */
#define SHARKSSL_EXPLEN_KEYTYPE_MLDSA_COMPOSITE    0x7
#define SHARKSSL_EXPLEN_COMPOSITE_PUB_FORMAT       (SHARKSSL_EXPLEN_PUBLIC_KEY | SHARKSSL_EXPLEN_KEYTYPE_MLDSA_COMPOSITE)
#define SHARKSSL_EXPLEN_COMPOSITE_PUB(id)          ((SHARKSSL_EXPLEN_COMPOSITE_PUB_FORMAT << 8) | (id))
#endif
#define SHARKSSL_EXPLEN_KEYTYPE_MASK               0x6
#define SHARKSSL_EXPLEN_PUBLIC_KEY                 0x8

/* coherency check between SharkSSL.h and SharkSslCert.h */
#if SHARKSSL_ENABLE_RSA
#if (SHARKSSL_KEYTYPE_RSA != SHARKSSL_EXPLEN_KEYTYPE_RSA)
#error incoherency between SHARKSSL_KEYTYPE_RSA in SharkSSL.h and SHARKSSL_EXPLEN_KEYTYPE_RSA in SharkSslCert.h
#endif
#endif
#if SHARKSSL_USE_ECC
#if (SHARKSSL_KEYTYPE_EC != SHARKSSL_EXPLEN_KEYTYPE_EC)
#error incoherency between SHARKSSL_KEYTYPE_EC in SharkSSL.h and SHARKSSL_EXPLEN_KEYTYPE_EC in SharkSslCert.h
#endif
#endif

#define SHARKSSL_EXPLEN_IS_PUBKEY(e)               (SHARKSSL_EXPLEN_GET_FORMAT(e) & SHARKSSL_EXPLEN_PUBLIC_KEY)
#if SHARKSSL_ENABLE_MLDSA_COMPOSITE_CERT
#define SHARKSSL_EXPLEN_GET_KEYTYPE(e)             ((SHARKSSL_EXPLEN_COMPOSITE_PUB_FORMAT == SHARKSSL_EXPLEN_GET_FORMAT(e)) ? \
                                                   SHARKSSL_EXPLEN_KEYTYPE_MLDSA_COMPOSITE : (SHARKSSL_EXPLEN_GET_FORMAT(e) & SHARKSSL_EXPLEN_KEYTYPE_MASK))
#else
#define SHARKSSL_EXPLEN_GET_KEYTYPE(e)             (SHARKSSL_EXPLEN_GET_FORMAT(e) & SHARKSSL_EXPLEN_KEYTYPE_MASK)
#endif
#define SHARKSSL_EXPLEN_IS_KEYTYPE_RSA(e)          (SHARKSSL_EXPLEN_GET_KEYTYPE(e) == SHARKSSL_EXPLEN_KEYTYPE_RSA)
#define SHARKSSL_EXPLEN_IS_KEYTYPE_EC(e)           (SHARKSSL_EXPLEN_GET_KEYTYPE(e) == SHARKSSL_EXPLEN_KEYTYPE_EC)
#define SHARKSSL_EXPLEN_IS_KEYTYPE_EDDSA(e)        (SHARKSSL_EXPLEN_GET_KEYTYPE(e) == SHARKSSL_EXPLEN_KEYTYPE_EDDSA)
#define SHARKSSL_EXPLEN_IS_KEYTYPE_MLDSA(e)        (SHARKSSL_EXPLEN_GET_KEYTYPE(e) == SHARKSSL_EXPLEN_KEYTYPE_MLDSA)

/**
 * macros to set explen value according to the above pattern
 */
#define SHARKSSL_EXPLEN_SET_KEYTYPE_RSA_PUBLIC(e)    (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_RSA + SHARKSSL_EXPLEN_PUBLIC_KEY) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_RSA_PRIVATE(e)   (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_RSA) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_EC_PUBLIC(e)     (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_EC + SHARKSSL_EXPLEN_PUBLIC_KEY) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_EC_PRIVATE(e)    (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_EC) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_EDDSA_PUB(e)     (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_EDDSA + SHARKSSL_EXPLEN_PUBLIC_KEY) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_MLDSA_PUB(e)     (e |= (U16)(SHARKSSL_EXPLEN_KEYTYPE_MLDSA + SHARKSSL_EXPLEN_PUBLIC_KEY) << 8)
#define SHARKSSL_EXPLEN_SET_KEYTYPE_MLDSA_PRIVATE(e) (e |= (U16)SHARKSSL_EXPLEN_KEYTYPE_MLDSA << 8)
#define SHARKSSL_EXPLEN_SET_EXPLEN(e, l)             (e = (e & 0xFF00) | (l & 0xFF))


/**
 * macros to split modLen values into ECC point length and ECC OID
 * modLen is a 16-bit value
 *  - the 8 MSbits are the OID
 *  - the 8 LSbits are the length of each ECC public key's coordinate (in words)
 *    (if the key is private, this length must be the same as SHARKSSL_EXPLEN_GET_EXPLEN)
 */
#define SHARKSSL_MODLEN_GET_EC_PUBLEN(m)           (U16)((m) & 0x00FF)
#define SHARKSSL_MODLEN_GET_RSA_MODLEN(m)          (m)
#define SHARKSSL_MODLEN_GET_EC_OID(m)              (U16)(((U16)(m) & 0xFF00) >> 8)
#define SHARKSSL_MODLEN_GET_RSA_OID(m)             0

#define SHARKSSL_MODLEN_GET_MODLEN(m, e)           (SHARKSSL_EXPLEN_IS_KEYTYPE_EC(e) ? SHARKSSL_MODLEN_GET_EC_PUBLEN(m) : SHARKSSL_MODLEN_GET_RSA_MODLEN(m))
#define SHARKSSL_MODLEN_GET_OID(m, e)              (SHARKSSL_EXPLEN_IS_KEYTYPE_EC(e) ? SHARKSSL_MODLEN_GET_EC_OID(m) : SHARKSSL_MODLEN_GET_RSA_OID(m))

/**
 * macros to set modlen value according to the above pattern
 */
#define SHARKSSL_MODLEN_SET_OID(m, o)              (m = (((U16)o & 0xFF) << 8) | (m & 0xFF))
#define SHARKSSL_MODLEN_SET_LEN(m, l)              (m = (m & 0xFF00) | (l & 0xFF))


/**
 * Certificate Authority List
 */
#if SHARKSSL_ENABLE_CA_LIST
#define SHARKSSL_CA_LIST_NAME_SIZE                 8
#define SHARKSSL_CA_LIST_ELEMENT_SIZE              (SHARKSSL_CA_LIST_NAME_SIZE + 4)
#define SHARKSSL_CA_LIST_INDEX_TYPE                0x00

#if SHARKSSL_ENABLE_CERTSTORE_API
#define SHARKSSL_CA_LIST_PTR_SIZE                  sizeof(U8*)
#define SHARKSSL_CA_LIST_PTR_TYPE                  0xAD
#define SHARKSSL_MAX_SNAME_LEN                     32

#if (SHARKSSL_MAX_SNAME_LEN < SHARKSSL_CA_LIST_NAME_SIZE)
#error SHARKS_MAX_SNAME_LEN must be >= SHARKSSL_CA_LIST_NAME_SIZE
#endif

typedef struct SharkSslCSCert
{
   DoubleLink super;
   U8 *ptr;  /* points to the byte sequence ASN.1 format of the cert */
   char name[SHARKSSL_MAX_SNAME_LEN + 1];  /* subject name of the CA */
   #if SHARKSSL_UNALIGNED_MALLOC
   U8 *mem;
   #endif
} SharkSslCSCert;

#endif  /* SHARKSSL_ENABLE_CERTSTORE_API */
#endif  /* SHARKSSL_ENABLE_CA_LIST */


/* for TLS - not strictly RayCrypto */
#define SHARKSSL_SIGNATUREALGORITHM_RSA            0x01
#define SHARKSSL_SIGNATUREALGORITHM_RSA_PKCS1      0x01
#define SHARKSSL_SIGNATUREALGORITHM_DSA            0x02
#define SHARKSSL_SIGNATUREALGORITHM_ECDSA          0x03
#define SHARKSSL_SIGNATUREALGORITHM_RSA_PSS        0x08
#define SHARKSSL_SIGNATUREALGORITHM_ED25519        0x09
#define SHARKSSL_SIGNATUREALGORITHM_ED448          0x0A
#define SHARKSSL_SIGNATUREALGORITHM_MLDSA65        0x0B
#define SHARKSSL_SIGNATUREALGORITHM_MLDSA44        0x0C
#define SHARKSSL_SIGNATUREALGORITHM_MLDSA87        0x0D

#define SHARKSSL_OID_EC_PUBLIC_KEY                 0x0C  /* _getAlgoID in SharkSslCert.c */


#define SHARKSSL_HASHALGORITHM_NONE                0x00
#define SHARKSSL_HASHALGORITHM_MD5                 SHARKSSL_HASHID_MD5
#define SHARKSSL_HASHALGORITHM_SHA1                SHARKSSL_HASHID_SHA1
#define SHARKSSL_HASHALGORITHM_SHA224              0x03
#define SHARKSSL_HASHALGORITHM_SHA256              SHARKSSL_HASHID_SHA256
#define SHARKSSL_HASHALGORITHM_SHA384              SHARKSSL_HASHID_SHA384
#define SHARKSSL_HASHALGORITHM_SHA512              SHARKSSL_HASHID_SHA512
#define SHARKSSL_HASHALGORITHM_SHAKE256_512        0x07  /* RFC 10073 Ed448 pre-hash */
#define SHARKSSL_HASHALGORITHM_TLS_MD5_SHA1        0xEE  /* internal usage */
/* - */

#if SHARKSSL_HAS_X509
typedef struct SharkSslCertKey
{
   U8 *mod, *exp;
   U16 modLen, expLen;
} SharkSslCertKey;

#if SHARKSSL_ENABLE_MLDSA_COMPOSITE_CERT
const struct SharkSslCompositeProfile *SharkSslCertKey_compositeProfile(const SharkSslCertKey *key, U8 signatureAlgo);
#endif

#if   (SHARKSSL_USE_SHA_512 || SHARKSSL_HAS_MLDSA_ED448_CERT)
#define SHARKSSL_MAX_HASH_LEN  SHARKSSL_SHA512_HASH_LEN
#elif SHARKSSL_USE_SHA_384
#define SHARKSSL_MAX_HASH_LEN  SHARKSSL_SHA384_HASH_LEN
#else
#define SHARKSSL_MAX_HASH_LEN  SHARKSSL_SHA256_HASH_LEN
#endif

typedef struct SharkSslSignature  /* for TLS - not strictly RayCrypto */
{
   U8 *signature;
   #if (SHARKSSL_ENABLE_EDDSA || SHARKSSL_ENABLE_MLDSA_CERT)
   const U8 *message;
   #endif
   #if (SHARKSSL_MAX_HASH_LEN > (SHARKSSL_MD5_HASH_LEN + SHARKSSL_SHA1_HASH_LEN))
   U8 hash[SHARKSSL_MAX_HASH_LEN];
   #else
   U8 hash[SHARKSSL_MD5_HASH_LEN + SHARKSSL_SHA1_HASH_LEN];
   #endif
   #if (SHARKSSL_ENABLE_EDDSA || SHARKSSL_ENABLE_MLDSA_CERT)
   U32 messageLen;
   #endif
   U16 signLen;
   U8  signatureAlgo;
   U8  hashAlgo;
} SharkSslSignature;


typedef struct SharkSslCertParam
{
   SharkSslCertInfo  certInfo;
   SharkSslCertKey   certKey;
   SharkSslSignature signature;
   U16 pathLenConstraint;
   U8 certPolicy;
} SharkSslCertParam;


typedef struct SharkSslSignParam  /* for sign/verify operations */
{
   SharkSslCertKey  *pCertKey;
   SharkSslSignature signature;
   #if SHARKSSL_PSA_CONSUMER
   psa_key_id_t psaSignKey;
   #endif
} SharkSslSignParam;


typedef struct SharkSslClonedCertInfo
{
   SharkSslCertInfo ci;
   #if SHARKSSL_ENABLE_SESSION_CACHE
   U16 refcnt;  /* counter of valid references */
   #endif
   #if SHARKSSL_UNALIGNED_MALLOC
   U8 *mem;
   #endif
} SharkSslClonedCertInfo;
#endif  /* SHARKSSL_HAS_X509 */


#if SHARKSSL_ENABLE_DHE_RSA
typedef struct SharkSslDHParam
{
   U8 *p;     /* prime modulus     */
   U8 *g;     /* generator         */
   U8 *Y;     /* Ys/Yc             */
   U8 *r;     /* random secret     */
   U16 pLen;  /* len of p in bytes */
   U16 gLen;  /* len of g in bytes */
} SharkSslDHParam;
#endif


#if (SHARKSSL_ENABLE_ECDHE_RSA || SHARKSSL_ENABLE_ECDHE_ECDSA || \
     (SHARKSSL_USE_ECC && SHARKSSL_ECC_USE_CURVE25519 && SHARKSSL_ENABLE_X25519_API))
typedef struct SharkSslECDHParam
{
   U8 *XY;         /* X[,Y] coordinate[s] */
   U8 *k;          /* random secret       */
   U16 xLen;       /* len of X, Y, k      */
   U16 curveType;  /* curve ID            */
} SharkSslECDHParam;
#endif


#if SHARKSSL_ENABLE_ECDSA
typedef struct SharkSslECDSAParam
{
   U8 *R;          /* R coordinate   */
   U8 *S;          /* S coordinate   */
   U8 *key;        /* key (pub/pri)  */
   U8 *hash;       /* message hash   */
   U16 keyLen;     /* len of key,R,S */
   U16 hashLen;    /* len of hash    */
   U16 curveType;  /* curve ID       */
   #if SHARKSSL_PSA_CONSUMER
   psa_key_id_t psaSignKey;
   #endif
} SharkSslECDSAParam;
#endif


#if (SHARKSSL_ENABLE_RSA && (!SHARKSSL_PSA_CONSUMER))
SHARKSSL_API int SharkSslCertKey_RSA(const SharkSslCertKey *ck, U8 op, U8 *inout);
int SharkSslCertKey_RSA_verify(const SharkSslCertKey *ck, U8 *signature);
int SharkSslCertKey_RSA_public_encrypt(const SharkSslCertKey *certKey, U16 len, U8 *in, U8 *out, U8 padding);
int SharkSslCertKey_RSA_private_decrypt(const SharkSslCertKey *certKey, U16 len, U8 *in, U8 *out, U8 padding);
int SharkSslCertKey_RSA_private_encrypt(const SharkSslCertKey *certKey, U16 len, U8 *in, U8 *out, U8 padding);
int SharkSslCertKey_RSA_public_decrypt(const SharkSslCertKey *certKey, U16 len, U8 *in, U8 *out, U8 padding);
#endif
#if SHARKSSL_ENABLE_DHE_RSA
int  SharkSslDHParam_DH(const SharkSslDHParam*, U8 op, U8*);
#if SHARKSSL_SSL_SERVER_CODE
void SharkSslDHParam_setParam(SharkSslDHParam *dh);
#endif
#endif  /* SHARKSSL_ENABLE_DHE_RSA */
#if (SHARKSSL_ENABLE_ECDHE_RSA || SHARKSSL_ENABLE_ECDHE_ECDSA || \
     (SHARKSSL_USE_ECC && SHARKSSL_ECC_USE_CURVE25519 && SHARKSSL_ENABLE_X25519_API))
#define SHARKSSL_ECDH_INVALID_KEY (-1)
int  SharkSslECDHParam_ECDH(const SharkSslECDHParam*, U8 op, U8*);
#endif
#if SHARKSSL_ENABLE_ECDSA
int SharkSslECDSAParam_ECDSA(const SharkSslECDSAParam*, U8 op);
#if (!SHARKSSL_PSA_CONSUMER)
typedef int (*SharkSslECDSANonceFunc)(void *handle, U8 *nonce, U16 length);
int SharkSslECDSAParam_ECDSAEx(const SharkSslECDSAParam *ecdsa, void *nonceHandle,
                               SharkSslECDSANonceFunc nonceFunc, U8 op);
#endif
U16 SharkSslCertKey_ECDSA_siglen(SharkSslCertKey *certKey);
#endif

/* A native message verifier can use the signature code without the X.509 parser. */
#define SHARKSSL_HAS_CERT_PARSER ((SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_HAS_X509) || SHARKSSL_SSL_SERVER_CODE || \
                                  SHARKSSL_ENABLE_CSR_SIGNING || SHARKSSL_SSL_TOOLS_CODE || SHARKSSL_ENABLE_SIGNER_CHAIN)

/* TLS uses the signing dispatcher. Standalone ECDSA verification does not
 * need it unless another signing algorithm is enabled. */
#define SHARKSSL_HAS_CERT_SIGNER (SHARKSSL_SSL_CLIENT_CODE || SHARKSSL_SSL_SERVER_CODE || SHARKSSL_ENABLE_RSA || \
                                  (SHARKSSL_ENABLE_ECDSA && (!SHARKSSL_ECDSA_ONLY_VERIFY)) || SHARKSSL_ENABLE_MLDSA_SIGN)

#if (SHARKSSL_ENABLE_CA_LIST && SHARKSSL_HAS_CERT_PARSER)
U8   SharkSslCAList_validate(SharkSslCAList, U32);
#endif

#if SHARKSSL_ENABLE_PEM_API
/**
 * Borrow a key-only vector from sharkssl_PEMEx and attach a PEM chain.
 * The caller owns the separate result on success. Failure leaves *out NULL.
 */
SHARKSSL_API sharkssl_PEM_RetVal sharkssl_PEM_attachCerts(const char *certPEM, SharkSslCert key, SharkSslCert *out);
#endif

#if SHARKSSL_HAS_X509
/* sign/verify operation */
#if SHARKSSL_HAS_CERT_SIGNER
int  SharkSslSignParam_sign(SharkSslSignParam*);
#endif
#if SHARKSSL_RX_TSIP_ECDSA
int  SharkSslSignParam_signTSIP(SharkSslSignParam*, const void*);
int  sharkssl_tsipSignP256(const void*, const U8*, U8*);
U8   sharkssl_tsipValidateP256Key(const void*, const U8*);
#endif
int  SharkSslSignParam_verify(const SharkSslSignParam*);
/* Set preserveSignature when the original signature bytes must remain intact. */
int  SharkSslSignParam_verifyCertSignature(SharkSslSignParam*, const SharkSslSignature*, U8 preserveSignature);
#if (SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSASSA_PSS && (!SHARKSSL_PSA_CONSUMER))
/**
 * Private software PSS operations. Nonnegative salt lengths are exact byte
 * counts. AUTO signs with the maximum and discovers the length on verify.
 * The caller provides modulus-sized writable signature storage.
 */
#define SHARKSSL_PSS_SALT_DIGEST           (-1)
#define SHARKSSL_PSS_SALT_AUTO             (-2)
#define SHARKSSL_PSS_SALT_MAX              (-3)
#define SHARKSSL_PSS_SALT_AUTO_DIGEST_MAX  (-4)
int  SharkSslSignParam_signPSS(SharkSslSignParam*, U8 mgfHashID, int saltLen);
int  SharkSslSignParam_verifyPSS(const SharkSslSignParam*, U8 mgfHashID, int saltLen);
#endif
/* Bound duplicate-extension scans in the X.509 parser. */
#define SHARKSSL_MAX_CERT_EXTENSIONS                 64
/* Internal leaf-certificate properties returned by SharkSslCertParam_parseCert. */
#define SHARKSSL_CERTPARSE_KEYUSAGE_PRESENT          0x01
#define SHARKSSL_CERTPARSE_KEYUSAGE_DIGITALSIGNATURE 0x02
/* Internal X.509 restrictions retained for certificate-chain validation. */
#define SHARKSSL_CERTPOLICY_KEYUSAGE_PRESENT         0x01
#define SHARKSSL_CERTPOLICY_KEYCERTSIGN              0x02
#define SHARKSSL_CERTPOLICY_PATHLEN_PRESENT          0x04
#define SHARKSSL_CERTPOLICY_EKU_PRESENT              0x08
#define SHARKSSL_CERTPOLICY_EKU_SERVER               0x10
#define SHARKSSL_CERTPOLICY_EKU_CLIENT               0x20
#define SHARKSSL_CERTPOLICY_UNSUPPORTED_CA_POLICY    0x40
/* private cert member functions */
SHARKSSL_API int  SharkSslCertParam_parseCert(SharkSslCertParam*, const U8*, U32, U8*);
U8   SharkSslCertDN_equal(const SharkSslCertDN*, const SharkSslCertDN*);
#if (SHARKSSL_TLS_1_3 && SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_SESSION_CACHE && SHARKSSL_ENABLE_SNI)
U8   SharkSslCertInfo_matchesSNI(const SharkSslCertInfo*, const char*, U16);
#endif
SHARKSSL_API U16 SharkSslCertKey_setFromSharkSslCert(SharkSslCertKey*, SharkSslCert);
#if (SHARKSSL_ENABLE_RSA && SHARKSSL_PSA_CONSUMER_STRICT_IDENTITY)
U8   SharkSslCertKey_validateRSACertPSA(const SharkSslCertKey*, SharkSslCert, psa_key_id_t);
#endif
#if (SHARKSSL_ENABLE_ECDSA && SHARKSSL_PSA_CONSUMER)
U8   SharkSslCertKey_validateECDSACertPSA(const SharkSslCertKey*, SharkSslCert, psa_key_id_t);
#endif
#if (SHARKSSL_ENABLE_EDDSA && SHARKSSL_PSA_CONSUMER)
U8   SharkSslCertKey_validateEdDSACertPSA(const SharkSslCertKey*, SharkSslCert, psa_key_id_t);
#endif
#if (SHARKSSL_ENABLE_CLIENT_AUTH && SHARKSSL_HAS_CERT_PARSER)
U8   SharkSslCert_CAfound(SharkSslCert, U8*, U16);
#endif
#if (SHARKSSL_TLS_1_2 && SHARKSSL_TLS_1_3)
U8   SharkSslCert_outCert(SharkSslCert, U16*, U8*, U32, U8);
#else
U8   SharkSslCert_outCert(SharkSslCert, U16*, U8*, U32);
#endif
U16  SharkSslCert_certMsgLen(SharkSslCert);
U8   SharkSslCon_cloneCertInfo(SharkSslCon *o, SharkSslClonedCertInfo **outCertInfoPtr);
#endif

#if (SHARKSSL_USE_ECC || SHARKSSL_TLS_1_3)
/* tls13KeyShare excludes curves without an implemented TLS 1.3 key share. */
U8   sharkssl_EC_getPointLen(U16 curveOID, U8 tls13KeyShare);
#endif


#endif /* _SharkSslCert_h */
