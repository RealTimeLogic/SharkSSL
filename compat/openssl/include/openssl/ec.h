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
 *   $Id: ec.h 7156 2026-12-12 08:46:15Z gianluca $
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

#ifndef SHARKSSL_OPENSSL_EC_H
#define SHARKSSL_OPENSSL_EC_H
#include <openssl/types.h>
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
typedef struct SharkSslOsslEcGroup EC_GROUP;
typedef struct SharkSslOsslEcPoint EC_POINT;
typedef enum
{
   POINT_CONVERSION_COMPRESSED = 2,
   POINT_CONVERSION_UNCOMPRESSED = 4,
   POINT_CONVERSION_HYBRID = 6
} point_conversion_form_t;
#define OPENSSL_EC_NAMED_CURVE 1
#define EC_R_BUFFER_TOO_SMALL 100
#define EC_R_INCOMPATIBLE_OBJECTS 101
#define EC_R_INVALID_ENCODING 102
#define EC_R_POINT_AT_INFINITY 106
#define EC_R_POINT_IS_NOT_ON_CURVE 107
#define EC_R_INVALID_COMPRESSED_POINT 110
#define EC_R_INVALID_KEY 116
#define EC_R_INVALID_PRIVATE_KEY 123
#define EC_R_MISSING_PARAMETERS 124
#define EC_R_MISSING_PRIVATE_KEY 125
#define EC_R_UNKNOWN_GROUP 129
#define EC_R_KEYS_NOT_SET 140
#define EC_R_COORDINATES_OUT_OF_RANGE 146
#define EC_R_BAD_SIGNATURE 156
typedef struct
{
   int nid;
   const char* comment;
} EC_builtin_curve;
#ifdef __cplusplus
extern "C" {
#endif
size_t EC_get_builtin_curves(EC_builtin_curve* curves, size_t count);
EC_GROUP* EC_GROUP_new_by_curve_name(int nid);
void EC_GROUP_free(EC_GROUP* group);
int EC_GROUP_get_asn1_flag(const EC_GROUP* group);
int EC_GROUP_get_curve_name(const EC_GROUP* group);
int EC_GROUP_get_degree(const EC_GROUP* group);
int EC_GROUP_get_order(const EC_GROUP* group, BIGNUM* order, BN_CTX* ctx);
EC_POINT* EC_POINT_new(const EC_GROUP* group);
void EC_POINT_free(EC_POINT* point);
int EC_POINT_cmp(const EC_GROUP* group, const EC_POINT* a, const EC_POINT* b, BN_CTX* ctx);
int EC_POINT_get_affine_coordinates(const EC_GROUP* group, const EC_POINT* point, BIGNUM* x, BIGNUM* y, BN_CTX* ctx);
int EC_POINT_set_affine_coordinates_GFp(const EC_GROUP* group, EC_POINT* point, const BIGNUM* x, const BIGNUM* y, BN_CTX* ctx);
int EC_POINT_is_at_infinity(const EC_GROUP* group, const EC_POINT* point);
int EC_POINT_mul(const EC_GROUP* group, EC_POINT* result, const BIGNUM* n, const EC_POINT* q, const BIGNUM* m, BN_CTX* ctx);
int EC_POINT_oct2point(const EC_GROUP* group, EC_POINT* point, const unsigned char* data, size_t length, BN_CTX* ctx);
size_t EC_POINT_point2oct(const EC_GROUP* group, const EC_POINT* point, point_conversion_form_t form,
                          unsigned char* out, size_t length, BN_CTX* ctx);
EC_KEY* EC_KEY_new(void);
EC_KEY* EC_KEY_new_by_curve_name(int nid);
void EC_KEY_free(EC_KEY* key);
int EC_KEY_up_ref(EC_KEY* key);
int EC_KEY_check_key(const EC_KEY* key);
int EC_KEY_generate_key(EC_KEY* key);
int i2d_ECPrivateKey(const EC_KEY* key, unsigned char** out);
const EC_GROUP* EC_KEY_get0_group(const EC_KEY* key);
const EC_POINT* EC_KEY_get0_public_key(const EC_KEY* key);
const BIGNUM* EC_KEY_get0_private_key(const EC_KEY* key);
int EC_KEY_set_group(EC_KEY* key, const EC_GROUP* group);
int EC_KEY_set_public_key(EC_KEY* key, const EC_POINT* point);
int EC_KEY_set_private_key(EC_KEY* key, const BIGNUM* value);
#ifdef __cplusplus
}
#endif
#endif
#endif
