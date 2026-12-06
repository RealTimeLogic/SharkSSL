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
 *   $Id: objects.h 7111 2026-12-06 22:04:33Z wini $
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

#ifndef SHARKSSL_OPENSSL_OBJECTS_H
#define SHARKSSL_OPENSSL_OBJECTS_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#ifdef __cplusplus
extern "C" {
#endif
#define OBJ_nid2sn SharkSslOssl_OBJ_nid2sn
#define OBJ_nid2ln SharkSslOssl_OBJ_nid2ln
#define OBJ_nid2obj SharkSslOssl_OBJ_nid2obj
const char* OBJ_nid2ln(int nid);
ASN1_OBJECT* OBJ_nid2obj(int nid);
#define OBJ_txt2nid SharkSslOssl_OBJ_txt2nid
#define OBJ_txt2obj SharkSslOssl_OBJ_txt2obj
#define OBJ_obj2nid SharkSslOssl_OBJ_obj2nid
const char *OBJ_nid2sn(int nid);
int OBJ_txt2nid(const char *text);
ASN1_OBJECT *OBJ_txt2obj(const char *text, int numeric);
int OBJ_obj2nid(const ASN1_OBJECT *object);
#if SHARKSSL_ENABLE_CERT_X509_METADATA
#define OBJ_get0_data SharkSslOssl_OBJ_get0_data
#define OBJ_length SharkSslOssl_OBJ_length
const unsigned char* OBJ_get0_data(const ASN1_OBJECT* object);
size_t OBJ_length(const ASN1_OBJECT* object);
#endif
#define OBJ_sn2nid OBJ_txt2nid
#ifdef __cplusplus
}
#endif
#endif
#endif
