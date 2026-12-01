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
 *   $Id: SharkSslOsslParams.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Parameter constructors.
 */

#include <openssl/params.h>
#if !SHARKSSL_OSSL_HAS_PARAMS
#error This source requires the PARAMS component
#endif
#include <string.h>

OSSL_PARAM
OSSL_PARAM_construct_utf8_string(const char* key, char* data, size_t size)
{
   OSSL_PARAM p = OSSL_PARAM_utf8_string(key, data, size);
   if (data && !size)
   {
      p.data_size = strlen(data);
   }
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_int(const char* key, int* data)
{
   OSSL_PARAM p = OSSL_PARAM_int(key, data);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_size_t(const char* key, size_t* data)
{
   OSSL_PARAM p = OSSL_PARAM_size_t(key, data);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_octet_string(const char* key, void* data, size_t size)
{
   OSSL_PARAM p = OSSL_PARAM_octet_string(key, data, size);
   return p;
}

OSSL_PARAM
OSSL_PARAM_construct_end(void)
{
   OSSL_PARAM p = OSSL_PARAM_END;
   return p;
}
