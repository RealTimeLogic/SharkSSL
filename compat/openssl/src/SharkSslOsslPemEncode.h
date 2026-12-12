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
 *   $Id: SharkSslOsslPemEncode.h 7159 2026-12-12 21:38:21Z wini $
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
#ifndef SHARKSSL_OSSL_PEM_ENCODE_H
#define SHARKSSL_OSSL_PEM_ENCODE_H
static BIO* SharkSslOsslPem_encode(const char* label, const U8* der, size_t length)
{
   static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   BIO* bio;
   size_t offset = 0;
   char line[65];
   size_t used = 0;
   if (!der || !length || length > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return NULL;
   }
   bio = BIO_new(BIO_s_mem());
   if (!bio)
   {
      return NULL;
   }
   if (BIO_write(bio, "-----BEGIN ", 11) != 11 ||
       BIO_write(bio, label, (int)strlen(label)) != (int)strlen(label) ||
       BIO_write(bio, "-----\n", 6) != 6)
   {
      goto SharkSslOsslPem_encode_failed;
   }
   while (offset < length)
   {
      size_t left = length - offset;
      U32 v = (U32)der[offset++] << 16;
      if (left > 1)
      {
         v |= (U32)der[offset++] << 8;
      }
      if (left > 2)
      {
         v |= der[offset++];
      }
      line[used++] = digits[v >> 18];
      line[used++] = digits[(v >> 12) & 63];
      line[used++] = left > 1 ? digits[(v >> 6) & 63] : '=';
      line[used++] = left > 2 ? digits[v & 63] : '=';
      if (64 == used || offset == length)
      {
         line[used++] = '\n';
         if (BIO_write(bio, line, (int)used) != (int)used)
         {
            goto SharkSslOsslPem_encode_failed;
         }
         used = 0;
      }
   }
   if (9 == BIO_write(bio, "-----END ", 9) &&
       BIO_write(bio, label, (int)strlen(label)) == (int)strlen(label) &&
       6 == BIO_write(bio, "-----\n", 6))
   {
      sharkssl_clear(line, sizeof(line));
      return bio;
   }
SharkSslOsslPem_encode_failed:
   sharkssl_clear(line, sizeof(line));
   BIO_free(bio);
   return NULL;
}
#endif
