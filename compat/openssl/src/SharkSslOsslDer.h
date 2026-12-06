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
 *   $Id: SharkSslOsslDer.h 7105 2026-12-06 07:48:19Z gianluca $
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

#ifndef SHARKSSL_OSSL_DER_H
#define SHARKSSL_OSSL_DER_H
#include <SharkSSL.h>
#include <stddef.h>

typedef struct
{
   const U8* data;
   size_t len;
} DerView;

/* Consume exactly one definite-length DER element within its parent. */
static inline int takeElement(DerView* input, U8 tag, DerView* value)
{
   const U8* p = input->data;
   size_t header = 2;
   size_t length;
   if (input->len < 2 || p[0] != tag)
   {
      return 0;
   }
   length = p[1];
   if (length >= 128)
   {
      size_t n = length - 128;
      if (!n || n > sizeof(size_t) || n > input->len - header || !p[2])
      {
         return 0;
      }
      length = 0;
      while (n--)
      {
         length = (length << 8) | p[header++];
      }
      if (length < 128)
      {
         return 0;
      }
   }
   if (length > input->len - header)
   {
      return 0;
   }
   value->data = p + header;
   value->len = length;
   input->data = value->data + length;
   input->len -= header + length;
   return 1;
}

#endif
