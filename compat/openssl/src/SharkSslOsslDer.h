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
 *   $Id: SharkSslOsslDer.h 7280 2026-12-30 21:45:56Z wini $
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
