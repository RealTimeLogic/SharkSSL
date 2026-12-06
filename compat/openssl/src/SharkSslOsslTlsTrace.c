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
 *   $Id: SharkSslOsslTlsTrace.c 7111 2026-12-06 22:04:33Z wini $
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

#include "SharkSslOsslTls.h"
#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#include "SharkSslCon.h"

static void report(SSL* ssl, U8 sending, U8 type, const U8* data, size_t length)
{
   SharkSslOsslTrace* e = &ssl->trace;
   int version = SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3) == ssl->native->minor ? TLS1_3_VERSION : TLS1_2_VERSION;
   if (SHARKSSL_CONTENT_TYPE_HANDSHAKE == type && length >= SHARKSSL_HANDSHAKE_HEADER_SIZE &&
       SHARKSSL_HANDSHAKETYPE_FINISHED == data[0] && length - SHARKSSL_HANDSHAKE_HEADER_SIZE <= sizeof(e->finished[0]))
   {
      e->finishedLen[sending] = (U8)(length - SHARKSSL_HANDSHAKE_HEADER_SIZE);
      memcpy(e->finished[sending], data + SHARKSSL_HANDSHAKE_HEADER_SIZE, e->finishedLen[sending]);
   }
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
   if (!sending && type == SHARKSSL_CONTENT_TYPE_HANDSHAKE)
      SharkSslOsslTls_observeHandshake(ssl, version, data, length);
#endif
   if (e->message)
   {
      e->message(sending, version, type, data, length, ssl, e->messageArg);
   }
   if (SHARKSSL_CONTENT_TYPE_ALERT == type && 2 == length && ssl->ctx->infoCallback)
   {
      ssl->ctx->infoCallback(ssl, SSL_CB_ALERT | (sending ? SSL_CB_WRITE : SSL_CB_READ), (data[0] << 8) | data[1]);
   }
}


static size_t messageSize(const U8* data)
{
   return SHARKSSL_HANDSHAKE_HEADER_SIZE + ((size_t)data[1] << 16) + ((size_t)data[2] << 8) + data[3];
}


/* The record layer may split a handshake header or concatenate messages. */
static void record(SSL* ssl, U8 sending, U8 type, const U8* data, size_t length)
{
   SharkSslOsslFragment* f = &ssl->trace.fragment[sending];
   if (type != SHARKSSL_CONTENT_TYPE_HANDSHAKE)
   {
      if (SHARKSSL_CONTENT_TYPE_ALERT == type || SHARKSSL_CONTENT_TYPE_CHANGE_CIPHER_SPEC == type)
      {
         report(ssl, sending, type, data, length);
      }
      return;
   }
   while (length && !ssl->trace.traceError)
   {
      size_t take;
      if (!f->used && length >= sizeof(f->header) && messageSize(data) <= length)
      {
         take = messageSize(data);
         report(ssl, sending, type, data, take);
         data += take;
         length -= take;
         continue;
      }
      while (length && f->used < sizeof(f->header))
      {
         f->header[f->used++] = *data++;
         length--;
      }
      if (f->used < sizeof(f->header))
      {
         return;
      }
      if (!f->message)
      {
         f->length = messageSize(f->header);
         if (f->length > SHARKSSL_MAX_HANDSHAKE_LENGTH + sizeof(f->header) ||
             !(f->message = (U8*)SHARKSSL_OSSL_MALLOC(f->length)))
         {
            ssl->trace.traceError = 1;
            return;
         }
         memcpy(f->message, f->header, sizeof(f->header));
      }
      take = f->length - f->used;
      if (take > length)
      {
         take = length;
      }
      memcpy(f->message + f->used, data, take);
      f->used += (unsigned)take;
      data += take;
      length -= take;
      if (f->used == f->length)
      {
         report(ssl, sending, type, f->message, f->length);
         SHARKSSL_OSSL_FREE(f->message);
         memset(f, 0, sizeof(*f));
      }
   }
}


void SharkSslOsslTrace_protocol(void* arg, U8 sending, U8 type, const U8* data, U32 length)
{
   SSL* ssl = (SSL*)arg;
   SharkSslOsslTrace* e = &ssl->trace;
   SharkSslOsslRecord* item;
   if (!sending)
   {
      record(ssl, 0, type, data, length);
      return;
   }
   /* A flight can contain both cleartext and encrypted records. Keep only
      authenticated protocol plaintext until the BIO accepts the whole flight. */
   item = (SharkSslOsslRecord*)SHARKSSL_OSSL_MALLOC(sizeof(*item) + length);
   if (!item)
   {
      e->traceError = 1;
      return;
   }
   item->next = NULL;
   item->length = length;
   item->type = type;
   memcpy(item + 1, data, length);
   if (e->last)
   {
      e->last->next = item;
   }
   else
   {
      e->first = item;
   }
   e->last = item;
}


void SharkSslOsslTrace_sent(SSL* ssl, const U8* data, size_t length)
{
   SharkSslOsslTrace* e = &ssl->trace;
   while (length >= SHARKSSL_RECORD_HEADER_SIZE)
   {
      U8 type = data[0];
      size_t size = ((size_t)data[3] << 8) + data[4];
      int tls13 = SHARKSSL_PROTOCOL_MINOR(SHARKSSL_PROTOCOL_TLS_1_3) == ssl->native->minor;
      data += SHARKSSL_RECORD_HEADER_SIZE;
      length -= SHARKSSL_RECORD_HEADER_SIZE;
      if (size > length)
      {
         e->traceError = 1;
         return;
      }
      if ((tls13 && SHARKSSL_CONTENT_TYPE_APPLICATION_DATA == type) ||
          (!tls13 && e->protectedWrite && type != SHARKSSL_CONTENT_TYPE_APPLICATION_DATA))
      {
         SharkSslOsslRecord* item = e->first;
         if (item)
         {
            record(ssl, 1, item->type, (const U8*)(item + 1), item->length);
            e->first = item->next;
            if (!e->first)
            {
               e->last = NULL;
            }
            SHARKSSL_OSSL_FREE(item);
         }
      }
      else
      {
         record(ssl, 1, type, data, size);
         if (SHARKSSL_CONTENT_TYPE_CHANGE_CIPHER_SPEC == type)
         {
            e->protectedWrite = 1;
         }
      }
      data += size;
      length -= size;
   }
   if (length)
   {
      e->traceError = 1;
   }
}


void SharkSslOsslTrace_reset(SharkSslOsslTrace* e)
{
   while (e->first)
   {
      SharkSslOsslRecord* item = e->first;
      e->first = item->next;
      SHARKSSL_OSSL_FREE(item);
   }
   e->last = NULL;
   SHARKSSL_OSSL_FREE(e->fragment[0].message);
   SHARKSSL_OSSL_FREE(e->fragment[1].message);
   memset(e->fragment, 0, sizeof(e->fragment));
   sharkssl_clear(e->finished, sizeof(e->finished));
   memset(e->finishedLen, 0, sizeof(e->finishedLen));
   e->protectedWrite = e->traceError = 0;
}


size_t SharkSslOsslTrace_finished(const SSL* ssl, void* data, size_t capacity, int sending)
{
   size_t length = ssl ? ssl->trace.finishedLen[sending] : 0;
   if (length && data)
   {
      memcpy(data, ssl->trace.finished[sending], capacity < length ? capacity : length);
   }
   return length;
}


#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
void SharkSslOsslTrace_attach(SSL* ssl)
{
   ssl->native->protocolMessage = SharkSslOsslTrace_protocol;
   ssl->native->protocolMessageArg = ssl;
}
#endif
#endif
