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
 *   $Id: SharkSslOsslBioMem.c 7111 2026-12-06 22:04:33Z wini $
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
 *   Memory BIO.
 */

#include "SharkSslOsslBio.h"
#include "SharkSslOsslErr.h"
#include <openssl/buffer.h>
#include <openssl/crypto.h>

typedef struct
{
   BUF_MEM* buffer;
   /* Writable buffer->data and max track the unread start and space from it. */
   char* base;
   size_t capacity;
   int readOnly;
   int eofReturn;
} SharkSslOsslBioMem;

void*
OPENSSL_malloc(size_t size)
{
   return size ? SHARKSSL_OSSL_MALLOC(size) : NULL;
}

void*
OPENSSL_zalloc(size_t size)
{
   void* data = OPENSSL_malloc(size);
   if (data)
   {
      memset(data, 0, size);
   }
   return data;
}

void
OPENSSL_free(void* data)
{
   if (data)
   {
      SHARKSSL_OSSL_FREE(data);
   }
}

void*
OPENSSL_realloc(void* data, size_t size)
{
   if (!data)
   {
      return OPENSSL_malloc(size);
   }
   if (!size)
   {
      OPENSSL_free(data);
      return NULL;
   }
   return SHARKSSL_OSSL_REALLOC(data, size);
}

void*
OPENSSL_memdup(const void* data, size_t size)
{
   void* copy;
   if (!data || size >= INT_MAX)
   {
      return NULL;
   }
   copy = OPENSSL_malloc(size);
   if (copy)
   {
      memcpy(copy, data, size);
   }
   else
   {
      ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
   }
   return copy;
}

void
OPENSSL_clear_free(void* data, size_t size)
{
   if (data)
   {
      volatile unsigned char* p = (volatile unsigned char*)data;
      while (size--)
      {
         *p++ = 0;
      }
      OPENSSL_free(data);
   }
}

BUF_MEM*
BUF_MEM_new(void)
{
   BUF_MEM* buffer = (BUF_MEM*)SHARKSSL_OSSL_MALLOC(sizeof(*buffer));
   if (buffer)
   {
      memset(buffer, 0, sizeof(*buffer));
   }
   else
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   return buffer;
}

void
BUF_MEM_free(BUF_MEM* buffer)
{
   if (buffer)
   {
      OPENSSL_clear_free(buffer->data, buffer->max);
      SHARKSSL_OSSL_FREE(buffer);
   }
}

static int
memoryCreate(BIO* bio)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)SHARKSSL_OSSL_MALLOC(sizeof(*memory));
   if (!memory)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   memset(memory, 0, sizeof(*memory));
   memory->buffer = BUF_MEM_new();
   if (!memory->buffer)
   {
      SHARKSSL_OSSL_FREE(memory);
      return 0;
   }
   memory->eofReturn = -1;
   BIO_set_data(bio, memory);
   BIO_set_init(bio, 1);
   return 1;
}

static void
compactWritable(SharkSslOsslBioMem* memory)
{
   BUF_MEM* buffer = memory->buffer;
   if (buffer->data != memory->base)
   {
      if (buffer->length)
      {
         memmove(memory->base, buffer->data, buffer->length);
      }
      buffer->data = memory->base;
      buffer->max = memory->capacity;
   }
}

static int
memoryDestroy(BIO* bio)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   if (memory)
   {
      if (BIO_get_shutdown(bio))
      {
         if (memory->buffer->data)
         {
            memory->buffer->data = memory->readOnly ? NULL : memory->base;
            memory->buffer->max = memory->capacity;
         }
         BUF_MEM_free(memory->buffer);
      }
      else if (!memory->readOnly && memory->buffer->data)
      {
         compactWritable(memory);
      }
      SHARKSSL_OSSL_FREE(memory);
   }
   return 1;
}

static int
memoryRead(BIO* bio, char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   BUF_MEM* buffer = memory->buffer;
   size_t count = size < buffer->length ? size : buffer->length;
   BIO_clear_retry_flags(bio);
   if (!buffer->length)
   {
      if (memory->eofReturn)
      {
         BIO_set_retry_read(bio);
      }
      return memory->eofReturn;
   }
   if (!count)
   {
      return 0;
   }
   memcpy(data, buffer->data, count);
   buffer->data += count;
   buffer->length -= count;
   if (!memory->readOnly)
   {
      buffer->max -= count;
      if (!buffer->length)
      {
         compactWritable(memory);
      }
   }
   *transferred = count;
   return 1;
}

static int
memoryWrite(BIO* bio, const char* data, size_t size, size_t* transferred)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   BUF_MEM* buffer = memory->buffer;
   size_t length;
   BIO_clear_retry_flags(bio);
   if (memory->readOnly || size > INT_MAX || buffer->length > INT_MAX - size)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (!size)
   {
      return 1;
   }
   length = buffer->length + size;
   if (length > memory->capacity)
   {
      size_t offset = memory->capacity - buffer->max;
      size_t capacity = length;
      char* storage;
      if (capacity < 256)
      {
         capacity = 256;
      }
      else if (capacity <= INT_MAX / 2)
      {
         capacity *= 2;
      }
      storage = (char*)SHARKSSL_OSSL_REALLOC(memory->base, capacity);
      if (!storage)
      {
         ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      memory->base = storage;
      memory->capacity = capacity;
      buffer->data = storage + offset;
      buffer->max = capacity - offset;
   }
   if (length > buffer->max)
   {
      compactWritable(memory);
   }
   memcpy(buffer->data + buffer->length, data, size);
   buffer->length = length;
   *transferred = size;
   return 1;
}

static int
memoryPuts(BIO* bio, const char* text)
{
   size_t count = 0;
   int ok = memoryWrite(bio, text, strlen(text), &count);
   return ok > 0 ? (int)count : ok;
}

static long
memoryCtrl(BIO* bio, int command, long value, void* ptr)
{
   SharkSslOsslBioMem* memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   switch (command)
   {
      case BIO_CTRL_RESET:
         memory->buffer->data = memory->base;
         memory->buffer->max = memory->capacity;
         if (memory->readOnly)
         {
            memory->buffer->length = memory->capacity;
         }
         else
         {
            if (memory->buffer->data)
            {
               memset(memory->buffer->data, 0, memory->buffer->max);
            }
            memory->buffer->length = 0;
         }
         BIO_clear_retry_flags(bio);
         return 1;
      case BIO_CTRL_EOF:
         return memory->buffer->length == 0;
      case BIO_CTRL_INFO:
         if (ptr)
         {
            *(char**)ptr = memory->buffer->data;
         }
         return (long)memory->buffer->length;
      case BIO_CTRL_PENDING:
         return (long)memory->buffer->length;
      case BIO_CTRL_WPENDING:
         return 0;
      case BIO_CTRL_FLUSH:
         return 1;
      case BIO_CTRL_GET_CLOSE:
         return BIO_get_shutdown(bio);
      case BIO_CTRL_SET_CLOSE:
         BIO_set_shutdown(bio, (int)value);
         return 1;
      case BIO_C_SET_BUF_MEM_EOF_RETURN:
         if (value > 0 || value < INT_MIN)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         memory->eofReturn = (int)value;
         return 1;
      case BIO_C_GET_BUF_MEM_PTR:
         if (!ptr)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
         }
         if (!memory->readOnly)
         {
            compactWritable(memory);
         }
         *(BUF_MEM**)ptr = memory->buffer;
         return 1;
      default:
         return 0;
   }
}

const BIO_METHOD*
BIO_s_mem(void)
{
   static const BIO_METHOD method = {
      BIO_TYPE_MEM, "memory", 0, memoryRead, memoryWrite, memoryCtrl, memoryCreate, memoryDestroy, memoryPuts, NULL, NULL};
   return &method;
}

#if SHARKSSL_OSSL_ENABLE_CMS_READER
BIO* BIO_new_mem_buf(const void* data, int64_t length)
#else
BIO* BIO_new_mem_buf(const void* data, int length)
#endif
{
   BIO* bio;
   SharkSslOsslBioMem* memory;
   size_t size;
   if (!data || length < -1)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   if (length >= 0 && (uint64_t)length > SIZE_MAX)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#endif
   size = length < 0 ? strlen((const char*)data) : (size_t)length;
#if !SHARKSSL_OSSL_ENABLE_CMS_READER
   if (size > INT_MAX)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
#endif
   bio = BIO_new(BIO_s_mem());
   if (!bio)
   {
      return NULL;
   }
   memory = (SharkSslOsslBioMem*)BIO_get_data(bio);
   memory->base = (char*)data;
   memory->capacity = size;
   memory->readOnly = 1;
   memory->eofReturn = 0;
   memory->buffer->data = (char*)data;
   memory->buffer->length = size;
   memory->buffer->max = size;
   return bio;
}

#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <stdarg.h>
#include <stdio.h>
int BIO_printf(BIO* bio, const char* format, ...)
{
   char local[256];
   char* buffer = local;
   va_list args, copy;
   if (!bio || !format)
   {
      return -1;
   }
   va_start(args, format);
   va_copy(copy, args);
   int n = vsnprintf(local, sizeof(local), format, args);
   va_end(args);
   if (n >= (int)sizeof(local))
   {
      buffer = OPENSSL_malloc((size_t)n + 1);
      if (!buffer || vsnprintf(buffer, (size_t)n + 1, format, copy) != n)
      {
         n = -1;
      }
   }
   va_end(copy);
   if (n > 0)
   {
      n = BIO_write(bio, buffer, n);
   }
   if (buffer != local)
   {
      OPENSSL_free(buffer);
   }
   return n;
}
#endif
