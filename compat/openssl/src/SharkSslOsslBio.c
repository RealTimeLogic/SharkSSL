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
 *   $Id: SharkSslOsslBio.c 7111 2026-12-06 22:04:33Z wini $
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
 *   BIO core, no BAS.
 */

#include <limits.h>
#include "SharkSslOsslBio.h"
#include "SharkSslOsslErr.h"

#if SHARKSSL_OSSL_ENABLE_FILE_BIO
#include <stdio.h>

static int fileRead(BIO* bio, char* data, size_t size, size_t* count)
{
   FILE* file = (FILE*)bio->data;
   *count = size ? fread(data, 1, size, file) : 0;
   if (!*count && size && ferror(file))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
      return -1;
   }
   return *count > 0;
}

static int fileDestroy(BIO* bio)
{
   if (bio->data && bio->shutdown)
   {
      fclose((FILE*)bio->data);
   }
   return 1;
}

static int fileWrite(BIO* bio, const char* data, size_t size, size_t* count)
{
   FILE* file = (FILE*)bio->data;
   *count = fwrite(data, 1, size, file);
   if (*count < size && ferror(file))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
   }
   return *count != 0;
}

static int filePuts(BIO* bio, const char* text)
{
   size_t count, size = strlen(text);
   if (size > INT_MAX)
      return -1;
   return fileWrite(bio, text, size, &count) || !size ? (int)count : -1;
}

static long fileCtrl(BIO* bio, int command, long value, void* ptr)
{
   FILE* file = (FILE*)bio->data;
   switch (command)
   {
      case BIO_C_SET_FILENAME:
      {
         FILE* replacement;
         if (!ptr || (value & ~BIO_FP_TEXT) != (BIO_CLOSE | BIO_FP_READ))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         replacement = fopen((const char*)ptr, value & BIO_FP_TEXT ? "r" : "rb");
         if (!replacement)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_IO_FAILURE);
         }
         fileDestroy(bio);
         bio->data = replacement;
         bio->shutdown = BIO_CLOSE;
         bio->initialized = 1;
         return 1;
      }
      case BIO_CTRL_EOF: return file && feof(file);
      case BIO_CTRL_RESET: return file ? fseek(file, 0, SEEK_SET) : -1;
      case BIO_CTRL_FLUSH: return file && fflush(file) == 0;
      case BIO_C_FILE_TELL: return file ? ftell(file) : -1;
      case BIO_C_GET_FILE_PTR:
         if (ptr)
         {
            *(FILE**)ptr = file;
         }
         return file != NULL;
      case BIO_CTRL_GET_CLOSE: return bio->shutdown;
      case BIO_CTRL_SET_CLOSE:
         bio->shutdown = (int)value;
         return 1;
      default: return 0;
   }
}

static int fileCreate(BIO* bio)
{
   bio->initialized = 0; /* BIO_read_filename attaches an owned stream. */
   return 1;
}

const BIO_METHOD* BIO_s_file(void)
{
   static const BIO_METHOD method = {
      BIO_TYPE_FILE, "FILE pointer", 0, fileRead, fileWrite, fileCtrl, fileCreate, fileDestroy, filePuts, NULL, NULL};
   return &method;
}

BIO* BIO_new_fp(FILE* file, int flags)
{
   BIO* bio;
   if (!file || (flags & ~(BIO_CLOSE | BIO_FP_TEXT)))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   bio = BIO_new(BIO_s_file());
   if (bio)
   {
      bio->data = file;
      bio->shutdown = flags & BIO_CLOSE;
      bio->initialized = 1;
   }
   return bio;
}

BIO* BIO_new_file(const char* path, const char* mode)
{
   BIO* bio;
   if (!path || !mode || (strcmp(mode, "r") && strcmp(mode, "rb")))
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return NULL;
   }
   bio = BIO_new(BIO_s_file());
   if (bio && BIO_ctrl(bio, BIO_C_SET_FILENAME, BIO_CLOSE | BIO_FP_READ |
                       (mode[1] ? 0 : BIO_FP_TEXT), (void*)path) <= 0)
   {
      BIO_free(bio);
      return NULL;
   }
   return bio;
}
#endif

BIO*
BIO_new(const BIO_METHOD* method)
{
   BIO* bio;
   if (!method)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   bio = (BIO*)SHARKSSL_OSSL_MALLOC(sizeof(*bio));
   if (!bio)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(bio, 0, sizeof(*bio));
   bio->method = method;
   bio->references = 1;
   bio->shutdown = BIO_CLOSE;
   bio->initialized = method->create == NULL;
   if (method->create && method->create(bio) <= 0)
   {
      /* A failing create callback must undo its partial construction. */
      SHARKSSL_OSSL_FREE(bio);
      return NULL;
   }
   return bio;
}

int
BIO_up_ref(BIO* bio)
{
   if (!bio)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&bio->references, 1);
   return 1;
}

int
BIO_free(BIO* bio)
{
   if (!bio)
   {
      return 0;
   }
   if (SHARKSSL_OSSL_ATOMIC_ADD(&bio->references, -1) != 0)
   {
      return 1;
   }
   if (bio->method->destroy)
   {
      bio->method->destroy(bio);
   }
   SHARKSSL_OSSL_FREE(bio);
   return 1;
}

/* Keep the method's nonpositive result for integer I/O. The _ex entry
   points report success separately from the number of bytes transferred. */
static int
readBio(BIO* bio, void* data, size_t size, size_t* transferred)
{
   size_t count = 0;
   int ok;
   if (transferred)
   {
      *transferred = 0;
   }
   if (bio && !bio->method->read && !bio->method->readInt)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -2;
   }
   if (!bio || !bio->initialized || (!data && size))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (bio->method->read)
   {
      ok = bio->method->read(bio, (char*)data, size, &count);
   }
   else
   {
      int length = size > INT_MAX ? INT_MAX : (int)size;
      ok = bio->method->readInt(bio, (char*)data, length);
      if (ok > 0)
      {
         count = (size_t)ok;
      }
   }
   if (count > size)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_INTERNAL_ERROR);
      return -1;
   }
   if (ok <= 0)
   {
      return ok;
   }
   bio->bytesRead += count;
   if (transferred)
   {
      *transferred = count;
   }
   return 1;
}

static int
writeBio(BIO* bio, const void* data, size_t size, size_t* transferred)
{
   size_t count = 0;
   int ok;
   if (transferred)
   {
      *transferred = 0;
   }
   if (bio && !bio->method->write && !bio->method->writeInt)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -2;
   }
   if (!bio || !bio->initialized || (!data && size))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (bio->method->write)
   {
      ok = bio->method->write(bio, (const char*)data, size, &count);
   }
   else
   {
      int length = size > INT_MAX ? INT_MAX : (int)size;
      ok = bio->method->writeInt(bio, (const char*)data, length);
      if (ok > 0)
      {
         count = (size_t)ok;
      }
   }
   if (count > size)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_INTERNAL_ERROR);
      return -1;
   }
   if (ok <= 0)
   {
      return ok;
   }
   bio->bytesWritten += count;
   if (transferred)
   {
      *transferred = count;
   }
   return 1;
}

int
BIO_read(BIO* bio, void* data, int size)
{
   size_t count;
   int ret;
   if (size < 0)
   {
      return 0;
   }
   ret = readBio(bio, data, (size_t)size, &count);
   return ret > 0 ? (int)count : ret;
}

int
BIO_write(BIO* bio, const void* data, int size)
{
   size_t count;
   int ret;
   if (!bio || size <= 0)
   {
      return 0;
   }
   ret = writeBio(bio, data, (size_t)size, &count);
   return ret > 0 ? (int)count : ret;
}

int
BIO_read_ex(BIO* bio, void* data, size_t size, size_t* transferred)
{
   return readBio(bio, data, size, transferred) > 0;
}

int
BIO_write_ex(BIO* bio, const void* data, size_t size, size_t* transferred)
{
   /* The method still sees an empty write and can set retry flags. OpenSSL
      reports the zero-byte request as complete even when the method declines. */
   return writeBio(bio, data, size, transferred) > 0 || (bio && !size);
}

static int printToBio(const char* line, size_t length, void* data)
{
   size_t written;
   while (length)
   {
      if (!BIO_write_ex((BIO*)data, line, length, &written) || !written)
      {
         return 0;
      }
      line += written;
      length -= written;
   }
   return 1;
}

void ERR_print_errors(BIO* bio)
{
   if (bio)
   {
      ERR_print_errors_cb(printToBio, bio);
   }
}

long
BIO_int_ctrl(BIO* bio, int command, long value, int arg)
{
   return BIO_ctrl(bio, command, value, &arg);
}

long
BIO_ctrl(BIO* bio, int command, long value, void* ptr)
{
   if (!bio)
   {
      return -1;
   }
   if (!bio->method->ctrl)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -2;
   }
   return bio->method->ctrl(bio, command, value, ptr);
}

size_t
BIO_ctrl_pending(BIO* bio)
{
   long length = BIO_ctrl(bio, BIO_CTRL_PENDING, 0, NULL);
   return length > 0 ? (size_t)length : 0;
}

size_t
BIO_ctrl_wpending(BIO* bio)
{
   long length = BIO_ctrl(bio, BIO_CTRL_WPENDING, 0, NULL);
   return length > 0 ? (size_t)length : 0;
}

int BIO_gets(BIO* bio, char* text, int size)
{
   int count = 0;
   if (!bio || !text || size <= 0)
   {
      return 0;
   }
   if (BIO_method_type(bio) != BIO_TYPE_MEM
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
       && BIO_method_type(bio) != BIO_TYPE_FILE
#endif
      )
   {
      return -2;
   }
   while (count < size - 1)
   {
      int n = BIO_read(bio, text + count, 1);
      if (n != 1)
      {
         text[count] = 0;
         return count ? count : n;
      }
      if (text[count++] == '\n')
      {
         break;
      }
   }
   text[count] = 0;
   return count;
}

int
BIO_puts(BIO* bio, const char* text)
{
   int n;
   if (!bio || !text)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   if (!bio->method->puts)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -2;
   }
   if (!bio->initialized)
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   n = bio->method->puts(bio, text);
   if (n > 0)
   {
      bio->bytesWritten += (unsigned int)n;
   }
   return n;
}

uint64_t
BIO_number_read(BIO* bio)
{
   return bio->bytesRead;
}

uint64_t
BIO_number_written(BIO* bio)
{
   return bio->bytesWritten;
}

int
BIO_method_type(const BIO* bio)
{
   return bio->method->type;
}

const char*
BIO_method_name(const BIO* bio)
{
   return bio->method->name;
}

void
BIO_set_data(BIO* bio, void* data)
{
   bio->data = data;
}

void*
BIO_get_data(BIO* bio)
{
   return bio->data;
}

void
BIO_set_init(BIO* bio, int value)
{
   bio->initialized = value;
}

int
BIO_get_init(BIO* bio)
{
   return bio->initialized;
}

void
BIO_set_shutdown(BIO* bio, int value)
{
   bio->shutdown = value;
}

int
BIO_get_shutdown(BIO* bio)
{
   return bio->shutdown;
}

void
BIO_set_flags(BIO* bio, int flags)
{
   bio->flags |= flags;
}

void
BIO_clear_flags(BIO* bio, int flags)
{
   bio->flags &= ~flags;
}

int
BIO_test_flags(const BIO* bio, int flags)
{
   return bio->flags & flags;
}

int
BIO_get_new_index(void)
{
   static volatile long nextIndex = 128;
   long value = SHARKSSL_OSSL_ATOMIC_ADD(&nextIndex, 1);
   if (value > 255)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_UNSUPPORTED);
      return -1;
   }
   return (int)value;
}

BIO_METHOD*
BIO_meth_new(int type, const char* name)
{
   BIO_METHOD* method;
   size_t size;
   char* copy;
   if (!name)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   size = strlen(name) + 1;
   if (size > (size_t)-1 - sizeof(*method))
   {
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   method = (BIO_METHOD*)SHARKSSL_OSSL_MALLOC(sizeof(*method) + size);
   if (!method)
   {
      ERR_raise(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(method, 0, sizeof(*method));
   copy = (char*)(method + 1);
   memcpy(copy, name, size);
   method->name = copy;
   method->type = type;
   method->dynamic = 1;
   return method;
}

void
BIO_meth_free(BIO_METHOD* method)
{
   if (method && method->dynamic)
   {
      SHARKSSL_OSSL_FREE(method);
   }
}

#define SET_METHOD(name, field, arguments, resultType) \
int name(BIO_METHOD* method, resultType (*callback) arguments) \
{ \
   if (!method || !method->dynamic) \
   { \
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT); \
   } \
   method->field = callback; \
   return 1; \
}

int
BIO_meth_set_read(BIO_METHOD* method, int (*callback)(BIO*, char*, int))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->readInt = callback;
   method->read = NULL;
   return 1;
}

int
BIO_meth_set_read_ex(BIO_METHOD* method, int (*callback)(BIO*, char*, size_t, size_t*))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->read = callback;
   method->readInt = NULL;
   return 1;
}

int
BIO_meth_set_write(BIO_METHOD* method, int (*callback)(BIO*, const char*, int))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->writeInt = callback;
   method->write = NULL;
   return 1;
}

int
BIO_meth_set_write_ex(BIO_METHOD* method, int (*callback)(BIO*, const char*, size_t, size_t*))
{
   if (!method || !method->dynamic)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   method->write = callback;
   method->writeInt = NULL;
   return 1;
}

SET_METHOD(BIO_meth_set_puts, puts, (BIO*, const char*), int)
SET_METHOD(BIO_meth_set_ctrl, ctrl, (BIO*, int, long, void*), long)
SET_METHOD(BIO_meth_set_create, create, (BIO*), int)
SET_METHOD(BIO_meth_set_destroy, destroy, (BIO*), int)
