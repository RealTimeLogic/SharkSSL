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
 *   $Id: SharkSslOsslErr.c 7105 2026-12-06 07:48:19Z gianluca $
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
 *   Allocation-free thread error queue.
 */

#include "SharkSslOsslErr.h"
#if SHARKSSL_OSSL_ENABLE_CMS
#include <openssl/cms.h>
#endif
#include <limits.h>
#include <string.h>

#if defined(SHARKSSL_OSSL_ERR_STATE) && defined(SHARKSSL_OSSL_ERR_SINGLE_THREAD)
#error Select a storage hook or single-thread storage, not both
#endif
#ifndef SHARKSSL_OSSL_ERR_STATE
#if defined(SHARKSSL_OSSL_ERR_SINGLE_THREAD)
static SharkSslOsslErrorState state;
#elif defined(_WIN32) && defined(_MSC_VER)
static __declspec(thread) SharkSslOsslErrorState state;
#elif defined(__linux__) && (defined(__GNUC__) || defined(__clang__))
static __thread SharkSslOsslErrorState state;
#else
#error Supply SHARKSSL_OSSL_ERR_STATE or explicitly select SHARKSSL_OSSL_ERR_SINGLE_THREAD
#endif
#define SHARKSSL_OSSL_ERR_STATE() (&state)
#endif

void ERR_raise(int library, int reason)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned int slot;
   unsigned long code = ((unsigned long)library & 255UL) << 23;
   code |= (unsigned long)reason & 0x7FFFFFUL;
   if (!code)
   {
      return;
   }
   if (s->count == SHARKSSL_OSSL_ERR_CAPACITY)
   {
      s->first = (s->first + 1) % SHARKSSL_OSSL_ERR_CAPACITY;
      s->count--;
   }
   slot = (s->first + s->count) % SHARKSSL_OSSL_ERR_CAPACITY;
   s->codes[slot] = code;
   s->marks[slot] = 0;
   s->count++;
}

unsigned long ERR_peek_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? s->codes[s->first] : 0;
}

unsigned long ERR_peek_last_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   return s->count ? s->codes[(s->first + s->count - 1) % SHARKSSL_OSSL_ERR_CAPACITY] : 0;
}

unsigned long ERR_get_error(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned long code = 0;
   if (s->count)
   {
      code = s->codes[s->first];
      s->codes[s->first] = 0;
      s->marks[s->first] = 0;
      s->first = (s->first + 1) % SHARKSSL_OSSL_ERR_CAPACITY;
      s->count--;
   }
   return code;
}

void ERR_clear_error(void)
{
   memset(SHARKSSL_OSSL_ERR_STATE(), 0, sizeof(SharkSslOsslErrorState));
}

int ERR_set_mark(void)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned int slot;
   if (!s->count)
   {
      return 0;
   }
   slot = (s->first + s->count - 1) % SHARKSSL_OSSL_ERR_CAPACITY;
   if (s->marks[slot] == UCHAR_MAX)
   {
      return 0;
   }
   ++s->marks[slot];
   return 1;
}

static int removeLastMark(int popErrors)
{
   SharkSslOsslErrorState* s = SHARKSSL_OSSL_ERR_STATE();
   unsigned int count = s->count;
   while (count)
   {
      unsigned int slot = (s->first + --count) % SHARKSSL_OSSL_ERR_CAPACITY;
      if (s->marks[slot])
      {
         --s->marks[slot];
         return 1;
      }
      if (popErrors)
      {
         s->codes[slot] = 0;
         s->count = count;
      }
   }
   return 0;
}

int ERR_pop_to_mark(void)
{
   return removeLastMark(1);
}

int ERR_clear_last_mark(void)
{
   return removeLastMark(0);
}

const char* ERR_lib_error_string(unsigned long code)
{
   switch (ERR_GET_LIB(code))
   {
      case ERR_LIB_EVP:
         return "digital envelope routines";
      case ERR_LIB_PEM:
         return "PEM routines";
#if SHARKSSL_OSSL_ENABLE_CMS
      case ERR_LIB_CMS:
         return "CMS routines";
#endif
      case ERR_LIB_X509:
         return "x509 certificate routines";
      case ERR_LIB_CRYPTO:
         return "common libcrypto routines";
      case ERR_LIB_SSL:
         return "SSL routines";
      case ERR_LIB_BIO:
         return "BIO routines";
      case ERR_LIB_RAND:
         return "random number generator";
      case ERR_LIB_USER:
         return "user library";
      default:
         return NULL;
   }
}

const char* ERR_reason_error_string(unsigned long code)
{
   int reason = ERR_GET_REASON(code);
   switch (reason)
   {
      case ERR_R_MALLOC_FAILURE:
         return "malloc failure";
      case ERR_R_PASSED_NULL_PARAMETER:
         return "passed a null parameter";
      case ERR_R_INTERNAL_ERROR:
         return "internal error";
      case ERR_R_UNSUPPORTED:
         return "unsupported";
   }
   switch (ERR_GET_LIB(code))
   {
#if SHARKSSL_OSSL_ENABLE_CMS
      case ERR_LIB_CMS:
         if (reason == CMS_R_VERIFICATION_FAILURE)
         {
            return "CMS digest or signature verification failed";
         }
         if (reason == CMS_R_CERTIFICATE_VERIFY_ERROR)
         {
            return "CMS signer certificate verification failed";
         }
         break;
#endif
      case ERR_LIB_SSL:
         switch (reason)
         {
            case SSL_R_BAD_LENGTH:
               return "bad length";
            case SSL_R_BAD_WRITE_RETRY:
               return "bad write retry";
            case SSL_R_BIO_NOT_SET:
               return "BIO not set";
            case SSL_R_CERTIFICATE_VERIFY_FAILED:
               return "certificate verify failed";
            case SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE:
               return "peer did not return a certificate";
            case SSL_R_UNEXPECTED_EOF_WHILE_READING:
               return "unexpected eof while reading";
            case SHARKSSL_OSSL_R_TLS_FAILURE:
               return "native TLS operation failed";
            case SHARKSSL_OSSL_R_IO_FAILURE:
               return "transport operation failed";
            case 1020:
               return "TLS alert bad record mac";
            case 1040:
               return "TLS alert handshake failure";
            case 1070:
               return "TLS alert protocol version";
            case 1120:
               return "TLS alert no application protocol";
         }
         break;
      case ERR_LIB_PEM:
         if (reason == SHARKSSL_OSSL_R_PEM_FAILURE)
         {
            return "PEM loading failed";
         }
         if (reason == SHARKSSL_OSSL_R_IO_FAILURE)
         {
            return "file operation failed";
         }
         break;
      case ERR_LIB_RAND:
         if (reason == SHARKSSL_OSSL_R_RNG_FAILURE)
         {
            return "native RNG failed";
         }
         break;
   }
   if ((ERR_GET_LIB(code) == ERR_LIB_RAND || ERR_GET_LIB(code) == ERR_LIB_PEM ||
        ERR_GET_LIB(code) == ERR_LIB_EVP || ERR_GET_LIB(code) == ERR_LIB_BIO ||
        ERR_GET_LIB(code) == ERR_LIB_SSL) && reason == SHARKSSL_OSSL_R_INVALID_ARGUMENT)
   {
      return "invalid argument or state";
   }
   if (ERR_GET_LIB(code) == ERR_LIB_EVP && reason == SHARKSSL_OSSL_R_OPERATION_FAILED)
   {
      return "operation failed";
   }
   return NULL;
}

static void appendText(char** buffer, size_t* available, const char* text)
{
   while (*text && *available > 1)
   {
      *(*buffer)++ = *text++;
      --*available;
   }
}

char* ERR_error_string(unsigned long code, char* buffer)
{
   /* The historical NULL-buffer form returns shared storage. */
   static char shared[256];
   if (!buffer)
   {
      buffer = shared;
   }
   ERR_error_string_n(code, buffer, 256);
   return buffer;
}

void ERR_error_string_n(unsigned long code, char* buffer, size_t size)
{
   const char* library = ERR_lib_error_string(code);
   const char* reason = ERR_reason_error_string(code);
   if (buffer && size)
   {
      static const char digits[] = "0123456789ABCDEF";
      char hex[2 * sizeof(unsigned long) + 1];
      size_t at = sizeof(hex) - 1;
      size_t count = 0;
      hex[at] = 0;
      do
      {
         hex[--at] = digits[code & 15];
         code >>= 4;
         count++;
      } while (code || count < 8);
      appendText(&buffer, &size, "error:");
      appendText(&buffer, &size, hex + at);
      appendText(&buffer, &size, ":");
      appendText(&buffer, &size, library ? library : "unknown library");
      appendText(&buffer, &size, "::");
      appendText(&buffer, &size, reason ? reason : "unknown reason");
      *buffer = 0;
   }
}

void ERR_print_errors_cb(int (*callback)(const char*, size_t, void*), void* data)
{
   unsigned long code;
   char line[192];
   while (callback && (code = ERR_get_error()) != 0)
   {
      size_t length;
      ERR_error_string_n(code, line, sizeof(line) - 1);
      length = strlen(line);
      line[length++] = '\n';
      line[length] = 0;
      if (callback(line, length, data) <= 0)
      {
         break;
      }
   }
}
