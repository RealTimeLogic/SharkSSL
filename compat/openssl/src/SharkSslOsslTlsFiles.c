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
 *   $Id: SharkSslOsslTlsFiles.c 7111 2026-12-06 22:04:33Z wini $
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
 *   Optional host PEM file front end.
 */

#include "SharkSslOsslTls.h"
#if !SHARKSSL_OSSL_HAS_PEM_FILES
#error This source requires the PEM_FILES component
#endif
#include <stdio.h>

static int printToFile(const char* line, size_t length, void* file)
{
   return fwrite(line, 1, length, (FILE*)file) == length;
}

void ERR_print_errors_fp(FILE* file)
{
   if (file)
   {
      ERR_print_errors_cb(printToFile, file);
   }
}

#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#include <openssl/pem.h>
#include <SharkSslOsslPem.h>
static int loadAuthorityFile(SSL_CTX* ctx, char* text, size_t size)
{
   if (!strstr(text, "PRIVATE KEY-----"))
      return SharkSslOsslTls_loadPem(ctx, text, SharkSslOsslPem_Authorities);
   BIO* input = BIO_new_mem_buf(text, (int)size);
   BIO* certs = BIO_new(BIO_s_mem());
   int ok = 0;
   while (input && certs && !BIO_eof(input))
   {
      char *label, *header;
      unsigned char* der;
      long length;
      if (!PEM_read_bio(input, &label, &header, &der, &length))
      {
         if (BIO_eof(input) && ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE)
         {
            ERR_clear_error();
            break;
         }
         goto done;
      }
      int allowed = !strcmp(label, "CERTIFICATE") ?
         PEM_write_bio(certs, label, "", der, length) :
         (!strcmp(label, "PRIVATE KEY") || !strcmp(label, "RSA PRIVATE KEY") ||
          !strcmp(label, "EC PRIVATE KEY") || !strcmp(label, "ENCRYPTED PRIVATE KEY"));
      OPENSSL_clear_free(der, (size_t)length);
      OPENSSL_free(header);
      OPENSSL_free(label);
      if (!allowed)
      {
         ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
         goto done;
      }
   }
   if (certs)
   {
      char* pem;
      long len = BIO_get_mem_data(certs, &pem);
      if (len > 0) ok = SharkSslOssl_SSL_CTX_load_verify_pem(ctx, pem, (size_t)len);
   }
done:
   BIO_free(input);
   BIO_free(certs);
   return ok;
}
#endif

static int load(SSL_CTX* ctx, const char* path, SharkSslOsslPemType type)
{
   FILE* file;
   char* data;
   long length;
   int result = 0;
   if (!ctx || !path)
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 0;
   }
   file = fopen(path, "rb");
   if (!file)
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
      return 0;
   }
   if (fseek(file, 0, SEEK_END) || (length = ftell(file)) <= 0 ||
       length > (type == SharkSslOsslPem_Authorities ? SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT :
                 SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT) || fseek(file, 0, SEEK_SET))
   {
      fclose(file);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
      return 0;
   }
   data = (char*)SHARKSSL_OSSL_MALLOC((size_t)length + 1);
   if (!data)
   {
      fclose(file);
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return 0;
   }
   if (fread(data, 1, (size_t)length, file) == (size_t)length &&
       fgetc(file) == EOF && !ferror(file) && !memchr(data, 0, (size_t)length))
   {
      data[length] = 0;
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      if (type == SharkSslOsslPem_Authorities)
         result = loadAuthorityFile(ctx, data, (size_t)length);
      else
#endif
         result = SharkSslOsslTls_loadPem(ctx, data, type);
   }
   else
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   sharkssl_clear(data, (U32)length + 1);
   SHARKSSL_OSSL_FREE(data);
   fclose(file);
   return result;
}

int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* file, int type)
{
   if (type != SSL_FILETYPE_PEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Certificate);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* file)
{
   return load(ctx, file, SharkSslOsslPem_Chain);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* file, int type)
{
   if (type != SSL_FILETYPE_PEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Key);
}

int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* file)
{
   return load(ctx, file, SharkSslOsslPem_Authorities);
}

int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* file, const char* directory)
{
   if (directory)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return 0;
   }
   return load(ctx, file, SharkSslOsslPem_Authorities);
}

#if SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS && !SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   const char* file = NULL;
#ifdef SHARKSSL_OSSL_TRUST_GETENV
   const char* directory;
#endif
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#ifdef SHARKSSL_OSSL_TRUST_GETENV
   directory = SHARKSSL_OSSL_TRUST_GETENV("SSL_CERT_DIR");
   if (directory && *directory)
   {
      /* A file cannot supply the additional issuers requested by a directory. */
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
   }
   file = SHARKSSL_OSSL_TRUST_GETENV("SSL_CERT_FILE");
#endif
#ifdef SHARKSSL_OSSL_DEFAULT_CA_FILE
   if (!file)
   {
      file = SHARKSSL_OSSL_DEFAULT_CA_FILE;
   }
#endif
   if (!file || !*file)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_IO_FAILURE);
   }
   return SSL_CTX_load_verify_file(ctx, file);
}
#endif
