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
 *   $Id: SharkSslOsslTls.c 7039 2026-11-30 20:47:43Z wini $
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
 *   TLS object ownership.
 */

#include "SharkSslOsslTls.h"

struct SharkSslOsslTlsCipher
{
   const char* name;
   const char* standardName;
   U16 id;
   int version;
   int bits;
   int selectable;
};

/* Keep the default order and feature guards aligned with SharkSslCipher.h.
   Nonselectable entries describe compiled legacy defaults without exposing them
   through the explicit modern-name parser. No private native layout is accessed. */
#define SHARKSSL_OSSL_TLS_SUITE(name, id, version, bits, selectable) \
   {name, #id, id, version, bits, selectable}
static const SSL_CIPHER cipherNames[] =
{
#if SHARKSSL_TLS_1_3
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("TLS_AES_256_GCM_SHA384", TLS_AES_256_GCM_SHA384, TLS1_3_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("TLS_AES_128_GCM_SHA256", TLS_AES_128_GCM_SHA256, TLS1_3_VERSION, 128, 1),
#endif
#if SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("TLS_CHACHA20_POLY1305_SHA256", TLS_CHACHA20_POLY1305_SHA256, TLS1_3_VERSION, 256, 1),
#endif
#endif
#if SHARKSSL_TLS_1_2
#if SHARKSSL_ENABLE_ECDHE_ECDSA
#if SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-CHACHA20-POLY1305", TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-AES256-GCM-SHA384", TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-ECDSA-AES128-GCM-SHA256", TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 1),
#endif
#endif
#if SHARKSSL_ENABLE_RSA
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-CHACHA20-POLY1305", TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-AES256-GCM-SHA384", TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 1),
#endif
#if SHARKSSL_ENABLE_ECDHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("ECDHE-RSA-AES128-GCM-SHA256", TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 1),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_USE_CHACHA20 && SHARKSSL_USE_POLY1305
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-CHACHA20-POLY1305", TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS1_2_VERSION, 256, 0),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_256 && SHARKSSL_USE_SHA_384
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-AES256-GCM-SHA384", TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS1_2_VERSION, 256, 0),
#endif
#if SHARKSSL_ENABLE_DHE_RSA && SHARKSSL_ENABLE_AES_GCM && SHARKSSL_USE_AES_128 && SHARKSSL_USE_SHA_256
   SHARKSSL_OSSL_TLS_SUITE("DHE-RSA-AES128-GCM-SHA256", TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, TLS1_2_VERSION, 128, 0),
#endif
#endif
#endif
   {NULL, NULL, 0, 0, 0, 0}
};
#undef SHARKSSL_OSSL_TLS_SUITE

static const SSL_CIPHER* cipherById(U16 id)
{
   const SSL_CIPHER* cipher;
   for (cipher = cipherNames; cipher->id; cipher++)
   {
      if (cipher->id == id)
      {
         return cipher;
      }
   }
   return NULL;
}

const SSL_CIPHER* SSL_get_current_cipher(const SSL* ssl)
{
   return ssl && ssl->ready ? cipherById(SharkSslCon_getCiphersuite(ssl->native)) : NULL;
}

const char* SSL_get_cipher_list(const SSL* ssl, int priority)
{
   const SSL_CIPHER* cipher;
   if (!ssl || priority < 0 || priority >= ssl->controls.count13 + ssl->controls.count12)
   {
      return NULL;
   }
   /* OpenSSL enumerates configured preferences even when the handshake is
      restricted to one protocol. Both setters preserve order within a version. */
   if (priority < ssl->controls.count13)
   {
      cipher = cipherById(ssl->controls.ciphers13[priority]);
   }
   else
   {
      cipher = cipherById(ssl->controls.ciphers12[priority - ssl->controls.count13]);
   }
   return cipher ? cipher->name : NULL;
}

const char* SSL_CIPHER_get_name(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->name : "(NONE)";
}

const char* SSL_CIPHER_standard_name(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->standardName : "(NONE)";
}

const char* SSL_CIPHER_get_version(const SSL_CIPHER* cipher)
{
   return cipher ? (cipher->version == TLS1_3_VERSION ? "TLSv1.3" : "TLSv1.2") : "(NONE)";
}

int SSL_CIPHER_get_bits(const SSL_CIPHER* cipher, int* algorithmBits)
{
   if (!cipher)
   {
      return 0;
   }
   if (algorithmBits)
   {
      *algorithmBits = cipher->bits;
   }
   return cipher->bits;
}

uint32_t SSL_CIPHER_get_id(const SSL_CIPHER* cipher)
{
   return cipher ? (uint32_t)0x03000000 | cipher->id : 0;
}

uint16_t SSL_CIPHER_get_protocol_id(const SSL_CIPHER* cipher)
{
   return cipher ? cipher->id : 0;
}

static void controlsInit(SharkSslOsslTlsControls* controls)
{
   const SSL_CIPHER* p;
   for (p = cipherNames; p->id; p++)
   {
      if (p->version == TLS1_2_VERSION)
      {
         controls->ciphers12[controls->count12++] = p->id;
      }
      else
      {
         controls->ciphers13[controls->count13++] = p->id;
      }
   }
}

static int setBound(int* bound, int version)
{
   if (version && version != TLS1_2_VERSION && version != TLS1_3_VERSION)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *bound = version;
   return 1;
}

int SSL_CTX_set_min_proto_version(SSL_CTX* ctx, int version)
{
   return ctx ? setBound(&ctx->controls.minVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_set_max_proto_version(SSL_CTX* ctx, int version)
{
   return ctx ? setBound(&ctx->controls.maxVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_get_min_proto_version(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.minVersion : 0;
}

int SSL_CTX_get_max_proto_version(const SSL_CTX* ctx)
{
   return ctx ? ctx->controls.maxVersion : 0;
}

int SSL_set_min_proto_version(SSL* ssl, int version)
{
   return ssl && !ssl->started ? setBound(&ssl->controls.minVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_max_proto_version(SSL* ssl, int version)
{
   return ssl && !ssl->started ? setBound(&ssl->controls.maxVersion, version) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_get_min_proto_version(const SSL* ssl)
{
   return ssl ? ssl->controls.minVersion : 0;
}

int SSL_get_max_proto_version(const SSL* ssl)
{
   return ssl ? ssl->controls.maxVersion : 0;
}

static int setCiphers(SharkSslOsslTlsControls* controls, const char* names, int version)
{
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE
   U16 ids[9];
   U8 count = 0;
   const char* token = names;
   if (!names || (!*names && version == TLS1_2_VERSION))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   while (*token)
   {
      const SSL_CIPHER* p;
      size_t length = 0;
      U8 i;
      while (token[length] && token[length] != ':' && length < 64)
      {
         length++;
      }
      if (!length || length == 64)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      for (p = cipherNames; p->id; p++)
      {
         if (p->version == version && p->selectable && strlen(p->name) == length &&
             !memcmp(p->name, token, length))
         {
            break;
         }
      }
      if (!p->id)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      for (i = 0; i < count && ids[i] != p->id; i++)
      {
      }
      if (i == count)
      {
         if (count == (version == TLS1_2_VERSION ? 9 : 3))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ids[count++] = p->id;
      }
      token += length;
      if (*token && !*++token)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   if (version == TLS1_2_VERSION)
   {
      memset(controls->ciphers12, 0, sizeof(controls->ciphers12));
      memcpy(controls->ciphers12, ids, count * sizeof(ids[0]));
      controls->count12 = count;
      controls->selected |= 1;
   }
   else
   {
      memset(controls->ciphers13, 0, sizeof(controls->ciphers13));
      memcpy(controls->ciphers13, ids, count * sizeof(ids[0]));
      controls->count13 = count;
      controls->selected |= 2;
   }
   return 1;
#else
   (void)controls;
   (void)names;
   (void)version;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
#endif
}

int SSL_CTX_set_cipher_list(SSL_CTX* ctx, const char* names)
{
   return ctx ? setCiphers(&ctx->controls, names, TLS1_2_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_CTX_set_ciphersuites(SSL_CTX* ctx, const char* names)
{
   return ctx ? setCiphers(&ctx->controls, names, TLS1_3_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_cipher_list(SSL* ssl, const char* names)
{
   return ssl && !ssl->started ? setCiphers(&ssl->controls, names, TLS1_2_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SSL_set_ciphersuites(SSL* ssl, const char* names)
{
   return ssl && !ssl->started ? setCiphers(&ssl->controls, names, TLS1_3_VERSION) :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static int allowed(const SharkSslOsslTlsControls* controls, int version)
{
   return (!controls->minVersion || controls->minVersion <= version) &&
          (!controls->maxVersion || controls->maxVersion >= version);
}

int SharkSslOsslTls_applyControls(SSL* ssl)
{
   const SharkSslOsslTlsControls* controls = &ssl->controls;
   int use12 = SHARKSSL_TLS_1_2 && allowed(controls, TLS1_2_VERSION);
   int use13 = SHARKSSL_TLS_1_3 && allowed(controls, TLS1_3_VERSION);
   unsigned n12 = use12 ? controls->count12 : 0;
   unsigned n13 = use13 ? controls->count13 : 0;
   /* Like the OpenSSL reference, an empty highest-version cipher set does not
      silently lower the configured maximum protocol. The caller sets its bound. */
   if ((!use12 && !use13) || (use13 ? !n13 : !n12))
   {
      return 0;
   }
   if ((!use12 || !use13) && !SharkSslCon_selectProtocol(ssl->native,
           use12 ? SHARKSSL_PROTOCOL_TLS_1_2 : SHARKSSL_PROTOCOL_TLS_1_3))
   {
      return 0;
   }
#if SHARKSSL_ENABLE_SELECT_CIPHERSUITE
   if (controls->selected)
   {
      unsigned i;
      if (n12 + n13 > SHARKSSL_SELECT_CIPHERSUITE_LIST_DEPTH ||
          !SharkSslCon_clearCiphersuiteSelection(ssl->native))
      {
         return 0;
      }
      for (i = 0; i < n13; i++)
      {
         if (!SharkSslCon_selectCiphersuite(ssl->native, controls->ciphers13[i]))
         {
            return 0;
         }
      }
      for (i = 0; i < n12; i++)
      {
         if (!SharkSslCon_selectCiphersuite(ssl->native, controls->ciphers12[i]))
         {
            return 0;
         }
      }
   }
#endif
   return 1;
}

int SharkSslOsslTls_checkControls(const SSL* ssl)
{
   const SharkSslOsslTlsControls* controls = &ssl->controls;
   U8 protocol = SharkSslCon_getProtocol(ssl->native);
   U16 cipher = SharkSslCon_getCiphersuite(ssl->native);
   int version;
   const U16* ids;
   unsigned count;
   unsigned i;
   if (protocol == SHARKSSL_PROTOCOL_TLS_1_2)
   {
      version = TLS1_2_VERSION;
      ids = controls->ciphers12;
      count = controls->count12;
   }
   else if (protocol == SHARKSSL_PROTOCOL_TLS_1_3)
   {
      version = TLS1_3_VERSION;
      ids = controls->ciphers13;
      count = controls->count13;
   }
   else
   {
      return 0;
   }
   if (allowed(controls, version))
   {
      for (i = 0; i < count; i++)
      {
         if (ids[i] == cipher)
         {
            return 1;
         }
      }
   }
   return 0;
}

static int validALPNList(const U8* list, unsigned int size)
{
   unsigned int offset = 0;
   if (size && !list)
   {
      return 0;
   }
   while (offset < size)
   {
      unsigned int length = list[offset++];
      if (!length || length > size - offset)
      {
         return 0;
      }
      offset += length;
   }
   return 1;
}

int SSL_select_next_proto(unsigned char** out, unsigned char* outLen,
                          const unsigned char* server, unsigned int serverLen,
                          const unsigned char* client, unsigned int clientLen)
{
   unsigned int s, c;
   if (!out || !outLen)
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   *out = NULL;
   *outLen = 0;
   if (!clientLen || !validALPNList(client, clientLen))
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   /* OpenSSL exposes the first client entry on no overlap. An ALPN callback
      must check the return code before accepting the selected bytes. */
   *out = (unsigned char*)(client + 1);
   *outLen = client[0];
   if (!validALPNList(server, serverLen))
   {
      return OPENSSL_NPN_NO_OVERLAP;
   }
   for (s = 0; s < serverLen; s += 1U + server[s])
   {
      for (c = 0; c < clientLen; c += 1U + client[c])
      {
         if (server[s] == client[c] && !memcmp(server + s + 1, client + c + 1, server[s]))
         {
            *out = (unsigned char*)(server + s + 1);
            *outLen = server[s];
            return OPENSSL_NPN_NEGOTIATED;
         }
      }
   }
   return OPENSSL_NPN_NO_OVERLAP;
}

static int setALPNList(U8** destination, U16* oldSize, const U8* list, unsigned int size)
{
   U8* copy = NULL;
   if (size > 65533U || !validALPNList(list, size) || (size && !SHARKSSL_ENABLE_ALPN_EXTENSION))
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   if (size)
   {
      copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
      if (!copy)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return 1;
      }
      memcpy(copy, list, size);
   }
   SHARKSSL_OSSL_FREE(*destination);
   *destination = copy;
   *oldSize = (U16)size;
   return 0;
}

int SSL_CTX_set_alpn_protos(SSL_CTX* ctx, const unsigned char* protos, unsigned int size)
{
   if (!ctx)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   return setALPNList(&ctx->alpnList, &ctx->alpnListLen, protos, size);
}

int SSL_set_alpn_protos(SSL* ssl, const unsigned char* protos, unsigned int size)
{
   if (!ssl || ssl->started)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return 1;
   }
   return setALPNList(&ssl->alpnList, &ssl->alpnListLen, protos, size);
}

void SSL_CTX_set_alpn_select_cb(SSL_CTX* ctx, SSL_CTX_alpn_select_cb_func callback, void* arg)
{
   if (ctx)
   {
      ctx->alpnSelect = callback;
      ctx->alpnArg = arg;
   }
   else
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
}

#if SHARKSSL_ENABLE_ALPN_EXTENSION && SHARKSSL_SSL_SERVER_CODE
static int selectALPN(SharkSslCon* native, const U8** selected, U8* selectedLen,
                      const U8* offered, U16 offeredLen, void* arg)
{
   SSL* ssl = (SSL*)arg;
   int result;
   (void)native;
   if (!ssl->ctx->alpnSelect)
   {
      return SHARKSSL_ALPN_NOACK;
   }
   result = ssl->ctx->alpnSelect(ssl, selected, selectedLen, offered, offeredLen, ssl->ctx->alpnArg);
   if (result == SSL_TLSEXT_ERR_OK)
   {
      return SHARKSSL_ALPN_SELECT;
   }
   return result == SSL_TLSEXT_ERR_NOACK ? SHARKSSL_ALPN_NOACK : SHARKSSL_ALPN_FATAL;
}
#endif

int SharkSslOsslTls_applyALPN(SSL* ssl)
{
#if SHARKSSL_ENABLE_ALPN_EXTENSION
#if SHARKSSL_SSL_CLIENT_CODE
   if (ssl->role == SharkSsl_Client)
   {
      return SharkSslCon_setALPNProtocolsEx(ssl->native, ssl->alpnList, ssl->alpnListLen);
   }
#endif
#if SHARKSSL_SSL_SERVER_CODE
   return SharkSslCon_setALPNFunctionEx(ssl->native, selectALPN, ssl);
#else
   return 0;
#endif
#else
   return !ssl->alpnListLen && !(ssl->role == SharkSsl_Server && ssl->ctx->alpnSelect);
#endif
}

void SSL_get0_alpn_selected(const SSL* ssl, const unsigned char** data, unsigned int* size)
{
   const U8* selected = NULL;
   U8 length = 0;
#if SHARKSSL_ENABLE_ALPN_EXTENSION
   if (ssl && ssl->ready)
   {
      selected = SharkSslCon_getALPNProtocolEx(ssl->native, &length);
   }
#else
   (void)ssl;
#endif
   if (data)
   {
      *data = selected;
   }
   if (size)
   {
      *size = length;
   }
}

#if SHARKSSL_SSL_CLIENT_CODE
static const SSL_METHOD clientMethod = {SharkSsl_Client};
#endif
#if SHARKSSL_SSL_SERVER_CODE
static const SSL_METHOD serverMethod = {SharkSsl_Server};
#endif

const SSL_METHOD* TLS_method(void)
{
   static const SSL_METHOD flexibleMethod = {SharkSsl_Unspecified};
   return &flexibleMethod;
}

const SSL_METHOD* TLS_client_method(void)
{
#if SHARKSSL_SSL_CLIENT_CODE
   return &clientMethod;
#else
   return NULL;
#endif
}

const SSL_METHOD* TLS_server_method(void)
{
#if SHARKSSL_SSL_SERVER_CODE
   return &serverMethod;
#else
   return NULL;
#endif
}

SSL_CTX* SSL_CTX_new_ex(OSSL_LIB_CTX* libctx, const char* properties,
                        const SSL_METHOD* method)
{
   SSL_CTX* ctx;
   if (libctx || (properties && properties[0]) || !method ||
       (method != TLS_method() && method != TLS_client_method() && method != TLS_server_method()))
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   ctx = (SSL_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (!ctx)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ctx, 0, sizeof(*ctx));
   ctx->native = (SharkSsl*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx->native));
   if (!ctx->native)
   {
      SHARKSSL_OSSL_FREE(ctx);
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   ctx->flexible = method == TLS_method();
   ctx->role = ctx->flexible ? (TLS_server_method() ? SharkSsl_Server : SharkSsl_Client) : method->role;
   ctx->references = 1;
   controlsInit(&ctx->controls);
   /* No session cache in this checkpoint. Buffer policy remains private. */
   SharkSsl_constructor(ctx->native, ctx->role, 0, 4096, 4096);
   return ctx;
}

SSL_CTX* SSL_CTX_new(const SSL_METHOD* method)
{
   return SSL_CTX_new_ex(NULL, NULL, method);
}

int SSL_CTX_up_ref(SSL_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&ctx->references, 1);
   return 1;
}

void SSL_CTX_free(SSL_CTX* ctx)
{
   if (ctx && SHARKSSL_OSSL_ATOMIC_ADD(&ctx->references, -1) == 0)
   {
      if (ctx->alternate)
      {
         SharkSsl_destructor(ctx->alternate);
         SHARKSSL_OSSL_FREE(ctx->alternate);
      }
      SharkSsl_destructor(ctx->native);
      SHARKSSL_OSSL_FREE(ctx->native);
      SharkSslOsslTls_credentialsFree(ctx);
      SHARKSSL_OSSL_FREE(ctx->verifyParam.hostname);
      SHARKSSL_OSSL_FREE(ctx->alpnList);
      sharkssl_clear(ctx, (U32)sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

/* Only advertise write modes implemented by the record engine. */
#define SHARKSSL_OSSL_WRITE_MODES (SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)

long SSL_CTX_get_mode(const SSL_CTX* ctx)
{
   return ctx->mode;
}

long SSL_CTX_set_mode(SSL_CTX* ctx, long mode)
{
   ctx->mode |= mode & SHARKSSL_OSSL_WRITE_MODES;
   return ctx->mode;
}

long SSL_CTX_clear_mode(SSL_CTX* ctx, long mode)
{
   ctx->mode &= ~mode;
   return ctx->mode;
}

long SSL_get_mode(const SSL* ssl)
{
   return ssl->mode;
}

long SSL_set_mode(SSL* ssl, long mode)
{
   ssl->mode |= mode & SHARKSSL_OSSL_WRITE_MODES;
   return ssl->mode;
}

long SSL_clear_mode(SSL* ssl, long mode)
{
   ssl->mode &= ~mode;
   return ssl->mode;
}

SSL* SSL_new(SSL_CTX* ctx)
{
   SSL* ssl;
   /* The native connection count is U16. Creation and final release of
      connections sharing a context require application serialization. */
   if (!ctx || ctx->invalidSettings || ctx->connections == 0xFFFFU || ctx->native->nCon == 0xFFFFU)
   {
      ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   ssl = (SSL*)SHARKSSL_OSSL_MALLOC(sizeof(*ssl));
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ssl, 0, sizeof(*ssl));
   if (ctx->alpnListLen)
   {
      ssl->alpnList = (U8*)SHARKSSL_OSSL_MALLOC(ctx->alpnListLen);
      if (!ssl->alpnList)
      {
         SHARKSSL_OSSL_FREE(ssl);
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      memcpy(ssl->alpnList, ctx->alpnList, ctx->alpnListLen);
      ssl->alpnListLen = ctx->alpnListLen;
   }
   if (!ctx->flexible)
   {
      ssl->role = ctx->role;
      ssl->native = SharkSsl_createCon(ctx->native);
      if (!ssl->native)
      {
         SHARKSSL_OSSL_FREE(ssl->alpnList);
         SHARKSSL_OSSL_FREE(ssl);
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
   }
   ++ctx->connections;
   SSL_CTX_up_ref(ctx);
   ssl->ctx = ctx;
   ssl->mode = ctx->mode;
   ssl->controls = ctx->controls;
   ssl->verifyMode = ctx->verifyMode;
#if SHARKSSL_ENABLE_CERT_VERIFY_HOOK
   ssl->verifyCallback = ctx->verifyCallback;
#endif
   ssl->references = 1;
   /* Context changes apply only to future connections. */
   ssl->verifyParam = ctx->verifyParam;
   ssl->verifyParam.hostname = NULL;
   if (ctx->verifyParam.hostname &&
       !X509_VERIFY_PARAM_set1_host(&ssl->verifyParam, ctx->verifyParam.hostname, 0))
   {
      SSL_free(ssl);
      return NULL;
   }
   return ssl;
}

const char* SSLeay_version(int type)
{
   if (type == SSLEAY_VERSION)
   {
      return "SharkSSL OpenSSL compatibility adapter";
   }
   return "not available";
}

#if SHARKSSL_OSSL_ENABLE_TRACE_STUBS
void SSL_CTX_set_msg_callback(SSL_CTX* ctx, void (*cb)(int, int, int,
                              const void*, size_t, SSL*, void*))
{
   (void)ctx;
   (void)cb;
}

void SSL_CTX_set_info_callback(SSL_CTX* ctx, void (*cb)(const SSL*, int, int))
{
   (void)ctx;
   (void)cb;
}

const char* SSL_state_string_long(const SSL* ssl)
{
   if (!ssl || !ssl->started)
   {
      return "before SSL initialization";
   }
   if (ssl->fatalError)
   {
      return "error";
   }
   return ssl->ready ? "SSL negotiation finished successfully" : "handshake in progress";
}

const char* SSL_alert_type_string_long(int alert)
{
   switch ((alert >> 8) & 255)
   {
      case SHARKSSL_ALERT_LEVEL_WARNING: return "warning";
      case SHARKSSL_ALERT_LEVEL_FATAL: return "fatal";
      default: return "unknown";
   }
}

const char* SSL_alert_desc_string_long(int alert)
{
   switch (alert & 255)
   {
      case SHARKSSL_ALERT_CLOSE_NOTIFY: return "close notify";
      case SHARKSSL_ALERT_UNEXPECTED_MESSAGE: return "unexpected message";
      case SHARKSSL_ALERT_BAD_RECORD_MAC: return "bad record mac";
      case SHARKSSL_ALERT_RECORD_OVERFLOW: return "record overflow";
      case SHARKSSL_ALERT_DECOMPRESSION_FAILURE: return "decompression failure";
      case SHARKSSL_ALERT_HANDSHAKE_FAILURE: return "handshake failure";
      case SHARKSSL_ALERT_BAD_CERTIFICATE: return "bad certificate";
      case SHARKSSL_ALERT_UNSUPPORTED_CERTIFICATE: return "unsupported certificate";
      case SHARKSSL_ALERT_CERTIFICATE_REVOKED: return "certificate revoked";
      case SHARKSSL_ALERT_CERTIFICATE_EXPIRED: return "certificate expired";
      case SHARKSSL_ALERT_CERTIFICATE_UNKNOWN: return "certificate unknown";
      case SHARKSSL_ALERT_ILLEGAL_PARAMETER: return "illegal parameter";
      case SHARKSSL_ALERT_UNKNOWN_CA: return "unknown CA";
      case SHARKSSL_ALERT_ACCESS_DENIED: return "access denied";
      case SHARKSSL_ALERT_DECODE_ERROR: return "decode error";
      case SHARKSSL_ALERT_DECRYPT_ERROR: return "decrypt error";
      case SHARKSSL_ALERT_PROTOCOL_VERSION: return "protocol version";
      case SHARKSSL_ALERT_INSUFFICIENT_SECURITY: return "insufficient security";
      case SHARKSSL_ALERT_INTERNAL_ERROR: return "internal error";
      case SHARKSSL_ALERT_USER_CANCELED: return "user canceled";
      case SHARKSSL_ALERT_NO_RENEGOTIATION: return "no renegotiation";
      case SHARKSSL_ALERT_MISSING_EXTENSION: return "missing extension";
      case SHARKSSL_ALERT_UNSUPPORTED_EXTENSION: return "unsupported extension";
      case SHARKSSL_ALERT_UNRECOGNIZED_NAME: return "unrecognized name";
      case SHARKSSL_ALERT_NO_APPLICATION_PROTOCOL: return "no application protocol";
      default: return "unknown";
   }
}
#endif

int SSL_up_ref(SSL* ssl)
{
   if (!ssl)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&ssl->references, 1);
   return 1;
}

void SSL_free(SSL* ssl)
{
   if (ssl && SHARKSSL_OSSL_ATOMIC_ADD(&ssl->references, -1) == 0)
   {
      BIO_free(ssl->rbio);
      BIO_free(ssl->wbio);
      X509_free(ssl->peerCertificate);
      SHARKSSL_OSSL_FREE(ssl->verifyParam.hostname);
      SHARKSSL_OSSL_FREE(ssl->servername);
      if (ssl->native)
      {
         SharkSsl_terminateCon(SharkSslOsslTls_coordinator(ssl->ctx, ssl->role), ssl->native);
      }
      --ssl->ctx->connections;
      SHARKSSL_OSSL_FREE(ssl->alpnList);
      SSL_CTX_free(ssl->ctx);
      sharkssl_clear(ssl, (U32)sizeof(*ssl));
      SHARKSSL_OSSL_FREE(ssl);
   }
}

#if SHARKSSL_OSSL_EX_DATA_SLOTS
int SharkSslOssl_SSL_new_ex_index(void)
{
   static volatile long allocated;
   long index = SHARKSSL_OSSL_ATOMIC_ADD(&allocated, 1) - 1;
   if (index >= SHARKSSL_OSSL_EX_DATA_SLOTS)
   {
      SHARKSSL_OSSL_ATOMIC_ADD(&allocated, -1);
      ERR_raise(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
      return -1;
   }
   return (int)index;
}

int SSL_set_ex_data(SSL* ssl, int index, void* data)
{
   if (!ssl || index < 0 || index >= SHARKSSL_OSSL_EX_DATA_SLOTS)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   ssl->exData[index] = data;
   return 1;
}

void* SSL_get_ex_data(const SSL* ssl, int index)
{
   return ssl && index >= 0 && index < SHARKSSL_OSSL_EX_DATA_SLOTS ?
      ssl->exData[index] : NULL;
}
#endif

SSL_CTX* SSL_get_SSL_CTX(const SSL* ssl)
{
   return ssl ? ssl->ctx : NULL;
}

void SSL_set0_rbio(SSL* ssl, BIO* bio)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   BIO_free(ssl->rbio);
   ssl->rbio = bio;
   if (ssl->started)
   {
      if (!ssl->fatalError)
      {
         ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ssl->fatalError = ssl->lastError = SSL_ERROR_SSL;
   }
}

void SSL_set0_wbio(SSL* ssl, BIO* bio)
{
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   BIO_free(ssl->wbio);
   ssl->wbio = bio;
   if (ssl->started)
   {
      if (!ssl->fatalError)
      {
         ERR_raise(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ssl->fatalError = ssl->lastError = SSL_ERROR_SSL;
   }
}

void SSL_set_bio(SSL* ssl, BIO* rbio, BIO* wbio)
{
   int changeRead, changeWrite;
   if (!ssl)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
      return;
   }
   changeRead = rbio != ssl->rbio;
   changeWrite = wbio != ssl->wbio;
   if (!changeRead && !changeWrite)
   {
      return;
   }
   /* SSL owns a reference for each direction. Sharing a new BIO needs
      one extra internal reference, as does sharing an attached BIO with
      the other direction. */
   if (rbio && rbio == wbio && !BIO_up_ref(rbio))
   {
      return;
   }
   /* When splitting a shared pair by replacing its read side, OpenSSL
      also consumes a caller reference for the retained write side. */
   if (changeRead && ssl->rbio == ssl->wbio)
   {
      changeWrite = 1;
   }
   if (changeRead)
   {
      SSL_set0_rbio(ssl, rbio);
   }
   if (changeWrite)
   {
      SSL_set0_wbio(ssl, wbio);
   }
}

BIO* SSL_get_rbio(const SSL* ssl)
{
   return ssl ? ssl->rbio : NULL;
}

BIO* SSL_get_wbio(const SSL* ssl)
{
   return ssl ? ssl->wbio : NULL;
}
