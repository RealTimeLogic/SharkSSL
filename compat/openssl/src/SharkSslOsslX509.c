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
 *   $Id: SharkSslOsslX509.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Bounded native certificate metadata.
 */

#include "SharkSslOsslTls.h"
#include "SharkSslOsslX509.h"
#include <openssl/x509v3.h>
#include <SharkSslEx.h>
#include <SharkSslASN1.h>

struct SharkSslOsslX509NameEntry
{
   int nid;
   ASN1_STRING value;
};
struct SharkSslOsslX509Name
{
   X509_NAME_ENTRY entries[6];
   int count;
};
#if SHARKSSL_ENABLE_CERT_SPKI
struct SharkSslOsslX509Pubkey
{
   const U8* der;
   int length;
};
#endif
struct SharkSslOsslX509
{
   volatile long references;
   long version;
   ASN1_INTEGER serial;
   ASN1_TIME from;
   ASN1_TIME to;
   X509_NAME subject;
   X509_NAME issuer;
   SharkSslSANLen altNamesLen;
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   SharkSslOsslPeerName* peerNames;
   int peerNameCount;
#endif
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   U32 subjectDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   X509_PUBKEY pubkey;
   #endif
};

#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
static int decodePeerNames(X509* cert);
#endif

static void nameFields(X509_NAME* name, const SharkSslCertDN* source)
{
   /* Native retention has six slots and no original RDN order or type tags.
      Never use emailAddress here: native cloning does not retain its bytes. */
   const U8* data[6] = {source->commonName, source->countryName, source->locality,
      source->province, source->organization, source->unit};
   U8 sizes[6] = {source->commonNameLen, source->countryNameLen, source->localityLen,
      source->provinceLen, source->organizationLen, source->unitLen};
   int i;
   for (i = 0; i < 6; i++)
   {
      if (data[i] || sizes[i])
      {
         X509_NAME_ENTRY* entry = &name->entries[name->count++];
         entry->nid = NID_commonName + i;
         entry->value.data = data[i];
         entry->value.length = sizes[i];
      }
   }
}

X509* SharkSslOsslX509_fromCertInfo(const SharkSslCertInfo* info, int leaf)
{
   X509 layout;
   X509* copy;
   ASN1_STRING* fields[15];
   size_t bytes = sizeof(X509);
   U8* cursor;
   int count = 3;
   int i;
   if (!info)
   {
      return NULL;
   }
   memset(&layout, 0, sizeof(layout));
   layout.serial.data = info->sn;
   layout.serial.length = info->snLen;
   layout.from.data = info->timeFrom;
   layout.from.length = info->timeFromLen;
   layout.to.data = info->timeTo;
   layout.to.length = info->timeToLen;
   layout.version = info->version;
   layout.references = 1;
   nameFields(&layout.subject, &info->subject);
   nameFields(&layout.issuer, &info->issuer);
   fields[0] = &layout.serial;
   fields[1] = &layout.from;
   fields[2] = &layout.to;
   for (i = 0; i < layout.subject.count; i++)
   {
      fields[count++] = &layout.subject.entries[i].value;
   }
   for (i = 0; i < layout.issuer.count; i++)
   {
      fields[count++] = &layout.issuer.entries[i].value;
   }
   for (i = 0; i < count; i++)
   {
      if (fields[i]->length && !fields[i]->data)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      if (bytes == SIZE_MAX || (size_t)fields[i]->length > SIZE_MAX - bytes - 1)
      {
         ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
         return NULL;
      }
      bytes += (size_t)fields[i]->length + 1;
   }
   if (info->subjectAltNamesLen && !info->subjectAltNamesPtr)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   if (info->subjectAltNamesLen > SIZE_MAX - bytes)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   layout.altNamesLen = info->subjectAltNamesLen;
   bytes += layout.altNamesLen;
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   if (info->subjectNameDERLen && !info->subjectNameDER)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   if (info->subjectNameDERLen > SIZE_MAX - bytes)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   layout.subjectDERLen = info->subjectNameDERLen;
   bytes += layout.subjectDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (leaf && info->subjectPublicKeyInfoDERLen)
   {
      if (!info->subjectPublicKeyInfoDER || info->subjectPublicKeyInfoDERLen > INT_MAX ||
          info->subjectPublicKeyInfoDERLen > SIZE_MAX - bytes)
      {
         ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      layout.pubkey.length = (int)info->subjectPublicKeyInfoDERLen;
      bytes += info->subjectPublicKeyInfoDERLen;
   }
   #else
   (void)leaf;
   #endif
   copy = (X509*)SHARKSSL_OSSL_MALLOC(bytes);
   if (!copy)
   {
      ERR_raise(ERR_LIB_SSL, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   cursor = (U8*)(copy + 1);
   /* Keep the GeneralNames bytes with the owned snapshot after SSL_free. */
   if (layout.altNamesLen)
   {
      memcpy(cursor, info->subjectAltNamesPtr, layout.altNamesLen);
      cursor += layout.altNamesLen;
   }
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   if (layout.subjectDERLen)
   {
      memcpy(cursor, info->subjectNameDER, layout.subjectDERLen);
      cursor += layout.subjectDERLen;
   }
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (layout.pubkey.length)
   {
      memcpy(cursor, info->subjectPublicKeyInfoDER, (size_t)layout.pubkey.length);
      layout.pubkey.der = cursor;
      cursor += layout.pubkey.length;
   }
   #endif
   for (i = 0; i < count; i++)
   {
      size_t length = (size_t)fields[i]->length;
      if (length)
      {
         memcpy(cursor, fields[i]->data, length);
      }
      cursor[length] = 0;
      fields[i]->data = cursor;
      cursor += length + 1;
   }
   *copy = layout;
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   if (!decodePeerNames(copy))
   {
      X509_free(copy);
      return NULL;
   }
#endif
   return copy;
}

X509* SSL_get0_peer_certificate(const SSL* ssl)
{
   SSL* mutableSsl = (SSL*)ssl;
   if (!ssl || !ssl->ready)
   {
      return NULL;
   }
   if (!ssl->peerCertificate)
   {
      mutableSsl->peerCertificate = SharkSslOsslX509_fromCertInfo(SharkSslCon_getCertInfo(ssl->native), 1);
   }
   return ssl->peerCertificate;
}

X509* SSL_get1_peer_certificate(const SSL* ssl)
{
   X509* cert = SSL_get0_peer_certificate(ssl);
   return cert && X509_up_ref(cert) ? cert : NULL;
}

int X509_up_ref(X509* cert)
{
   return cert ? SHARKSSL_OSSL_ATOMIC_ADD(&cert->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
}

void X509_free(X509* cert)
{
   if (cert && SHARKSSL_OSSL_ATOMIC_ADD(&cert->references, -1) == 0)
   {
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
      SHARKSSL_OSSL_FREE(cert->peerNames);
#endif
      SHARKSSL_OSSL_FREE(cert);
   }
}

X509_PUBKEY*
X509_get_X509_PUBKEY(const X509* cert)
{
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (cert && cert->pubkey.length)
   {
      return (X509_PUBKEY*)&cert->pubkey;
   }
   #else
   (void)cert;
   #endif
   return NULL;
}

int
i2d_X509_PUBKEY(const X509_PUBKEY* key, unsigned char** out)
{
   #if SHARKSSL_ENABLE_CERT_SPKI
   if (!key)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   if (out)
   {
      if (*out)
      {
         memcpy(*out, key->der, (size_t)key->length);
         *out += key->length;
      }
      else
      {
         /* With no caller buffer, i2d returns the allocation base. */
         *out = (unsigned char*)OPENSSL_memdup(key->der, (size_t)key->length);
         if (!*out)
         {
            return -1;
         }
      }
   }
   return key->length;
   #else
   (void)key;
   (void)out;
   ERR_raise(ERR_LIB_X509, ERR_R_UNSUPPORTED);
   return -1;
   #endif
}

typedef struct
{
   const U8* data;
   size_t len;
} DerView;

/* Consume exactly one definite-length DER element within its parent. */
static int takeElement(DerView* input, U8 tag, DerView* value)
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

#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
/* Build the view before handing the certificate to a verifier. A decoding or
   allocation failure must not turn a present SAN into a common-name fallback. */
static int decodePeerNames(X509* cert)
{
   DerView source = {(const U8*)(cert + 1), cert->altNamesLen};
   DerView input;
   DerView value;
   size_t bytes = 0;
   int count = 0;
   int pass;
   U8* out = NULL;
   for (pass = 0; pass < 2; pass++)
   {
      input = source;
      while (input.len)
      {
         U8 tag = input.data[0];
         if ((tag & 0xC0) != 0x80 || !takeElement(&input, tag, &value))
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         if (tag != 0x82 && tag != 0x87)
            continue;
         if ((tag == 0x82 && (!value.len || memchr(value.data, 0, value.len))) ||
             (tag == 0x87 && value.len != 4 && value.len != 16) || value.len > INT_MAX)
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         if (!pass)
         {
            if (count == INT_MAX || value.len >= SIZE_MAX - bytes)
               return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
            count++;
            bytes += value.len + 1;
         }
         else
         {
            SharkSslOsslPeerName* name = &cert->peerNames[cert->peerNameCount++];
            name->type = tag & 0x1F;
            name->value.length = (int)value.len;
            name->value.data = out;
            memcpy(out, value.data, value.len);
            out[value.len] = 0;
            out += value.len + 1;
         }
      }
      if (!pass)
      {
         if (!count)
            return 1;
         if ((size_t)count > (SIZE_MAX - bytes) / sizeof(*cert->peerNames))
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         cert->peerNames = (SharkSslOsslPeerName*)SHARKSSL_OSSL_MALLOC(
            bytes + (size_t)count * sizeof(*cert->peerNames));
         if (!cert->peerNames)
            return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         out = (U8*)(cert->peerNames + count);
      }
   }
   return 1;
}

int SharkSslOssl_X509_peer_name_count(const X509* cert)
{
   return cert ? cert->peerNameCount : 0;
}

const SharkSslOsslPeerName* SharkSslOssl_X509_peer_name(const X509* cert, int index)
{
   return cert && index >= 0 && index < cert->peerNameCount ? &cert->peerNames[index] : NULL;
}
#endif

static int checkIpAddress(DerView names, const U8* address, size_t length)
{
   DerView value;
   int matched = 0;
   while (names.len)
   {
      U8 tag = names.data[0];
      if ((tag & 0xC0) != 0x80 || !takeElement(&names, tag, &value))
      {
         return -1;
      }
      if (tag == (0x80 | SUBJECTALTNAME_IPADDRESS) && value.len == length &&
          !memcmp(value.data, address, length))
      {
         matched = 1;
      }
   }
   return matched;
}

int X509_check_ip(X509* cert, const unsigned char* address, size_t length,
                  unsigned int flags)
{
   DerView names;
   (void)flags;
   if (!cert || !address)
   {
      return -2;
   }
   if (length != 4 && length != 16)
   {
      return 0;
   }
   names.data = (const U8*)(cert + 1);
   names.len = cert->altNamesLen;
   return checkIpAddress(names, address, length);
}

static U8 lowerAscii(U8 ch)
{
   return ch >= 'A' && ch <= 'Z' ? (U8)(ch + ('a' - 'A')) : ch;
}

static int equalDns(const U8* a, const U8* b, size_t len)
{
   size_t i;
   for (i = 0; i < len; i++)
   {
      if (lowerAscii(a[i]) != lowerAscii(b[i]))
      {
         return 0;
      }
   }
   return 1;
}

static int dnsChar(U8 ch)
{
   ch = lowerAscii(ch);
   return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
}

static int matchesDns(DerView pattern, DerView host, unsigned flags)
{
   const U8* star;
   size_t prefix, suffix, i;
   unsigned dots = 0;
   int wholeLabel;
   if (!pattern.len || memchr(pattern.data, 0, pattern.len))
   {
      return 0;
   }
   if (pattern.len == host.len && equalDns(pattern.data, host.data, host.len))
   {
      return 1;
   }
   if (host.len > 1 && host.data[0] == '.')
   {
      if (pattern.len <= host.len)
      {
         return 0;
      }
      prefix = pattern.len - host.len;
      return equalDns(pattern.data + prefix, host.data, host.len) &&
         (!(flags & X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS) ||
          !memchr(pattern.data, '.', prefix));
   }
   star = (const U8*)memchr(pattern.data, '*', pattern.len);
   if (!star || (flags & X509_CHECK_FLAG_NO_WILDCARDS))
   {
      return 0;
   }
   prefix = (size_t)(star - pattern.data);
   suffix = pattern.len - prefix - 1;
   wholeLabel = !prefix && suffix && star[1] == '.';
   if ((!wholeLabel && (flags & X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS)) ||
       (prefix && (!suffix || star[1] != '.' || star[-1] == '-')) ||
       (prefix >= 4 && equalDns(pattern.data, (const U8*)"xn--", 4)) ||
       (!wholeLabel && host.len >= 4 && equalDns(host.data, (const U8*)"xn--", 4)))
   {
      return 0;
   }
   for (i = 0; i < pattern.len; i++)
   {
      U8 ch = pattern.data[i];
      if (ch == '.')
      {
         if (!i || i < prefix || i + 1 == pattern.len || pattern.data[i - 1] == '.')
         {
            return 0;
         }
         dots++;
      }
      else if (ch == '-')
      {
         if (!i || pattern.data[i - 1] == '.' || i + 1 == pattern.len ||
             pattern.data[i + 1] == '.')
         {
            return 0;
         }
      }
      else if (!dnsChar(ch) && i != prefix)
      {
         return 0;
      }
   }
   if (dots < 2 || host.len < prefix + suffix ||
       (wholeLabel && host.len == suffix) ||
       !equalDns(pattern.data, host.data, prefix) ||
       !equalDns(star + 1, host.data + host.len - suffix, suffix))
   {
      return 0;
   }
   for (i = prefix; i < host.len - suffix; i++)
   {
      if (!dnsChar(host.data[i]) &&
          !(host.data[i] == '.' && wholeLabel && (flags & X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS)))
      {
         return 0;
      }
   }
   return 1;
}

static int matchedName(DerView value, char** peername)
{
   if (peername)
   {
      char* copy = (char*)SHARKSSL_OSSL_MALLOC(value.len + 1);
      *peername = copy;
      if (!copy)
      {
         ERR_raise(ERR_LIB_X509, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      memcpy(copy, value.data, value.len);
      copy[value.len] = 0;
   }
   return 1;
}

#if SHARKSSL_ENABLE_CERT_COMMON_NAMES
/* Native attribute values are at most 255 bytes. Even Latin-1 to UTF-8
   fits in twice that space. Keep the ordinary UTF8String view borrowed. */
static int decodeCommonName(U8 tag, DerView* name, U8* utf8)
{
   size_t width, i;
   U8* out = utf8;
   if (name->len > 255)
   {
      return 0;
   }
   if (tag == SHARKSSL_ASN1_UTF8_STRING)
   {
      for (i = 0; i < name->len;)
      {
         U8 ch = name->data[i++];
         unsigned n;
         if (ch < 128)
         {
            continue;
         }
         if (ch < 0xc2 || ch > 0xf4)
         {
            return 0;
         }
         n = ch < 0xe0 ? 1 : (ch < 0xf0 ? 2 : 3);
         if (n > name->len - i || (ch == 0xe0 && name->data[i] < 0xa0) ||
             (ch == 0xed && name->data[i] >= 0xa0) ||
             (ch == 0xf0 && name->data[i] < 0x90) || (ch == 0xf4 && name->data[i] >= 0x90))
         {
            return 0;
         }
         while (n--)
         {
            if ((name->data[i++] & 0xc0) != 0x80)
            {
               return 0;
            }
         }
      }
      return 1;
   }
   switch (tag)
   {
      case SHARKSSL_ASN1_BMP_STRING:
         width = 2;
         break;
      case 0x1c: /* UniversalString */
         width = 4;
         break;
      case SHARKSSL_ASN1_PRINTABLE_STRING:
      case SHARKSSL_ASN1_T61_STRING:
      case SHARKSSL_ASN1_IA5_STRING:
      case 0x12: /* NumericString */
      case 0x1a: /* VisibleString */
         width = 1;
         break;
      default:
         return 0;
   }
   if (name->len % width)
   {
      return 0;
   }
   for (i = 0; i < name->len; )
   {
      size_t j;
      U32 cp = 0;
      for (j = 0; j < width; j++)
      {
         cp = (cp << 8) | name->data[i++];
      }
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
      {
         return 0;
      }
      if (cp < 0x80)
      {
         *out++ = (U8)cp;
         continue;
      }
      if (cp >= 0x10000)
      {
         *out++ = (U8)(0xf0 | (cp >> 18));
         *out++ = (U8)(0x80 | ((cp >> 12) & 63));
      }
      else if (cp >= 0x800)
      {
         *out++ = (U8)(0xe0 | (cp >> 12));
      }
      else
      {
         *out++ = (U8)(0xc0 | (cp >> 6));
      }
      if (cp >= 0x800)
      {
         *out++ = (U8)(0x80 | ((cp >> 6) & 63));
      }
      *out++ = (U8)(0x80 | (cp & 63));
   }
   name->data = utf8;
   name->len = (size_t)(out - utf8);
   return 1;
}

static int checkSubject(DerView der, DerView host, unsigned flags, char** peername)
{
   static const U8 commonNameOID[] = {0x55, 0x04, 0x03};
   DerView rdns, set, attribute, oid, value;
   if (!takeElement(&der, 0x30, &rdns) || der.len)
   {
      return -1;
   }
   while (rdns.len)
   {
      if (!takeElement(&rdns, 0x31, &set) || !set.len)
      {
         return -1;
      }
      while (set.len)
      {
         U8 tag;
         if (!takeElement(&set, 0x30, &attribute) || !takeElement(&attribute, 6, &oid) ||
             !attribute.len)
         {
            return -1;
         }
         tag = attribute.data[0];
         if (!takeElement(&attribute, tag, &value) || attribute.len)
         {
            return -1;
         }
         if (value.len && oid.len == sizeof(commonNameOID) &&
             !memcmp(oid.data, commonNameOID, oid.len))
         {
            U8 utf8[510];
            if (!decodeCommonName(tag, &value, utf8))
            {
               return -1;
            }
            if (matchesDns(value, host, flags))
            {
               return matchedName(value, peername);
            }
         }
      }
   }
   return 0;
}
#endif

static int checkDnsName(DerView names, DerView subject, DerView host,
                        unsigned flags, char** peername)
{
   DerView value;
   DerView match = {NULL, 0};
   int dnsPresent = 0;
   while (names.len)
   {
      U8 tag = names.data[0];
      if ((tag & 0xc0) != 0x80 || !takeElement(&names, tag, &value))
      {
         return -1;
      }
      if (tag == (0x80 | SUBJECTALTNAME_DNSNAME))
      {
         dnsPresent = 1;
         if (!match.data && matchesDns(value, host, flags))
         {
            match = value;
         }
      }
   }
   if (match.data)
   {
      return matchedName(match, peername);
   }
   if ((flags & X509_CHECK_FLAG_NEVER_CHECK_SUBJECT) ||
       (dnsPresent && !(flags & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT)))
   {
      return 0;
   }
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   return checkSubject(subject, host, flags, peername);
   #else
   /* A default-build handshake still has the legacy CN. A standalone
      caller requires typed CNs and passes an empty view in this build. */
   return subject.data ? matchesDns(subject, host, flags) : -1;
   #endif
}

int X509_check_host(X509* cert, const char* name, size_t length,
                    unsigned int flags, char** peername)
{
   DerView names, host;
   DerView subject = {NULL, 0};
   if (!cert || !name)
   {
      return -2;
   }
   if (!length)
   {
      length = strlen(name);
   }
   else
   {
      if (length > 1 && !name[length - 1])
      {
         length--;
      }
      if (memchr(name, 0, length))
      {
         return -2;
      }
   }
   if (!length)
   {
      return 0;
   }
   names.data = (const U8*)(cert + 1);
   names.len = cert->altNamesLen;
   host.data = (const U8*)name;
   host.len = length;
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   subject.data = names.data + names.len;
   subject.len = cert->subjectDERLen;
   #endif
   return checkDnsName(names, subject, host, flags, peername);
}

/* Some resolvers accept shortened, octal or hexadecimal IPv4 forms.
   Route numeric references to the native IP check, which accepts only
   canonical IPv4 and unbracketed IPv6 and compares the binary IP SAN. */
static int isNumericReference(const char* name)
{
   if (strchr(name, ':'))
   {
      return 1;
   }
   while (*name >= '0' && *name <= '9')
   {
      size_t digits;
      if (name[0] == '0' && (name[1] == 'x' || name[1] == 'X'))
      {
         name += 2;
         digits = strspn(name, "0123456789abcdefABCDEF");
      }
      else
      {
         digits = strspn(name, "0123456789");
      }
      if (!digits)
      {
         return 0;
      }
      name += digits;
      if (!*name || (*name == '.' && !name[1]))
      {
         return 1;
      }
      if (*name++ != '.')
      {
         return 0;
      }
   }
   return 0;
}

static int matchesPeerName(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param)
{
   const char* hostname = param->hostname;
   DerView host, names, subject;
   size_t i, labelLen = 0;
   if (info->subjectAltNamesLen && !info->subjectAltNamesPtr)
   {
      return 0;
   }
   host.data = (const U8*)hostname;
   host.len = strlen(hostname);
   if (param->numericHostAsIp && isNumericReference(hostname))
   {
      return sharkSubjectSubjectAltCmp(NULL, 0, info->subjectAltNamesPtr,
                info->subjectAltNamesLen, hostname, (U16)host.len) == 0;
   }
   /* Keep the handshake's DNS label limits. A leading dot asks for a
      subdomain match, as it does for a standalone OpenSSL DNS check. */
   for (i = hostname[0] == '.' ? 1 : 0; i < host.len; i++)
   {
      U8 ch = host.data[i];
      if (ch == '.')
      {
         if (!labelLen)
         {
            return 0;
         }
         labelLen = 0;
      }
      else if ((!dnsChar(ch) && ch != '_') || ++labelLen > 63)
      {
         return 0;
      }
   }
   if (!labelLen)
   {
      return 0;
   }
   names.data = info->subjectAltNamesPtr;
   names.len = info->subjectAltNamesLen;
   #if SHARKSSL_ENABLE_CERT_COMMON_NAMES
   subject.data = info->subjectNameDER;
   subject.len = info->subjectNameDERLen;
   #else
   subject.data = info->subject.commonName;
   subject.len = info->subject.commonNameLen;
   #endif
   return checkDnsName(names, subject, host, param->hostflags, NULL) == 1;
}

int SharkSslOsslX509_checkPeerIdentity(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param)
{
   if (param->hostname && !matchesPeerName(info, param))
   {
      return X509_V_ERR_HOSTNAME_MISMATCH;
   }
   if (param->ipLen)
   {
      DerView names;
      names.data = info->subjectAltNamesPtr;
      names.len = info->subjectAltNamesLen;
      if (!names.data || checkIpAddress(names, param->ip, param->ipLen) != 1)
      {
         return X509_V_ERR_IP_ADDRESS_MISMATCH;
      }
   }
   return X509_V_OK;
}

static int parseIPv4(const char* text, U8* address, int allowPadding)
{
   int i;
   for (i = 0; i < 4; i++)
   {
      unsigned value = 0;
      if (*text < '0' || *text > '9' ||
          (!allowPadding && *text == '0' && text[1] >= '0' && text[1] <= '9'))
      {
         return 0;
      }
      do
      {
         value = value * 10 + (unsigned)(*text++ - '0');
         if (value > 255)
         {
            return 0;
         }
      } while (*text >= '0' && *text <= '9');
      address[i] = (U8)value;
      if (i < 3 && *text++ != '.')
      {
         return 0;
      }
   }
   return *text == 0;
}

static int parseIPv6(const char* text, U8* address, int allowIPv4Padding)
{
   unsigned used = 0;
   U8* gap = NULL;
   if (*text == ':')
   {
      if (*++text != ':')
      {
         return 0;
      }
      gap = address;
      text++;
   }
   while (*text)
   {
      const char* start = text;
      unsigned word = 0;
      if (used == 16)
      {
         return 0;
      }
      while (*text && *text != ':' && *text != '.')
      {
         unsigned char ch = (unsigned char)*text++;
         if (text - start > 4)
         {
            return 0;
         }
         if (ch >= '0' && ch <= '9')
         {
            word = word * 16 + ch - '0';
         }
         else if ((ch | 32) >= 'a' && (ch | 32) <= 'f')
         {
            word = word * 16 + (ch | 32) - 'a' + 10;
         }
         else
         {
            return 0;
         }
      }
      if (*text == '.')
      {
         if (used > 12 || !parseIPv4(start, address + used, allowIPv4Padding))
         {
            return 0;
         }
         used += 4;
         break;
      }
      if (text == start)
      {
         return 0;
      }
      address[used++] = (U8)(word >> 8);
      address[used++] = (U8)word;
      if (!*text)
      {
         break;
      }
      text++;
      if (*text == ':')
      {
         if (gap)
         {
            return 0;
         }
         gap = address + used;
         text++;
      }
      else if (!*text)
      {
         return 0;
      }
   }
   if (gap && used < 16)
   {
      /* Expand the one omitted run of zero words in place. */
      memmove(gap + (16 - used), gap, (size_t)(address + used - gap));
      memset(gap, 0, 16 - used);
      return 1;
   }
   return !gap && used == 16;
}

static U8 parseIpAddress(const char* address, U8 bytes[16], int allowIPv4Padding)
{
   if (!address)
   {
      return 0;
   }
   if (strchr(address, ':'))
   {
      return parseIPv6(address, bytes, allowIPv4Padding) ? 16 : 0;
   }
   return parseIPv4(address, bytes, allowIPv4Padding) ? 4 : 0;
}

int X509_check_ip_asc(X509* cert, const char* address, unsigned int flags)
{
   U8 bytes[16];
   U8 length = parseIpAddress(address, bytes, 0);
   return length ? X509_check_ip(cert, bytes, length, flags) : -2;
}

int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM* param, const char* address)
{
   U8 bytes[16];
   /* Parse zero-padded IPv4 octets as decimal, as OpenSSL does. Callers
      may use this result to select IP SAN verification. */
   U8 length = parseIpAddress(address, bytes, 1);
   if (!param || !length)
   {
      return 0;
   }
   memcpy(param->ip, bytes, length);
   param->ipLen = length;
   return 1;
}

long X509_get_version(const X509* cert)
{
   return cert ? cert->version : -1;
}

const ASN1_INTEGER* X509_get0_serialNumber(const X509* cert)
{
   return cert ? &cert->serial : NULL;
}

const ASN1_TIME* X509_get0_notBefore(const X509* cert)
{
   return cert ? &cert->from : NULL;
}

const ASN1_TIME* X509_get0_notAfter(const X509* cert)
{
   return cert ? &cert->to : NULL;
}

X509_NAME* X509_get_subject_name(const X509* cert)
{
   return cert ? (X509_NAME*)&cert->subject : NULL;
}

X509_NAME* X509_get_issuer_name(const X509* cert)
{
   return cert ? (X509_NAME*)&cert->issuer : NULL;
}

int X509_NAME_entry_count(const X509_NAME* name)
{
   return name ? name->count : 0;
}

int X509_NAME_get_index_by_NID(const X509_NAME* name, int nid, int lastpos)
{
   int i;
   if (nid < NID_commonName || nid > NID_organizationalUnitName)
   {
      return -2;
   }
   if (name)
   {
      for (i = 0; i < name->count; i++)
      {
         if (i > lastpos && name->entries[i].nid == nid)
         {
            return i;
         }
      }
   }
   return -1;
}

X509_NAME_ENTRY* X509_NAME_get_entry(const X509_NAME* name, int position)
{
   return name && position >= 0 && position < name->count ?
      (X509_NAME_ENTRY*)&name->entries[position] : NULL;
}

ASN1_STRING* X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY* entry)
{
   return entry ? (ASN1_STRING*)&entry->value : NULL;
}

int ASN1_STRING_length(const ASN1_STRING* value)
{
   return value ? value->length : 0;
}

const unsigned char* ASN1_STRING_get0_data(const ASN1_STRING* value)
{
   return value ? value->data : NULL;
}
