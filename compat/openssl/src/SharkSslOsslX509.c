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
 *   $Id: SharkSslOsslX509.c 7120 2026-12-07 22:26:12Z wini $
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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#endif
#include <openssl/x509v3.h>
#include <openssl/evp_hash.h>
#include <SharkSslEx.h>
#include <SharkSslASN1.h>

#include "SharkSslOsslDer.h"
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <openssl/cms.h>
#include <SharkSslASN1.h>
#endif

#if SHARKSSL_ENABLE_CERT_X509_METADATA
struct SharkSslOsslAsn1Object
{
   DerView oid;
};
#endif
struct SharkSslOsslX509NameEntry
{
   int nid;
   ASN1_STRING value;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   ASN1_OBJECT object;
   int rdn;
#endif
};
struct SharkSslOsslX509Name
{
   X509_NAME_ENTRY entries[6];
   int count;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_NAME_ENTRY* full;
#endif
#if SHARKSSL_ENABLE_CERT_X509_METADATA
   DerView der;
#endif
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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_EXTENSION* extList;
   int extCount;
#endif
#if SHARKSSL_ENABLE_CERT_DER
   DerView certificate;
#endif
   long version;
   ASN1_INTEGER serial;
   ASN1_TIME from;
   ASN1_TIME to;
   X509_NAME subject;
   X509_NAME issuer;
   SharkSslSANLen altNamesLen;
#if SHARKSSL_ENABLE_CERT_X509_METADATA
   DerView extensions;
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   SharkSslOsslPeerName* peerNames;
   int peerNameCount;
#endif
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   U32 subjectDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   X509_PUBKEY pubkey;
   #endif
};

#if SHARKSSL_OSSL_ENABLE_CMS
SharkSslCertDER SharkSslOsslX509_der(const X509* cert)
{
   SharkSslCertDER der = {NULL, 0};
   if (cert && cert->certificate.len <= 32767)
   {
      der.data = cert->certificate.data;
      der.length = (U16)cert->certificate.len;
   }
   return der;
}
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
static int decodePeerNames(X509* cert);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
static int indexExtensions(X509* cert);
static int setNameTypes(X509_NAME* name);
static int decodeCommonName(U8 tag, DerView* name, U8* utf8);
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
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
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
   #if SHARKSSL_ENABLE_CERT_X509_METADATA
   if ((info->issuerNameDERLen && !info->issuerNameDER) || (info->extensionsDERLen && !info->extensionsDER) ||
       (info->issuerNameDERLen > SIZE_MAX - bytes) || (info->extensionsDERLen > SIZE_MAX - bytes - info->issuerNameDERLen))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   bytes += info->issuerNameDERLen + (size_t)info->extensionsDERLen;
   #endif
   #if SHARKSSL_ENABLE_CERT_SPKI
   if ((leaf || SHARKSSL_OSSL_ENABLE_COMPAT11) && info->subjectPublicKeyInfoDERLen)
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
   #if SHARKSSL_ENABLE_CERT_DER
   if ((info->certificateDERLen && !info->certificateDER) || (info->certificateDERLen > SIZE_MAX - bytes))
   {
      ERR_raise(ERR_LIB_X509, ERR_R_INTERNAL_ERROR);
      return NULL;
   }
   bytes += info->certificateDERLen;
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
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   if (layout.subjectDERLen)
   {
      memcpy(cursor, info->subjectNameDER, layout.subjectDERLen);
      #if SHARKSSL_ENABLE_CERT_X509_METADATA
      layout.subject.der.data = cursor;
      layout.subject.der.len = layout.subjectDERLen;
      #endif
      cursor += layout.subjectDERLen;
   }
   #endif
   #if SHARKSSL_ENABLE_CERT_X509_METADATA
   if (info->issuerNameDERLen)
   {
      memcpy(cursor, info->issuerNameDER, info->issuerNameDERLen);
      layout.issuer.der.data = cursor;
      layout.issuer.der.len = info->issuerNameDERLen;
      cursor += info->issuerNameDERLen;
   }
   if (info->extensionsDERLen)
   {
      memcpy(cursor, info->extensionsDER, info->extensionsDERLen);
      layout.extensions.data = cursor;
      layout.extensions.len = info->extensionsDERLen;
      cursor += info->extensionsDERLen;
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
   #if SHARKSSL_ENABLE_CERT_DER
   if (info->certificateDERLen)
   {
      memcpy(cursor, info->certificateDER, info->certificateDERLen);
      layout.certificate.data = cursor;
      layout.certificate.len = info->certificateDERLen;
   }
   #endif
   *copy = layout;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!indexExtensions(copy) || !setNameTypes(&copy->subject) || !setNameTypes(&copy->issuer))
   {
      X509_free(copy);
      return NULL;
   }
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
   if (!decodePeerNames(copy))
   {
      X509_free(copy);
      return NULL;
   }
#endif
   return copy;
}

#if SHARKSSL_ENABLE_CERT_DER || SHARKSSL_ENABLE_CERT_SPKI || \
    (SHARKSSL_ENABLE_CERT_X509_METADATA && SHARKSSL_OSSL_ENABLE_COMPAT11)
static int encodeDER(const U8* der, size_t length, unsigned char** out)
{
   if (!der || !length || length > INT_MAX)
   {
      ERR_raise(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
   if (out)
   {
      if (*out)
      {
         memcpy(*out, der, length);
         *out += length;
      }
      else
      {
         /* With no caller buffer, i2d returns the allocation base. */
         *out = (unsigned char*)OPENSSL_memdup(der, length);
         if (!*out)
         {
            return -1;
         }
      }
   }
   return (int)length;
}
#endif

#if SHARKSSL_ENABLE_CERT_DER
int i2d_X509(const X509* cert, unsigned char** out)
{
   return encodeDER(cert ? cert->certificate.data : NULL, cert ? cert->certificate.len : 0, out);
}
#endif

#if SHARKSSL_OSSL_HAS_EVP_HASH
int X509_digest(const X509* cert, const EVP_MD* md, unsigned char* out, unsigned int* outLen)
{
   if (!cert || !md || !out)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_PASSED_NULL_PARAMETER);
   }
   #if SHARKSSL_ENABLE_CERT_DER
   if (cert->certificate.len)
   {
      return EVP_Digest(cert->certificate.data, cert->certificate.len, out, outLen, md, NULL);
   }
   #else
   (void)outLen;
   #endif
   return SHARKSSL_OSSL_FAIL(ERR_LIB_X509, ERR_R_UNSUPPORTED);
}
#endif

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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      OPENSSL_free(cert->extList);
      OPENSSL_free(cert->issuer.full);
      OPENSSL_free(cert->subject.full);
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
   return encodeDER(key ? key->der : NULL, key ? (size_t)key->length : 0, out);
   #else
   (void)key;
   (void)out;
   ERR_raise(ERR_LIB_X509, ERR_R_UNSUPPORTED);
   return -1;
   #endif
}


#if SHARKSSL_ENABLE_CERT_X509_METADATA
#if SHARKSSL_OSSL_ENABLE_COMPAT11
const unsigned char* OBJ_get0_data(const ASN1_OBJECT* object)
{
   return object ? object->oid.data : NULL;
}

size_t OBJ_length(const ASN1_OBJECT* object)
{
   return object ? object->oid.len : 0;
}

int i2d_X509_NAME(const X509_NAME* name, unsigned char** out)
{
   return encodeDER(name ? name->der.data : NULL, name ? name->der.len : 0, out);
}
#endif

typedef struct
{
   int count;
   void* entries[1];
} SharkSslOsslExtStack;

static int validOID(DerView oid)
{
   size_t i;
   int first = 1;
   if ((!oid.len) || (oid.data[oid.len - 1] & 0x80))
   {
      return 0;
   }
   for (i = 0; i < oid.len; i++)
   {
      if (first && (0x80 == oid.data[i]))
      {
         return 0;
      }
      first = !(oid.data[i] & 0x80);
   }
   return 1;
}

static GENERAL_NAME* decodeGeneralName(U8 tag, DerView value)
{
   static const U8 tags[] = {0xA0, 0x81, 0x82, 0xA3, 0xA4, 0xA5, 0x86, 0x87, 0x88};
   GENERAL_NAME* name;
   size_t header;
   U8* bytes;
   int type = tag & 0x1F;

   if (((size_t)type >= sizeof(tags)) || (tag != tags[type]) || (value.len > INT_MAX) ||
       ((GEN_IPADD == type) && (value.len != 4) && (value.len != 16)) ||
       ((GEN_RID == type) && !validOID(value)))
   {
      return NULL;
   }
   header = (GEN_DIRNAME == type) ? sizeof(X509_NAME) :
            ((GEN_RID == type) ? sizeof(ASN1_OBJECT) : sizeof(ASN1_STRING));
   if (value.len >= SIZE_MAX - sizeof(*name) - header)
   {
      return NULL;
   }
   name = (GENERAL_NAME*)OPENSSL_zalloc(sizeof(*name) + header + value.len + 1);
   if (name)
   {
      name->type = type;
      bytes = (U8*)(name + 1) + header;
      memcpy(bytes, value.data, value.len);
      if (GEN_DIRNAME == type)
      {
         name->d.directoryName = (X509_NAME*)(name + 1);
         name->d.directoryName->der.data = bytes;
         name->d.directoryName->der.len = value.len;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
         if (!setNameTypes(name->d.directoryName))
         {
            GENERAL_NAME_free(name);
            return NULL;
         }
#endif
      }
      else if (GEN_RID == type)
      {
         name->d.registeredID = (ASN1_OBJECT*)(name + 1);
         name->d.registeredID->oid.data = bytes;
         name->d.registeredID->oid.len = value.len;
      }
      else if ((GEN_EMAIL == type) || (GEN_DNS == type) || (GEN_URI == type) || (GEN_IPADD == type))
      {
         name->d.ia5 = (ASN1_STRING*)(name + 1);
#if SHARKSSL_OSSL_ENABLE_COMPAT11
         name->d.ia5->type = GEN_IPADD == type ? SHARKSSL_ASN1_OCTET_STRING : SHARKSSL_ASN1_IA5_STRING;
#endif
         name->d.ia5->data = bytes;
         name->d.ia5->length = (int)value.len;
      }
   }
   return name;
}

static POLICYINFO* decodePolicy(DerView policy)
{
   POLICYINFO* info;
   DerView oid, qualifiers, qualifier, id, any;
   if (!takeElement(&policy, SHARKSSL_ASN1_OID, &oid) || !validOID(oid))
   {
      return NULL;
   }
   if (policy.len)
   {
      if (!takeElement(&policy, 0x30, &qualifiers) || policy.len || !qualifiers.len)
      {
         return NULL;
      }
      while (qualifiers.len)
      {
         if (!takeElement(&qualifiers, 0x30, &qualifier) || !takeElement(&qualifier, SHARKSSL_ASN1_OID, &id) ||
             !validOID(id) || !qualifier.len || !takeElement(&qualifier, qualifier.data[0], &any) || qualifier.len)
         {
            return NULL;
         }
      }
   }
   if (oid.len > SIZE_MAX - sizeof(*info) - sizeof(*info->policyid))
   {
      return NULL;
   }
   info = (POLICYINFO*)OPENSSL_malloc(sizeof(*info) + sizeof(*info->policyid) + oid.len);
   if (info)
   {
      info->policyid = (ASN1_OBJECT*)(info + 1);
      info->policyid->oid.data = (const U8*)(info->policyid + 1);
      info->policyid->oid.len = oid.len;
      memcpy(info->policyid + 1, oid.data, oid.len);
   }
   return info;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
static ASN1_OBJECT* copyOid(DerView oid);
static SharkSslOsslExtStack* decodeList(DerView list, int nid);

int GENERAL_NAME_print(BIO* bio, const GENERAL_NAME* name)
{
   static const char* const labels[] = {"othername:", "email:", "DNS:", "X400Name:",
      "DirName:", "EdiPartyName:", "URI:", "IP Address:", "Registered ID:"};
   if (!bio || !name || name->type < GEN_OTHERNAME || name->type > GEN_RID ||
       BIO_puts(bio, labels[name->type]) <= 0) return 0;
   switch (name->type)
   {
      case GEN_EMAIL:
      case GEN_DNS:
      case GEN_URI:
         return BIO_write(bio, name->d.ia5->data, name->d.ia5->length) == name->d.ia5->length;
      case GEN_DIRNAME:
      {
         char* dn = X509_NAME_oneline(name->d.directoryName, NULL, 0);
         int ok = dn && BIO_puts(bio, dn) >= 0;
         OPENSSL_free(dn);
         return ok;
      }
      case GEN_RID:
      {
         int n = OBJ_obj2txt(NULL, 0, name->d.registeredID, 0);
         char* text = n > 0 && n < INT_MAX ? OPENSSL_malloc((size_t)n + 1) : NULL;
         int ok = text && OBJ_obj2txt(text, n + 1, name->d.registeredID, 0) == n &&
                  BIO_write(bio, text, n) == n;
         OPENSSL_free(text);
         return ok;
      }
      case GEN_IPADD:
      {
         const ASN1_STRING* ip = name->d.iPAddress;
         if (!ip || (ip->length != 4 && ip->length != 16)) return 0;
         for (int i = 0; i < ip->length;)
         {
            char part[8];
            int n;
            if (ip->length == 4)
            {
               n = snprintf(part, sizeof(part), "%s%u", i ? "." : "", (unsigned)ip->data[i]);
               ++i;
            }
            else
            {
               n = snprintf(part, sizeof(part), "%s%X", i ? ":" : "",
                            ((unsigned)ip->data[i] << 8) | ip->data[i+1]);
               i += 2;
            }
            if (n <= 0 || BIO_write(bio, part, n) != n) return 0;
         }
         return 1;
      }
      default:
         return BIO_puts(bio, "<unsupported>") > 0;
   }
}

static void releaseAccess(ACCESS_DESCRIPTION* access)
{
   if (access)
   {
      ASN1_OBJECT_free(access->method);
      GENERAL_NAME_free(access->location);
      OPENSSL_free(access);
   }
}

static ACCESS_DESCRIPTION* decodeAccess(DerView item)
{
   DerView oid, value;
   if (!takeElement(&item, 6, &oid) || !item.len)
      return NULL;
   U8 tag = item.data[0];
   if (!takeElement(&item, tag, &value) || item.len)
      return NULL;
   ACCESS_DESCRIPTION* access = OPENSSL_zalloc(sizeof(*access));
   if (access)
   {
      access->method = copyOid(oid);
      access->location = decodeGeneralName(tag, value);
      if (!access->method || !access->location)
      {
         releaseAccess(access);
         return NULL;
      }
   }
   return access;
}

static void releasePoint(DIST_POINT* point)
{
   if (point)
   {
      if (point->distpoint)
         GENERAL_NAMES_free(point->distpoint->name.fullname);
      GENERAL_NAMES_free(point->CRLissuer);
      OPENSSL_free(point->reasons);
      OPENSSL_free(point);
   }
}

static DIST_POINT* decodePoint(DerView item)
{
   DerView name, values;
   DIST_POINT* point = OPENSSL_zalloc(sizeof(*point) + sizeof(DIST_POINT_NAME));
   if (!point) return NULL;
   if (item.len && item.data[0] == 0xa0)
   {
      if (!takeElement(&item, 0xa0, &name) || !takeElement(&name, 0xa0, &values) || name.len)
         goto invalid;
      point->distpoint = (DIST_POINT_NAME*)(point + 1);
      point->distpoint->name.fullname = (GENERAL_NAMES*)decodeList(values, NID_subject_alt_name);
      if (!point->distpoint->name.fullname) goto invalid;
   }
   if (item.len && item.data[0] == 0x81)
   {
      if (!takeElement(&item, 0x81, &values) || values.len < 2 || values.len > 3 || values.data[0] > 7)
         goto invalid;
      point->reasons = OPENSSL_zalloc(sizeof(*point->reasons) + values.len - 1);
      if (!point->reasons) goto invalid;
      point->reasons->data = (U8*)(point->reasons + 1);
      point->reasons->length = (int)values.len - 1;
      point->reasons->type = V_ASN1_BIT_STRING;
      memcpy(point->reasons + 1, values.data + 1, values.len - 1);
   }
   if (item.len && item.data[0] == 0xa2)
   {
      if (!takeElement(&item, 0xa2, &values) ||
          !(point->CRLissuer = (GENERAL_NAMES*)decodeList(values, NID_subject_alt_name)))
         goto invalid;
   }
   if (!item.len && (point->distpoint || point->CRLissuer)) return point;
invalid:
   releasePoint(point);
   return NULL;
}

static void freeExtEntries(SharkSslOsslExtStack* stack, int nid)
{
   if (stack)
   {
      while (stack->count)
      {
         void* entry = stack->entries[--stack->count];
         if (nid == NID_info_access) releaseAccess(entry);
         else if (nid == NID_crl_distribution_points) releasePoint(entry);
         else if (nid == NID_subject_alt_name) GENERAL_NAME_free(entry);
         else OPENSSL_free(entry);
      }
      OPENSSL_free(stack);
   }
}
int sk_ACCESS_DESCRIPTION_num(const AUTHORITY_INFO_ACCESS* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
ACCESS_DESCRIPTION* sk_ACCESS_DESCRIPTION_value(const AUTHORITY_INFO_ACCESS* list, int index)
{
   return index >= 0 && index < sk_ACCESS_DESCRIPTION_num(list) ?
      ((const SharkSslOsslExtStack*)list)->entries[index] : NULL;
}
void AUTHORITY_INFO_ACCESS_free(AUTHORITY_INFO_ACCESS* list)
{
   freeExtEntries((SharkSslOsslExtStack*)list, NID_info_access);
}
int sk_DIST_POINT_num(const CRL_DIST_POINTS* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
DIST_POINT* sk_DIST_POINT_value(const CRL_DIST_POINTS* list, int index)
{
   return index >= 0 && index < sk_DIST_POINT_num(list) ?
      ((const SharkSslOsslExtStack*)list)->entries[index] : NULL;
}
void CRL_DIST_POINTS_free(CRL_DIST_POINTS* list)
{
   freeExtEntries((SharkSslOsslExtStack*)list, NID_crl_distribution_points);
}
#endif
static SharkSslOsslExtStack* decodeList(DerView list, int nid)
{
   SharkSslOsslExtStack* stack;
   DerView scan, item;
   size_t count = 0;
   if (!list.len)
   {
      return NULL;
   }
   scan = list;
   while (scan.len)
   {
      if (!takeElement(&scan, scan.data[0], &item))
      {
         return NULL;
      }
      count++;
   }
   if ((count > INT_MAX) || (count > (SIZE_MAX - sizeof(*stack)) / sizeof(void*)))
   {
      return NULL;
   }
   stack = (SharkSslOsslExtStack*)OPENSSL_malloc(sizeof(*stack) + (count - 1) * sizeof(void*));
   if (stack)
   {
      stack->count = 0;
      while (list.len)
      {
         U8 tag = list.data[0];
         void* entry = NULL;
         if (takeElement(&list, tag, &item))
         {
            if (NID_subject_alt_name == nid)
            {
               entry = decodeGeneralName(tag, item);
            }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
            else if (nid == NID_ext_key_usage && tag == 6) { entry = copyOid(item); }
            else if (nid == NID_info_access && tag == 0x30) { entry = decodeAccess(item); }
            else if (nid == NID_crl_distribution_points && tag == 0x30) { entry = decodePoint(item); }
#endif
            else if (nid == NID_certificate_policies && 0x30 == tag)
            {
               entry = decodePolicy(item);
            }
         }
         if (!entry)
         {
#if SHARKSSL_OSSL_ENABLE_COMPAT11
            freeExtEntries(stack, nid);
#else
            while (stack->count)
            {
               OPENSSL_free(stack->entries[--stack->count]);
            }
            OPENSSL_free(stack);
#endif
            return NULL;
         }
         stack->entries[stack->count++] = entry;
      }
   }
   return stack;
}

void* X509_get_ext_d2i(const X509* cert, int nid, int* critical, int* index)
{
   DerView extensions, extension, oid, value, found = {NULL, 0};
   int previous = index ? *index : -1;
   int position = 0;
   U8 arc;
   if (critical)
   {
      *critical = -1;
   }
   if (index)
   {
      *index = -1;
   }
   if (!cert || ((nid != NID_subject_alt_name) && (nid != NID_certificate_policies)
#if SHARKSSL_OSSL_ENABLE_COMPAT11
       && nid != NID_key_usage && nid != NID_ext_key_usage && nid != NID_info_access && nid != NID_crl_distribution_points
#endif
       ))
   {
      return NULL;
   }
   arc = (NID_subject_alt_name == nid) ? SHARKSSL_OID_JIIT_DS_CERTEXT_SUBJALTNAMES : SHARKSSL_OID_JIIT_DS_CERTEXT_CERTPOLICIES;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (nid == NID_key_usage) { arc = 15; }
   if (nid == NID_crl_distribution_points) { arc = 31; }
   if (nid == NID_ext_key_usage) { arc = 37; }
#endif
   extensions = cert->extensions;
   while (extensions.len)
   {
      if (!takeElement(&extensions, 0x30, &extension) || !takeElement(&extension, SHARKSSL_ASN1_OID, &oid))
      {
         return NULL;
      }
      int matches = oid.len == 3 && SHARKSSL_OID_JIIT_DS == oid.data[0] &&
                    SHARKSSL_OID_JIIT_DS_CERTEXT == oid.data[1] && arc == oid.data[2];
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      if (nid == NID_info_access)
         matches = oid.len == 8 && !memcmp(oid.data, "\x2b\x06\x01\x05\x05\x07\x01\x01", 8);
#endif
      if (position > previous && matches)
      {
         int flag = 0;
         if (found.data)
         {
            if (critical)
            {
               *critical = -2;
            }
            return NULL;
         }
         if (extension.len && (SHARKSSL_ASN1_BOOLEAN == extension.data[0]))
         {
            if (!takeElement(&extension, SHARKSSL_ASN1_BOOLEAN, &value) || (1 != value.len) ||
                ((value.data[0] != 0) && (value.data[0] != 0xFF)))
            {
               return NULL;
            }
            flag = (value.data[0] != 0);
         }
         if (!takeElement(&extension, SHARKSSL_ASN1_OCTET_STRING, &found) || extension.len)
         {
            return NULL;
         }
         if (critical)
         {
            *critical = flag;
         }
         if (index)
         {
            *index = position;
            break;
         }
      }
      position++;
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (found.data && nid == NID_key_usage)
   {
      DerView bits;
      if (!takeElement(&found, 3, &bits) || found.len || bits.len < 2 || bits.data[0] > 7 || bits.len > INT_MAX ||
          (bits.data[bits.len-1] & ((1u << bits.data[0])-1u))) { return NULL; }
      ASN1_BIT_STRING* copy = OPENSSL_malloc(sizeof(*copy) + bits.len-1);
      if (copy)
      {
         copy->type = V_ASN1_BIT_STRING;
         copy->data = (const U8*)(copy + 1);
         copy->length = (int)bits.len - 1;
         memcpy(copy + 1, bits.data + 1, (size_t)copy->length);
      }
      return copy;
   }
#endif
   DerView list;
   return found.data && takeElement(&found, 0x30, &list) && !found.len ? decodeList(list, nid) : NULL;
}

int sk_GENERAL_NAME_num(const GENERAL_NAMES* names)
{
   return names ? ((const SharkSslOsslExtStack*)names)->count : -1;
}

GENERAL_NAME* sk_GENERAL_NAME_value(const GENERAL_NAMES* names, int index)
{
   const SharkSslOsslExtStack* stack = (const SharkSslOsslExtStack*)names;
   return (stack && (index >= 0) && (index < stack->count)) ? (GENERAL_NAME*)stack->entries[index] : NULL;
}

void GENERAL_NAME_free(GENERAL_NAME* name)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (name && name->type == GEN_DIRNAME)
      OPENSSL_free(name->d.directoryName->full);
#endif
   OPENSSL_free(name);
}

void sk_GENERAL_NAME_pop_free(GENERAL_NAMES* names, void (*release)(GENERAL_NAME*))
{
   SharkSslOsslExtStack* stack = (SharkSslOsslExtStack*)names;
   if (stack && release)
   {
      while (stack->count)
      {
         release((GENERAL_NAME*)stack->entries[--stack->count]);
      }
   }
   OPENSSL_free(stack);
}

void GENERAL_NAMES_free(GENERAL_NAMES* names)
{
   sk_GENERAL_NAME_pop_free(names, GENERAL_NAME_free);
}

int sk_POLICYINFO_num(const CERTIFICATEPOLICIES* policies)
{
   return policies ? ((const SharkSslOsslExtStack*)policies)->count : -1;
}

POLICYINFO* sk_POLICYINFO_value(const CERTIFICATEPOLICIES* policies, int index)
{
   const SharkSslOsslExtStack* stack = (const SharkSslOsslExtStack*)policies;
   return (stack && (index >= 0) && (index < stack->count)) ? (POLICYINFO*)stack->entries[index] : NULL;
}

void POLICYINFO_free(POLICYINFO* policy)
{
   OPENSSL_free(policy);
}

void sk_POLICYINFO_pop_free(CERTIFICATEPOLICIES* policies, void (*release)(POLICYINFO*))
{
   SharkSslOsslExtStack* stack = (SharkSslOsslExtStack*)policies;
   if (stack && release)
   {
      while (stack->count)
      {
         release((POLICYINFO*)stack->entries[--stack->count]);
      }
   }
   OPENSSL_free(stack);
}

void CERTIFICATEPOLICIES_free(CERTIFICATEPOLICIES* policies)
{
   sk_POLICYINFO_pop_free(policies, POLICYINFO_free);
}

/* X.690 encodes each OID arc in base 128. Use decimal digits so a long arc
 * can be printed without truncating it to a machine integer. */
static int oidText(DerView oid, char* buffer, int size)
{
   U8 local[32], *digits = local;
   size_t start = 0, end, used, i, j;
   int count = 0;
   if (buffer && (size > 0))
   {
      buffer[0] = 0;
   }
   if (!validOID(oid) || (oid.len > 586)) /* Same 4096-bit conversion bound as OpenSSL. */
   {
      return -1;
   }
   while (start < oid.len)
   {
      end = start;
      while (oid.data[end++] & 0x80)
      {
      }
      if ((end - start) * 3 > sizeof(local))
      {
         digits = (U8*)OPENSSL_malloc((end - start) * 3);
         if (!digits)
         {
            return -1;
         }
      }
      digits[0] = 0;
      used = 1;
      for (i = start; i < end; i++)
      {
         unsigned carry = oid.data[i] & 0x7F;
         for (j = 0; j < used; j++)
         {
            carry += 128 * digits[j];
            digits[j] = (U8)(carry % 10);
            carry /= 10;
         }
         while (carry)
         {
            digits[used++] = (U8)(carry % 10);
            carry /= 10;
         }
      }
      if (!start)
      {
         int first = (end == 1) ? (oid.data[0] < 40 ? 0 : (oid.data[0] < 80 ? 1 : 2)) : 2;
         int subtract = 4 * first; /* Subtract 40 * first from the combined arc. */
         if (buffer && (size > 1))
         {
            buffer[0] = (char)('0' + first);
         }
         count++;
         for (j = 1; subtract; j++)
         {
            if (digits[j] >= subtract)
            {
               digits[j] = (U8)(digits[j] - subtract);
               subtract = 0;
            }
            else
            {
               digits[j] = (U8)(digits[j] + 10 - subtract);
               subtract = 1;
            }
         }
         while ((used > 1) && !digits[used - 1])
         {
            used--;
         }
      }
      if (buffer && (size > 0) && (count < size - 1))
      {
         buffer[count] = '.';
      }
      count++;
      while (used)
      {
         used--;
         if (buffer && (size > 0) && (count < size - 1))
         {
            buffer[count] = (char)('0' + digits[used]);
         }
         count++;
      }
      if (digits != local)
      {
         OPENSSL_free(digits);
         digits = local;
      }
      start = end;
   }
   if (buffer && (size > 0))
   {
      buffer[(count < size) ? count : size - 1] = 0;
   }
   return count;
}

static const char* attributeName(DerView oid)
{
   static const U8 emailAddress[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 1};
   static const U8 pilot[] = {9, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 100, 1};
   if ((3 == oid.len) && (0x55 == oid.data[0]) && (4 == oid.data[1]))
   {
      switch (oid.data[2])
      {
         case 3: return "CN";
         case 4: return "SN";
         case 5: return "serialNumber";
         case 6: return "C";
         case 7: return "L";
         case 8: return "ST";
         case 9: return "street";
         case 10: return "O";
         case 11: return "OU";
         case 12: return "title";
         case 17: return "postalCode";
         case 42: return "GN";
         case 46: return "dnQualifier";
         default: break;
      }
   }
   else if ((sizeof(emailAddress) == oid.len) && !memcmp(oid.data, emailAddress, sizeof(emailAddress)))
   {
      return "emailAddress";
   }
   else if ((sizeof(pilot) + 1 == oid.len) && !memcmp(oid.data, pilot, sizeof(pilot)))
   {
      if (1 == oid.data[sizeof(pilot)])
      {
         return "UID";
      }
      if (25 == oid.data[sizeof(pilot)])
      {
         return "DC";
      }
   }
   return NULL;
}

#if SHARKSSL_OSSL_ENABLE_COMPAT11
/* Static ASN.1 objects carry their DER content without an enclosing tag. */
static const struct
{
   int nid;
   const char *sn, *ln;
   ASN1_OBJECT object;
} namedObjects[] = {
    {NID_info_access, "authorityInfoAccess", "Authority Information Access", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x01\x01", 8}}},
    {NID_ad_OCSP, "OCSP", "OCSP", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x30\x01", 8}}},
    {NID_ad_ca_issuers, "caIssuers", "CA Issuers", {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x30\x02", 8}}},
    {NID_crl_distribution_points, "crlDistributionPoints", "X509v3 CRL Distribution Points", {{(const U8*)"\x55\x1d\x1f", 3}}},
#if SHARKSSL_OSSL_ENABLE_CMS_READER
    {NID_pkcs7_signed, "pkcs7-signedData", "pkcs7-signedData", {{sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)}}},
#endif
    {13, "CN", "commonName", {{(const U8*)"\x55\x04\x03", 3}}},
    {14, "C", "countryName", {{(const U8*)"\x55\x04\x06", 3}}},
    {15, "L", "localityName", {{(const U8*)"\x55\x04\x07", 3}}},
    {16, "ST", "stateOrProvinceName", {{(const U8*)"\x55\x04\x08", 3}}},
    {17, "O", "organizationName", {{(const U8*)"\x55\x04\x0a", 3}}},
    {18, "OU", "organizationalUnitName", {{(const U8*)"\x55\x04\x0b", 3}}},
    {48, "emailAddress", "emailAddress", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01", 9}}},
    {100, "SN", "surname", {{(const U8*)"\x55\x04\x04", 3}}},
    {391, "DC", "domainComponent", {{(const U8*)"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19", 10}}},
    {458, "UID", "userId", {{(const U8*)"\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01", 10}}},
    {129,
     "serverAuth",
     "TLS Web Server Authentication",
     {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x03\x01", 8}}},
    {130,
     "clientAuth",
     "TLS Web Client Authentication",
     {{(const U8*)"\x2b\x06\x01\x05\x05\x07\x03\x02", 8}}},
    {83, "keyUsage", "X509v3 Key Usage", {{(const U8*)"\x55\x1d\x0f", 3}}},
    {126, "extendedKeyUsage", "X509v3 Extended Key Usage", {{(const U8*)"\x55\x1d\x25", 3}}},
    {85, "subjectAltName", "X509v3 Subject Alternative Name", {{(const U8*)"\x55\x1d\x11", 3}}},
    {64, "SHA1", "sha1", {{(const U8*)"\x2b\x0e\x03\x02\x1a", 5}}},
    {672, "SHA256", "sha256", {{(const U8*)"\x60\x86\x48\x01\x65\x03\x04\x02\x01", 9}}},
    {415, "prime256v1", "secp256r1", {{(const U8*)"\x2a\x86\x48\xce\x3d\x03\x01\x07", 8}}},
    {408, "id-ecPublicKey", "EC", {{(const U8*)"\x2a\x86\x48\xce\x3d\x02\x01", 7}}},
    {6, "rsaEncryption", "RSA", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", 9}}},
    {794, "ecdsa-with-SHA256", "ecdsa-with-SHA256", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x02", 8}}},
    {795, "ecdsa-with-SHA384", "ecdsa-with-SHA384", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x03", 8}}},
    {796, "ecdsa-with-SHA512", "ecdsa-with-SHA512", {{(const U8*)"\x2a\x86\x48\xce\x3d\x04\x03\x04", 8}}},
    {668, "RSA-SHA256", "sha256WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", 9}}},
    {669, "RSA-SHA384", "sha384WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c", 9}}},
    {670, "RSA-SHA512", "sha512WithRSAEncryption", {{(const U8*)"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d", 9}}},
};
/* The native DN stores the bytes of six common attributes. Recover their
   string types from the signed DER before exposing them through ASN1_STRING. */
static int setNameTypes(X509_NAME* name)
{
   DerView data = name->der, rdns, rdn, field, value;
   if (!data.len)
   {
      return !name->count;
   }
   if (!takeElement(&data, 0x30, &rdns) || data.len)
   {
      return 0;
   }
   DerView scan = rdns;
   int count = 0;
   while (scan.len)
   {
      if (!takeElement(&scan, 0x31, &rdn) || !rdn.len)
         return 0;
      while (rdn.len)
      {
         if (!takeElement(&rdn, 0x30, &field) || count == INT_MAX)
            return 0;
         ++count;
      }
   }
   name->count = 0;
   if (count && !(name->full = OPENSSL_zalloc((size_t)count * sizeof(*name->full))))
      return 0;
   int set = 0;
   while (rdns.len)
   {
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return 0;
      }
      while (rdn.len)
      {
         X509_NAME_ENTRY* entry = &name->full[name->count++];
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, 6, &entry->object.oid) ||
             !validOID(entry->object.oid) || !field.len)
         {
            return 0;
         }
         U8 tag = field.data[0];
         if (!takeElement(&field, tag, &value) || field.len)
         {
            return 0;
         }
         entry->nid = OBJ_obj2nid(&entry->object);
         entry->rdn = set;
         entry->value.type = tag;
         entry->value.data = value.data;
         entry->value.length = (int)value.len;
      }
      ++set;
   }
   return 1;
}
struct SharkSslOsslExtension
{
   DerView oid, data;
};
static int indexExtensions(X509* cert)
{
   DerView scan = cert->extensions, ext, oid, data, flag;
   int count = 0;
   if (cert->extList || !scan.len)
   {
      return 1;
   }
   while (scan.len)
   {
      if (!takeElement(&scan, 0x30, &ext) || count == INT_MAX)
      {
         return 0;
      }
      ++count;
   }
   if ((size_t)count > SIZE_MAX / sizeof(X509_EXTENSION))
   {
      return 0;
   }
   X509_EXTENSION* entries = OPENSSL_zalloc((size_t)count * sizeof(*entries));
   if (!entries)
   {
      return 0;
   }
   scan = cert->extensions;
   for (int i = 0; i < count; ++i)
   {
      if (!takeElement(&scan, 0x30, &ext) || !takeElement(&ext, 6, &oid) ||
          (ext.len && ext.data[0] == 1 &&
           (!takeElement(&ext, 1, &flag) || flag.len != 1 || (flag.data[0] != 0 && flag.data[0] != 0xff))) ||
          !takeElement(&ext, 4, &data) || ext.len)
      {
         OPENSSL_free(entries);
         return 0;
      }
      entries[i].oid = oid;
      entries[i].data = data;
   }
   cert->extList = entries;
   cert->extCount = count;
   return 1;
}
X509_EXTENSION* X509_get_ext(const X509* cert, int index)
{
   return cert && index >= 0 && index < cert->extCount ? &cert->extList[index] : NULL;
}
int X509_get_ext_by_NID(const X509* cert, int nid, int previous)
{
   if (!cert || !nid || previous == INT_MAX)
   {
      return -1;
   }
   for (int i = previous < 0 ? 0 : previous + 1; i < cert->extCount; ++i)
   {
      ASN1_OBJECT obj = {cert->extList[i].oid};
      if (OBJ_obj2nid(&obj) == nid)
      {
         return i;
      }
   }
   return -1;
}
int X509V3_EXT_print(BIO* bio, X509_EXTENSION* ext, unsigned long flags, int indent)
{
   if (!bio || !ext || flags || indent < 0)
   {
      return 0;
   }
   ASN1_OBJECT obj = {ext->oid};
   DerView data = ext->data, list, oid;
   if (OBJ_obj2nid(&obj) != NID_ext_key_usage || !takeElement(&data, 0x30, &list) || data.len)
   {
      return 0;
   }
   while (indent-- > 0)
   {
      if (BIO_write(bio, " ", 1) != 1)
      {
         return 0;
      }
   }
   while (list.len)
   {
      char text[96];
      if (!takeElement(&list, 6, &oid))
      {
         return 0;
      }
      obj.oid = oid;
      int n = OBJ_obj2txt(text, sizeof(text), &obj, 0);
      if (n <= 0 || n >= (int)sizeof(text) || BIO_write(bio, text, n) != n ||
          (list.len && BIO_write(bio, ", ", 2) != 2))
      {
         return 0;
      }
   }
   return 1;
}
static const ASN1_OBJECT* objectByNid(int nid)
{
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return &namedObjects[i].object;
      }
   }
   return NULL;
}
static const char* longName(const ASN1_OBJECT* obj)
{
   int nid = OBJ_obj2nid(obj);
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return namedObjects[i].ln;
      }
   }
   return NULL;
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
const ASN1_OBJECT* SharkSslOssl_CMS_get0_type(const struct SharkSslOsslCmsInfo* cms)
{
   static const ASN1_OBJECT type = {{sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)}};
   return cms ? &type : NULL;
}
#endif
ASN1_OBJECT* OBJ_nid2obj(int nid)
{
   return (ASN1_OBJECT*)objectByNid(nid);
}

const char* OBJ_nid2ln(int nid)
{
   /* Key-exchange and authentication identifiers have no encoded OID. */
   switch (nid)
   {
      case NID_kx_any: return "kx-any";
      case NID_kx_dhe: return "kx-dhe";
      case NID_kx_ecdhe: return "kx-ecdhe";
      case NID_auth_any: return "auth-any";
      case NID_auth_rsa: return "auth-rsa";
      case NID_auth_ecdsa: return "auth-ecdsa";
      case NID_aes_128_gcm: return "aes-128-gcm";
      case NID_aes_256_gcm: return "aes-256-gcm";
      case NID_chacha20_poly1305: return "chacha20-poly1305";
   }
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      if (nid == namedObjects[i].nid)
         return namedObjects[i].ln;
   return NULL;
}

const char* OBJ_nid2sn(int nid)
{
   for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
   {
      if (namedObjects[i].nid == nid)
      {
         return namedObjects[i].sn;
      }
   }
   return NULL;
}
int OBJ_obj2nid(const ASN1_OBJECT* obj)
{
   if (obj)
   {
      for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      {
         DerView oid = namedObjects[i].object.oid;
         if (oid.len == obj->oid.len && !memcmp(oid.data, obj->oid.data, oid.len))
         {
            return namedObjects[i].nid;
         }
      }
   }
   return NID_undef;
}
int OBJ_txt2nid(const char* text)
{
   if (text)
   {
      for (size_t i = 0; i < sizeof(namedObjects) / sizeof(namedObjects[0]); ++i)
      {
         char numeric[64];
         if (!strcmp(text, namedObjects[i].sn) || !strcmp(text, namedObjects[i].ln) ||
             (oidText(namedObjects[i].object.oid, numeric, sizeof(numeric)) > 0 && !strcmp(text, numeric)))
         {
            return namedObjects[i].nid;
         }
      }
   }
   return NID_undef;
}
static ASN1_OBJECT* copyOid(DerView oid)
{
   ASN1_OBJECT* obj;
   if (!validOID(oid) || oid.len > SIZE_MAX - sizeof(*obj))
   {
      return NULL;
   }
   obj = OPENSSL_malloc(sizeof(*obj) + oid.len);
   if (obj)
   {
      obj->oid.data = (const U8*)(obj + 1);
      obj->oid.len = oid.len;
      memcpy(obj + 1, oid.data, oid.len);
   }
   return obj;
}
ASN1_OBJECT* OBJ_txt2obj(const char* text, int numeric)
{
   const ASN1_OBJECT* obj =
       !text || (numeric && (*text < '0' || *text > '9')) ? NULL : objectByNid(OBJ_txt2nid(text));
   return obj ? copyOid(obj->oid) : NULL;
}
void ASN1_OBJECT_free(ASN1_OBJECT* obj)
{
   if (obj && obj != objectByNid(OBJ_obj2nid(obj)))
   {
      OPENSSL_free(obj);
   }
}
ASN1_OBJECT* X509_NAME_ENTRY_get_object(const X509_NAME_ENTRY* entry)
{
   if (entry && entry->object.oid.data)
      return (ASN1_OBJECT*)&entry->object;
   return entry ? (ASN1_OBJECT*)objectByNid(entry->nid) : NULL;
}
int X509_NAME_ENTRY_set(const X509_NAME_ENTRY* entry)
{
   return entry ? entry->rdn : -1;
}
int X509_NAME_get_index_by_OBJ(const X509_NAME* name, const ASN1_OBJECT* obj, int previous)
{
   if (!name || !obj || previous >= name->count - 1) return -1;
   for (int i = previous < 0 ? 0 : previous + 1; i < name->count; ++i)
   {
      const ASN1_OBJECT* candidate = X509_NAME_ENTRY_get_object(X509_NAME_get_entry(name, i));
      if (candidate && obj->oid.len == candidate->oid.len &&
          !memcmp(obj->oid.data, candidate->oid.data, obj->oid.len))
         return i;
   }
   return -1;
}
int ASN1_STRING_to_UTF8(unsigned char** out, const ASN1_STRING* value)
{
   U8 utf8[510];
   if (!out || !value || value->length < 0 || !value->data)
   {
      return -1;
   }
   DerView decoded = {value->data, (size_t)value->length};
   if (!decodeCommonName(value->type, &decoded, utf8))
   {
      return -1;
   }
   U8* text = OPENSSL_malloc(decoded.len + 1);
   if (!text)
   {
      return -1;
   }
   memcpy(text, decoded.data, decoded.len);
   text[decoded.len] = 0;
   *out = text;
   return (int)decoded.len;
}
static size_t derHeader(U8* out, U8 tag, size_t length)
{
   size_t n = 0;
   out[0] = tag;
   if (length < 128)
   {
      out[1] = (U8)length;
      return 2;
   }
   for (size_t value = length; value; value >>= 8) ++n;
   out[1] = (U8)(0x80 | n);
   for (size_t i = n; i; --i)
   {
      out[1 + i] = (U8)length;
      length >>= 8;
   }
   return n + 2;
}

static int printHex(BIO* bio, unsigned char byte)
{
   static const char digits[] = "0123456789ABCDEF";
   char pair[] = {digits[byte >> 4], digits[byte & 15]};
   return BIO_write(bio, pair, 2) == 2;
}

static int printRfcName(BIO* bio, const X509_NAME* name, int indent)
{
   int written = indent;
   while (indent-- > 0)
      if (BIO_write(bio, " ", 1) != 1) return -1;
   for (int i = name->count - 1; i >= 0; --i)
   {
      const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, i);
      int nid = entry->nid;
      char numeric[96];
      const char* label = OBJ_nid2sn(nid);
      if (!label)
      {
         int n = oidText(entry->object.oid, numeric, sizeof(numeric));
         if (n <= 0 || n >= (int)sizeof(numeric)) return -1;
         label = numeric;
      }
      if (i != name->count - 1)
      {
         char sep = entry->rdn == X509_NAME_get_entry(name, i + 1)->rdn ? '+' : ',';
         if (BIO_write(bio, &sep, 1) != 1) return -1;
         ++written;
      }
      int len = (int)strlen(label);
      if (BIO_write(bio, label, len) != len || BIO_write(bio, "=", 1) != 1) return -1;
      written += len + 1;
      DerView value = {entry->value.data, (size_t)entry->value.length};
      U8 utf8[510];
      if (nid == NID_undef || !decodeCommonName(entry->value.type, &value, utf8))
      {
         U8 header[2 + sizeof(size_t)];
         size_t n = derHeader(header, entry->value.type, (size_t)entry->value.length);
         if (BIO_write(bio, "#", 1) != 1) return -1;
         for (size_t j = 0; j < n; ++j) if (!printHex(bio, header[j])) return -1;
         for (int j = 0; j < entry->value.length; ++j)
            if (!printHex(bio, entry->value.data[j])) return -1;
         written += 1 + 2 * ((int)n + entry->value.length);
         continue;
      }
      for (size_t j = 0; j < value.len; ++j)
      {
         U8 ch = value.data[j];
         int hex = ch < 32 || ch >= 127;
         if (hex || strchr(",+\"\\<>;", ch) || (!j && ch == '#') ||
             (ch == ' ' && (!j || j + 1 == value.len)))
         {
            if (BIO_write(bio, "\\", 1) != 1) return -1;
            ++written;
         }
         if (hex)
         {
            if (!printHex(bio, ch)) return -1;
            written += 2;
         }
         else
         {
            if (BIO_write(bio, &ch, 1) != 1) return -1;
            ++written;
         }
      }
   }
   return written;
}

#if SHARKSSL_OSSL_ENABLE_SHA1
/* OpenSSL hashes the DER SETs after canonicalizing each attribute value. */
static int canonicalEntry(const X509_NAME_ENTRY* entry, DerView* encoded)
{
   U8 tag = entry->value.type, utf8[510], folded[510], h[3][2 + sizeof(size_t)];
   DerView value = {entry->value.data, (size_t)entry->value.length};
   if (tag == 12 || tag == 19 || tag == 20 || tag == 22 || tag == 26 || tag == 28 || tag == 30)
   {
      if (!decodeCommonName(tag, &value, utf8) || value.len > sizeof(folded)) return 0;
      size_t pos = 0;
      int space = 0;
      for (size_t i = 0; i < value.len; ++i)
      {
         U8 ch = value.data[i];
         if (ch == ' ' || (ch >= 9 && ch <= 13)) { space = pos != 0; continue; }
         if (space) folded[pos++] = ' ';
         space = 0;
         folded[pos++] = ch >= 'A' && ch <= 'Z' ? (U8)(ch + 'a' - 'A') : ch;
      }
      value.data = folded;
      value.len = pos;
      tag = 12;
   }
   size_t oidLen = entry->object.oid.len;
   size_t a = derHeader(h[0], 6, oidLen), b = derHeader(h[1], tag, value.len);
   size_t body = a + oidLen + b + value.len;
   size_t c = derHeader(h[2], 0x30, body);
   U8* bytes = OPENSSL_malloc(c + body);
   if (!bytes) return 0;
   encoded->data = bytes;
   encoded->len = c + body;
   memcpy(bytes, h[2], c);
   memcpy(bytes + c, h[0], a);
   memcpy(bytes + c + a, entry->object.oid.data, oidLen);
   memcpy(bytes + c + a + oidLen, h[1], b);
   memcpy(bytes + c + a + oidLen + b, value.data, value.len);
   return 1;
}
static int compareDer(const void* first, const void* second)
{
   const DerView *a = first, *b = second;
   int cmp = memcmp(a->data, b->data, a->len < b->len ? a->len : b->len);
   return cmp ? cmp : (a->len > b->len) - (a->len < b->len);
}
unsigned long X509_subject_name_hash(const X509* cert)
{
   const X509_NAME* name = X509_get_subject_name(cert);
   if (!name || (name->count && !name->full)) return 0;
   EVP_MD_CTX* md = EVP_MD_CTX_new();
   DerView* entries = OPENSSL_zalloc(((size_t)name->count + 1) * sizeof(*entries));
   int ok = md && entries && EVP_DigestInit_ex(md, EVP_sha1(), NULL);
   int i = 0;
   while (ok && i < name->count)
   {
      int start = i, group = name->full[i].rdn;
      size_t length = 0;
      while (ok && i < name->count && name->full[i].rdn == group)
      {
         ok = canonicalEntry(&name->full[i], &entries[i]);
         length += entries[i++].len;
      }
      if (ok)
      {
         qsort(entries + start, (size_t)(i - start), sizeof(*entries), compareDer);
         U8 header[2 + sizeof(size_t)];
         size_t n = derHeader(header, 0x31, length);
         ok = EVP_DigestUpdate(md, header, n);
         for (int j = start; ok && j < i; ++j)
            ok = EVP_DigestUpdate(md, entries[j].data, entries[j].len);
      }
   }
   U8 hash[20];
   unsigned int hashLen;
   ok = ok && EVP_DigestFinal_ex(md, hash, &hashLen) && hashLen == sizeof(hash);
   for (int j = 0; j < i; ++j) OPENSSL_free((void*)entries[j].data);
   OPENSSL_free(entries);
   EVP_MD_CTX_free(md);
   return ok ? (unsigned long)hash[0] | ((unsigned long)hash[1] << 8) |
               ((unsigned long)hash[2] << 16) | ((unsigned long)hash[3] << 24) : 0;
}
#endif
int X509_NAME_print_ex(BIO* bio, const X509_NAME* name, int indent, unsigned long flags)
{
   DerView data, rdns, rdn, field, oid, value;
   int count = 0;
   if (bio && name && indent >= 0 && flags == XN_FLAG_RFC2253)
      return printRfcName(bio, name, indent);
   if (!bio || !name || indent < 0 ||
#if SHARKSSL_OSSL_ENABLE_CMS_READER
       (flags != XN_FLAG_ONELINE &&
#endif
       flags != (XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL)
#if SHARKSSL_OSSL_ENABLE_CMS_READER
       )
#endif
       )
   {
      return -1;
   }
   data = name->der;
   if (!takeElement(&data, 0x30, &rdns) || data.len)
   {
      return -1;
   }
   while (indent-- > 0)
   {
      if (BIO_write(bio, " ", 1) != 1)
      {
         return -1;
      }
      ++count;
   }
   int first = 1;
   while (rdns.len)
   {
      const char* sep = first ? "" : ", ";
      first = 0;
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return -1;
      }
      while (rdn.len)
      {
         char numeric[96];
         U8 utf8[510];
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, 6, &oid) || !field.len)
         {
            return -1;
         }
         U8 tag = field.data[0];
         if (!takeElement(&field, tag, &value) || field.len || !decodeCommonName(tag, &value, utf8))
         {
            return -1;
         }
         const char* label = attributeName(oid);
         if (!label)
         {
            int n = oidText(oid, numeric, sizeof(numeric));
            if (n <= 0 || n >= (int)sizeof(numeric))
            {
               return -1;
            }
            label = numeric;
         }
         const char* equals = "=";
#if SHARKSSL_OSSL_ENABLE_CMS_READER
         if (flags == XN_FLAG_ONELINE) { equals = " = "; }
#endif
         if ((*sep && BIO_puts(bio, sep) < 0) || BIO_puts(bio, label) < 0 || BIO_puts(bio, equals) < 0)
         {
            return -1;
         }
         count += (int)(strlen(sep) + strlen(label) + strlen(equals));
         for (size_t i = 0; i < value.len; ++i)
         {
            unsigned ch = value.data[i];
            if (ch < 32 || ch == 127)
            {
               static const char digits[] = "0123456789ABCDEF";
               char escaped[3] = {'\\', digits[ch >> 4], digits[ch & 15]};
               if (BIO_write(bio, escaped, 3) != 3)
               {
                  return -1;
               }
               count += 3;
            }
            else
            {
               if (BIO_write(bio, value.data + i, 1) != 1)
               {
                  return -1;
               }
               ++count;
            }
         }
         sep = " + ";
      }
   }
   return count;
}
int X509_NAME_cmp(const X509_NAME* a, const X509_NAME* b)
{
   if (!a || !b)
   {
      return a ? 1 : b ? -1 : 0;
   }
   size_t n = a->der.len < b->der.len ? a->der.len : b->der.len;
   int cmp = n ? memcmp(a->der.data, b->der.data, n) : 0;
   return cmp ? cmp : a->der.len < b->der.len ? -1 : a->der.len != b->der.len;
}
int X509_get_signature_nid(const X509* cert)
{
   DerView data, seq, tbs, alg;
   ASN1_OBJECT obj;
   if (!cert)
   {
      return 0;
   }
   data = cert->certificate;
   return takeElement(&data, 0x30, &seq) && takeElement(&seq, 0x30, &tbs) && takeElement(&seq, 0x30, &alg) &&
                  takeElement(&alg, 6, &obj.oid)
              ? OBJ_obj2nid(&obj)
              : 0;
}
int SharkSslOsslX509_security(X509* cert, int level, int leaf, int anchor)
{
   if (!cert || !cert->certificate.len)
   {
      return 0;
   }
   if (leaf && X509_get_ext_by_NID(cert, NID_key_usage, -1) >= 0)
   {
      ASN1_BIT_STRING* usage = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
      int signing = ASN1_BIT_STRING_get_bit(usage, 0);
      ASN1_BIT_STRING_free(usage);
      if (!signing)
      {
         return 0;
      }
   }
   if (!level)
   {
      return 1;
   }
   EVP_PKEY* key = X509_get_pubkey(cert);
   int bits = EVP_PKEY_bits(key);
   int ec = key && EVP_PKEY_base_id(key) == EVP_PKEY_EC;
   int ok = key && (ec || EVP_PKEY_base_id(key) == EVP_PKEY_RSA) &&
            bits >= (ec ? (level == 1 ? 160 : 224) : (level == 1 ? 1024 : 2048));
   EVP_PKEY_free(key);
   int signature = X509_get_signature_nid(cert);
   /* SHA-256, SHA-384 or SHA-512 with RSA or ECDSA. */
   return ok && (anchor || (signature >= 668 && signature <= 670) || (signature >= 794 && signature <= 796));
}
int ASN1_BIT_STRING_get_bit(const ASN1_BIT_STRING* bits, int i)
{
   return bits && i >= 0 && i / 8 < bits->length ? (bits->data[i / 8] >> (7 - (i % 8))) & 1 : 0;
}
int sk_ASN1_OBJECT_num(const EXTENDED_KEY_USAGE* list)
{
   return list ? ((const SharkSslOsslExtStack*)list)->count : -1;
}
ASN1_OBJECT* sk_ASN1_OBJECT_value(const EXTENDED_KEY_USAGE* list, int i)
{
   return i >= 0 && i < sk_ASN1_OBJECT_num(list) ? ((const SharkSslOsslExtStack*)list)->entries[i] : NULL;
}
void sk_ASN1_OBJECT_pop_free(EXTENDED_KEY_USAGE* list, void (*release)(ASN1_OBJECT*))
{
   for (int i = 0; release && i < sk_ASN1_OBJECT_num(list); ++i)
   {
      release(sk_ASN1_OBJECT_value(list, i));
   }
   OPENSSL_free(list);
}
int X509_check_purpose(X509* cert, int purpose, int ca)
{
   int wanted = purpose == X509_PURPOSE_SSL_SERVER ? 129 : purpose == X509_PURPOSE_SSL_CLIENT ? 130 : 0;
   if (!cert || ca || !wanted)
   {
      return 0;
   }
   EXTENDED_KEY_USAGE* eku = X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
   ASN1_BIT_STRING* ku = X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
   int ok = 0;
   for (int i = 0; i < sk_ASN1_OBJECT_num(eku); ++i)
   {
      if (OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, i)) == wanted)
      {
         ok = 1;
      }
   }
   ok = ok && (!ku || ASN1_BIT_STRING_get_bit(ku, 0));
   ASN1_BIT_STRING_free(ku);
   sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);
   return ok;
}
#endif
int OBJ_obj2txt(char* buffer, int size, const ASN1_OBJECT* object, int numeric)
{
   static const U8 anyPolicy[] = {0x55, 0x1D, 0x20, 0};
   const char* name = NULL;
   if (!object)
   {
      return 0;
   }
   if (!numeric && (sizeof(anyPolicy) == object->oid.len) && !memcmp(object->oid.data, anyPolicy, sizeof(anyPolicy)))
   {
      name = "X509v3 Any Policy";
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!name && !numeric) { name = longName(object); }
#endif
   if (name)
   {
      int length = (int)strlen(name);
      if (buffer && (size > 0))
      {
         int n = (length < size) ? length : size - 1;
         memcpy(buffer, name, (size_t)n);
         buffer[n] = 0;
      }
      return length;
   }
   return oidText(object->oid, buffer, size);
}

static int renderName(const X509_NAME* name, char* buffer, size_t capacity)
{
   static const char hex[] = "0123456789ABCDEF";
   DerView der = name->der, rdns, rdn, field, oid, value;
   size_t used = 0;
   if (!takeElement(&der, 0x30, &rdns) || der.len)
   {
      return -1;
   }
   while (rdns.len)
   {
      char separator = '/';
      if (!takeElement(&rdns, 0x31, &rdn) || !rdn.len)
      {
         return -1;
      }
      while (rdn.len)
      {
         const char* shortName;
         size_t keyLen, needed, i;
         int length;
         if (!takeElement(&rdn, 0x30, &field) || !takeElement(&field, SHARKSSL_ASN1_OID, &oid) ||
             !field.len || !takeElement(&field, field.data[0], &value) || field.len)
         {
            return -1;
         }
         shortName = attributeName(oid);
         length = shortName ? (int)strlen(shortName) : oidText(oid, NULL, 0);
         if (length < 0)
         {
            return -1;
         }
         keyLen = (size_t)length;
         needed = 2 + keyLen;
         for (i = 0; i < value.len; i++)
         {
            U8 ch = value.data[i];
            unsigned width = (ch < 32 || ch > 126) ? 4 : ((ch == '/' || ch == '+') ? 2 : 1);
            if (needed > INT_MAX - width)
            {
               return -1;
            }
            needed += width;
         }
         if (needed > INT_MAX - used)
         {
            return -1;
         }
         if (buffer && (used + needed >= capacity))
         {
            return (int)used;
         }
         if (buffer)
         {
            char* p = buffer + used;
            *p++ = separator;
            if (shortName)
            {
               memcpy(p, shortName, keyLen);
            }
            else if (oidText(oid, p, length + 1) != length)
            {
               return -1;
            }
            p += keyLen;
            *p++ = '=';
            for (i = 0; i < value.len; i++)
            {
               U8 ch = value.data[i];
               if ((ch < 32) || (ch > 126))
               {
                  *p++ = '\\';
                  *p++ = 'x';
                  *p++ = hex[ch >> 4];
                  *p++ = hex[ch & 15];
               }
               else
               {
                  if ((ch == '/') || (ch == '+'))
                  {
                     *p++ = '\\';
                  }
                  *p++ = (char)ch;
               }
            }
         }
         used += needed;
         separator = '+';
      }
   }
   return (int)used;
}

char* X509_NAME_oneline(const X509_NAME* name, char* buffer, int size)
{
   char* result = buffer;
   int length;
   if (!name || (buffer && (size <= 0)))
   {
      return NULL;
   }
   if (!result)
   {
      length = renderName(name, NULL, 0);
      if ((length < 0) || (INT_MAX == length))
      {
         return NULL;
      }
      size = length + 1;
      result = (char*)OPENSSL_malloc((size_t)size);
      if (!result)
      {
         return NULL;
      }
   }
   length = renderName(name, result, (size_t)size);
   if (length < 0)
   {
      if (!buffer)
      {
         OPENSSL_free(result);
      }
      return NULL;
   }
   result[length] = 0;
   return result;
}
#endif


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

#if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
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
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   return checkSubject(subject, host, flags, peername);
   #else
   /* A default-build handshake still has the legacy CN. A standalone
      caller requires typed CNs and passes an empty view in this build. */
   if (!subject.data)
   {
      return -1;
   }
   return matchesDns(subject, host, flags) ? matchedName(subject, peername) : 0;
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
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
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

static int matchesPeerName(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param, char** peername)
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
   #if (SHARKSSL_ENABLE_CERT_COMMON_NAMES || SHARKSSL_ENABLE_CERT_X509_METADATA)
   subject.data = info->subjectNameDER;
   subject.len = info->subjectNameDERLen;
   #else
   subject.data = info->subject.commonName;
   subject.len = info->subject.commonNameLen;
   #endif
   return checkDnsName(names, subject, host, param->hostflags, peername) == 1;
}

int SharkSslOsslX509_checkPeerIdentity(const SharkSslCertInfo* info, const X509_VERIFY_PARAM* param, char** peername)
{
   SHARKSSL_OSSL_FREE(*peername);
   *peername = NULL;
   if (param->hostname && !matchesPeerName(info, param, peername))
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
         SHARKSSL_OSSL_FREE(*peername);
         *peername = NULL;
         return X509_V_ERR_IP_ADDRESS_MISMATCH;
      }
   }
   return X509_V_OK;
}

static int ipSpace(char ch)
{
   return ch == ' ' || (ch >= 9 && ch <= 13);
}

static int parseIPv4(const char* text, U8* address, int legacyText)
{
   int i;
   for (i = 0; i < 4; i++)
   {
      unsigned value = 0;
      int negative = 0;
      if (legacyText)
      {
         while (ipSpace(*text)) ++text;
         if (*text == '+' || *text == '-') negative = *text++ == '-';
      }
      if (*text < '0' || *text > '9' ||
          (!legacyText && *text == '0' && text[1] >= '0' && text[1] <= '9'))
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
      if (negative && value) return 0;
      address[i] = (U8)value;
      if (i < 3 && *text++ != '.')
      {
         return 0;
      }
   }
   if (legacyText) while (ipSpace(*text)) ++text;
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

#if SHARKSSL_OSSL_ENABLE_COMPAT11
int ASN1_STRING_type(const ASN1_STRING* value)
{
   return value ? value->type : 0;
}

int i2a_ASN1_INTEGER(BIO* bio, const ASN1_INTEGER* value)
{
   static const char hex[] = "0123456789ABCDEF";
   if (!bio || !value || !value->data || value->length < 1)
      return 0;
   int first = value->length > 1 && !value->data[0] ? 1 : 0;
   int written = 0;
   for (int i = first; i < value->length; ++i)
   {
      if (i != first && (i - first) % 35 == 0)
      {
         if (BIO_write(bio, "\\\n", 2) != 2) return -1;
         written += 2;
      }
      U8 b = value->data[i];
      char pair[] = {hex[b >> 4], hex[b & 15]};
      if (BIO_write(bio, pair, 2) != 2) return -1;
      written += 2;
   }
   return written;
}

ASN1_OCTET_STRING* a2i_IPADDRESS(const char* address)
{
   U8 bytes[16];
   U8 length = parseIpAddress(address, bytes, 1);
   if (!length)
      return NULL;
   ASN1_OCTET_STRING* ip = OPENSSL_malloc(sizeof(*ip) + length);
   if (ip)
   {
      ip->data = (U8*)(ip + 1);
      memcpy(ip + 1, bytes, length);
      ip->length = length;
      ip->type = SHARKSSL_ASN1_OCTET_STRING;
   }
   return ip;
}

void ASN1_OCTET_STRING_free(ASN1_OCTET_STRING* value)
{
   OPENSSL_free(value);
}
#endif

int X509_check_ip_asc(X509* cert, const char* address, unsigned int flags)
{
   U8 bytes[16];
   U8 length = parseIpAddress(address, bytes, 0);
   return length ? X509_check_ip(cert, bytes, length, flags) : -2;
}

int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM* param, const unsigned char* address, size_t length)
{
   if (!param || (length && (!address || (length != 4 && length != 16))))
   {
      return 0;
   }
   if (length)
   {
      memcpy(param->ip, address, length);
   }
   param->ipLen = (U8)length;
   return 1;
}

int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM* param, const char* address)
{
   U8 bytes[16];
   /* Parse zero-padded IPv4 octets as decimal, as OpenSSL does. Callers
      may use this result to select IP SAN verification. */
   U8 length = parseIpAddress(address, bytes, 1);
   return length && X509_VERIFY_PARAM_set1_ip(param, bytes, length);
}

const char* X509_verify_cert_error_string(long error)
{
   switch (error)
   {
      case X509_V_OK: return "ok";
      case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: return "unable to get issuer certificate";
      case X509_V_ERR_UNABLE_TO_GET_CRL: return "unable to get certificate CRL";
      case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE: return "unable to decrypt certificate's signature";
      case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE: return "unable to decrypt CRL's signature";
      case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY: return "unable to decode issuer public key";
      case X509_V_ERR_CERT_SIGNATURE_FAILURE: return "certificate signature failure";
      case X509_V_ERR_CRL_SIGNATURE_FAILURE: return "CRL signature failure";
      case X509_V_ERR_CERT_NOT_YET_VALID: return "certificate is not yet valid";
      case X509_V_ERR_CERT_HAS_EXPIRED: return "certificate has expired";
      case X509_V_ERR_CRL_NOT_YET_VALID: return "CRL is not yet valid";
      case X509_V_ERR_CRL_HAS_EXPIRED: return "CRL has expired";
      case X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD: return "format error in certificate's notBefore field";
      case X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD: return "format error in certificate's notAfter field";
      case X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD: return "format error in CRL's lastUpdate field";
      case X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD: return "format error in CRL's nextUpdate field";
      case X509_V_ERR_OUT_OF_MEM: return "out of memory";
      case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: return "self-signed certificate";
      case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: return "self-signed certificate in certificate chain";
      case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: return "unable to get local issuer certificate";
      case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: return "unable to verify the first certificate";
      case X509_V_ERR_CERT_CHAIN_TOO_LONG: return "certificate chain too long";
      case X509_V_ERR_CERT_REVOKED: return "certificate revoked";
      case X509_V_ERR_PATH_LENGTH_EXCEEDED: return "path length constraint exceeded";
      case X509_V_ERR_INVALID_PURPOSE: return "unsuitable certificate purpose";
      case X509_V_ERR_CERT_UNTRUSTED: return "certificate not trusted";
      case X509_V_ERR_CERT_REJECTED: return "certificate rejected";
      case X509_V_ERR_SUBJECT_ISSUER_MISMATCH: return "subject issuer mismatch";
      case X509_V_ERR_AKID_SKID_MISMATCH: return "authority and subject key identifier mismatch";
      case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH: return "authority and issuer serial number mismatch";
      case X509_V_ERR_KEYUSAGE_NO_CERTSIGN: return "key usage does not include certificate signing";
      case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER: return "unable to get CRL issuer certificate";
      case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION: return "unhandled critical extension";
      case X509_V_ERR_KEYUSAGE_NO_CRL_SIGN: return "key usage does not include CRL signing";
      case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION: return "unhandled critical CRL extension";
      case X509_V_ERR_INVALID_NON_CA: return "invalid non-CA certificate (has CA markings)";
      case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED: return "proxy path length constraint exceeded";
      case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE: return "key usage does not include digital signature";
      case X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED: return "proxy certificates not allowed, please set the appropriate flag";
      case X509_V_ERR_INVALID_EXTENSION: return "invalid or inconsistent certificate extension";
      case X509_V_ERR_INVALID_POLICY_EXTENSION: return "invalid or inconsistent certificate policy extension";
      case X509_V_ERR_NO_EXPLICIT_POLICY: return "no explicit policy";
      case X509_V_ERR_DIFFERENT_CRL_SCOPE: return "different CRL scope";
      case X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE: return "unsupported extension feature";
      case X509_V_ERR_UNNESTED_RESOURCE: return "RFC 3779 resource not subset of parent's resources";
      case X509_V_ERR_PERMITTED_VIOLATION: return "permitted subtree violation";
      case X509_V_ERR_EXCLUDED_VIOLATION: return "excluded subtree violation";
      case X509_V_ERR_SUBTREE_MINMAX: return "name constraints minimum and maximum not supported";
      case X509_V_ERR_APPLICATION_VERIFICATION: return "application verification failure";
      case X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE: return "unsupported name constraint type";
      case X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX: return "unsupported or invalid name constraint syntax";
      case X509_V_ERR_UNSUPPORTED_NAME_SYNTAX: return "unsupported or invalid name syntax";
      case X509_V_ERR_HOSTNAME_MISMATCH: return "hostname mismatch";
      case X509_V_ERR_IP_ADDRESS_MISMATCH: return "IP address mismatch";
      case X509_V_ERR_INVALID_CA: return "invalid CA certificate";
      default: return "unknown certificate verification error";
   }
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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (!OBJ_nid2obj(nid))
#else
   if (nid < NID_commonName || nid > NID_organizationalUnitName)
#endif
   {
      return -2;
   }
   if (name)
   {
      for (i = 0; i < name->count; i++)
      {
         if (i > lastpos && X509_NAME_get_entry(name, i)->nid == nid)
         {
            return i;
         }
      }
   }
   return -1;
}

X509_NAME_ENTRY* X509_NAME_get_entry(const X509_NAME* name, int position)
{
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (name && name->full)
      return position >= 0 && position < name->count ? &name->full[position] : NULL;
#endif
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
