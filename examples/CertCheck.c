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
 *   $Id: CertCheck.c 7050 2026-12-01 19:13:16Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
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
 * Check TLS server identities and inspect the certificate chain.
 * Learn the difference between connecting, completing a handshake and
 * accepting a peer as trusted. The example sends HTTP only after the enabled
 * trust checks pass. It uses CA-list.h by default, or loads cacert.pem when
 * USE_PARSED_CA_LIST is disabled.
 * Pre-parsed CA lists let firmware omit runtime certificate-store parsing
 * and its code by disabling SHARKSSL_ENABLE_CERTSTORE_API when unused.
 * Build, trust and platform setup: examples/doc/certificate-checks.md.
 */

#define USE_PARSED_CA_LIST


#include "selib.h"
#include "ExampleRng.h"
#include <SharkSslEx.h>
#include <ctype.h>
#include <stdio.h>

#if !defined(SHARKSSL_ENABLE_CA_LIST) || defined(SHARKSSL_DISABLE_RSA)
#error SHARKSSL_ENABLE_CA_LIST is required (see SharkSSL_cfg.h).
#endif

#ifdef USE_PARSED_CA_LIST
#include "CA-list.h"
#else
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifndef SHARKSSL_ENABLE_CERTSTORE_API
#error SHARKSSL_ENABLE_CERTSTORE_API is required (see SharkSSL_cfg.h).
#endif
#endif


#if HOST_PLATFORM == 1

#ifdef _WIN32
#define getMilliSec() GetTickCount()
#else
#include <sys/time.h>
#include <unistd.h>
/*
 * Read the host clock in milliseconds for elapsed-handshake measurements.
 * This is a timing helper, separate from the UTC clock used to validate
 * certificate dates.
 */
static U32 getMilliSec(void)
{
   struct timespec t;
   if(clock_gettime(0, &t))
      return 0;
   return (U32)(1000*t.tv_sec + t.tv_nsec/1000000);
}
#endif

/*
 * Route example and socket-library diagnostics to the host console. A device
 * port can replace this output hook with its serial console or logging API.
 */
void _xprintf(const char* fmt, ...)
{
   va_list varg;
   va_start(varg, fmt);
   vprintf(fmt, varg);
   va_end(varg);
} 
#else /* HOST_PLATFORM */
extern U32 getMilliSec(void);
#endif  /* HOST_PLATFORM */


/*
 * Print exactly len bytes from a certificate field, if present. Certificate
 * fields are length-delimited and need not end with a C string terminator.
 */
static void printCertField(const U8 *field, int len)
{
   if (field)
   {
      xprintf((" "));
      while (len--)
      {
         xprintf(("%c", *field++));
      }
      xprintf(("\n"));
   }
}

/*
 * Display the peer certificate chain, subject/issuer fields and alternative
 * names. The connection owns this data; inspect it before terminating the
 * connection. Displaying the chain does not accept it as trusted.
 */
static void printCertInfo(SharkSslCertInfo* ci)
{
   if( ! ci )
   {
      xprintf(("No certificate!!!"));
      return;
   }

   xprintf(("-------- Begin Cert Info -----------\n"));
   while (ci)
   {
      SharkSslCertDN *dn = &(ci->subject);  
      xprintf(("certificate content:\r\n"));
      xprintf(("Subject:\n"));
      printCertField(dn->countryName, dn->countryNameLen);
      printCertField(dn->province, dn->provinceLen);
      printCertField(dn->locality, dn->localityLen);
      printCertField(dn->organization, dn->organizationLen);
      printCertField(dn->commonName, dn->commonNameLen);      
      if (ci->subjectAltNamesLen)
      {
         SubjectAltNameEnumerator se;
         SubjectAltName s;
            
         SubjectAltNameEnumerator_constructor(
            &se, ci->subjectAltNamesPtr, ci->subjectAltNamesLen);
         xprintf((" subject's alternate DNS names/IP addresses:\n"));
            
         for (SubjectAltNameEnumerator_getElement(&se, &s); 
               SubjectAltName_isValid(&s); 
               SubjectAltNameEnumerator_nextElement(&se, &s))
         {
            U16 l  = SubjectAltName_getLen(&s);
            U8 *tp = SubjectAltName_getPtr(&s);

            if (SUBJECTALTNAME_IPADDRESS == SubjectAltName_getTag(&s))
            {
               xprintf(("  IP address: "));
               while (l--)
               {
                  xprintf(("%d", *tp++));
                  if (l)
                  {
                     xprintf(("."));
                  }
               }
               xprintf(("\n"));
            }
            else if (SUBJECTALTNAME_DNSNAME == SubjectAltName_getTag(&s))
            {
               xprintf(("  DNS name: "));
               while (l--)
               {
                  xprintf(("%c", *tp++));
               }
               xprintf(("\n"));
            }
         }
         xprintf(("\n"));
      }
      dn = &(ci->issuer);
      xprintf(("Issuer:\n"));
      printCertField(dn->countryName, dn->countryNameLen);
      printCertField(dn->province, dn->provinceLen);
      printCertField(dn->locality, dn->localityLen);
      printCertField(dn->organization, dn->organizationLen);
      printCertField(dn->commonName, dn->commonNameLen);
      if (ci->parent)
      {
         xprintf(("\nparent's "));
         ci = ci->parent;
      }
      else
         break;
   }
   xprintf(("--------- End Cert Info ------------\n"));
}




/*
 * Connect to each configured TLS server, report its identity checks and send
 * an HTTP request only when the enabled trust checks pass. Keep the shared
 * TLS configuration alive while creating and releasing each individual
 * connection.
 */
void mainTask(SeCtx* ctx)
{
   /* A list of web servers used in the certificate tests */
   const char* servers[]= {
      "realtimelogic.com", /* A Barracuda Application Server powered server */
      "sharkssl.com", /* Same server as above, but wrong domain name for cert */
      "www.google.com",
      "www.paypal.com", /* triple chain */
      "www.sslshopper.com", /* chain with CA */
      "www.ssllabs.com"
   };

   int i;
   SharkSsl sharkSsl;
   SharkSslCAList caList=0;

#ifdef USE_PARSED_CA_LIST
   caList = sharkSslCAList; /* From CA-list.h */
#else
   FILE *fCA;
   struct stat fstat;
   U8 *fCA_content;
   int fCA_size, len;
   SharkSslCertStore certStore;
   /* Load cacert.pem from the working directory. Supply a PEM CA bundle
    * containing the trust anchors needed by the configured servers.
    */
   const char fCA_name[] = "cacert.pem";
   if ((stat(fCA_name, &fstat) == 0) && (fCA = fopen(fCA_name, "rb")) != NULL)
   {
      fCA_content = (U8*)baMalloc(fstat.st_size);
      if (fCA_content)
      {
         fCA_size = 0;
         while (((len = fread(fCA_content + fCA_size, sizeof(char), 512,
                                    fCA)) > 0) && (fCA_size < fstat.st_size))
         {
            fCA_size += len;
         }
         SharkSslCertStore_constructor(&certStore);
         SharkSslCertStore_add(
            &certStore, (const char*)fCA_content, (U32)fCA_size);
         SharkSslCertStore_assemble(&certStore, &caList);
         baFree(fCA_content);
      }
      fclose(fCA);
   }
   else
   {
      baAssert(0); /* Cannot open certificate file. See above */
   }
#endif


   /* Demonstration only. Replace with platform entropy in a product. */
   if (sharkssl_exampleSeed())
   {
      xprintf(("Cannot initialize example RNG.\n"));
      return;
   }

#ifdef _WIN32
   /* Start winsock on Windows */
   { WSADATA wsaData; WSAStartup(MAKEWORD(1,1), &wsaData); }
#endif

   /* Keep the TLS configuration alive across connections. The 8000-byte
    * receive buffer is an initial size, not a limit or a guarantee that
    * it will never grow; peer messages and the TLS build determine demand.
    */
   SharkSsl_constructor(&sharkSsl,
                        SharkSsl_Client, /* Two options: client or server */
                        0,      /* Not using SSL cache */
                        8000,   /* initial inBuf size: */
                        3072);  /* outBuf size: Fixed */

   /* Certificate Authority list from CA-list.h */
   SharkSsl_setCAList(&sharkSsl, caList);


   /* Loop and connect to all servers listed in 'servers' */
   for(i=0 ; i < sizeof(servers)/sizeof(servers[0]); i++)
   {
      SharkSslCon* sharkSslCon;

      /* The HTTP command sent to the server */
      static const char httpCmd[] = 
         "GET / HTTP/1.0\r\n"
         "User-Agent: The-worlds-most-basic-HTTP-client\r\n"
         "\r\n";

      /* Standard BSD socket stuff */
      SOCKET sock;
      int rc;

      /* HTTPS servers listen on 443 */
      if( (rc=se_connect(&sock, servers[i], 443)) != 0)
      {
         const char* msg;
         switch(rc)
         {
            case -1: msg="Socket error!"; break;
            case -2: msg="Cannot resolve IP address for %s."; break;
            default:  msg="Cannot connect to %s."; break;
         }
         xprintf((msg,servers[i]));
         xprintf((
            "\n%s",
            rc == -1 ? "" :
            "Note: this client is not designed to connect via a HTTP proxy.\n"));
         continue;
      }
      xprintf(("\n=============================================\n"));
      xprintf(("Connecting to HTTPS server %s\n",servers[i]));
      if( (sharkSslCon = SharkSsl_createCon(&sharkSsl)) == 0)
         xprintf(("Cannot create SharkSslCon object\n"));
      else
      {
         U32 startT;


         /* SNI tells a shared server which hostname we want. It selects the
          * server identity; SharkSslCon_trusted below still has to verify it.
          */
         SharkSslCon_setSNI(sharkSslCon, servers[i], (U16)strlen(servers[i]));

         /* The following function (in selib.c) performs the initial
          * SSL handshake.
          */
         startT = getMilliSec();
         if((rc=seSec_handshake(sharkSslCon,&sock,3000, 0))<=0)
         {
            xprintf(("SSL handshake failed\n"));
         }
         else
         {
            SharkSslCertInfo *ci;
            SharkSslConTrust trust;
            xprintf(("Handshake completed in %u ms.\n\n",
                     getMilliSec() - startT));
            /* A completed handshake alone does not authenticate the peer. Check
             * the chain, hostname and enabled date policy before sending HTTP.
             * ci is borrowed from this connection and expires when it is released.
             */
            trust = SharkSslCon_trusted(sharkSslCon,servers[i],&ci);
            switch(trust)
            {
#if SHARKSSL_CHECK_DATE
               case SharkSslConTrust_CertCnDate:
                  xprintf(("Certificate trusted: %s.\n",
                           servers[i]));
                  break;

               case SharkSslConTrust_CertCn:
                  xprintf(("Certificate and domain name trusted, but cert has expired: %s.\n",
                           servers[i]));
                  break;
#else
               case SharkSslConTrust_CertCn:
                  xprintf(("Certificate and domain name trusted (cert exp. time not checked): %s.\n",
                           servers[i]));
                  break;
#endif

               case SharkSslConTrust_Cn:
                  xprintf(("Certificate not trusted (maybe expired): %s.\n",
                           servers[i]));
                  break;

               case SharkSslConTrust_Cert:
                  xprintf(("Domain mismatch: %s.\n",servers[i]));
                  break;

               case SharkSslConTrust_None:
                  xprintf(("Certificate and domain name NOT trusted: %s!!!\n",
                           servers[i]));
                  break;

               default: baAssert(0);
            }
            printCertInfo(ci);
            /* Send application data only after all enabled trust checks pass. */
#if SHARKSSL_CHECK_DATE
            if(trust != SharkSslConTrust_CertCnDate)
#else
            if(trust != SharkSslConTrust_CertCn)
#endif
            {
               xprintf(("Rejected peer; no HTTP request sent.\n"));
            }
            else if(seSec_write(
                  sharkSslCon, &sock, (U8*)httpCmd, sizeof(httpCmd)-1) > 0)
            {
               U8* buf;
               int recLen=0;
               while((rc=seSec_read(sharkSslCon,&sock,&buf,10000)) > 0)
               {
                  recLen+=rc;
                  /* Enable the next code line if you want to print
                     out the returned data
                  */
                  /* while (rc--) xprintf(("%c", *buf++)); */
               }
               xprintf(("\nReceived a total of %d bytes from %s\n",
                        recLen,servers[i]));
            }
         }
         /* Release resources used by sharkSslCon */
         SharkSsl_terminateCon(&sharkSsl, sharkSslCon);
      }
      se_close(&sock);
   }

   SharkSsl_destructor(&sharkSsl);
   xprintf(("We are done!\n"));
#if HOST_PLATFORM
   xprintf(("Press return to continue."));
   getchar();
#endif
}


#if  HOST_PLATFORM == 1
/*
 * Run the certificate-checking task on a host. Board integrations call
 * mainTask from their platform startup after networking and the clock are
 * ready.
 */
int main()
{
   mainTask(0);
   return 0;
}
#endif
