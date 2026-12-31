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
 *   $Id: SharkSSLParseCert.c 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */


/** 
 * COMPILATION - command line from within the tools subdir
 *
 * WINDOWS:
 * cl /O2 SharkSslParseCert.c -I..\inc -I..\inc\arch\Windows
 *
 * LINUX:
 * gcc SharkSslParseCert.c -I../inc -I../inc/arch/Posix -O3 -o SharkSSLParseCert
 */


#include "SharkSSLTools.h"


/**
 * main
 */
int main (int argc, char **argv)
{
   sharkssl_PEM_RetVal ret;
   unsigned char *certBuf, *keyBuf;
   char str[30], *type;
   SharkSslCert sharkSslCert;
   char *certName="";
   U8 cert_type;

   initVars();
   printRev("$Id: SharkSSLParseCert.c 7280 2026-12-30 21:45:56Z wini $");

   if (argc < 3)
   {
      print_usage:
      printf("Usage: %s <cert file> <privkey file> [-p <passkey>] [-b <binary output file>] [-c <cert 'C' name>]\n", argv[0]);
      return 1;
   }

   if (argc > 3)
   {
      if (strcmp(argv[3], "-b") == 0 || strcmp(argv[3], "-c") == 0)
      {
         if (argc != 5)
         {
            goto print_usage;
         }
         if(strcmp(argv[3], "-b") == 0)
         {
            output_fmt = BINARY;
            binFName = argv[4];
         }
         else
         {
            certName = argv[4];
         }
      }

      else if (strcmp(argv[3], "-p") == 0)
      {
         if (argc == 7)
         {
            if (strcmp(argv[5], "-b") == 0)
            {
               output_fmt = BINARY;
               binFName = argv[6];
            }
            else if (strcmp(argv[5], "-c") == 0)
            {
               certName = argv[6];
            }
            else
            {
               goto print_usage;
            }
         }

         else if (argc != 5)
         {
            goto print_usage;
         }

         passKey = argv[4];
      }

      else
      {
         goto print_usage;
      }
   }

   if (readFile(argv[1], &certBuf) < 0)
   {
      printf("Error reading %s\n",argv[1]);
      return 1;
   }

   if (readFile(argv[2], &keyBuf) < 0)
   {
      printf("Error reading %s\n",argv[2]);
      baFree(certBuf);
      return 1;
   }

   ret = sharkssl_PEM((const char*)certBuf,
                      (const char*)keyBuf, (const char*)passKey,
                      &sharkSslCert);
                      
   baFree(certBuf);
   baFree(keyBuf);

   if (ret != SHARKSSL_PEM_OK)
   {
      if (ret == SHARKSSL_PEM_OK_PUBLIC)
      {
         printf("Please provide a PRIVATE key\n");
      }
      else
      {
         printf("%s error\n", errorString(ret));
      }
      return 1;
   }
   
   vect_size = SharkSslCert_vectSize_keyInfo(sharkSslCert, &cert_type, NULL, NULL, NULL, NULL, NULL);
   if (vect_size > 0) 
   {
      if (SHARKSSL_KEYTYPE_RSA == cert_type)
      {
         type = (char*)"RSA";
      }
      else if (SHARKSSL_KEYTYPE_EC == cert_type)
      {
         type = (char*)"EC";
      }
      else
      {
         goto _parsing_error;   
      }
   }
   else
   {
      _parsing_error:
      printf("Parsing error\n");
      return 1;
   }
   pad_size = 1 + SHARKSSL_DIM_ARR(padv) - (vect_size & SHARKSSL_DIM_ARR(padv));
   pad_size &= SHARKSSL_DIM_ARR(padv);

   sprintf(str, "sharkSsl%sCert%s", type, certName);
   ret_val = outputVector((unsigned char*)sharkSslCert, str);
   baFree((void*)sharkSslCert);
   return ret_val;
}
 
