/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 SMTP example program
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: SMTP-example.c 7050 2026-12-01 19:13:16Z wini $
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
 * Send a notification through an SMTP server using the C interface.
 * This example teaches TLS-mode selection, message construction, commit/error
 * handling and cleanup. Configure your own account and all recipients before
 * running it. See doc/email.md in the parent examples directory for the guide.
 */

#include "SMTP.h"
#include "ExampleRng.h"

/* List of trusted root certificates: See sharkSslCAList in SharkSsl
 * constructor below.
 */
#include <CA-list.h>

#if HOST_PLATFORM

static char* emailAddress;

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
#else
extern char* emailAddress;
#endif

/*
 * Translate an SMTP error number into its symbolic name for diagnostics. This
 * distinguishes transport, certificate, authentication and message-delivery
 * failures.
 */
static const char* ecode2Msg(int ecode)
{
   switch(ecode)
   {
      case SMTP_ErrHostName: return "SMTP_ErrHostName";
      case SMTP_ErrSocketCreate: return "SMTP_ErrSocketCreate";
      case SMTP_ErrConnect: return "SMTP_ErrConnect";
      case SMTP_ErrHELO: return "SMTP_ErrHELO";
      case SMTP_ErrMAILFROM: return "SMTP_ErrMAILFROM";
      case SMTP_ErrDATA: return "SMTP_ErrDATA";
      case SMTP_ErrRCPTTO: return "SMTP_ErrRCPTTO";
      case SMTP_ErrSocketClosed: return "SMTP_ErrSocketClosed";
      case SMTP_ErrSmtpResponseCode: return "SMTP_ErrSmtpResponseCode";
      case SMTP_ErrWriteStarted: return "SMTP_ErrWriteStarted";
      case SMTP_ErrNoAuthSup: return "SMTP_ErrNoAuthSup";
      case SMTP_ErrAuth: return "SMTP_ErrAuth";
      case SMTP_ErrSslCon: return "SMTP_ErrSslCon";
      case SMTP_ErrCertNotTrusted: return "SMTP_ErrCertNotTrusted";
      case SMTP_ErrRng: return "SMTP_ErrRng";
   }
   return "OK";
}


/*
 * Configure TLS and the C SMTP object, write a message, commit it and destroy
 * the SMTP object. Configure the account and every recipient before running;
 * SMTP acceptance and delivery to the final mailbox are separate outcomes.
 */
void mainTask(SeCtx* ctx)
{
   static SharkSsl sharkSsl;
   static SMTP smtp;

   /* Demonstration only. Replace with platform entropy in a product. */
   if (sharkssl_exampleSeed())
   {
      xprintf(("Cannot initialize example RNG.\n"));
      return;
   }

   if(!emailAddress)
   {
      xprintf(("Warning (mainTask): no email address, sending to RTL\n"));
      emailAddress="ginfo@realtimelogic.com";
   }

   SharkSsl_constructor(&sharkSsl,
                        SharkSsl_Client,
                        0,                /* cache size */
                        1400,     /* initial inBuf size */
                        3500);     /* outBuf size - fixed */

   /* CA list from CA-list.h */
   SharkSsl_setCAList(&sharkSsl, sharkSslCAList); /* Ref-CA */




#if 0
   SMTP_constructor(
      &smtp,
      "XXXXXXX@gmail.com", //const char* from,
      emailAddress, //const char* to,
      "Poem sent via Gmail", //const char* subject,
      "smtp.gmail.com", //const char* smtpServer,
      465, //int port,
      &sharkSsl,
      FALSE, //int startTLS,
      "XXXXXXX@gmail.com", //const char* username,
      "XXXXXXX",
      0, //const char* clientDomainName,
      "smtp.gmail.com", //const char* serverDomainName
      ctx);
#elif 0
   SMTP_constructor(
      &smtp,
      "XXXXXXXXX@hotmail.com", //const char* from,
      emailAddress, //const char* to,
      "Poem sent via Hotmail", //const char* subject,
      "smtp.live.com", //const char* smtpServer,
      587, //int port,
      &sharkSsl,
      TRUE, //int startTLS,
      "XXXXXXXXX@hotmail.com", //const char* username,
      "XXXXXXX",
      0, //const char* clientDomainName,
      "smtp.live.com", //const char* serverDomainName
      ctx);
#else
   xprintf(("Configure an SMTP account in examples/SMTP-example.c before sending.\n"));
   SharkSsl_destructor(&sharkSsl);
   return;
#endif

   if(SMTP_getEcode(&smtp) == SMTP_NoError)
   {
      xprintf(("8BITMIME support: %s\n", SMTP_bit8(&smtp) ? "YES" : "NO"));

      SMTP_addRecipient(&smtp,"gsupport@realtimelogic.com");
   }

   if(SMTP_getEcode(&smtp) == SMTP_NoError)
      SMTP_printf(&smtp,"%s\n",
                  "Two roads diverged in a yellow wood,\n"
                  "And sorry I could not travel both\n"
                  "And be one traveler, long I stood\n"
                  "And looked down one as far as I could\n"
                  "To where it bent in the undergrowth;\n");
   if(SMTP_getEcode(&smtp) == SMTP_NoError)
      SMTP_printf(&smtp,"%s\n",
                  "Then took the other, as just as fair,\n"
                  "And having perhaps the better claim\n"
                  "Because it was grassy and wanted wear,\n"
                  "Though as for that the passing there\n"
                  "Had worn them really about the same,\n");
   if(SMTP_getEcode(&smtp) == SMTP_NoError)
      SMTP_printf(&smtp,"%s\n",
                  "And both that morning equally lay\n"
                  "In leaves no step had trodden black.\n"
                  "Oh, I marked the first for another day!\n"
                  "Yet knowing how way leads on to way\n"
                  "I doubted if I should ever come back.\n");
   if(SMTP_getEcode(&smtp) == SMTP_NoError)
      SMTP_printf(&smtp,"%s\n",
                  "I shall be telling this with a sigh\n"
                  "Somewhere ages and ages hence:\n"
                  "Two roads diverged in a wood, and I,\n"
                  "I took the one less traveled by,\n"
                  "And that has made all the difference.\n");
   /* Writing the body does not complete the SMTP transaction. Commit sends
    * the end-of-message marker and checks whether the server accepted it.
    */
   if( !SMTP_commit(&smtp) )
      xprintf(("Email sent\n")); //Success.
   else
   {
      const char* emsg=SMTP_getEmsg(&smtp);
      xprintf(("Sending email failed: %s\n",ecode2Msg(SMTP_getEcode(&smtp))));
      if(emsg)
         xprintf(("SMTP response %s\n", emsg));
   }
   SMTP_destructor(&smtp);
   xprintf(("\nWe are done!\nPress return to continue."));
   getchar();
#if HOST_PLATFORM
   exit(0);
#endif
}

#if HOST_PLATFORM && !defined(NO_MAIN)
/*
 * Read the recipient address from the command line, initialize host
 * networking and call mainTask. Requiring an argument makes the primary
 * recipient explicit.
 */
int main(int argc, char **argv)
{
#ifdef _WIN32
   {
      WSADATA wsaData;
      WSAStartup(MAKEWORD(1,1), &wsaData);
   }
#endif

   if(argc != 2)
   {
      printf("Usage:\n%s <email-address>\n",argv[0]);
      exit(1);
   }
   emailAddress = argv[1];
   mainTask(0);
   return 0;
}
#endif
