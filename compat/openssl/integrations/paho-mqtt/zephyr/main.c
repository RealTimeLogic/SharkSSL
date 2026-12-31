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
 *   $Id$
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#include "example-runtime.h"
#include "SharkSslOsslExample.h"

extern int pahoExample(int argc, char** argv);

/* Prepare PSA Crypto and synchronize UTC before Paho starts TLS. */
int SharkSslOsslExample_startup(void)
{
   return sharksslExampleInit() == 0;
}

/* Publish until the board is stopped or restarted. */
int main(void)
{
   char* argv[] = { "paho", PAHO_BROKER, NULL };
   return pahoExample(2, argv);
}
