/* Copyright 2026 Real Time Logic LLC. */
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
