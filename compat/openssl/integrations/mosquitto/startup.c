/* The upstream programs have no SharkSSL entropy setup. Seed once before main. */
#include <stdio.h>
extern int SharkSslOsslExample_startup(void);
extern int __real_main(int argc, char** argv);
int __wrap_main(int argc, char** argv)
{
   if (!SharkSslOsslExample_startup())
   {
      fputs("SharkSSL entropy initialization failed\n", stderr);
      return 1;
   }
   return __real_main(argc, argv);
}
