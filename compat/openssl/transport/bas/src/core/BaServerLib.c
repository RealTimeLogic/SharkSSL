/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 Barracuda Embedded Web-Server
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: BaServerLib.c 7289 2026-12-31 04:38:53Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2002 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#ifndef BA_LIB
#define BA_LIB 1
#endif

#include <BaServerLib.h>
#include <ctype.h>
#include <stdlib.h>
#include <HttpTrace.h>

#if (BA_ENABLE_SHARKSSL && !SHARKSSL_PSA_CONSUMER) || \
    (!BA_ENABLE_SHARKSSL && !defined(BA_BWS_GET_ENTROPY))
#if defined(_WIN32)
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

BA_API int
baHostGetEntropy(U8* buf, U16 len)
{
   return BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
      == 0 ? 0 : -1;
}
#elif defined(BA_POSIX) || defined(__unix__) || defined(__APPLE__)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__) && defined(__has_include)
/* Cross-compilers can provide sys/random.h even when the target glibc
 * predates the getrandom wrapper. Use the kernel interface in that case. */
#if defined(__GLIBC__) && (__GLIBC__ == 2) && (__GLIBC_MINOR__ < 25)
#if defined(__USE_MISC) && __has_include(<sys/syscall.h>)
#include <sys/syscall.h>
#ifdef SYS_getrandom
#define BA_HOST_GETRANDOM(buf, len) syscall(SYS_getrandom, (buf), (size_t)(len), 0U)
#endif
#endif
#elif __has_include(<sys/random.h>) && (!defined(__ANDROID__) || __ANDROID_API__ >= 28)
#include <sys/random.h>
#define BA_HOST_GETRANDOM(buf, len) getrandom((buf), (len), 0)
#endif
#endif

BA_API int
baHostGetEntropy(U8* buf, U16 len)
{
   int fd;
   int flags = O_RDONLY;
#ifdef BA_HOST_GETRANDOM
   while(len)
   {
      ssize_t n = BA_HOST_GETRANDOM(buf, len);
      if(n < 0 && errno == EINTR)
         continue;
      if(n < 0 && errno == ENOSYS)
         break;
      if(n <= 0)
         return -1;
      buf += n;
      len -= (U16)n;
   }
   if(!len)
      return 0;
#endif
#ifdef O_CLOEXEC
   flags |= O_CLOEXEC;
#endif
   do
   {
      fd = open("/dev/urandom", flags);
   } while(fd < 0 && errno == EINTR);
   if(fd < 0)
      return -1;
   while(len)
   {
      ssize_t n = read(fd, buf, len);
      if(n < 0 && errno == EINTR)
         continue;
      if(n <= 0)
         break;
      buf += n;
      len -= (U16)n;
   }
   close(fd);
   return len ? -1 : 0;
}
#undef BA_HOST_GETRANDOM
#else
BA_API int
baHostGetEntropy(U8* buf, U16 len)
{
   (void)buf;
   (void)len;
   return -1;
}
#endif
#endif

BA_API const char baBin2HexTable[] = { 
   '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
   'a', 'b', 'c', 'd', 'e', 'f' };


BA_API void
baConvBin2Hex(void* hexOutData, U8 binIn) 
{
    ((U8*)hexOutData)[0] = baBin2HexTable[((U8)binIn) >> 4]; 
    ((U8*)hexOutData)[1] = baBin2HexTable[((U8)binIn) & 0x0f];
}


/* helper: hex to binary */
static int baHexDigit(int c)
{
   if (c >= '0' && c <= '9') return c - '0';
   if (c >= 'a' && c <= 'f') return c - 'a' + 10;
   if (c >= 'A' && c <= 'F') return c - 'A' + 10;
   return -1;
}

/* Common decoder core used by macros httpUnescape and httpFormUnescape */
BA_API char*
httpUnescapeInternal(char* from, BaBool isForm)
{
   char* to = from;
   for(; *from; ++from, ++to)
   {
      if(*from == '%')
      {
         int h1, h2;
         U8 c;
         /* Require exactly two hex digits.
            Rejects anything not a digit, including %uXXXX
         */
         if( (h1 = baHexDigit(from[1])) < 0)
            return 0;
         if( (h2 = baHexDigit(from[2])) < 0)
            return 0;
         c = (U8)((h1 << 4) | h2);

         /* reject NUL and ASCII control chars */
         if(c == 0)
            return 0;
         if((c < 0x20 || c == 0x7F) && !isForm)
            return 0;

         *to = (char)c;
         from += 2;
      }
      else if(isForm && *from == '+')
      {
         *to = ' ';
      }
      else
      {
         /* reject raw control chars */
         if((U8)*from < 0x20 || (U8)*from == 0x7F)
            return 0;
         *to = *from;
      }
   }
   *to = 0;
   return to-1;
}


BA_API char*
baStrdup(const char* str)
{
   char* dup;
   if(!str) return 0;
   dup = (char*)baMalloc(strlen(str)+1);
   if(dup)
      strcpy(dup, str);
   return dup;
}


/* Identical to bsearch */
BA_API const void*
baBSearch(const void* key, const void* base, int num, int size,
            int (*cmp) (const void*,const void*))
{
   register int a, b, c, dir;
   a = 0;
   b = num - 1;
   while (a <= b) 
   {
      c = (a + b) >> 1;/* == ((a + b) / 2) */
      if ( (dir = (*cmp) (key, ((const char*)base + (c * size)))) != 0)
      {
         if (dir < 0)
            b = c - 1;
         else
            a = c + 1;
      } 
      else 
         return ((const char*)base + (c * size));
   }
   return 0;
}


/* Compares a and b, case ignored.
 */
BA_API int
baStrCaseCmp(const char *a, const char *b)
{
   register int n;
   while((*a == *b || (n = bTolower(*a) - bTolower(*b)) == 0))
   {
      if (*a == 0)
         return 0;
      a++, b++;
   }
   return n;
} 


/* Compares a and b, case ignored.
 * a and b are assumed to be identical if they match up until
 * the length of a.
 */
BA_API int
baStrnCaseCmp(const char *a, const char *b, size_t len)
{
   register int n=0;
   while (len-- > 0 && (*a == *b || (n = bTolower(*a) - bTolower(*b)) == 0))
   {
      if (*a == 0)
         return 0;
      a++, b++;
   }
   return n;
} 


const char*
baGetToken(const char** str, const char* set)
{
   const char* end;
   while(bStrchr(set, **str))
   {
      if(*++(*str) == 0)
         return 0;
   }
   end = *str;
   while(bStrchr(set, *end)==0)
      ++end;
   return end != *str ? end : 0;
}


BA_API U8
baConvHex2Bin( U8 c )
{
   if ( c >= '0' && c <= '9' )
      return c - '0';
   if ( c >= 'a' && c <= 'f' )
      return c - 'a' + 10;
   if ( c >= 'A' && c <= 'F' )
      return c - 'A' + 10;
   return 0;
}


BA_API void
baConvU32ToHex(void* to, U32 from)
{
   U8* f = ((U8*)&from + 3);
   while(f >= (U8*)&from)
   {
      baConvBin2Hex(to, *f);
      f--;
      to=((U8*)to)+2;
   }
}


BA_API U32
baConvHexToU32(const void* from)
{
   if(from)
   {
      U32 to;
      U8* t = ((U8*)&to + 3);
      while(t >= (U8*)&to)
      {
         *t = baConvHex2Bin(((U8*)from)[0])*16+baConvHex2Bin(((U8*)from)[1]); 
         t--;
         from = ((U8*)from)+2;
      }
      return to;
   }
   return 0;
}



/****************************************************************************
 *                         HttpParseData
 ***************************************************************************/

/*
HTTP-date    = rfc1123-date | rfc850-date | asctime-date

          rfc1123-date = wkday "," SP date1 SP time SP "GMT"
          rfc850-date  = weekday "," SP date2 SP time SP "GMT"
          asctime-date = wkday SP date3 SP time SP 4DIGIT
          date1        = 2DIGIT SP month SP 4DIGIT
                         ; day month year (e.g., 02 Jun 1982)
          date2        = 2DIGIT "-" month "-" 2DIGIT
                         ; day-month-year (e.g., 02-Jun-82)
          date3        = month SP ( 2DIGIT | ( SP 1DIGIT ))
                         ; month day (e.g., Jun  2)

          time         = 2DIGIT ":" 2DIGIT ":" 2DIGIT
                         ; 00:00:00 - 23:59:59

          wkday        = "Mon" | "Tue" | "Wed"
                       | "Thu" | "Fri" | "Sat" | "Sun"

          weekday      = "Monday" | "Tuesday" | "Wednesday"
                       | "Thursday" | "Friday" | "Saturday" | "Sunday"

          month        = "Jan" | "Feb" | "Mar" | "Apr"
                       | "May" | "Jun" | "Jul" | "Aug"
                       | "Sep" | "Oct" | "Nov" | "Dec"
*/

/* Fixed-width numeric fields: do not accept signs, prefixes, or partial values. */
static int
httpDateNumber(const char* str, int len)
{
   int value=0;
   while(len--)
   {
      if(*str < '0' || *str > '9') return -1;
      value=value*10+*str++-'0';
   }
   return value;
}


BaBool
httpParseDate(const char* str, BaTime* result)
{
   static const char* const days[] = {
      "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"
   };
   static const char monthNames[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
   struct BaTm tm={0}, now;
   BaTimeEx tex;
   const char *day, *month, *year, *clock;
   size_t len;
   int weekday, yearDigits=4, leapSecond;
   if(!str) return FALSE;
   while(*str == ' ' || *str == '\t') str++;
   len=strlen(str);
   while(len && (str[len-1] == ' ' || str[len-1] == '\t')) len--;
   if(len < 24) return FALSE;
   for(weekday=0; weekday < 7; weekday++)
      if(!memcmp(str,days[weekday],3)) break;
   if(weekday == 7) return FALSE;
   if(len == 29 && str[3] == ',') /* IMF-fixdate */
   {
      if(str[4] != ' ' || str[7] != ' ' || str[11] != ' ' ||
         str[16] != ' ' || memcmp(str+25," GMT",4)) return FALSE;
      day=str+5; month=str+8; year=str+12; clock=str+17;
   }
   else if(len == 24 && str[3] == ' ') /* asctime */
   {
      if(str[7] != ' ' || str[10] != ' ' || str[19] != ' ') return FALSE;
      day=str+8; month=str+4; year=str+20; clock=str+11;
   }
   else /* RFC 850: full weekday and two-digit year. */
   {
      size_t n=strlen(days[weekday]);
      if(len != n+24 || memcmp(str,days[weekday],n) ||
         str[n] != ',' || str[n+1] != ' ') return FALSE;
      day=str+n+2; month=day+3; year=day+7; clock=day+10;
      if(day[2] != '-' || day[6] != '-' || day[9] != ' ' ||
         memcmp(day+18," GMT",4)) return FALSE;
      yearDigits=2;
   }
   tm.tm_mday=httpDateNumber(day,2);
   if(len == 24 && *day == ' ') tm.tm_mday=httpDateNumber(day+1,1);
   for(tm.tm_mon=0; tm.tm_mon < 12; tm.tm_mon++)
      if(!memcmp(month,monthNames+3*tm.tm_mon,3)) break;
   tm.tm_year=httpDateNumber(year,yearDigits);
   tm.tm_hour=httpDateNumber(clock,2);
   tm.tm_min=httpDateNumber(clock+3,2);
   tm.tm_sec=httpDateNumber(clock+6,2);
   if(tm.tm_mday < 1 || tm.tm_mon == 12 || tm.tm_year < 0 ||
      tm.tm_hour < 0 || tm.tm_min < 0 || tm.tm_sec < 0 || tm.tm_sec > 60 ||
      clock[2] != ':' || clock[5] != ':') return FALSE;
   if(yearDigits == 2)
   {
      int diff;
      if(baTime2tm(&now,baGetUnixTime())) return FALSE;
      now.tm_year+=1900;
      tm.tm_year+=(now.tm_year/100)*100;
      diff=tm.tm_mon-now.tm_mon;
      if(!diff) diff=tm.tm_mday-now.tm_mday;
      if(!diff) diff=tm.tm_hour-now.tm_hour;
      if(!diff) diff=tm.tm_min-now.tm_min;
      if(!diff) diff=tm.tm_sec-now.tm_sec;
      if(tm.tm_year > now.tm_year+50 ||
         (tm.tm_year == now.tm_year+50 && diff > 0)) tm.tm_year-=100;
   }
   /* POSIX time has no distinct leap second. Validate its date at second 59. */
   leapSecond=tm.tm_sec == 60;
   if(leapSecond) tm.tm_sec=59;
   /* Preserve the API's existing treatment of weekday as a redundant label. */
   if(baTm2TimeEx(&tm,FALSE,&tex)) return FALSE;
   *result=tex.sec+leapSecond;
   return TRUE;
}


BA_API BaTime
baParseDate(const char* str)
{
   BaTime time;
   return httpParseDate(str,&time) ? time : 0;
}


/****************************************************************************
 *                         baB64Decode
 ***************************************************************************/

static const signed char b64DecodeTable[256] = {
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* 00-0F */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* 10-1F */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,  /* 20-2F: B64 and B64URL */
   52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,  /* 30-3F */
   -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,  /* 40-4F */
   15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,  /* 50-5F: 5F->B64URL */
   -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,  /* 60-6F */
   41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,  /* 70-7F */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* 80-8F */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* 90-9F */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* A0-AF */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* B0-BF */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* C0-CF */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* D0-DF */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  /* E0-EF */
   -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1   /* F0-FF */
};


/* Do base-64 decoding on a string.  Ignore any non-base64 bytes.
 * Return the actual number of bytes generated.  The decoded size will
 * be at most 3/4 the size of the encoded, and may be smaller if there
 * are padding characters (blanks, newlines).
 */
BA_API int
baB64Decode(U8* outStr, int outStrSize, const char* b64EncStr,
            BaBool* overflow)
{
   const char* cp;
   int len, phase;
   int d, prev_d;
   U8 c;

   prev_d = len = phase = 0;
   if(overflow)
      *overflow=FALSE;
   for ( cp = b64EncStr; *cp != '\0'; ++cp )
   {
      d = b64DecodeTable[(unsigned char)*cp];
      if ( d != -1 )
      {
         switch ( phase )
         {
            case 0:
               ++phase;
               break;
            case 1:
               c = (char)( ( prev_d << 2 ) | ( ( d & 0x30 ) >> 4 ) );
               if ( len < outStrSize )
                  outStr[len++] = c;
               else if(overflow)
                  *overflow=TRUE;
               ++phase;
               break;
            case 2:
               c = (char)( ( ( prev_d & 0xf ) << 4 ) | ( ( d & 0x3c ) >> 2 ) );
               if ( len < outStrSize )
                  outStr[len++] = c;
               else if(overflow)
                  *overflow=TRUE;
               ++phase;
               break;
            case 3:
               c = (char)( ( ( prev_d & 0x03 ) << 6 ) | d );
               if ( len < outStrSize )
                  outStr[len++] = c;
               else if(overflow)
                  *overflow=TRUE;
               phase = 0;
               break;
         }
         prev_d = d;
      }
   }
   return len;
}


/* Elide any xxx/.. sequences and remove multiple // with / */
BA_API int
baElideDotDot(char* str)
{
   char* ptr;
   char* end;
   size_t len;
   char* ptr2;
   int fwdCnt=0;
   if(*str == '/') str++;
   ptr = str;
   end = ptr+strlen(ptr);
   for(;ptr < end; ptr++)
   {
      if(*ptr == '/')
      {
         if(ptr[1] == '/') /* if // */
         {
            ptr2 = ptr+1;
            while(*ptr2 == '/' && ptr2 < end)
               ++ptr2;
            len = end - ptr2;
            memmove(ptr+1, ptr2, len);
            end -= (ptr2-ptr-1);
            *end=0;
         }
         ++fwdCnt;
      }
      else if(*ptr == '.')
      {
         if(ptr == str || *(ptr-1) == '/') /* if start or /. */
         {
            if(ptr[1] == '/' || ptr+1 == end) /* if /./ */
            {  /* remove */
               len = end - ptr - 2;
               if(len > 0)
               {
                  if( (end - ptr - 2) <= 0 )
                     return 0; /* EOS: nothing to do */
                  memmove(ptr, ptr+2, len);
                  end -= 2;
                  *end=0;
                  if(ptr > str)
                  {
                     --ptr;
                     if(ptr[0] == '/' && ptr[1] == '/' && ptr != str)
                        --ptr;
                  }
               }
               else
                  *ptr=0;
            }
            else if(ptr[1] == '.') /* if /.. */
            {
               baAssert(ptr+2 <= end);
               if(ptr+2 == end || ptr[2] == '/') /* if /../ */
               {
                  if(fwdCnt == 0)
                  {
                     *str=0;
                     return -1;
                  }
                  ptr2 = ptr - 2; /* ptr[-1] == '/' */
                  while(*ptr2 != '/' && ptr2 != str)
                     --ptr2;
                  ptr+=2;
                  if(ptr == end)
                     *ptr2 = 0;
                  else
                  {
                     if(fwdCnt == 1)
                        ptr++;
                     memmove(ptr2, ptr, end - ptr);
                     end -= (ptr-ptr2);
                     *end=0;
                     --fwdCnt;
                     ptr = ptr2;
                  }
               }
               /* else: assume file name that starts with .. */
            }
         }
      }
   }
   return 0;
}


BA_API void
baXmlUnescape(char* f)
{
   char* to = f;

   /* Unescape XML entity references. We are assuming that the
    * data never contains character references i.e. data escaped
    * with &#xxx
    */
   for ( ; *f != '\0'; ++to, ++f)
   {
      if(*f == '&')
      {
         if(f[1]=='l' && f[2]=='t' && f[3]==';')
            *to='<',f+=3;
         else if(f[1]=='g' && f[2]=='t' && f[3]==';')
            *to='>',f+=3;
         else if(f[1]=='a' && f[2]=='p' && f[3]=='o' && f[4]=='s'
                 && f[5]==';')
            *to='\'',f+=5;
         else if(f[1]=='q' && f[2]=='o' && f[3]=='u' && f[4]=='t'
                 && f[5]==';')
            *to='"',f+=5;
         else if(f[1]=='a' && f[2]=='m' && f[3]=='p' && f[4]==';')
            *to='&',f+=4;
         else
            *to='&'; /* hmmm */
      }
      else
         *to = *f;
   }
   *to=0;
}


/* Encodes characters that cannot be in a http URL.
 * "out" should be 3 times the size of "in"
 */
BA_API char*
httpEscape(char* out, const char* in)
{
   for(; *in ; in++)
   {
      switch(*in)
      {
         case '\n':
         case '\r':
         case '\t':
         case ' ':
         case '#':
         case '$':
         case '%':
         case '&':
         case '+':
         case ',':
         case ';':
         case '<':
         case '=':
         case '>':
         case '?':
         case '@':
         case '[':
         case '\\':
         case ']':
         case '^':
         case '`':
         case '{':
         case '|':
         case '}':
         case '~':
         case '\'':
            *out++ = '%';
            baConvBin2Hex(out, *in);
            out+=2;
            break;

         default:
            *out++ = *in;
      }
   }
   *out = 0;
   return out;
}


/*************************************************************************
                       BaTime functions
  (Ref-RDA)
  Based on Rata Die algorithm by Peter Baum:
  https://www.researchgate.net/publication/316558298_Date_Algorithms
 *************************************************************************/

/* Time 0 to 1970-01-01T00:00:00 in seconds
   i.e. 1970 * 365 * 24 * 60 * 60 - leap-year-month adjustment.
 */
#define EPOCHS INT64_C(62135683200)
/* As above in days */
#define EPOCHD 719163

#define MIN_SEC INT64_C(-62135596800) /* 0001-01-01T00:00:00 */
#define MAX_SEC INT64_C(253402300799) /* 9999-12-31T23:59:59 */

#define dayOffsetTab _dayOffsetTab
static const U16 _dayOffsetTab[13] = {
   0, 306, 337, 0, 31, 61, 92, 122, 153, 184, 214, 245, 275
};

static U8 daysInMonthTab[2][13] = {
   {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31},
   {0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
};

static const U32 toPow10Tab[10] = {
    1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000
};


static int
isLeapYear(U16 y)
{
   return ((y & 3) == 0 && (y % 100 != 0 || y % 400 == 0));
}


static int
validBaTimeEx(const BaTimeEx* tex)
{
    const S64 sec = tex->sec + tex->offset * 60;
    if (sec < MIN_SEC || sec > MAX_SEC ||
        tex->nsec < 0 || tex->nsec > 999999999 ||
        tex->offset < -1439 || tex->offset > 1439)
    {
        return FALSE;
    }
    return TRUE;
}


BA_API U8
baDaysInMonth(U16 y, U16 m)
{
   return daysInMonthTab[m == 2 && isLeapYear(y)][m];
}

BA_API int
baTime2tmEx(const BaTimeEx* tex, const BaBool local, struct BaTm* tm)
{
    S64 sec;
    U32 rdn; /* Rata Die Number */
    U32 sid; /* seconds in day */
    U32 Z, H, A, B;
    U16 C, y, m, d;
    if(!validBaTimeEx(tex))
        return -1;
    sec = tex->sec + EPOCHS;
    if(local)
        sec += tex->offset * 60;
    rdn = (U32)(sec / 86400);
    sid = sec % 86400;
    /* Ref-RDA : Section 6.2 Rata Die Implementation Examples */
    Z = rdn + 306;
    H = 100 * Z - 25;
    A = H / 3652425;
    B = A - (A >> 2);
    y = (100 * B + H) / 36525;
    C = B + Z - (1461 * y >> 2);
    m = (535 * C + 48950) >> 14;
    if (m > 12)
        d = C - 306, y++, m -= 12;
    else
        d = C + 59 + ((y & 3) == 0 && (y % 100 != 0 || y % 400 == 0));
    tm->tm_mday = C - dayOffsetTab[m];
    tm->tm_mon  = m - 1;
    tm->tm_year = y;
    tm->tm_wday = rdn % 7;
    tm->tm_yday = d - 1;
    /* Done with RDA, now on to time */
    tm->tm_sec  = sid % 60; sid /= 60;
    tm->tm_min  = sid % 60; sid /= 60;
    tm->tm_hour = sid;
    tm->nsec = tex->nsec;
    tm->offset=tex->offset;
    return 0;
}


/* baTime2tm
 * Convert BaTime to 'struct BaTm', the inverse of baTm2Time
 */
BA_API int
baTime2tm(struct BaTm *tm, BaTime t)
{
   BaTimeEx tex;
   tex.sec=t;
   tex.nsec=0;
   tex.offset=0;
   if(baTime2tmEx(&tex, FALSE, tm))
      return -1;
   tm->tm_year -= 1900;
   return 0;
}


BA_API int
baTm2TimeEx(struct BaTm* tm, BaBool local, BaTimeEx* tex)
{
   U32 rdn; /* Rata Die Number */
   U32 sid; /* Seconds in day */

   tm->tm_mon++; /* Function internally uses 1 to 12 format */

   if(tm->tm_year  <  1 ||
      tm->tm_mon <  1 || tm->tm_mon > 12 ||
      tm->tm_mday   <  1 || tm->tm_mday   > 31 ||
      tm->tm_hour  > 23 ||
      tm->tm_min   > 59 ||
      tm->tm_sec   > 59 ||
      (tm->tm_mday > 28 && tm->tm_mday > baDaysInMonth(tm->tm_year,tm->tm_mon)))
   {
      return -1;
   }
   if(tm->tm_mon < 3) tm->tm_year--;
   rdn = (1461 * tm->tm_year)/4 - tm->tm_year/100 + tm->tm_year/400 +
      dayOffsetTab[tm->tm_mon] + tm->tm_mday - 306;
   sid = tm->tm_hour * 3600 + tm->tm_min * 60 + tm->tm_sec;
   tex->sec = ((S64)rdn - EPOCHD) * 86400 + sid;
   if(local)
      tex->sec -= tm->offset * 60;
   tex->nsec = tm->nsec;
   tex->offset = tm->offset;
   return 0;
}


/* baTm2Time
 * Convert 'struct BaTm' to BaTime
 */
BA_API BaTime
baTm2Time(struct BaTm* tm)
{
   BaTimeEx tex;
   tm->tm_year += 1900; /* baTm2TimeEx uses years since 0000 */
   return baTm2TimeEx(tm, FALSE, &tex) ? 0 : tex.sec;
}


static int 
extract2Digits(U8 * const p, size_t i, U16 *out)
{
   U8 d0, d1;
   if (((d0 = p[i + 0] - '0') > 9) ||
       ((d1 = p[i + 1] - '0') > 9))
      return -1;
   *out = d0 * 10 + d1;
   return 0;
}

static int 
extract4Digits(U8 * const p, size_t i, U16 *out)
{
   U8 d0, d1, d2, d3;
   if (((d0 = p[i + 0] - '0') > 9) ||
       ((d1 = p[i + 1] - '0') > 9) ||
       ((d2 = p[i + 2] - '0') > 9) ||
       ((d3 = p[i + 3] - '0') > 9))
      return -1;
   *out = d0 * 1000 + d1 * 100 + d2 * 10 + d3;
   return 0;
}


BA_API int
baISO8601ToTime(const char *str, size_t len, BaTimeEx *tex)
{
   U8 *cur, *end;
   U32 rdn; /* Rata Die Number */
   U32 sid; /* Seconds in day */
   U32 nsec;
   U16 year, month, day, hour, min, sec;
   U8 ch;

   /* Parse YYYY-MM-DDTHH:MM:SSZ */
   cur = (U8 *)str;
   if (len < 20 ||
       cur[4]  != '-' || cur[7]  != '-' ||
       cur[13] != ':' || cur[16] != ':')
   {
      return -1;
   }
   ch = cur[10];
   if (!(ch == 'T' || ch == ' ' || ch == 't'))
      return -1;
   if(extract4Digits(cur,  0, &year)  || year  <  1 ||
       extract2Digits(cur,  5, &month) || month <  1 || month > 12 ||
       extract2Digits(cur,  8, &day)   || day   <  1 || day   > 31 ||
       extract2Digits(cur, 11, &hour)  || hour  > 23 ||
       extract2Digits(cur, 14, &min)   || min   > 59 ||
       extract2Digits(cur, 17, &sec)   || sec   > 59)
   {
      return -1;
   }
   if (day > 28 && day > baDaysInMonth(year, month))
      return -1;
   if (month < 3)
      year--;
   /* See REF-RDA : 5.1 Rata Die Algorithms */
   rdn = (1461*year)/4 - year/100 + year/400 + dayOffsetTab[month] + day - 306;
   sid = hour * 3600 + min * 60 + sec;
   end = cur + len;
   cur = cur + 19;
   nsec = 0;
   ch = *cur++;
   if (ch == '.')
   {
      U8 *start;
      size_t ndigits;
      start = cur;
      for (; cur < end; cur++)
      {
         U8 digit = *cur - '0';
         if (digit > 9)
            break;
         nsec = nsec * 10 + digit;
      }
      ndigits = cur - start;
      if (ndigits < 1 || ndigits > 9)
         return -1;
      nsec *= toPow10Tab[9 - ndigits];
      if (cur == end)
         return -1;
      ch = *cur++;
   }
   if (!(ch == 'Z' || ch == 'z'))
   {  /* We have (+/-)00:00 after Z */
      S16 offset;
      if (cur + 5 < end || !(ch == '+' || ch == '-') || cur[2] != ':')
         return -1;
      if (extract2Digits(cur, 0, &hour) || hour > 23 ||
          extract2Digits(cur, 3, &min)  || min  > 59)
         return -1;
      offset = hour * 60 + min;
      tex->offset = ch == '-' ? -offset : offset;
      cur += 5;
   }
   else
      tex->offset=0;
   if (cur != end)
      return -1;
   tex->sec    = ((S64)rdn - 719163) * 86400 + sid - tex->offset * 60;
   tex->nsec   = nsec;
   return 0;
}


BA_API int
baTime2ISO8601(const BaTimeEx* tex, char* str, size_t len)
{
   struct BaTm tm;
   char* ptr = str;
   if(len < 36 || baTime2tmEx(tex, TRUE, &tm))
      return -1;
   ptr[18] = '0' + (tm.tm_sec % 10); tm.tm_sec /= 10;
   ptr[17] = '0' + (tm.tm_sec %  6);
   ptr[16] = ':';
   ptr[15] = '0' + (tm.tm_min % 10); tm.tm_min /= 10;
   ptr[14] = '0' + (tm.tm_min %  6);
   ptr[13] = ':';
   ptr[12] = '0' + (tm.tm_hour % 10); tm.tm_hour /= 10;
   ptr[11] = '0' + (tm.tm_hour % 10);
   ptr[10] = 'T';
   ptr[9]  = '0' + (tm.tm_mday % 10); tm.tm_mday /= 10;
   ptr[8]  = '0' + (tm.tm_mday % 10);
   ptr[7]  = '-';
   tm.tm_mon++;
   ptr[6]  = '0' + (tm.tm_mon % 10); tm.tm_mon /= 10;
   ptr[5]  = '0' + (tm.tm_mon % 10);
   ptr[4]  = '-';
   ptr[3]  = '0' + (tm.tm_year % 10); tm.tm_year /= 10;
   ptr[2]  = '0' + (tm.tm_year % 10); tm.tm_year /= 10;
   ptr[1]  = '0' + (tm.tm_year % 10); tm.tm_year /= 10;
   ptr[0]  = '0' + (tm.tm_year % 10);
   ptr += 19;
   if(tex->nsec)
   {
      *ptr++='.';
      ptr+=basprintf(ptr,"%09d",tex->nsec);
   }
   if(tex->offset)
   {
      U32 offs;
      if (tex->offset < 0)
      {
         *ptr = '-';
         offs = -tex->offset;
      }
      else
      {
         *ptr = '+';
         offs = tex->offset;
      }
      ptr[5] = '0' + (offs % 10); offs /= 10;
      ptr[4] = '0' + (offs %  6); offs /=  6;
      ptr[3] = ':';
      ptr[2] = '0' + (offs % 10); offs /= 10;
      ptr[1] = '0' + (offs % 10);
      ptr += 6;
   }
   else
   {
      *ptr++ = 'Z';
   }
   *ptr = 0;
   return (int)(ptr-str);
}


BaBool
httpTokenChar(U8 c)
{
   /* One bit per ASCII character avoids a punctuation-string search. */
   static const U8 chars[16]={
      0x00,0x00,0x00,0x00,0xFA,0x6C,0xFF,0x03,
      0xFE,0xFF,0xFF,0xC7,0xFF,0xFF,0xFF,0x57
   };
   return (unsigned)((c|32)-'a')<26 ||
      (c<128 && (chars[c>>3] & (1U << (c&7)))!=0);
}

/* Field names and chunk extensions use the same RFC 9110 token grammar. */
BaBool
httpValidFieldName(const char* name)
{
   if(!name || !*name)
      return FALSE;
   for(; *name; name++)
   {
      if(!httpTokenChar((U8)*name))
         return FALSE;
   }
   return TRUE;
}


/* Allow visible characters, SP, HTAB and opaque bytes above ASCII. */
BaBool
httpValidFieldValue(const char* value)
{
   if(!value)
      return FALSE;
   for(; *value; value++)
   {
      U8 c=(U8)*value;
      if((c < 0x20 && c != '\t') || c == 0x7F)
         return FALSE;
   }
   return TRUE;
}


/* Parse a complete size line, excluding CRLF. Never modify buffered body data. */
SBaFileSize
httpParseChunkSize(const U8* ptr, const U8* end)
{
   BaFileSize size=0;
   const BaFileSize maxSize=((BaFileSize)-1) >> 1;
   const U8* start=ptr;
   while(ptr < end)
   {
      U8 c=*ptr;
      if(c >= '0' && c <= '9') c-='0';
      else if(c >= 'a' && c <= 'f') c=c-'a'+10;
      else if(c >= 'A' && c <= 'F') c=c-'A'+10;
      else break;
      if(size > (maxSize-c)/16)
         return -1;
      size=size*16+c;
      ptr++;
   }
   if(ptr == start)
      return -1;
   while(ptr < end) /* Ignore valid chunk extensions, including quoted values. */
   {
      /* HTTP BWS is SP/HTAB only; httpEatWhiteSpace accepts other controls. */
      while(ptr < end && (*ptr == ' ' || *ptr == '\t')) ptr++;
      if(ptr == end || *ptr++ != ';') return -1;
      while(ptr < end && (*ptr == ' ' || *ptr == '\t')) ptr++;
      start=ptr;
      while(ptr < end && httpTokenChar(*ptr)) ptr++;
      if(ptr == start) return -1;
      start=ptr;
      while(ptr < end && (*ptr == ' ' || *ptr == '\t')) ptr++;
      if(ptr < end && *ptr == '=')
      {
         ptr++;
         while(ptr < end && (*ptr == ' ' || *ptr == '\t')) ptr++;
         if(ptr < end && *ptr == '"')
         {
            ptr++;
            while(ptr < end && *ptr != '"')
            {
               U8 c=*ptr++;
               if(c == '\\')
               {
                  if(ptr == end) return -1;
                  c=*ptr++;
               }
               if((c < 32 && c != '\t') || c == 127) return -1;
            }
            if(ptr == end) return -1;
            ptr++;
         }
         else
         {
            start=ptr;
            while(ptr < end && httpTokenChar(*ptr)) ptr++;
            if(ptr == start) return -1;
         }
      }
      else
         ptr=start; /* Any BWS must belong to a following semicolon. */
   }
   return (SBaFileSize)size;
}
