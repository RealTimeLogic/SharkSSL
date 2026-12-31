/* Opening-handshake helpers for the standalone WebSocket examples.
 *
 *   $Id: WsHandshake.ch 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 */
/* RFC 6455 hashes the 24 encoded key bytes followed by the fixed GUID. */
static int
wsAcceptDigest(const U8 key[24], U8 digest[SHARKSSL_SHA1_HASH_LEN])
{
   static const U8 guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
#if !defined(SHARKSSL_USE_SHA1) && defined(SE_SHA1) && SE_SHA1
   /* The plain socket port's software SHA-1 functions return void. */
   SharkSslSha1Ctx ctx;
   SharkSslSha1Ctx_constructor(&ctx);
   SharkSslSha1Ctx_append(&ctx, key, 24);
   SharkSslSha1Ctx_append(&ctx, guid, sizeof(guid)-1);
   SharkSslSha1Ctx_finish(&ctx, digest);
   return 0;
#else
   U8 input[24 + sizeof(guid)-1];
   memcpy(input, key, 24);
   memcpy(input+24, guid, sizeof(guid)-1);
   return sharkssl_sha1(input, sizeof(input), digest);
#endif
}

static U8*
wsBase64Encode(U8* dest, int* dlen, const U8* src, int slen)
{
   static const char b64alpha[] = {
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
   };
   int maxlen;
   if(!dest) return 0;
   maxlen = *dlen;
   while( slen >= 3 )
   {
      maxlen -= 4;
      if(maxlen < 0) return 0;
      *dest++ = b64alpha[*src>>2];
      *dest++ = b64alpha[(*src&0x03)<<4 | src[1]>>4];
      *dest++ = b64alpha[(src[1]&0x0F)<<2 | src[2]>>6];
      *dest++ = b64alpha[src[2] & 0x3F];
      slen -= 3;
      src += 3;
   }
   switch(slen)
   {
      case 2:
         maxlen -= 4;
         if(maxlen < 0) return 0;
         *dest++ = b64alpha[src[0]>>2];
         *dest++ = b64alpha[(src[0] & 0x03)<<4 | src[1]>>4];
         *dest++ = b64alpha[(src[1] & 0x0F)<<2];
         *dest++ = (U8)'=';
         break;

      case 1:
         maxlen -= 4;
         if(maxlen < 0) return 0;
         *dest++ = b64alpha[src[0]>>2];
         *dest++ = b64alpha[(src[0] & 0x03)<<4];
         *dest++ = (U8)'=';
         *dest++ = (U8)'=';
         break;

   }
   *dlen = maxlen;
   return dest;
}
