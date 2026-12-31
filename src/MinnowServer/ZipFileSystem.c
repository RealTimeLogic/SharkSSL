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
 *   $Id: ZipFileSystem.c 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#include "ZipFileSystem.h"


static int
sendPage(ZipFileSystem* zfs, ZipFileHeader* zfh, MST* mst, int comp)
{
   static const U8 egz[] = {"\r\nContent-Encoding: gzip"};
   GzipTrailer* gt;
   U8* sptr;
   U32 fsize = comp ? ZipFileHeader_getCompressedSize(zfh) :
      ZipFileHeader_getUncompressedSize(zfh);
   int sblen=MST_getSendBufSize(mst);
   sptr = msRespCT(
      MST_getSendBufPtr(mst), &sblen, comp ? fsize+18 : fsize, egz);
   if(sptr && sblen > 10)
   {
      ZipFileInfo zfi;
      int x;
      ZipFileInfo_constructor(&zfi, zfh, (U8*)0);
      if(comp)
      {
         if(initGZipHeader(&zfi, (GzipHeader*)sptr))
            return MS_ERR_ENCRYPTED_ZIP;
         sptr+=10;
         sblen-=10;
      }
      while(fsize)
      {
         int chunkz;
         if(!sblen)
         {
            sblen=MST_getSendBufSize(mst);
            if(MST_write(mst, 0, sblen) < 0)
               return MS_ERR_WRITE;
            sptr=MST_getSendBufPtr(mst);
         }
         chunkz = (int)(fsize > (U32)sblen ? sblen : fsize);
         if(CspReader_read(zfs->reader, sptr, zfi.dataOffset, chunkz, FALSE))
            return MS_ERR_FILE_IO;
         fsize -= chunkz;
         sblen -= chunkz;
         zfi.dataOffset += chunkz;
         sptr += chunkz;
      }
      if(comp)
      {
         if(sblen < 8)
         {
            if(MST_write(mst,0,sptr-MST_getSendBufPtr(mst)) < 0)
               return MS_ERR_WRITE;
            sptr=MST_getSendBufPtr(mst);
         }
         gt = (GzipTrailer*)sptr;
         x = ZipFileInfo_getCrc32LittleEndian(&zfi);
         memcpy(gt->crc, &x, 4);
         x = ZipFileInfo_getUncompressedSizeLittleEndian(&zfi);
         memcpy(gt->uncompressedSize, &x, 4);
         sptr += 8;
      }
      if(sptr-MST_getSendBufPtr(mst) > 0)
      {
         return MST_write(mst,0,sptr-MST_getSendBufPtr(mst)) < 0 ? MS_ERR_WRITE : 1;
      }
      return 1;
   }
   return MS_ERR_ALLOC;
}


static int
fetchZipPage(void* hndl, MST* mst, U8* path)
{
   CentralDirIterator iter;
   size_t len;
   ZipFileSystem* zfs = (ZipFileSystem*)hndl;
   if(*path == '/') path++;
   len = strlen((const char*)path);
   if(!len || path[len-1] == '/')
   {
      static const U8 indexName[] = "index.html";
      size_t capacity = MST_getSendBufSize(mst);
      U8* dest;
      /* Include the terminator. Refuse the entire name before writing. */
      if(capacity < sizeof(indexName) || len > capacity - sizeof(indexName))
         return 0;
      dest = MST_getSendBufPtr(mst);
      memcpy(dest, path, len);
      memcpy(dest + len, indexName, sizeof(indexName));
      path = dest;
   }
   CentralDirIterator_constructor(&iter, &zfs->zc);
   do 
   {
      ZipFileHeader* zfh = CentralDirIterator_getElement(&iter);
      if( ! zfh )
      {
         return CentralDirIterator_getECode(&iter);
      }
      if( ! ZipFileHeader_isDirectory(zfh) )
      {
         const char* pathName = ZipFileHeader_getFn(zfh);
         int fnLen = ZipFileHeader_getFnLen(zfh);
         if(*path == *pathName)
         {
            const U8* ptr = path+1;
            while(--fnLen && *++pathName == *ptr++);
            if( ! fnLen && !*ptr )
            {
               switch(ZipFileHeader_getComprMethod(zfh))
               {
                  case ZipComprMethod_Stored:
                     return sendPage(zfs,zfh,mst,FALSE);
                  case ZipComprMethod_Deflated:
                     return sendPage(zfs,zfh,mst,TRUE);
                  default:
                     return ZipErr_Compression;
               }
            }
         }
      }
   } while(CentralDirIterator_nextElement(&iter)); 
   return 0;
}


MSFetchPage
msInitZipFileSystem(ZipFileSystem* zfs, ZipReader* zr)
{
   ZipContainer_constructor(&zfs->zc,zr,zfs->buf,sizeof(zfs->buf));
   zfs->reader=zr;
   return fetchZipPage;
}
