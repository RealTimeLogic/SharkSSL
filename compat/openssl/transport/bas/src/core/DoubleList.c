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
 *   $Id: DoubleList.c 7038 2026-11-30 20:47:21Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2003 - 2020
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
  CONTENTS
  --------

  1  Description
  2  History of development
  3  Macros
  4  Include files
  5  types Constants Variables
  6  Functions
 */


#ifndef BA_LIB
#define BA_LIB 1
#endif


/*
 ****************************************************************************
 * 1  DESCRIPTION.
 ****************************************************************************
 *
 */

/*
 ****************************************************************************
 *
 */

/*
 ****************************************************************************
 * 3  MACROS.
 ****************************************************************************
 */


/*
 ****************************************************************************
 * 4  INCLUDE FILES.
 ****************************************************************************
 */
#include <DoubleList.h>
#include <HttpServer.h>


/*
 ****************************************************************************
 * 5  TYPES CONSTANTS VARIABLES
 ****************************************************************************
 */


/*
 ****************************************************************************
 * 6 FUNCTIONS.
 ****************************************************************************
 */

BA_API DoubleLink*
DoubleList_removeFirst(DoubleList* o)
{
   if(o->next != (DoubleLink*)o)
   {
      DoubleLink* l = o->next;
      DoubleLink_unlink(l);
      return l;
   }
   return 0;
}


#if DL_INLINE == 0
BA_API void
DoubleLink_unlink(DoubleLink* o)
{
   register DoubleLink* next=o->next;
   register DoubleLink* prev=o->prev;
   baAssert(prev && next);
   next->prev = prev;
   prev->next = next;
   o->prev = o->next = 0;
}
#endif

BA_API DoubleLink*
DoubleListEnumerator_removeElement(DoubleListEnumerator* o)
{
   DoubleLink* retVal;
   DoubleLink* remove = o->curElement;
   if(remove)
   {
      retVal = DoubleListEnumerator_nextElement(o);
      DoubleLink_unlink(remove);
   }
   else
      retVal = 0;
   return retVal;
}



#if !defined(NDEBUG) || defined(BDLL)
BA_API BaBool
DoubleList_isInListF(DoubleList* o, void* node,const char* file,int line)
{
   if(((DoubleLink*)node)->prev || ((DoubleLink*)node)->next)
   {
      DoubleLink* l;
      DoubleListEnumerator iter;
      if( !((DoubleLink*)node)->prev || !((DoubleLink*)node)->next )
         baFatalEf(FE_ASSERT,0,file,line);
      DoubleListEnumerator_constructor(&iter, o);
      for(l = DoubleListEnumerator_getElement(&iter) ;
          l ;
          l = DoubleListEnumerator_nextElement(&iter))
      {
         if(l == ((DoubleLink*)node))
            break;
      }
      if(!l)
         baFatalEf(FE_ASSERT,0,file,line);
      return TRUE;
   }
   return FALSE;
}
#endif


#if DL_INLINE == 0
BA_API void
DoubleLink_constructor(void* o)
{
   ((DoubleLink*)o)->next = 0;
   ((DoubleLink*)o)->prev = 0;
}

BA_API void
DoubleLink_destructor(void* o)
{
   if(DoubleLink_isLinked(o))
      DoubleLink_unlink((DoubleLink*)o);
}

BA_API void
DoubleLink_insertAfter(void* o, void* newLink)
{
   baAssert(((DoubleLink*)newLink)->prev==0&&((DoubleLink*)newLink)->next==0);
   ((DoubleLink*)newLink)->next = ((DoubleLink*)o)->next;
   ((DoubleLink*)newLink)->prev = ((DoubleLink*)o);
   ((DoubleLink*)o)->next->prev = ((DoubleLink*)newLink);
   ((DoubleLink*)o)->next = ((DoubleLink*)newLink);
}

BA_API void
DoubleLink_insertBefore(void* o, void* newLink)
{
   baAssert(((DoubleLink*)newLink)->prev==0&&((DoubleLink*)newLink)->next==0);
   ((DoubleLink*)newLink)->prev = ((DoubleLink*)o)->prev;
   ((DoubleLink*)newLink)->next = ((DoubleLink*)o);
   ((DoubleLink*)o)->prev->next = ((DoubleLink*) newLink);
   ((DoubleLink*)o)->prev = ((DoubleLink*) newLink);
}

BA_API int
DoubleLink_isLinked(void* o)
{
   return (((DoubleLink*)o)->prev ? TRUE : FALSE);
}

BA_API DoubleLink*
DoubleLink_getNext(void* o)
{
   return ((DoubleLink*)o)->next;
}

BA_API void
DoubleList_constructor(DoubleList* o)
{
   o->next = (DoubleLink*)o;
   o->prev = (DoubleLink*)o;
}

BA_API void
DoubleList_insertFirst(DoubleList* o, void* newLink)
{
   baAssert(((DoubleLink*)newLink)->prev==0&&((DoubleLink*)newLink)->next==0);
   ((DoubleLink*)newLink)->next = o->next;
   ((DoubleLink*)newLink)->prev = (DoubleLink*)o;
   o->next->prev = ((DoubleLink*) newLink);
   o->next = ((DoubleLink*) newLink);
}

BA_API void
DoubleList_insertLast(DoubleList* o, void* newLink)
{
   baAssert(((DoubleLink*)newLink)->prev==0&&((DoubleLink*)newLink)->next==0);
   ((DoubleLink*)newLink)->next = (DoubleLink*)o;
   ((DoubleLink*)newLink)->prev = o->prev;
   o->prev->next = ((DoubleLink*)newLink);
   o->prev = ((DoubleLink*)newLink);
}

BA_API int
DoubleList_isLast(DoubleList* o, void* n)
{
   return (((DoubleLink*)(n))->next == (DoubleLink*)o);
}

BA_API int
DoubleList_isEnd(DoubleList* o, void* n)
{
   return ((DoubleLink*)(n) == (DoubleLink*)o);
}

BA_API DoubleLink*
DoubleList_firstNode(DoubleList* o)
{
   return (o->next != (DoubleLink*)o ? o->next : 0);
}

BA_API DoubleLink*
DoubleList_lastNode(DoubleList* o)
{
   return (o->prev != (DoubleLink*)o ? o->prev : 0);
}

BA_API void
DoubleListEnumerator_constructor(DoubleListEnumerator* o, DoubleList* list)
{
   o->list = list;
   o->curElement = DoubleList_firstNode(o->list);
}

BA_API DoubleLink*
DoubleListEnumerator_nextElement(DoubleListEnumerator* o)
{
   if(o->curElement)
   {
      o->curElement = o->curElement->next == (DoubleLink*)o->list ? 0 : o->curElement->next;
      return o->curElement;
   }
   return 0;
}


#endif /* DL_INLINE */
