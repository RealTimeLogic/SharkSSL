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
 *   $Id: BaTimer.c 7062 2026-12-02 18:27:38Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2008 - 2026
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

#ifndef BA_LIB
#define BA_LIB 1
#endif
 
#include "BaTimer.h"

/* The base for calculating the number of laps to loop.
   This value must be 2^LAP_BASE = BA_TIMER_SLOTS
*/
#define LAP_BASE 5

/* Return a > b and handle wrapparound, Assuming difference between a
 * and b < 0x7FFFFFFF
 */
#define GT_WRAP32(a,b) (a>b?((a-b)>0x7FFFFFFF?0:1):((b-a)>0x7FFFFFFF?1:0))

/* Return "unsigned a" - "unsigned b" and handle wrapparound, Assuming
 * difference between a and b < 0x7FFFFFFF and that a >= b.
 */
#define SUB_WRAP32(a,b)((a-b)>0x7FFFFFFF?((a-0x7FFFFFFF)-(b-0x7FFFFFFF)):(a-b))

typedef struct
{
      DoubleLink super;
      SplayTreeNode stn;
      BaTimer_CB cb;
      void* cbData;
      U32 ticks;
      U32 created;
      size_t lapCounter;
} BaTimerNode;


#define BaTimerNode_getKey(o) ((size_t)SplayTreeNode_getKey(&(o)->stn))
#define BaTimerNode_setLapCounter(o) o->lapCounter = o->ticks >> LAP_BASE


static void
BaTimerNode_constructor(BaTimerNode* o, BaTimer_CB cb, void* data,
                        U32 ticks, size_t tkey)
{
   DoubleLink_constructor(o);
   SplayTreeNode_constructor(&o->stn, (SplayTreeKey)tkey);
   o->cb=cb;
   o->cbData=data;
   o->ticks=ticks;
   o->created=baGetMsClock();
   BaTimerNode_setLapCounter(o);
}


static U32
BaTimer_time2tick(BaTimer* o, U32 milliSec)
{
   milliSec=milliSec/o->ticklen;
   return milliSec ? milliSec-1 : 0;
}


static void
BaTimer_invalidateNode(BaTimer* o, BaTimerNode* tn)
{
   /* We do this while the timer thread work on the same data, but the
    * other thread is sleeping in between ticks so it should be safe
    * to operate on lapCounter>2.
    */
   if(tn->lapCounter > 2)
      tn->lapCounter=2; /* This speeds up the termination of the object */
   tn->cb=0; /* Checked in BaTimer_execTimerNode and protected by mutex */

   /* Safe. Mutex is set when we operate on this.
    */
   SplayTree_remove(&o->tnTree, &tn->stn);
}


static void
BaTimer_terminateTN(BaTimer* o, BaTimerNode* tn)
{
   /* May have been removed in BaTimer_invalidateNode
    */
   SplayTree_remove(&o->tnTree, &tn->stn);

   DoubleLink_destructor(tn);
   AllocatorIntf_free(o->alloc, tn);
}


static void
BaTimer_execTimerNode(BaTimer* o, BaTimerNode* tn)
{
   ThreadMutex_set(o->mutex);
   if(tn->cb) /* Can be invalidated by BaTimer_invalidateNode */
   {
      if(tn->cb(tn->cbData)) /* Execute timer callback */
      {
         DoubleList* list=
            o->slots+((o->curIndex+tn->ticks)&(BA_TIMER_SLOTS-1));
         BaTimerNode_setLapCounter(tn);
         DoubleList_insertLast(list,tn);
      }
      else
         BaTimer_terminateTN(o, tn);
   }
   else
      BaTimer_terminateTN(o, tn);
   ThreadMutex_release(o->mutex);
}


static void
BaTimer_emptyReadyQ(BaTimer* o, U32 tickClock)
{
   BaTimerNode* tn;
   while( (tn = (BaTimerNode*)DoubleList_removeFirst(&o->readyQ)) != 0)
   {
      U64 ticks=tn->ticks;
      DoubleList* list;
      /* The worker may be catching up after waiting for the mutex. Base a
         new timer on its creation time, not an older wheel position. Keep
         tn->ticks unchanged: periodic callbacks retain their interval. */
      if(tn->cb)
      {
         if(GT_WRAP32(tn->created,tickClock))
            ticks+=(U32)(tn->created-tickClock)/o->ticklen;
         tn->lapCounter=(size_t)(ticks >> LAP_BASE);
      }
      list=o->slots+((o->curIndex+ticks+1)&(BA_TIMER_SLOTS-1));
      DoubleList_insertLast(list,tn);
      o->dataInReadyQ--;
   }
   baAssert(o->dataInReadyQ==0);
}


static void
BaTimer_internalDestructor(BaTimer* o)
{
   int i;
   BaTimerNode* tn;
   while( (tn = (BaTimerNode*)DoubleList_removeFirst(&o->readyQ)) != 0)
      BaTimer_terminateTN(o, tn);
   for(i = 0 ; i < BA_TIMER_SLOTS ; i++)
   {
      DoubleList* dl = o->slots+i;
      while( (tn = (BaTimerNode*)DoubleList_removeFirst(dl)) != 0)
         BaTimer_terminateTN(o, tn);
   }
   o->dataInReadyQ=0; /* signal done: BaTimer_destructor */
}


/* Non default timer code that may be activated in ThreadLibArch.h
 * Use external tick and not Thread_sleep.
 */
#if BA_TIMER_SOURCE == BA_TIMER_SOURCE_EXTERNAL
static ThreadSemaphore BaTimer_triggerSem;
static BaTimer* BaTimer_theOneAndOnly=0;
static int BaTimer_waitingForTrigger=FALSE;
static void BaTimer_trigger(void)
{
   if(BaTimer_waitingForTrigger)
   {
      BaTimer_waitingForTrigger=FALSE;
      ThreadSemaphore_signal(&BaTimer_triggerSem);   
   }
}
#endif

static void
BaTimer_run(Thread* super)
{
   BaTimer* o = (BaTimer*)super;
   U32 tickTime=o->ticklen;
   U32 calcTime=o->ticklen;
   U32 start = baGetMsClock();
   U32 tickClock = start;
   for(;;)
   {
      DoubleList* dl;
      U32 end = baGetMsClock();
      calcTime += SUB_WRAP32(end, start); /* Add Diff: end - start */
      start = end;
      tickTime+=o->ticklen;

      /* In an ideal world we would simply sleep tickLen number of
       * milliseconds.  The code below compensates for the time it
       * takes to execute this code and the code in the timer
       * callbacks. The purpose with the code below is to make sure
       * the timer does not drift.
       */
#if BA_TIMER_SOURCE == BA_TIMER_SOURCE_EXTERNAL
      /* Skip the beat if calculated time is greater than tick interval.
       */
      if( ! GT_WRAP32(calcTime,tickTime) )
      { /* Wait because: calcTime < tickTime - we are ahead */
         BaTimer_waitingForTrigger=TRUE;
         ThreadSemaphore_wait(&BaTimer_triggerSem);         
      }
#else
      if(GT_WRAP32(calcTime,tickTime))
      {
         U32 diff = SUB_WRAP32(calcTime,tickTime);
         if(diff < o->ticklen)
            Thread_sleep(o->ticklen - diff);
         /* else, no time left: go directly to next tick. */
      }
      else
         Thread_sleep(o->ticklen);
#endif

      if(o->dataInReadyQ) /* New timers in the readyQ */
      {
         ThreadMutex_set(o->mutex);
         if(o->dataInReadyQ > 0)
            BaTimer_emptyReadyQ(o, tickClock);
         else
         {
            BaTimer_internalDestructor(o);
            ThreadMutex_release(o->mutex);
            return;
         }
         ThreadMutex_release(o->mutex);
      }
      dl=o->slots+o->curIndex;
      if(++o->curIndex == BA_TIMER_SLOTS) o->curIndex = 0;
      tickClock+=o->ticklen;
      if( ! DoubleList_isEmpty(dl) )
      {
         DoubleListEnumerator iter;
         BaTimerNode* tn;
         DoubleListEnumerator_constructor(&iter, dl);
         tn = (BaTimerNode*)DoubleListEnumerator_getElement(&iter);
         while(tn)
         {
            if (tn->lapCounter != 0)
            {
               tn->lapCounter--;
               tn = (BaTimerNode*)DoubleListEnumerator_nextElement(&iter);
            }
            else /* Time expired. */
            {
               BaTimerNode* runT = tn;
               tn = (BaTimerNode*)DoubleListEnumerator_removeElement(&iter);
               BaTimer_execTimerNode(o, runT);
            }
         }
      }
   }
}


/* Compares PushConNodes i.e. the cid (Connection ID).
 */
static int
BaTimer_splayTreeCmp(SplayTreeNode* n, SplayTreeKey k)
{
   if( (size_t)n->key < (size_t)k )
      return -1;
   return (size_t)n->key > (size_t)k ? 1 : 0;
}


static BaTimerNode*
BaTimer_findNode(BaTimer* o, size_t tkey)
{
   SplayTreeNode* stn = SplayTree_find(&o->tnTree, (SplayTreeKey)tkey);
   return stn ? (BaTimerNode*)((U8*)stn-offsetof(BaTimerNode,stn)) : 0;
}

static size_t
BaTimer_create(BaTimer* o, BaTimer_CB cb, void* data, U32 milliSec,
               size_t tkey)
{
   if(o->dataInReadyQ >= 0) /* If not in the process of being terminated */
   {
      size_t size = sizeof(BaTimerNode);
      BaTimerNode* tn = (BaTimerNode*)AllocatorIntf_malloc(o->alloc, &size);
      if(tn)
      {
         BaTimerNode_constructor(
            tn,cb,data,BaTimer_time2tick(o,milliSec),tkey);
         SplayTree_insert(&o->tnTree, &tn->stn);
         DoubleList_insertLast(&o->readyQ, tn);
         o->dataInReadyQ++;
         return tkey;
      }
   }
   return 0;
}

static size_t rndCount;

BA_API size_t
BaTimer_set(BaTimer* o, BaTimer_CB cb, void* data, U32 milliSec)
{
    /* simple random generator */
   size_t tkey = (baGetMsClock() * 123456789) + (++rndCount);
   BaBool lockMutex = ThreadMutex_isOwner(o->mutex) ? FALSE : TRUE;
   if(lockMutex)
      ThreadMutex_set(o->mutex);
   while(tkey == 0 || SplayTree_find(&o->tnTree, (SplayTreeKey)tkey))
      tkey = tkey * 2 + (++rndCount);
   tkey = BaTimer_create(o, cb, data, milliSec, tkey);
   if(lockMutex)
      ThreadMutex_release(o->mutex);
   return tkey;
}


BA_API int
BaTimer_reset(BaTimer* o, size_t tkey, U32 milliSec)
{
   int retVal;
   BaTimerNode* tn;
   BaBool lockMutex = ThreadMutex_isOwner(o->mutex) ? FALSE : TRUE;
   if(lockMutex)
      ThreadMutex_set(o->mutex);
   tn = BaTimer_findNode(o, tkey);
   if(tn)
   {
      BaTimer_CB cb = tn->cb;
      void* data = tn->cbData;
      BaTimer_invalidateNode(o, tn);
      retVal = BaTimer_create(o, cb, data, milliSec, tkey) ? 0 : -2;
   }
   else
      retVal = -1;
   if(lockMutex)
      ThreadMutex_release(o->mutex);
   return retVal;
}


BA_API int
BaTimer_cancel(BaTimer* o, size_t tkey)
{
   int retVal;
   BaTimerNode* tn;
   BaBool lockMutex = ThreadMutex_isOwner(o->mutex) ? FALSE : TRUE;
   if(lockMutex)
      ThreadMutex_set(o->mutex);
   tn = BaTimer_findNode(o, tkey);
   if(tn)
   {
      BaTimer_invalidateNode(o,tn);
      retVal=0;
   }
   else
      retVal = -1;
   if(lockMutex)
      ThreadMutex_release(o->mutex);
   return retVal;
}


BA_API void
BaTimer_constructor(BaTimer* o,
                    ThreadMutex* mutex,int stackSize, U32 ticklen,
                    ThreadPriority priority, AllocatorIntf* alloc)
{
   int i;


#if BA_TIMER_SOURCE == BA_TIMER_SOURCE_EXTERNAL
   /* This code will fail if more than one timer is constructed, however,
    * a system should use one timer only.
    */
   baAssert( ! BaTimer_theOneAndOnly );
   BaTimer_theOneAndOnly=o;
   ThreadSemaphore_constructor(&BaTimer_triggerSem);
   BaTimer_installTrigger(BaTimer_trigger,ticklen);
#endif


   Thread_constructor((Thread*)o, BaTimer_run, priority, stackSize);
   for(i = 0; i < BA_TIMER_SLOTS; i++)
      DoubleList_constructor(o->slots+i);
   SplayTree_constructor(&o->tnTree, BaTimer_splayTreeCmp);
   DoubleList_constructor(&o->readyQ);
   o->dataInReadyQ=0;
   o->alloc = alloc ? alloc : AllocatorIntf_getDefault();
   o->ticklen=ticklen;
   o->mutex=mutex;
   o->curIndex=0;
   Thread_start((Thread*)o);
}


BA_API void
BaTimer_destructor(BaTimer* o)
{
   int mOwner=ThreadMutex_isOwner(o->mutex);
   o->dataInReadyQ=-1;
   if(mOwner) ThreadMutex_release(o->mutex);
   while(o->dataInReadyQ==-1)
   { /* Resource destruction is perfomed in BaTimer_internalDestructor */
      Thread_sleep(o->ticklen*2);
   }
   if(mOwner) ThreadMutex_set(o->mutex);   
   Thread_destructor((Thread*)o);
#if BA_TIMER_SOURCE == BA_TIMER_SOURCE_EXTERNAL
   BaTimer_theOneAndOnly=0;
#endif
}
