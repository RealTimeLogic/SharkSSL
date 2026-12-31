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
 *   $Id: SplayTree.c 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2005 - 2026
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

#include <TargConfig.h>
#ifdef _SharkSsl_TargConfig_h
#define BA_API
#else
#include <HttpCfg.h>
#endif

#include <SplayTree.h>

BA_API void
SplayTreeNode_constructor(SplayTreeNode* o, SplayTreeKey key)
{
   o->left=o->right=0;
   o->key=key;
}


static void
SplayTree_splay(SplayTree* o, SplayTreeKey key)
{
   int cmp;
   SplayTreeNode N, *l, *r, *y, *root;
   N.left=N.right=0;
   if ( !o->root ) 
      return;
   l = r = &N;
   root = o->root;

   while( (cmp = o->compare(root, key)) != 0 )
   {
      if(cmp < 0)
      {
         if( ! root->left )
            break;
         if(o->compare(root->left, key) < 0)
         {
            y = root->left;                     /* rotate right   */
            root->left = y->right;
            y->right = root;
            root = y;
            if( ! root->left )
               break;
         }
         r->left = root;                        /* link right     */
         r = root;
         root = root->left;
      }
      else if(cmp > 0)
      {
         if( ! root->right )
            break;
         if(o->compare(root->right, key) > 0)
         {
            y = root->right;                    /* rotate left    */
            root->right = y->left;
            y->left = root;
            root = y;
            if( ! root->right )
               break;
         }
         l->right = root;                       /* link left      */
         l = root;
         root = root->right;
      }
   }
   l->right = root->left;                       /* assemble       */
   r->left = root->right;
   root->left = N.right;
   root->right = N.left;
   o->root = root;
}


BA_API int
SplayTree_insert(SplayTree* o, SplayTreeNode* n)
{
   int cmp;
   baAssert( !n->left && !n->right );
   if ( ! o->root )
   {
      o->root = n;
      return 0;
   }
   SplayTree_splay(o, n->key);
   cmp = o->compare(o->root, n->key);
   if(cmp < 0)
   {
      n->left = o->root->left;
      n->right = o->root;
      o->root->left = 0;
      o->root = n;
      return 0;
   }
   else if(cmp > 0)
   {
      n->right = o->root->right;
      n->left = o->root;
      o->root->right = 0;
      o->root = n;
      return 0;
   }
   return -1; /* We get here if it's already in the tree */
}


BA_API SplayTreeNode*
SplayTree_find(SplayTree* o, SplayTreeKey key)
{
   if ( ! o->root )
      return 0;
   SplayTree_splay(o, key);
   return o->compare(o->root, key) == 0 ? o->root : 0;
}


BA_API int
SplayTree_remove(SplayTree* o, SplayTreeNode* n)
{
   if (SplayTree_find(o, n->key) && n == o->root)
   {
      /* found it */
      if ( ! o->root->left )
      {
         o->root = o->root->right;
      }
      else
      {
         o->root = o->root->left;
         SplayTree_splay(o, n->key);
         baAssert( ! o->root->right );
         o->root->right = n->right;
      }
      n->left=n->right=0;
      return 0;
   }
   return -1; /* not found */
}



/************************ SplayTreeIter **********************************/

typedef struct
{
      void* userObj;
      SplayTree_Iter i;
} SplayTreeIter;

static int
SplayTreeIter_next(SplayTreeIter* o, SplayTreeNode* n)
{
   if(n)
   {
      if(o->i(o->userObj, n))
         return -1;
      if(SplayTreeIter_next(o, n->left))
         return -1;
      if(SplayTreeIter_next(o, n->right))
         return -1;
   }
   return 0;
}


BA_API int
SplayTree_iterate(SplayTree* o, void* userObj, SplayTree_Iter i)
{
   if(o->root)
   {
      SplayTreeIter spi;
      spi.userObj=userObj;
      spi.i=i;
      if(SplayTreeIter_next(&spi, o->root))
         return -1;
   }
   return 0;
}
