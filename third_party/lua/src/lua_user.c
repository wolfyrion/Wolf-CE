#ifdef WIN32   
  #include <windows.h>
#else
  #include <pthread.h>
#endif
  #include "lua.h"
  #include "lua_user.h"
  #include "lstate.h"

//CRITICAL_SECTION b;
//BOOL cscreated = FALSE;

  void LuaLockInitial(lua_State * L) 
  { 
	  if (!L->l_G->lock_init)	  
	  {
#ifdef WIN32
		  InitializeCriticalSection((CRITICAL_SECTION*)(&L->l_G->lock));
#else
 		  pthread_mutexattr_t attr;
          pthread_mutexattr_init(&attr);
		  pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);

		  pthread_mutex_init(&(L->l_G->lock), &attr);
#endif
		  L->l_G->lock_init = 1;
	  }
  }

  /* Wolf CE: called by close_state before the state's memory is freed.
     lua_close holds the lock when it frees the state, and a lock left held
     in freed memory is not harmless everywhere: musl links a held recursive
     mutex into the owning thread's list of held mutexes, so the next mutex
     operation of that thread wrote into the freed state (a crash on
     Alpine). Release every level this thread holds, then destroy it. */
  void LuaLockFinal(lua_State * L)
  {
	  if (!L->l_G->lock_init)
		  return;
#ifdef WIN32 
	  DeleteCriticalSection((CRITICAL_SECTION*)(&L->l_G->lock));
#else
	  while (pthread_mutex_unlock(&L->l_G->lock) == 0) ;
	  pthread_mutex_destroy(&L->l_G->lock);
#endif
	  L->l_G->lock_init = 0;
  }

  void LuaLock(lua_State * L)
  {	  
	  if (!L->l_G->lock_init)
		  LuaLockInitial(L);

#ifdef WIN32
	  EnterCriticalSection((CRITICAL_SECTION*)(&L->l_G->lock));
#else
      while (pthread_mutex_lock(&(L->l_G->lock))) ;
#endif
  }

  void LuaUnlock(lua_State * L)
  { 
	//  MessageBox(0, "LuaUnlock","LuaUnlock", MB_OK);
    /* Release control of mutex */
	  if (!L->l_G->lock_init)
	    LuaLockInitial(L);

#ifdef WIN32
	  LeaveCriticalSection((CRITICAL_SECTION*)(&(L->l_G->lock)));
#else
	  while (pthread_mutex_unlock(&L->l_G->lock));
#endif
  }
