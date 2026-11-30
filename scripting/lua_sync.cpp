// Cheat Engine's synchronization objects for Lua threads (celua.txt):
// CriticalSection, Event, Semaphore and MultiReadExclusiveWriteSynchronizer.
//
// Lua threads here (createThread) run their function on the calling state,
// one after another, never at the same time as the code that started them.
// So nothing else can be holding a lock or about to set an event while a
// script waits: a wait that could only end through another thread does not
// block forever. Event.waitFor sleeps for its timeout (at most a minute) and
// reports wrTimeout, without a timeout it reports wrError at once;
// Semaphore.acquire with no count left returns false. Everything else works
// as in CE, with counts, so scripts written for real threads still run.
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_safe.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace ce::lua_detail {

namespace {

constexpr const char* kCriticalSection = "ce.CriticalSection";
constexpr const char* kEvent = "ce.Event";
constexpr const char* kSemaphore = "ce.Semaphore";
constexpr const char* kSynchronizer = "ce.MultiReadExclusiveWriteSynchronizer";

// CE's TWaitResult.
constexpr int kSignaled = 0, kTimeout = 1, kError = 3;

struct CriticalSection { int depth = 0; };
struct Event { bool manualReset = false; bool set = false; };
struct Semaphore { lua_Integer count = 0; };
struct Synchronizer { int readers = 0; int writers = 0; };

template <class T> T* check(lua_State* L, const char* type) { return static_cast<T*>(luaL_checkudata(L, 1, type)); }

int csEnter(lua_State* L) { ++check<CriticalSection>(L, kCriticalSection)->depth; return 0; }
int csLeave(lua_State* L) {
    auto* cs = check<CriticalSection>(L, kCriticalSection);
    if (cs->depth == 0) return luaL_error(L, "CriticalSection.leave without enter");
    --cs->depth;
    return 0;
}
// Re-entrant, as a Windows critical section is for its own thread.
int csTryEnter(lua_State* L) { ++check<CriticalSection>(L, kCriticalSection)->depth; lua_pushboolean(L, 1); return 1; }

int evSet(lua_State* L) { check<Event>(L, kEvent)->set = true; return 0; }
int evReset(lua_State* L) { check<Event>(L, kEvent)->set = false; return 0; }
int evWaitFor(lua_State* L) {
    auto* event = check<Event>(L, kEvent);
    if (event->set) {
        if (!event->manualReset) event->set = false;   // an auto-reset event lets one waiter through
        lua_pushinteger(L, kSignaled);
        return 1;
    }
    // Nothing can set it while this waits (see the top of this file).
    if (lua_isnoneornil(L, 2) || luaL_checkinteger(L, 2) < 0 || luaL_checkinteger(L, 2) >= 0xFFFFFFFFLL) {
        lua_pushinteger(L, kError);
        return 1;
    }
    const lua_Integer timeout = std::min<lua_Integer>(luaL_checkinteger(L, 2), 60'000);
    std::this_thread::sleep_for(std::chrono::milliseconds(timeout));
    lua_pushinteger(L, kTimeout);
    return 1;
}

int semAcquire(lua_State* L) {
    auto* semaphore = check<Semaphore>(L, kSemaphore);
    if (semaphore->count <= 0) { lua_pushboolean(L, 0); return 1; }
    --semaphore->count;
    lua_pushboolean(L, 1);
    return 1;
}
int semRelease(lua_State* L) {
    auto* semaphore = check<Semaphore>(L, kSemaphore);
    const lua_Integer count = luaL_optinteger(L, 2, 1);
    if (count < 1) return luaL_error(L, "Semaphore.release count must be at least 1");
    semaphore->count += count;
    return 0;
}

int mrBeginRead(lua_State* L) { ++check<Synchronizer>(L, kSynchronizer)->readers; return 0; }
int mrEndRead(lua_State* L) {
    auto* sync = check<Synchronizer>(L, kSynchronizer);
    if (sync->readers == 0) return luaL_error(L, "endRead without beginRead");
    --sync->readers;
    return 0;
}
int mrBeginWrite(lua_State* L) { ++check<Synchronizer>(L, kSynchronizer)->writers; lua_pushboolean(L, 1); return 1; }
int mrEndWrite(lua_State* L) {
    auto* sync = check<Synchronizer>(L, kSynchronizer);
    if (sync->writers == 0) return luaL_error(L, "endWrite without beginWrite");
    --sync->writers;
    return 0;
}

int destroy(lua_State*) { return 0; }

// The methods (and ClassName) for both '.' and ':' calls, as CE allows.
int index(lua_State* L) {
    if (!lua_getmetatable(L, 1)) return 0;
    lua_getfield(L, -1, "__methods");
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    if (lua_iscfunction(L, -1)) { ce::bindMethod(L, 1); return 1; }
    if (lua_type(L, 2) == LUA_TSTRING && !std::strcmp(lua_tostring(L, 2), "ClassName")) {
        lua_getfield(L, -3, "__name_ce");
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

void metatable(lua_State* L, const char* type, const char* className, const luaL_Reg* methods) {
    if (!luaL_newmetatable(L, type)) { lua_pop(L, 1); return; }
    lua_newtable(L);
    luaL_setfuncs(L, methods, 0);
    lua_pushcfunction(L, destroy);
    lua_setfield(L, -2, "destroy");
    lua_setfield(L, -2, "__methods");
    lua_pushstring(L, className);
    lua_setfield(L, -2, "__name_ce");
    lua_pushcfunction(L, index);
    lua_setfield(L, -2, "__index");
    lua_pop(L, 1);
}

template <class T> T* create(lua_State* L, const char* type) {
    auto* object = static_cast<T*>(lua_newuserdata(L, sizeof(T)));
    new (object) T{};
    luaL_setmetatable(L, type);
    return object;
}

int createCriticalSection(lua_State* L) { create<CriticalSection>(L, kCriticalSection); return 1; }
int createEvent(lua_State* L) {
    auto* event = create<Event>(L, kEvent);
    event->manualReset = lua_toboolean(L, 1) != 0;
    event->set = lua_toboolean(L, 2) != 0;
    return 1;
}
int createSemaphore(lua_State* L) {
    const lua_Integer count = luaL_optinteger(L, 1, 0);
    if (count < 0) return luaL_error(L, "createSemaphore count must not be negative");
    create<Semaphore>(L, kSemaphore)->count = count;
    return 1;
}
int createSynchronizer(lua_State* L) { create<Synchronizer>(L, kSynchronizer); return 1; }

} // namespace

void registerSyncBindings(lua_State* L) {
    static const luaL_Reg cs[] = {{"enter", csEnter}, {"leave", csLeave}, {"tryEnter", csTryEnter}, {nullptr, nullptr}};
    static const luaL_Reg ev[] = {{"setEvent", evSet}, {"resetEvent", evReset}, {"waitFor", evWaitFor}, {nullptr, nullptr}};
    static const luaL_Reg sem[] = {{"acquire", semAcquire}, {"release", semRelease}, {nullptr, nullptr}};
    static const luaL_Reg mr[] = {{"beginRead", mrBeginRead}, {"endRead", mrEndRead},
                                  {"beginWrite", mrBeginWrite}, {"endWrite", mrEndWrite}, {nullptr, nullptr}};
    metatable(L, kCriticalSection, "TCriticalSection", cs);
    metatable(L, kEvent, "TEvent", ev);
    metatable(L, kSemaphore, "TSemaphore", sem);
    metatable(L, kSynchronizer, "TMultiReadExclusiveWriteSynchronizer", mr);
    lua_register(L, "createCriticalSection", createCriticalSection);
    lua_register(L, "createEvent", createEvent);
    lua_register(L, "createSemaphore", createSemaphore);
    lua_register(L, "createMultiReadExclusiveWriteSynchronizer", createSynchronizer);
    // CE's TWaitResult values.
    for (const auto& [name, value] : {std::pair{"wrSignaled", 0}, {"wrTimeout", 1}, {"wrAbandoned", 2}, {"wrError", 3}}) {
        lua_pushinteger(L, value);
        lua_setglobal(L, name);
    }
}

} // namespace ce::lua_detail
