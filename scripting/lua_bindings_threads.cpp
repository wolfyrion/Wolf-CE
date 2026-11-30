/// Lua bindings: hotkeys and Lua threads.
#include "core/target_capabilities.hpp"
#include "core/local_target.hpp"
#include "core/module_files.hpp"
#include "arch/target_arch.hpp"
/// Extended Lua API bindings — CE-compatible function set.
#include <charconv>
#include <chrono>
#include <algorithm>
#include <bit>
#include <array>
#include <csignal>
#include "scripting/lua_engine.hpp"
#include "scripting/lua_safe.hpp"
#include "core/ct_file.hpp"
#include "core/trainer.hpp"
#include "core/address_list.hpp"
#include "analysis/managed_runtime.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/il2cpp_metadata.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/signature.hpp"
#include "analysis/pe_exports.hpp"
#include "symbols/dwarf_symbols.hpp"
#include "core/simple_hook.hpp"
#include "analysis/structure_tools.hpp"
#include "analysis/code_analysis.hpp"
#include "scripting/lua_memrec.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/pointer_scanner.hpp"
#include "core/autoasm.hpp"
#include "core/value_io.hpp"
#include "core/value_transform.hpp"
#include "core/expression.hpp"
#include "core/injection_gen.hpp"
#include "arch/disassembler.hpp"
#include "arch/assembler.hpp"
#include "debug/patch.hpp"
#include "debug/debug_session.hpp"
#include "debug/code_finder.hpp"
#include "debug/tracer.hpp"
#include "debug/lbr_tracer.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "symbols/elf_symbols.hpp"
#include "platform/linux/linux_process.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/target_syscall.hpp"
#include <climits>
#include "platform/linux/ceserver_client.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/gdb_process.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

#include <cstring>
#include <sys/uio.h>
#include <cerrno>
#include <iconv.h>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <linux/input.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <filesystem>
#include <limits>
#include <cmath>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>
#include <algorithm>
#include <stdexcept>
#include <unordered_map>
#include <cctype>

#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))

#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_hotkeys.hpp"
#include "core/log.hpp"
#include <map>
#include <functional>
#include <thread>

namespace ce::lua_detail { struct LuaHotkey; }
namespace {
// Lua hotkeys by id, for the GUI to bind (CE keeps a hotkey alive until it is
// destroyed, whether or not the script kept a reference to it).
std::map<int, ce::lua_detail::LuaHotkey*>& hotkeyRegistry() {
    static std::map<int, ce::lua_detail::LuaHotkey*> registry;
    return registry;
}
std::function<void()>& hotkeysChanged() { static std::function<void()> f; return f; }
// setGlobalDelayBetweenHotkeyActivation: the least time between two runs of
// one hotkey whose DelayBetweenActivate is 0.
int& globalHotkeyDelayMs() { static int ms = 0; return ms; }
std::function<void(const std::string&)>& callbackErrorHandler() { static std::function<void(const std::string&)> f; return f; }
void notifyHotkeysChanged() { if (hotkeysChanged()) hotkeysChanged()(); }
} // namespace

namespace ce::lua_detail {

// ── Hotkeys ──

struct LuaHotkey {
    int callbackRef = LUA_NOREF;
    int selfRef = LUA_NOREF;     // keeps the object alive until destroy()
    int id = 0;
    lua_State* L = nullptr;      // the main state
    bool enabled = true;
    std::vector<int> keys;
    int delayMs = 0;   // DelayBetweenActivate; 0: the global delay
    std::chrono::steady_clock::time_point lastRun{};
};

static void unregisterHotkey(LuaHotkey* hotkey) {
    if (hotkeyRegistry().erase(hotkey->id)) notifyHotkeysChanged();
}

struct LuaHotkeyRef { LuaHotkey* data; };

static LuaHotkey* checkHotkey(lua_State* L, int index) {
    auto* ref = static_cast<LuaHotkeyRef*>(luaL_checkudata(L, index, "CEHotkey"));
    if (!ref->data) luaL_error(L, "hotkey is destroyed");
    return ref->data;
}

int l_hotkey_gc(lua_State* L) {
    auto* ref = static_cast<LuaHotkeyRef*>(luaL_checkudata(L, 1, "CEHotkey"));
    auto* hotkey = ref->data;
    if (!hotkey) return 0;
    unregisterHotkey(hotkey);
    if (hotkey->callbackRef != LUA_NOREF) {
        luaL_unref(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
        hotkey->callbackRef = LUA_NOREF;
    }
    delete hotkey;
    ref->data = nullptr;
    return 0;
}

int l_hotkey_trigger(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    if (!hotkey->enabled || hotkey->callbackRef == LUA_NOREF) {
        lua_pushboolean(L, 0);
        return 1;
    }

    lua_rawgeti(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
    if (lua_pcall(L, 0, 0, 0) != LUA_OK) {
        // Copy the message before popping it: pushing a new string can run a GC
        // step that collects the now-unreferenced error string (use-after-free).
        const char* err = lua_tostring(L, -1);
        std::string msg = err ? err : "hotkey callback failed";
        lua_pop(L, 1);
        lua_pushnil(L);
        lua_pushlstring(L, msg.data(), msg.size());
        return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

int l_hotkey_destroy(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    hotkey->enabled = false;
    unregisterHotkey(hotkey);
    if (hotkey->callbackRef != LUA_NOREF) {
        luaL_unref(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
        hotkey->callbackRef = LUA_NOREF;
    }
    if (hotkey->selfRef != LUA_NOREF) {   // the script's own references may now collect it
        luaL_unref(L, LUA_REGISTRYINDEX, hotkey->selfRef);
        hotkey->selfRef = LUA_NOREF;
    }
    return 0;
}

int l_hotkey_getKeys(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    lua_newtable(L);
    for (size_t i = 0; i < hotkey->keys.size(); ++i) {
        lua_pushinteger(L, hotkey->keys[i]);
        lua_rawseti(L, -2, static_cast<int>(i + 1));
    }
    return 1;
}

// setKeys(key, ...) or setKeys({key, ...}): the keys from argument `first` on.
static std::vector<int> hotkeyKeysFrom(lua_State* L, int first, int last) {
    std::vector<int> keys;
    for (int i = first; i <= last && keys.size() < 5; ++i) {
        if (lua_isinteger(L, i)) keys.push_back(static_cast<int>(lua_tointeger(L, i)));
        else if (lua_istable(L, i))
            for (lua_Integer k = 1; keys.size() < 5; ++k) {
                const bool number = lua_rawgeti(L, i, k) == LUA_TNUMBER;
                if (number) keys.push_back(static_cast<int>(lua_tointeger(L, -1)));
                lua_pop(L, 1);
                if (!number) break;
            }
    }
    return keys;
}

// The keys a hotkey listens to; with none it is left out of the bindings.
static void setHotkeyKeys(LuaHotkey* hotkey, std::vector<int> keys) {
    hotkey->keys = std::move(keys);
    if (hotkey->keys.empty()) { unregisterHotkey(hotkey); return; }
    hotkeyRegistry()[hotkey->id] = hotkey;
    notifyHotkeysChanged();
}

int l_hotkey_setKeys(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    setHotkeyKeys(hotkey, hotkeyKeysFrom(L, 2, lua_gettop(L)));
    return 0;
}

static void setHotkeyCallback(lua_State* L, LuaHotkey* hotkey, int index) {
    if (hotkey->callbackRef != LUA_NOREF) luaL_unref(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
    hotkey->callbackRef = LUA_NOREF;
    if (lua_isfunction(L, index)) {
        lua_pushvalue(L, index);
        hotkey->callbackRef = luaL_ref(L, LUA_REGISTRYINDEX);
    }
    notifyHotkeysChanged();
}

int l_hotkey_setOnHotkey(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    setHotkeyCallback(L, hotkey, 2);
    return 0;
}

int l_hotkey_getOnHotkey(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    if (hotkey->callbackRef == LUA_NOREF) lua_pushnil(L);
    else lua_rawgeti(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
    return 1;
}

int l_hotkey_index(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "Enabled") == 0 || std::strcmp(key, "enabled") == 0) {
        lua_pushboolean(L, hotkey->enabled);
        return 1;
    }
    if (std::strcmp(key, "trigger") == 0 || std::strcmp(key, "doHotkey") == 0) {
        lua_pushcfunction(L, l_hotkey_trigger);
        ce::bindMethod(L, 1);   // hk.trigger() as well as hk:trigger()
        return 1;
    }
    if (std::strcmp(key, "destroy") == 0 || std::strcmp(key, "Destroy") == 0) {
        lua_pushcfunction(L, l_hotkey_destroy);
        ce::bindMethod(L, 1);   // hk.destroy() as well as hk:destroy()
        return 1;
    }
    if (std::strcmp(key, "DelayBetweenActivate") == 0) {
        lua_pushinteger(L, hotkey->delayMs);
        return 1;
    }
    if (std::strcmp(key, "getKeys") == 0 || std::strcmp(key, "GetKeys") == 0) {
        lua_pushcfunction(L, l_hotkey_getKeys);
        ce::bindMethod(L, 1);   // hk.getKeys() as well as hk:getKeys()
        return 1;
    }
    if (std::strcmp(key, "onHotkey") == 0 || std::strcmp(key, "OnHotkey") == 0) {
        lua_settop(L, 1);
        return l_hotkey_getOnHotkey(L);
    }
    static const std::pair<const char*, lua_CFunction> methods[] = {
        {"setKeys", l_hotkey_setKeys}, {"SetKeys", l_hotkey_setKeys},
        {"setOnHotkey", l_hotkey_setOnHotkey}, {"getOnHotkey", l_hotkey_getOnHotkey}};
    for (const auto& [name, fn] : methods)
        if (std::strcmp(key, name) == 0) {
            lua_pushcfunction(L, fn);
            ce::bindMethod(L, 1);
            return 1;
        }
    lua_pushnil(L);
    return 1;
}

int l_hotkey_newindex(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "Enabled") == 0 || std::strcmp(key, "enabled") == 0) {
        const bool on = lua_toboolean(L, 3) != 0;
        if (on != hotkey->enabled) { hotkey->enabled = on; notifyHotkeysChanged(); }
    }
    if (std::strcmp(key, "onHotkey") == 0 || std::strcmp(key, "OnHotkey") == 0) setHotkeyCallback(L, hotkey, 3);
    if (std::strcmp(key, "DelayBetweenActivate") == 0) {
        const lua_Integer ms = luaL_checkinteger(L, 3);
        hotkey->delayMs = static_cast<int>(std::clamp<lua_Integer>(ms, 0, 3600000));
    }
    return 0;
}

static void ensureHotkeyMetatable(lua_State* L) {
    if (luaL_newmetatable(L, "CEHotkey")) {
        lua_pushcfunction(L, l_hotkey_gc);
        lua_setfield(L, -2, "__gc");
        lua_pushcfunction(L, l_hotkey_index);
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, l_hotkey_newindex);
        lua_setfield(L, -2, "__newindex");
    }
    lua_pop(L, 1);
}

int l_createHotkey(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    ensureHotkeyMetatable(L);

    auto* ref = static_cast<LuaHotkeyRef*>(lua_newuserdata(L, sizeof(LuaHotkeyRef)));
    ref->data = nullptr;
    luaL_setmetatable(L, "CEHotkey");
    auto* hotkey = new LuaHotkey();
    ref->data = hotkey;
    lua_pushvalue(L, 1);
    hotkey->callbackRef = luaL_ref(L, LUA_REGISTRYINDEX);

    int top = lua_gettop(L);
    for (int i = 2; i < top; ++i) {
        if (lua_isinteger(L, i))
            hotkey->keys.push_back(static_cast<int>(lua_tointeger(L, i)));
        else if (lua_istable(L, i)) {   // createHotkey(f, {VK_CONTROL, VK_F1})
            for (lua_Integer k = 1; lua_rawgeti(L, i, k) == LUA_TNUMBER; ++k) {
                hotkey->keys.push_back(static_cast<int>(lua_tointeger(L, -1)));
                lua_pop(L, 1);
            }
            lua_settop(L, top);
        }
    }

    luaL_getmetatable(L, "CEHotkey");
    lua_setmetatable(L, -2);
    static int nextHotkeyId = 1;
    hotkey->id = nextHotkeyId++;
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
    hotkey->L = lua_tothread(L, -1);
    lua_pop(L, 1);
    lua_pushvalue(L, -1);
    hotkey->selfRef = luaL_ref(L, LUA_REGISTRYINDEX);
    if (!hotkey->keys.empty()) {
        hotkeyRegistry()[hotkey->id] = hotkey;
        notifyHotkeysChanged();
    }
    return 1;
}

int l_setHotkeyAction(lua_State* L) {
    auto* hotkey = checkHotkey(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    if (hotkey->callbackRef != LUA_NOREF)
        luaL_unref(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
    lua_pushvalue(L, 2);
    hotkey->callbackRef = luaL_ref(L, LUA_REGISTRYINDEX);
    return 0;
}

// ── Thread helpers ──

// CE's threads, cooperatively: a thread's function runs as a coroutine on the
// main thread. sleep() inside it pauses the coroutine (the GUI and other
// threads run meanwhile) and a scheduler resumes it when the time is up, so
// `while not t.Terminated do ... sleep(100) end` no longer holds the window,
// and every native function stays on the one thread it was written for.
// A thread that works without sleeping still holds everything until it
// sleeps or ends (CE's threads would run beside it).
struct LuaThread {
    int callbackRef = LUA_NOREF;
    int selfRef = LUA_NOREF;      // keeps the thread object alive while it runs
    int coRef = LUA_NOREF;        // the coroutine
    lua_State* co = nullptr;
    lua_State* main = nullptr;    // the state's main thread, for the scheduler
    bool freeOnTerminate = true;   // CE's flag; kept for scripts that read it
    bool finished = false;
    bool terminated = false;
    bool suspended = false;
    bool running = false;          // its coroutine is executing now
    bool started = false;
    int64_t wakeAt = 0;            // steady milliseconds; 0: as soon as possible
    std::string name;
    std::string lastError;
    std::string result;            // Result: the function's first return value as text
    std::string priority = "tpNormal";   // Priority: kept (Lua threads share the main thread)
};

struct LuaThreadRef { std::shared_ptr<LuaThread>* data; };

static LuaThread* checkThread(lua_State* L, int index) {
    auto* ref = static_cast<LuaThreadRef*>(luaL_checkudata(L, index, "CEThread"));
    if (!ref->data) luaL_error(L, "thread is destroyed");
    return ref->data->get();
}

static int64_t steadyMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static lua_State* mainThreadOf(lua_State* L) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
    lua_State* main = lua_tothread(L, -1);
    lua_pop(L, 1);
    return main ? main : L;
}

// Started threads that have not finished, per Lua state (by its main thread).
static std::map<lua_State*, std::vector<std::shared_ptr<LuaThread>>>& liveThreads() {
    static std::map<lua_State*, std::vector<std::shared_ptr<LuaThread>>> threads;
    return threads;
}
// The threads whose functions are running now, innermost last.
static std::vector<LuaThread*>& runningThreads() {
    static std::vector<LuaThread*> stack;
    return stack;
}
static std::function<void(lua_State*)>& threadsWaitingHandler() {
    static std::function<void(lua_State*)> f;
    return f;
}

// The thread is done: its references go, it leaves the scheduler.
static void retireThread(LuaThread* thread) {
    lua_State* L = thread->main;
    thread->finished = true;
    if (thread->coRef != LUA_NOREF) { luaL_unref(L, LUA_REGISTRYINDEX, thread->coRef); thread->coRef = LUA_NOREF; }
    thread->co = nullptr;
    auto it = liveThreads().find(L);
    if (it != liveThreads().end())
        std::erase_if(it->second, [thread](const std::shared_ptr<LuaThread>& t) { return t.get() == thread; });
    if (thread->selfRef != LUA_NOREF) { luaL_unref(L, LUA_REGISTRYINDEX, thread->selfRef); thread->selfRef = LUA_NOREF; }
}

// Runs the thread's coroutine until it sleeps or ends. The first run passes
// the thread object, as CE does: createThread(function(t) t.Name = ... end).
static bool resumeThread(lua_State* L, const std::shared_ptr<LuaThread>& held) {
    LuaThread* thread = held.get();
    if (thread->running) {
        thread->lastError = "thread callback is already running";
        return false;
    }
    if (thread->finished || !thread->co) return thread->lastError.empty();
    int nargs = 0;
    if (!thread->started) {
        thread->started = true;
        lua_rawgeti(thread->co, LUA_REGISTRYINDEX, thread->callbackRef);
        lua_rawgeti(thread->co, LUA_REGISTRYINDEX, thread->selfRef);
        nargs = 1;
        liveThreads()[thread->main].push_back(held);
    }
    thread->suspended = false;
    thread->running = true;
    runningThreads().push_back(thread);
    const int status = lua_resume(thread->co, L, nargs);
    runningThreads().pop_back();
    thread->running = false;
    if (status == LUA_YIELD) {
        lua_settop(thread->co, 0);
        if (threadsWaitingHandler()) threadsWaitingHandler()(thread->main);
        return true;
    }
    bool ok = status == LUA_OK;
    if (!ok) {
        const char* err = lua_tostring(thread->co, -1);
        thread->lastError = err ? err : "thread callback failed";
    } else if (lua_gettop(thread->co) > 0 && !lua_isnil(thread->co, 1)) {
        size_t length = 0;
        const char* text = luaL_tolstring(thread->co, 1, &length);
        thread->result.assign(text, length);
    }
    lua_settop(thread->co, 0);
    retireThread(thread);
    return ok;
}

} // namespace ce::lua_detail

namespace ce {

bool luaThreadsWaiting(lua_State* L) {
    auto it = lua_detail::liveThreads().find(lua_detail::mainThreadOf(L));
    return it != lua_detail::liveThreads().end() && !it->second.empty();
}

int runLuaThreads(lua_State* L) {
    using namespace lua_detail;
    lua_State* main = mainThreadOf(L);
    auto it = liveThreads().find(main);
    if (it == liveThreads().end()) return 0;
    const auto due = it->second;   // a copy: resuming changes the list
    const int64_t now = steadyMs();
    int resumed = 0;
    for (const auto& thread : due)
        if (!thread->running && !thread->finished && !thread->suspended && thread->wakeAt <= now) {
            resumeThread(L, thread);
            ++resumed;
        }
    return resumed;
}

bool luaThreadsPending(lua_State* mainThread) {
    auto it = lua_detail::liveThreads().find(mainThread);
    return it != lua_detail::liveThreads().end() && !it->second.empty();
}

void forgetLuaThreads(lua_State* L) {
    lua_detail::liveThreads().erase(lua_detail::mainThreadOf(L));
}

void setLuaThreadsWaitingHandler(std::function<void(lua_State*)> handler) {
    lua_detail::threadsWaitingHandler() = std::move(handler);
}

} // namespace ce

namespace ce::lua_detail {

// sleep(ms) inside a thread's function pauses its coroutine; anywhere else it
// waits, running the threads that are due meanwhile.
int luaThreadSleep(lua_State* L, int64_t ms) {
    LuaThread* current = runningThreads().empty() ? nullptr : runningThreads().back();
    if (current && current->co == L && lua_isyieldable(L)) {
        current->wakeAt = steadyMs() + ms;
        return lua_yield(L, 0);
    }
    const int64_t until = steadyMs() + ms;
    for (;;) {
        runLuaThreads(L);
        const int64_t left = until - steadyMs();
        if (left <= 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(std::min<int64_t>(left, luaThreadsWaiting(L) ? 2 : left)));
    }
    return 0;
}

int l_thread_gc(lua_State* L) {
    auto* ref = static_cast<LuaThreadRef*>(luaL_checkudata(L, 1, "CEThread"));
    if (!ref->data) return 0;
    auto* thread = ref->data->get();
    if (thread->callbackRef != LUA_NOREF) {
        luaL_unref(L, LUA_REGISTRYINDEX, thread->callbackRef);
        thread->callbackRef = LUA_NOREF;
    }
    delete ref->data;
    ref->data = nullptr;
    return 0;
}

// waitfor(): runs the threads until this one has finished (or was never
// started), then true.
int l_thread_waitfor(lua_State* L) {
    auto* ref = static_cast<LuaThreadRef*>(luaL_checkudata(L, 1, "CEThread"));
    if (!ref->data) return luaL_error(L, "thread is destroyed");
    auto held = *ref->data;
    while (held->started && !held->finished) {
        if (held->running) return luaL_error(L, "a thread cannot wait for itself");
        if (!runLuaThreads(L)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    lua_pushboolean(L, held->finished || !held->started);
    return 1;
}

int l_thread_terminate(lua_State* L) {
    auto* thread = checkThread(L, 1);
    thread->terminated = true;
    // A thread that never started will not; a running one sees Terminated at
    // once, and ends when its function returns.
    if (!thread->started) thread->finished = true;
    thread->wakeAt = 0;
    lua_pushboolean(L, 1);
    return 1;
}

int l_thread_suspend(lua_State* L) {
    auto* thread = checkThread(L, 1);
    if (!thread->finished)
        thread->suspended = true;
    lua_pushboolean(L, 1);
    return 1;
}

int l_thread_resume(lua_State* L) {
    auto* thread = checkThread(L, 1);
    // A callback may explicitly collect its userdata. Keep its state alive
    // until the callback and this method have both finished using it.
    auto* ref = static_cast<LuaThreadRef*>(luaL_checkudata(L, 1, "CEThread"));
    auto held = *ref->data;
    (void)thread;
    bool ok = resumeThread(L, held);
    lua_pushboolean(L, ok);
    if (!ok) {
        lua_pushstring(L, thread->lastError.c_str());
        return 2;
    }
    return 1;
}

// thread.resume() as well as thread:resume(): the method carries its thread.
static int thread_bound_method(lua_State* L) {
    if (lua_gettop(L) == 0 || !lua_rawequal(L, 1, lua_upvalueindex(1))) {
        lua_pushvalue(L, lua_upvalueindex(1));
        lua_insert(L, 1);
    }
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// thread.freeOnTerminate(bool): kept, and read back as FreeOnTerminate.
int l_thread_freeOnTerminate(lua_State* L) {
    checkThread(L, 1)->freeOnTerminate = lua_toboolean(L, 2) != 0;
    return 0;
}

// thread.synchronize(f, ...) and thread.queue(f, ...): f runs at once (thread
// callbacks run on the main thread here), with the given arguments.
int l_thread_synchronize(lua_State* L) {
    checkThread(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    const int base = 1;
    lua_call(L, lua_gettop(L) - 2, LUA_MULTRET);
    return lua_gettop(L) - base;
}

int l_thread_index(lua_State* L) {
    auto* thread = checkThread(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "freeOnTerminate") == 0 || std::strcmp(key, "synchronize") == 0 || std::strcmp(key, "Synchronize") == 0 ||
        std::strcmp(key, "queue") == 0 || std::strcmp(key, "Queue") == 0) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, key[0] == 'f' ? l_thread_freeOnTerminate : l_thread_synchronize);
        lua_pushcclosure(L, thread_bound_method, 2);
        return 1;
    }
    if (std::strcmp(key, "FreeOnTerminate") == 0) {
        lua_pushboolean(L, thread->freeOnTerminate);
        return 1;
    }
    if (std::strcmp(key, "Finished") == 0 || std::strcmp(key, "finished") == 0) {
        lua_pushboolean(L, thread->finished);
        return 1;
    }
    if (std::strcmp(key, "Terminated") == 0 || std::strcmp(key, "terminated") == 0) {
        lua_pushboolean(L, thread->terminated);
        return 1;
    }
    if (std::strcmp(key, "Suspended") == 0 || std::strcmp(key, "suspended") == 0) {
        lua_pushboolean(L, thread->suspended);
        return 1;
    }
    if (std::strcmp(key, "Name") == 0 || std::strcmp(key, "name") == 0) {
        lua_pushstring(L, thread->name.c_str());
        return 1;
    }
    if (std::strcmp(key, "Result") == 0) {
        lua_pushstring(L, thread->result.c_str());
        return 1;
    }
    if (std::strcmp(key, "Priority") == 0) {
        lua_pushstring(L, thread->priority.c_str());
        return 1;
    }
    if (std::strcmp(key, "LastError") == 0 || std::strcmp(key, "lastError") == 0) {
        lua_pushstring(L, thread->lastError.c_str());
        return 1;
    }
    if (std::strcmp(key, "waitfor") == 0 || std::strcmp(key, "waitFor") == 0) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, l_thread_waitfor);
        lua_pushcclosure(L, thread_bound_method, 2);
        return 1;
    }
    if (std::strcmp(key, "terminate") == 0 || std::strcmp(key, "Terminate") == 0) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, l_thread_terminate);
        lua_pushcclosure(L, thread_bound_method, 2);
        return 1;
    }
    if (std::strcmp(key, "suspend") == 0 || std::strcmp(key, "Suspend") == 0) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, l_thread_suspend);
        lua_pushcclosure(L, thread_bound_method, 2);
        return 1;
    }
    if (std::strcmp(key, "resume") == 0 || std::strcmp(key, "Resume") == 0) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, l_thread_resume);
        lua_pushcclosure(L, thread_bound_method, 2);
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

int l_thread_newindex(lua_State* L) {
    auto* thread = checkThread(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "Name") == 0 || std::strcmp(key, "name") == 0)
        thread->name = luaL_checkstring(L, 3);
    if (std::strcmp(key, "FreeOnTerminate") == 0) thread->freeOnTerminate = lua_toboolean(L, 3) != 0;
    if (std::strcmp(key, "Priority") == 0) {
        const std::string priority = luaL_checkstring(L, 3);
        static const char* const known[] = {"tpIdle", "tpLowest", "tpLower", "tpNormal", "tpHigher", "tpHighest", "tpTimeCritical"};
        bool valid = false;
        for (const char* k : known) valid = valid || priority == k;
        if (!valid) return luaL_error(L, "Thread.Priority: %s is not a priority (tpIdle ... tpTimeCritical)", priority.c_str());
        thread->priority = priority;
    }
    return 0;
}

static void ensureThreadMetatable(lua_State* L) {
    if (luaL_newmetatable(L, "CEThread")) {
        lua_pushcfunction(L, l_thread_gc);
        lua_setfield(L, -2, "__gc");
        lua_pushcfunction(L, l_thread_index);
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, l_thread_newindex);
        lua_setfield(L, -2, "__newindex");
    }
    lua_pop(L, 1);
}

int l_createThread(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    ensureThreadMetatable(L);

    bool suspended = lua_toboolean(L, 2) != 0;
    auto* ref = static_cast<LuaThreadRef*>(lua_newuserdata(L, sizeof(LuaThreadRef)));
    ref->data = nullptr;
    luaL_setmetatable(L, "CEThread");
    auto held = std::make_shared<LuaThread>();
    ref->data = new std::shared_ptr<LuaThread>(held);
    auto* thread = held.get();
    thread->suspended = suspended;
    thread->main = mainThreadOf(L);
    lua_pushvalue(L, 1);
    thread->callbackRef = luaL_ref(L, LUA_REGISTRYINDEX);

    luaL_getmetatable(L, "CEThread");
    lua_setmetatable(L, -2);

    // Its coroutine, and the object kept alive while the thread runs.
    thread->co = lua_newthread(L);
    thread->coRef = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_pushvalue(L, -1);
    thread->selfRef = luaL_ref(L, LUA_REGISTRYINDEX);

    if (!suspended)
        resumeThread(L, held);   // runs until its first sleep, or to its end
    return 1;
}

// getCurrentThreadObject(): the thread object whose function is running,
// nil on the main thread.
int l_getCurrentThreadObject(lua_State* L) {
    if (runningThreads().empty()) { lua_pushnil(L); return 1; }
    lua_rawgeti(L, LUA_REGISTRYINDEX, runningThreads().back()->selfRef);
    return 1;
}

// checkSynchronize(): runs the threads that are due (CE's main loops call it
// to let queued work run).
int l_checkSynchronize(lua_State* L) {
    lua_pushboolean(L, runLuaThreads(L) > 0);
    return 1;
}

int l_synchronize(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    int base = lua_gettop(L);
    lua_pushvalue(L, 1);
    if (lua_pcall(L, 0, LUA_MULTRET, 0) != LUA_OK)
        return lua_error(L);
    return lua_gettop(L) - base;
}

int l_queue(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_pushvalue(L, 1);
    if (lua_pcall(L, 0, 0, 0) != LUA_OK)
        return lua_error(L);
    lua_pushboolean(L, 1);
    return 1;
}
// setGlobalDelayBetweenHotkeyActivation(ms): hotkeys that set no
// DelayBetweenActivate of their own run at most once per `ms`.
int l_setGlobalDelayBetweenHotkeyActivation(lua_State* L) {
    globalHotkeyDelayMs() = static_cast<int>(std::clamp<lua_Integer>(luaL_checkinteger(L, 1), 0, 3600000));
    return 0;
}
} // namespace ce::lua_detail

namespace ce {

std::vector<LuaHotkeyBinding> luaHotkeyBindings() {
    std::vector<LuaHotkeyBinding> out;
    for (const auto& [id, hotkey] : hotkeyRegistry())
        if (hotkey->enabled && hotkey->callbackRef != LUA_NOREF) out.push_back({id, hotkey->keys});
    return out;
}

bool runLuaHotkey(int id, std::string* error) {
    auto it = hotkeyRegistry().find(id);
    if (it == hotkeyRegistry().end()) return false;
    auto* hotkey = it->second;
    if (!hotkey->enabled || hotkey->callbackRef == LUA_NOREF || !hotkey->L) return false;
    // A key pressed again within the hotkey's delay (or the global one) does nothing.
    const auto now = std::chrono::steady_clock::now();
    const int delay = hotkey->delayMs ? hotkey->delayMs : globalHotkeyDelayMs();
    if (delay > 0 && hotkey->lastRun != std::chrono::steady_clock::time_point{} &&
        now - hotkey->lastRun < std::chrono::milliseconds(delay))
        return false;
    hotkey->lastRun = now;
    lua_State* L = hotkey->L;
    const int top = lua_gettop(L);
    lua_rawgeti(L, LUA_REGISTRYINDEX, hotkey->callbackRef);
    // CE passes the hotkey object to its OnHotkey callback.
    lua_rawgeti(L, LUA_REGISTRYINDEX, hotkey->selfRef);
    if (lua_pcall(L, 1, 0, 0) != LUA_OK) {
        const char* err = lua_tostring(L, -1);
        std::string msg = err ? err : "hotkey callback failed";
        lua_settop(L, top);
        if (error) *error = msg;
        reportLuaCallbackError("Hotkey: " + msg);
        return false;
    }
    lua_settop(L, top);
    return true;
}

void setLuaHotkeysChangedHandler(std::function<void()> handler) { hotkeysChanged() = std::move(handler); }

void setLuaCallbackErrorHandler(std::function<void(const std::string&)> handler) {
    callbackErrorHandler() = std::move(handler);
}

void reportLuaCallbackError(const std::string& message) {
    ce::log::warn(ce::log::Cat::Lua, "callback error: {}", message);
    if (callbackErrorHandler()) callbackErrorHandler()(message);
}

} // namespace ce
