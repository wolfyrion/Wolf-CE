#pragma once
/// Hotkeys a table creates in Lua (createHotkey) and errors raised by table
/// Lua callbacks (hotkeys, timers, form events). cecore keeps the list; the
/// GUI binds the keys system-wide and shows the errors.

#include <functional>
#include <string>
#include <vector>

struct lua_State;

namespace ce {

struct LuaHotkeyBinding {
    int id = 0;
    std::vector<int> keys;   // Windows virtual-key codes, as CE tables give them
};

/// The live, enabled Lua hotkeys.
std::vector<LuaHotkeyBinding> luaHotkeyBindings();
/// Runs hotkey `id`'s callback. False when it is gone or raised an error
/// (then `error` holds the message, also reported as a callback error).
bool runLuaHotkey(int id, std::string* error = nullptr);

/// CE threads (createThread) run as coroutines on the main thread: these
/// resume the ones whose sleep is over. Returns how many ran.
int runLuaThreads(lua_State* L);
/// Whether a thread of this state is waiting to run again.
bool luaThreadsWaiting(lua_State* L);
/// The same, by the state's main thread, without calling into Lua (for a
/// timer that may outlive the state).
bool luaThreadsPending(lua_State* mainThread);
/// Drops the state's threads (before lua_close).
void forgetLuaThreads(lua_State* L);
/// Removes what `L` registered for every assembler and editor (Auto Assembler
/// commands, prologues and templates), before the state is closed.
void forgetLuaGlobalHooks(lua_State* L);
/// Called with the state's main thread when a thread sleeps, so a GUI can
/// keep a timer that calls runLuaThreads while luaThreadsPending.
void setLuaThreadsWaitingHandler(std::function<void(lua_State*)> handler);
/// Called whenever a Lua hotkey is created, destroyed or changed.
void setLuaHotkeysChangedHandler(std::function<void()> handler);

/// Where errors from table Lua callbacks go, besides the log.
void setLuaCallbackErrorHandler(std::function<void(const std::string&)> handler);
void reportLuaCallbackError(const std::string& message);

} // namespace ce
