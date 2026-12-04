#include "core/lua_code.hpp"
#include <filesystem>
#include "core/expression.hpp"
#include "scripting/lua_safe.hpp"
#include "scripting/lua_engine.hpp"
#include "analysis/rtti.hpp"
#include "analysis/unreal_finder.hpp"
#include "scripting/lua_memrec.hpp"
#include "core/log.hpp"
#include "scripting/lua_hotkeys.hpp"
#include "core/address_list.hpp"
#include "debug/debug_session.hpp"
#include "platform/linux/ceserver_client.hpp"   // complete type for ownedCeserverClient_

extern "C" {
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

#include <cstring>
#include <chrono>
#include <vector>
#include <exception>
#include <utility>


#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))
#undef lua_register
#define lua_register(L, n, f) ce::registerSafeLuaFunction((L), (n), (f))
#define luaL_setfuncs(L, f, n) ce::setSafeLuaFunctions((L), (f), (n))

namespace ce {

// Store engine pointer in Lua registry
static const char* ENGINE_KEY = "ce_engine";
static const char* ADDRESSLIST_KEY = "ce_addresslist";
static const char* MEMREC_CALLBACKS_KEY = "ce_memrec_callbacks";

LuaEngine* LuaEngine::instanceFromState(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, ENGINE_KEY);
    auto* eng = (LuaEngine*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    return eng;
}

void LuaEngine::setOwnedCeserverClient(std::unique_ptr<os::CEServerClient> client) {
    // A remote handle's destructor sends CLOSEHANDLE through its client.
    // Release the old target before replacing the connection it references.
    setProcess(nullptr);
    ownedCeserverClient_ = std::move(client);
}

void LuaEngine::resetTarget() {
    debugSession_.reset();
    {
        std::lock_guard lock(debugMutex_);
        debugQueue_.clear();
    }
    if (proc_) {
        for (const auto& [id, hook] : hooks_) {
            if (!removeSimpleHook(*proc_, hook))
                ce::log::warn(ce::log::Cat::Lua, "could not restore hook {} before switching target", id);
        }
    }
    hooks_.clear();
    if (resolver_) resolver_->clear();
    if (L_) {
        // The new target's symbols load on first use (see getResolver).
        lua_pushboolean(L_, 0);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver_loaded");
        lua_pushnil(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_lua_breakpoints");
        lua_pushboolean(L_, 0);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_lua_debug_broken");
    }
}

void LuaEngine::setProcess(ProcessHandle* proc) {
    if (proc == proc_) return;
    resetTarget();
    ownedProc_.reset();
    proc_ = proc;
    if (L_) {
        lua_pushlightuserdata(L_, proc_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    }
}

void LuaEngine::notifyProcessOpened(const std::string& caption) {
    if (!L_ || !proc_ || notifyingProcessOpened_) return;
    notifyingProcessOpened_ = true;
    const lua_Integer pid = static_cast<lua_Integer>(proc_->pid());
    auto call = [&](int arguments) {
        if (lua_pcall(L_, arguments, 0, 0) != LUA_OK) {
            const char* why = lua_tostring(L_, -1);
            ce::reportLuaCallbackError(std::string("onOpenProcess: ") + (why ? why : "error"));
            lua_pop(L_, 1);
        }
    };
    lua_getglobal(L_, "onOpenProcess");
    if (lua_isfunction(L_, -1)) { lua_pushinteger(L_, pid); call(1); }
    else lua_pop(L_, 1);
    // Set by the GUI's MainForm.OnProcessOpened (scripting/lua_gui.cpp).
    lua_getfield(L_, LUA_REGISTRYINDEX, "wolfce.OnProcessOpened");
    if (lua_isfunction(L_, -1)) {
        lua_pushinteger(L_, pid);
        lua_pushinteger(L_, pid);   // Cheat Engine passes a Windows handle; here the process id stands for it
        lua_pushstring(L_, caption.c_str());
        call(3);
    } else {
        lua_pop(L_, 1);
    }
    notifyingProcessOpened_ = false;
}

void LuaEngine::setResolver(SymbolResolver* resolver) {
    resolver_ = resolver;
    if (L_) {
        lua_pushlightuserdata(L_, resolver_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");
    }
}

void LuaEngine::setOwnedProcess(std::unique_ptr<ProcessHandle> proc) {
    resetTarget();
    ownedProc_ = std::move(proc);
    proc_ = ownedProc_.get();

    if (L_) {
        lua_pushlightuserdata(L_, proc_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    }
}

DebugSession* LuaEngine::debugSession() {
    if (debugSession_ && debugSession_->isAttached()) return debugSession_.get();
    debugSession_.reset();
    if (!proc_) return nullptr;
    auto sess = std::make_unique<DebugSession>();
    // Runs on the tracer thread — it MUST NOT touch Lua. It only queues the hit;
    // the Lua thread drains the queue in the debug_pumpEvents binding.
    sess->setEventCallback([this](const DebugEvent& e) {
        if (e.type != DebugEventType::BreakpointHit &&
            e.type != DebugEventType::ExceptionBreakpointHit &&
            e.type != DebugEventType::SignalReceived &&
            e.type != DebugEventType::ThreadExiting &&
            e.type != DebugEventType::ProcessExecuted) return;
        {
            std::lock_guard<std::mutex> lk(debugMutex_);
            if (e.type==DebugEventType::ProcessExecuted) debugQueue_.clear();
            debugQueue_.push_back({e.tid,e.address,e.context,e.type,e.generation,e.signal,e.exitingTid});
        }
        debugCv_.notify_all();
    });
    if (!sess->attach(proc_->pid(), proc_)) return nullptr;
    debugSession_ = std::move(sess);
    return debugSession_.get();
}

bool LuaEngine::debugAttached() const {
    return debugSession_ && debugSession_->isAttached();
}

bool LuaEngine::detachDebugger() {
    if (!debugAttached()) return false;
    debugSession_->detach();
    debugSession_.reset();
    {
        std::lock_guard<std::mutex> lk(debugMutex_);
        debugQueue_.clear();
    }
    if (L_) {   // the Lua breakpoint list describes breakpoints that are gone now
        lua_pushnil(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_lua_breakpoints");
    }
    return true;
}

bool LuaEngine::nextDebugHit(DebugHit& out, int timeoutMs) {
    std::unique_lock<std::mutex> lk(debugMutex_);
    if (!debugCv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                           [this] { return !debugQueue_.empty(); }))
        return false;
    out = debugQueue_.front();
    debugQueue_.pop_front();
    return true;
}

void LuaEngine::setAddressList(IAddressList* list) {
    // Detach the previous list's callback, which captures `this`; otherwise it
    // would outlive this engine and touch a closed lua_State.
    if (addressList_ && addressList_ != list)
        addressList_->setActivationCallback(nullptr);
    bool changed = addressList_ != list;
    addressList_ = list;
    if (!L_) return;
    if (changed) {
        lua_getfield(L_, LUA_REGISTRYINDEX, "ce_addresslist_generation");
        lua_Integer generation = lua_tointeger(L_, -1);
        lua_pop(L_, 1);
        lua_pushinteger(L_, generation == LUA_MAXINTEGER ? 1 : generation + 1);
        lua_setfield(L_, LUA_REGISTRYINDEX, "ce_addresslist_generation");
        lua_newtable(L_);
        lua_setfield(L_, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);
    }

    lua_pushlightuserdata(L_, list);
    lua_setfield(L_, LUA_REGISTRYINDEX, ADDRESSLIST_KEY);

    if (!list) return;

    // Subscribe a single C++ callback that fans out to the per-record Lua callbacks
    // stored in LUA_REGISTRYINDEX[MEMREC_CALLBACKS_KEY] keyed by record id. The
    // whole lookup runs protected, so no Lua error can unwind through the list.
    list->setActivationCallback([this](int id, bool active) {
        if (!L_) return;
        lua_pushcfunction(L_, dispatchMemoryRecordActivation);
        lua_pushinteger(L_, id);
        lua_pushboolean(L_, active);
        if (lua_pcall(L_, 2, 0, 0) != LUA_OK) {
            const char* msg = lua_tostring(L_, -1);
            std::string err = msg ? msg : "lua error";
            lua_pop(L_, 1);
            if (outputCb_) outputCb_(std::string(active ? "OnActivate" : "OnDeactivate") + " error: " + err);
        }
    });
}

// ── Lua bindings ──

// Resolves a symbol or address expression; false when it means nothing.
static bool resolveLuaAddress(lua_State* L, const char* name, uintptr_t& out) {
    auto* resolver = luaSymbolResolver(L);
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);

    if (uintptr_t addr = resolver ? resolver->lookup(name) : 0) { out = addr; return true; }
    // Fall back to the full expression parser so getAddress also accepts hex,
    // "module+offset", arithmetic and [pointer] derefs, as CE's getAddress does.
    ExpressionParser parser(proc, resolver);
    if (auto v = parser.parse(name)) { out = *v; return true; }
    // registerSymbol keeps its names here too, for an engine without a resolver.
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_user_symbols");
    if (lua_istable(L, -1)) {
        lua_getfield(L, -1, name);
        const bool found = lua_isinteger(L, -1);
        if (found) out = (uintptr_t)lua_tointeger(L, -1);
        lua_pop(L, 2);
        return found;
    }
    lua_pop(L, 1);
    return false;
}

// CE's getAddress raises an error for a name it cannot resolve, so a table
// that uses a symbol before the script registering it ran stops with a clear
// message instead of passing nil on (for example to writeInteger).
static int l_getAddress(lua_State* L) {
    // A number is an address already (CE returns it as it is); as text it
    // would be read as hex, so getAddress(4096) gave 0x4096.
    if (lua_type(L, 1) == LUA_TNUMBER) { lua_pushinteger(L, luaL_checkinteger(L, 1)); return 1; }
    const char* name = luaL_checkstring(L, 1);
    uintptr_t addr = 0;
    if (!resolveLuaAddress(L, name, addr))
        return luaL_error(L, "Failure determining what %s means", name);
    lua_pushinteger(L, (lua_Integer)addr);
    return 1;
}

// getAddressSafe returns nil instead.
static int l_getAddressSafe(lua_State* L) {
    if (lua_type(L, 1) == LUA_TNUMBER) { lua_pushinteger(L, luaL_checkinteger(L, 1)); return 1; }
    const char* name = luaL_checkstring(L, 1);
    uintptr_t addr = 0;
    if (resolveLuaAddress(L, name, addr)) lua_pushinteger(L, (lua_Integer)addr);
    else lua_pushnil(L);
    return 1;
}

// getRTTIClassName(address): the C++ class of the object at address from its
// RTTI (MSVC or Itanium), or nil. A second result lists its base classes.
static int l_getRTTIClassName(lua_State* L) {
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    if (!proc) { lua_pushnil(L); return 1; }
    RttiReader reader(*proc);
    auto cls = reader.classOf(address);
    if (!cls) { lua_pushnil(L); return 1; }
    lua_pushstring(L, cls->name.c_str());
    lua_createtable(L, static_cast<int>(cls->bases.size()), 0);
    for (size_t i = 0; i < cls->bases.size(); ++i) {
        lua_pushstring(L, cls->bases[i].c_str());
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 2;
}

// getRTTIClasses([text[, limit]]): the classes of the game's program from its
// RTTI whose name contains text, shortest names first, as a list of
// {Name, VTable, Bases}; and the number of all classes as a second result.
// getRTTIObjects(class[, limit]): the addresses of the live objects of a
// class (its whole name, or text only one class contains), or nil and why.
static std::vector<RttiClass> luaRttiClasses(lua_State* L, ProcessHandle*& proc) {
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    if (!proc) return {};
    const auto ranges = unrealModuleRanges(*proc);
    if (ranges.empty()) return {};
    return listRttiClasses(*proc, ranges);
}

static std::string luaLower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}

static int l_getRTTIClasses(lua_State* L) {
    const std::string want = luaLower(luaL_optstring(L, 1, ""));
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 200), 1, 100000);
    ProcessHandle* proc = nullptr;
    const auto all = luaRttiClasses(L, proc);
    std::vector<const RttiClass*> ordered;
    for (const auto& cls : all)
        if (want.empty() || luaLower(cls.name).find(want) != std::string::npos) ordered.push_back(&cls);
    if (!want.empty())
        std::stable_sort(ordered.begin(), ordered.end(), [](const RttiClass* a, const RttiClass* b) { return a->name.size() < b->name.size(); });
    lua_newtable(L);
    for (size_t i = 0; i < ordered.size() && i < static_cast<size_t>(limit); ++i) {
        lua_createtable(L, 0, 3);
        lua_pushstring(L, ordered[i]->name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, static_cast<lua_Integer>(ordered[i]->vtable)); lua_setfield(L, -2, "VTable");
        lua_createtable(L, static_cast<int>(ordered[i]->bases.size()), 0);
        for (size_t b = 0; b < ordered[i]->bases.size(); ++b) {
            lua_pushstring(L, ordered[i]->bases[b].c_str());
            lua_rawseti(L, -2, static_cast<lua_Integer>(b + 1));
        }
        lua_setfield(L, -2, "Bases");
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    lua_pushinteger(L, static_cast<lua_Integer>(all.size()));
    return 2;
}

static int l_getRTTIObjects(lua_State* L) {
    const std::string want = luaLower(luaL_checkstring(L, 1));
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 100), 1, 100000);
    ProcessHandle* proc = nullptr;
    const auto all = luaRttiClasses(L, proc);
    std::vector<const RttiClass*> matches;
    for (const auto& cls : all) if (luaLower(cls.name) == want) matches.push_back(&cls);
    if (matches.empty()) for (const auto& cls : all) if (luaLower(cls.name).find(want) != std::string::npos) matches.push_back(&cls);
    if (matches.size() != 1) {
        lua_pushnil(L);
        lua_pushstring(L, matches.empty() ? "no class with that name" : "more than one class contains that text: give the whole name");
        return 2;
    }
    const auto objects = findRttiObjects(*proc, {matches[0]->vtable}, static_cast<size_t>(limit));
    lua_createtable(L, static_cast<int>(objects.size()), 0);
    for (size_t i = 0; i < objects.size(); ++i) {
        lua_pushinteger(L, static_cast<lua_Integer>(objects[i]));
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    lua_pushstring(L, matches[0]->name.c_str());
    return 2;
}

// getRTTIStaticPointers(object[, limit]): where the game's own program keeps
// a pointer to the object, as a list of {Address, Module, Offset}; "Module"
// .. "+" .. hex(Offset) stays the same when the game restarts.
static int l_getRTTIStaticPointers(lua_State* L) {
    const auto object = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 20), 1, 1000);
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    lua_newtable(L);
    if (!proc) return 1;
    const auto found = findStaticPointersTo(*proc, unrealModuleRanges(*proc), {object}, static_cast<size_t>(limit));
    for (size_t i = 0; i < found.size(); ++i) {
        lua_createtable(L, 0, 3);
        lua_pushinteger(L, static_cast<lua_Integer>(found[i].address)); lua_setfield(L, -2, "Address");
        lua_pushstring(L, found[i].module.c_str()); lua_setfield(L, -2, "Module");
        lua_pushinteger(L, static_cast<lua_Integer>(found[i].offset)); lua_setfield(L, -2, "Offset");
        lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
    }
    return 1;
}

static int l_getProcessId(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_proc");
    auto* proc = (ProcessHandle*)lua_touserdata(L, -1);
    lua_pop(L, 1);
    if (!proc) { lua_pushinteger(L, 0); return 1; }
    lua_pushinteger(L, proc->pid());
    return 1;
}

// ── Engine implementation ──

// io.open for reading only: write modes would let a table overwrite files.
static int l_ioOpenReadOnly(lua_State* L) {
    ce::checkLuaFileRead(L, luaL_checkstring(L, 1));
    const char* mode = luaL_optstring(L, 2, "r");
    if (std::strpbrk(mode, "wa+"))
        return luaL_error(L, "io.open: writing files is blocked; launch with WOLFCE_LUA_ALLOW_UNSAFE=1 for tables "
                             "you trust (see SECURITY.md)");
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// io.lines(path) and io.input(path) open a file too: the same folder rule.
static int l_ioPathCall(lua_State* L) {
    if (lua_type(L, 1) == LUA_TSTRING) ce::checkLuaFileRead(L, lua_tostring(L, 1));
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// load() for source text only: Lua does not verify binary chunks, and a
// crafted one can corrupt memory.
static int l_loadText(lua_State* L) {
    // load(chunk [, chunkname [, mode [, env]]]): set mode to "t". An absent
    // env must stay absent (an explicit nil would leave the chunk no globals).
    if (lua_gettop(L) < 3) lua_settop(L, 3);
    lua_pushliteral(L, "t");
    lua_replace(L, 3);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}

// Default-deny (SECURITY.md): unless CECORE_LUA_ALLOW_UNSAFE is set, scripts
// get no shell, no native code (package.loadlib), no debug library, no file
// writes and no binary chunks. Reading files and the clock stay.
static void openLibraries(lua_State* L) {
    if (ce::luaUnsafeAllowed(L)) { luaL_openlibs(L); return; }
    const luaL_Reg libraries[] = {
        {"_G", luaopen_base}, {LUA_COLIBNAME, luaopen_coroutine}, {LUA_TABLIBNAME, luaopen_table},
        {LUA_STRLIBNAME, luaopen_string}, {LUA_MATHLIBNAME, luaopen_math}, {LUA_UTF8LIBNAME, luaopen_utf8},
        {LUA_IOLIBNAME, luaopen_io}, {LUA_OSLIBNAME, luaopen_os},
    };
    for (const auto& library : libraries) {
        luaL_requiref(L, library.name, library.func, 1);
        lua_pop(L, 1);
    }
    for (const char* name : {"dofile", "loadfile"}) {
        lua_pushnil(L);
        lua_setglobal(L, name);
    }
    lua_getglobal(L, "load");
    lua_pushcclosure(L, l_loadText, 1);
    lua_setglobal(L, "load");
    lua_getglobal(L, "string");
    lua_pushnil(L);
    lua_setfield(L, -2, "dump");
    lua_pop(L, 1);
    // os: the clock only.
    lua_newtable(L);
    lua_getglobal(L, "os");
    for (const char* name : {"clock", "date", "difftime", "time"}) {
        lua_getfield(L, -1, name);
        lua_setfield(L, -3, name);
    }
    lua_pop(L, 1);
    lua_setglobal(L, "os");
    // io: reading. No popen, temporary files or redirected output.
    lua_getglobal(L, "io");
    for (const char* name : {"popen", "tmpfile", "output"}) {
        lua_pushnil(L);
        lua_setfield(L, -2, name);
    }
    lua_getfield(L, -1, "open");
    lua_pushcclosure(L, l_ioOpenReadOnly, 1);
    lua_setfield(L, -2, "open");
    for (const char* name : {"lines", "input"}) {
        lua_getfield(L, -1, name);
        lua_pushcclosure(L, l_ioPathCall, 1);
        lua_setfield(L, -2, name);
    }
    lua_pop(L, 1);
}

void LuaEngine::setFileReadRoot(const std::string& folder) {
    std::error_code ec;
    const std::string root = folder.empty() ? std::string() : std::filesystem::weakly_canonical(folder, ec).string();
    ce::setLuaReadRoot(L_, ec ? folder : root);
}

LuaEngine::LuaEngine() {
    L_ = luaL_newstate();
    markLuaUnsafeAllowed(L_);
    openLibraries(L_);

    // Store engine pointer
    lua_pushlightuserdata(L_, this);
    lua_setfield(L_, LUA_REGISTRYINDEX, ENGINE_KEY);

    registerBindings();
}

LuaEngine::~LuaEngine() {
    // Tear the debug session down first: its destructor joins the tracer thread,
    // whose callback touches debugMutex_/debugQueue_/debugCv_, which must still be
    // alive here (and before lua_close, since a hit could reference this state).
    debugSession_.reset();
    // The address list may outlive this engine; drop its callback (captures
    // `this` and L_) before closing the state so a later activation can't UAF.
    if (addressList_) addressList_->setActivationCallback(nullptr);
    if (L_) forgetLuaThreads(L_);   // a GUI timer stops resuming them
    if (L_) LuaCodeHub::instance().clearOwner(L_);   // {$luacode} places that run Lua here
    if (L_) forgetLuaGlobalHooks(L_);   // commands, prologues and templates that call into it
    if (L_) lua_close(L_);
}

void LuaEngine::registerBindings() {
    // Override print
    lua_pushcfunction(L_, [](lua_State* L) -> int {
        auto* eng = LuaEngine::instanceFromState(L);
        int n = lua_gettop(L);
        // Join in a Lua buffer: a __tostring that raises would longjmp past a
        // std::string and leak it.
        luaL_Buffer b;
        luaL_buffinit(L, &b);
        for (int i = 1; i <= n; ++i) {
            if (i > 1) luaL_addchar(&b, '\t');
            luaL_tolstring(L, i, nullptr);
            luaL_addvalue(&b);
        }
        luaL_pushresult(&b);
        size_t length = 0;
        const char* joined = lua_tolstring(L, -1, &length);
        const std::string out(joined, length);
        if (eng && eng->outputCb_)
            eng->outputCb_(out);
        else
            fprintf(stdout, "%s\n", out.c_str());
        return 0;
    });
    lua_setglobal(L_, "print");

    // Core functions. The memory reads and writes are registered with the
    // other CE bindings (registerExtendedBindings).
    lua_register(L_, "getAddress", l_getAddress);
    // CE's getAddressSafe returns nil on failure (getAddress throws). Our
    // getAddress already returns nil, so alias it — cheat-table scripts that call
    // getAddressSafe(...) then work unchanged.
    lua_register(L_, "getAddressSafe", l_getAddressSafe);
    lua_register(L_, "getRTTIClassName", l_getRTTIClassName);
    lua_register(L_, "getRTTIClasses", l_getRTTIClasses);
    lua_register(L_, "getRTTIObjects", l_getRTTIObjects);
    lua_register(L_, "getRTTIStaticPointers", l_getRTTIStaticPointers);
    lua_register(L_, "getProcessID", l_getProcessId);

    // Store process and resolver pointers (updated when setProcess/setResolver called)
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");
    lua_pushlightuserdata(L_, nullptr);
    lua_setfield(L_, LUA_REGISTRYINDEX, ADDRESSLIST_KEY);

    // OnActivate/OnDeactivate callback dispatch table
    lua_newtable(L_);
    lua_setfield(L_, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);

    // Register extended bindings (readByte, readString, disassemble, autoAssemble, etc.)
    registerExtendedBindings(L_);

    // Cheat Engine finds its functions whatever their case (ShowMessage,
    // OpenProcess, AutoAssemble in tables written for it). A global that does
    // not exist falls back to a function of the same name in another case.
    luaL_dostring(L_,
        "do local lower, type, next = string.lower, type, next\n"
        "setmetatable(_G, {__index = function(t, k)\n"
        "  if type(k) ~= 'string' then return nil end\n"
        "  local lk = lower(k)\n"
        "  for name, v in next, t do\n"
        "    if type(v) == 'function' and type(name) == 'string' and lower(name) == lk then return v end\n"
        "  end\n"
        "end}) end\n");
}

std::string LuaEngine::execute(const std::string& code) {
    // Update process/resolver pointers
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    int top = lua_gettop(L_);
    if (luaL_dostring(L_, code.c_str()) != LUA_OK) {
        const char* msg = lua_tostring(L_, -1);
        std::string err = msg ? msg : "lua error";
        lua_settop(L_, top);
        return err;
    }
    lua_settop(L_, top);
    return {};
}

std::string LuaEngine::execute(const std::string& code, const std::string& chunkName) {
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");
    const int top = lua_gettop(L_);
    if (luaL_loadbuffer(L_, code.data(), code.size(), chunkName.c_str()) != LUA_OK ||
        lua_pcall(L_, 0, LUA_MULTRET, 0) != LUA_OK) {
        const char* msg = lua_tostring(L_, -1);
        std::string err = msg ? msg : "lua error";
        lua_settop(L_, top);
        return err;
    }
    lua_settop(L_, top);
    return {};
}

bool LuaEngine::compiles(const std::string& code) {
    const bool ok = luaL_loadstring(L_, code.c_str()) == LUA_OK;
    lua_pop(L_, 1);   // the chunk or the error message
    return ok;
}

std::expected<std::string, std::string>
LuaEngine::evalToString(const std::string& code) { return evalToString(code, std::string()); }

std::vector<std::string> LuaEngine::chunkNames() const {
    std::vector<std::string> names;
    for (const auto& [name, code] : namedChunks_) names.push_back(name);
    return names;
}

std::optional<std::string> LuaEngine::chunkText(const std::string& chunkName) const {
    auto it = namedChunks_.find(chunkName);
    if (it == namedChunks_.end()) return std::nullopt;
    return it->second;
}

std::expected<std::string, std::string>
LuaEngine::evalToString(const std::string& code, const std::string& chunkName) {
    if (!L_) return std::unexpected("lua state not initialised");
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    lua_pushnil(L_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "cecore.lastMonoError");
    int top = lua_gettop(L_);
    if (!chunkName.empty() && namedChunks_.size() < 4096) namedChunks_[chunkName] = code;
    const int loaded = chunkName.empty() ? luaL_loadstring(L_, code.c_str())
                                         : luaL_loadbuffer(L_, code.data(), code.size(), chunkName.c_str());
    if (loaded != LUA_OK || lua_pcall(L_, 0, LUA_MULTRET, 0) != LUA_OK) {
        std::string err = lua_tostring(L_, -1) ? lua_tostring(L_, -1) : "lua error";
        lua_pop(L_, 1);
        // The first Mono call that failed in this code usually explains the
        // error ("got nil"): name it.
        lua_getfield(L_, LUA_REGISTRYINDEX, "cecore.lastMonoError");
        if (const char* mono = lua_tostring(L_, -1)) err += std::string("\n(the first Mono call that failed: ") + mono + ")";
        lua_pop(L_, 1);
        ce::log::warn(ce::log::Cat::Lua, "eval error: {}", err);
        return std::unexpected(err);
    }
    int returned = lua_gettop(L_) - top;
    std::string result;
    if (returned > 0) {
        size_t length = 0;
        const char* s = lua_tolstring(L_, -returned, &length);
        if (s) result.assign(s, length);
        lua_pop(L_, returned);
    }
    return result;
}

std::string LuaEngine::executeFile(const std::string& path) {
    lua_pushlightuserdata(L_, proc_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_proc");
    lua_pushlightuserdata(L_, resolver_);
    lua_setfield(L_, LUA_REGISTRYINDEX, "ce_resolver");

    int top = lua_gettop(L_);
    if (luaL_dofile(L_, path.c_str()) != LUA_OK) {
        const char* msg = lua_tostring(L_, -1);
        std::string err = msg ? msg : "lua error";
        lua_settop(L_, top);
        return err;
    }
    lua_settop(L_, top);
    return {};
}

// ── CE timer API backing ──

static double steadyNowMs() {
    using namespace std::chrono;
    return duration<double, std::milli>(steady_clock::now().time_since_epoch()).count();
}

int LuaEngine::createTimer(double intervalMs) {
    int id = nextObjectId_++;
    LuaTimer t;
    t.intervalMs = intervalMs > 0 ? intervalMs : 1000;
    t.lastMs = steadyNowMs();
    timers_[id] = t;
    return id;
}

void LuaEngine::setTimerInterval(int id, double intervalMs) {
    auto it = timers_.find(id);
    if (it != timers_.end()) it->second.intervalMs = intervalMs;
}

void LuaEngine::setTimerCallback(int id, int cbRef) {
    auto it = timers_.find(id);
    if (it == timers_.end()) { if (L_ && cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, cbRef); return; }
    if (L_ && it->second.cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, it->second.cbRef);
    it->second.cbRef = cbRef;
}

void LuaEngine::setTimerEnabled(int id, bool enabled) {
    auto it = timers_.find(id);
    if (it != timers_.end()) it->second.enabled = enabled;
}

void LuaEngine::destroyTimer(int id) {
    auto it = timers_.find(id);
    if (it == timers_.end()) return;
    if (L_ && it->second.cbRef >= 0) luaL_unref(L_, LUA_REGISTRYINDEX, it->second.cbRef);
    timers_.erase(it);
}

// ── CE stringlist object ──

int LuaEngine::createStringlist() {
    int id = nextObjectId_++;
    stringlists_[id] = {};
    return id;
}
void LuaEngine::stringlistAdd(int id, const std::string& s) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end()) it->second.push_back(s);
}
int LuaEngine::stringlistCount(int id) const {
    auto it = stringlists_.find(id);
    return it == stringlists_.end() ? 0 : static_cast<int>(it->second.size());
}
std::string LuaEngine::stringlistGet(int id, int index) const {
    auto it = stringlists_.find(id);
    if (it == stringlists_.end() || index < 0 || index >= (int)it->second.size()) return {};
    return it->second[index];
}
void LuaEngine::stringlistSet(int id, int index, const std::string& s) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end() && index >= 0 && index < (int)it->second.size()) it->second[index] = s;
}
void LuaEngine::stringlistRemove(int id, int index) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end() && index >= 0 && index < (int)it->second.size())
        it->second.erase(it->second.begin() + index);
}
void LuaEngine::stringlistClear(int id) {
    auto it = stringlists_.find(id);
    if (it != stringlists_.end()) it->second.clear();
}

void LuaEngine::pumpTimers() {
    if (!L_ || timers_.empty()) return;
    const double now = steadyNowMs();
    // Collect due timers first: a callback may create/destroy timers, which would
    // invalidate an in-progress iterator.
    std::vector<int> due;
    for (auto& [id, t] : timers_) {
        if (t.enabled && t.intervalMs > 0 && t.cbRef >= 0 && (now - t.lastMs) >= t.intervalMs)
            due.push_back(id);
    }
    for (int id : due) {
        auto it = timers_.find(id);
        if (it == timers_.end()) continue;          // destroyed by an earlier callback
        const auto& timer = it->second;
        if (!timer.enabled || timer.intervalMs <= 0 || timer.cbRef < 0 ||
            now - timer.lastMs < timer.intervalMs) continue;
        it->second.lastMs = now;
        int ref = it->second.cbRef;
        lua_rawgeti(L_, LUA_REGISTRYINDEX, ref);
        if (lua_isfunction(L_, -1)) {
            if (lua_pcall(L_, 0, 0, 0) != LUA_OK) {
                const char* msg = lua_tostring(L_, -1);
                std::string err = msg ? msg : "lua error";
                lua_pop(L_, 1);
                if (outputCb_) outputCb_("Timer error: " + err);
                ce::reportLuaCallbackError("Timer: " + err);
            }
        } else {
            lua_pop(L_, 1);
        }
    }
}

void LuaEngine::setTableSections(const std::string& xml) {
    lua_pushlstring(L_, xml.data(), xml.size());
    lua_setfield(L_, LUA_REGISTRYINDEX, "cecore.tableSections");
    lua_pushboolean(L_, 0);
    lua_setfield(L_, LUA_REGISTRYINDEX, "cecore.tableSectionsChanged");
}

// One of the table's raw parts kept in the registry under `key`, with a
// flag `key`Changed the table's Lua sets when it changes it.
static std::optional<std::string> changedRegistryText(lua_State* L, const char* key) {
    if (!L) return std::nullopt;
    const std::string flag = std::string(key) + "Changed";
    lua_getfield(L, LUA_REGISTRYINDEX, flag.c_str());
    const bool changed = lua_toboolean(L, -1);
    lua_pop(L, 1);
    if (!changed) return std::nullopt;
    lua_getfield(L, LUA_REGISTRYINDEX, key);
    size_t length = 0;
    const char* text = lua_tolstring(L, -1, &length);
    std::string out = text ? std::string(text, length) : std::string();
    lua_pop(L, 1);
    return out;
}

std::optional<std::string> LuaEngine::changedTableSections() const {
    return changedRegistryText(L_, "cecore.tableSections");
}

void LuaEngine::setTableForms(const std::string& xml) {
    lua_pushlstring(L_, xml.data(), xml.size());
    lua_setfield(L_, LUA_REGISTRYINDEX, "cecore.tableForms");
    lua_pushboolean(L_, 0);
    lua_setfield(L_, LUA_REGISTRYINDEX, "cecore.tableFormsChanged");
}

std::optional<std::string> LuaEngine::changedTableForms() const {
    return changedRegistryText(L_, "cecore.tableForms");
}

} // namespace ce
