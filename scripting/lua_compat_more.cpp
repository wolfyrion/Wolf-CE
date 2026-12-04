// More of Cheat Engine 7.7.1's Lua API, the parts tables use that fit Linux:
// custom Auto Assembler commands, symbol and address lookup callbacks, the
// registered symbol list, memory protection, system modules, a module's
// sections, injecting a library (Wine/Proton DLL or native .so), and small
// helpers written in Lua (string methods, options, comments, timestamps).
// Behavior follows CE's celua.txt; no CE code is used.
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_hotkeys.hpp"
#include "core/autoasm.hpp"
#include "core/aa_templates.hpp"
#include "analysis/pe_exports.hpp"
#include "platform/linux/wine_mono.hpp"
#include "platform/linux/injector.hpp"

#include <lua.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace ce {

void pushStringListFromText(lua_State* L, const std::string& text);   // scripting/lua_streams.cpp
std::optional<std::string> stringListText(lua_State* L, int index);

namespace {

// What each Lua state registered for every assembler and editor, so closing
// the state removes it (the hooks call into that state).
struct StateHooks {
    std::vector<std::string> commands;
    std::vector<int> prologues;
    std::vector<int> templates;
    std::vector<int> assemblers;
};
std::mutex& stateHooksMutex() { static std::mutex m; return m; }
std::map<lua_State*, StateHooks>& stateHooks() { static std::map<lua_State*, StateHooks> map; return map; }

using lua_detail::getProc;
using lua_detail::getResolver;

lua_State* mainState(lua_State* L) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
    lua_State* main = lua_tothread(L, -1);
    lua_pop(L, 1);
    return main;
}

// registerAutoAssemblerCommand(name, function(parameters, syntaxcheckonly))
// The function returns the lines that replace the command, or nil and an
// error. It is asked once, at assembly (CE asks a second time for checks).
int l_registerAutoAssemblerCommand(lua_State* L) {
    const std::string name = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    lua_pushvalue(L, 2);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    AutoAssembler::registerGlobalCommand(name, [main, ref, name](const std::string& args, std::vector<std::string>& out,
                                                                std::vector<std::string>& log, std::string& error) {
        const int top = lua_gettop(main);
        lua_rawgeti(main, LUA_REGISTRYINDEX, ref);
        lua_pushstring(main, args.c_str());
        lua_pushboolean(main, 0);
        if (lua_pcall(main, 2, 2, 0) != LUA_OK) {
            const char* message = lua_tostring(main, -1);
            error = name + ": " + (message ? message : "error");
            lua_settop(main, top);
            return false;
        }
        if (lua_isnil(main, -2)) {
            const char* message = lua_tostring(main, -1);
            error = name + ": " + (message ? message : "failed");
            lua_settop(main, top);
            return false;
        }
        size_t length = 0;
        const char* text = lua_tolstring(main, -2, &length);
        std::string lines(text ? text : "", length);
        lua_settop(main, top);
        size_t at = 0;
        while (at <= lines.size()) {
            size_t nl = lines.find('\n', at);
            if (nl == std::string::npos) nl = lines.size();
            std::string line = lines.substr(at, nl - at);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) out.push_back(line);
            at = nl + 1;
        }
        log.push_back("Custom command " + name);
        return true;
    });
    AutoAssembler::setGlobalCommandOwner(name, main);
    std::lock_guard lock(stateHooksMutex());
    stateHooks()[main].commands.push_back(name);
    return 0;
}

int l_unregisterAutoAssemblerCommand(lua_State* L) {
    AutoAssembler::unregisterGlobalCommand(luaL_checkstring(L, 1));
    return 0;
}

// Calls the function at `ref` with the script as a StringList (and `extra`
// pushed by the caller's lambda); the list's text, changed or not, goes back
// into `script`. A Lua error is false with `error` set.
bool callWithScriptList(lua_State* main, int ref, std::string& script, const std::function<int(lua_State*)>& pushExtra,
                        std::string& error) {
    const int top = lua_gettop(main);
    pushStringListFromText(main, script);   // top + 1, kept to read back
    lua_rawgeti(main, LUA_REGISTRYINDEX, ref);
    lua_pushvalue(main, top + 1);
    const int extra = pushExtra ? pushExtra(main) : 0;
    if (lua_pcall(main, 1 + extra, 0, 0) != LUA_OK) {
        const char* message = lua_tostring(main, -1);
        error = message ? message : "Lua error";
        lua_settop(main, top);
        return false;
    }
    if (auto text = stringListText(main, top + 1)) script = *text;
    lua_settop(main, top);
    return true;
}

// registerAutoAssemblerPrologue(function(script, syntaxcheck), postAOB) -> id
// The script is the section about to be assembled, as a StringList whose
// changes count.
int l_registerAutoAssemblerPrologue(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    const bool postAob = lua_toboolean(L, 2);
    lua_pushvalue(L, 1);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    const int id = AutoAssembler::registerGlobalPrologue([main, ref](std::string& code, bool syntaxCheck, std::string& error) {
        std::string problem;
        const bool ok = callWithScriptList(main, ref, code, [syntaxCheck](lua_State* S) { lua_pushboolean(S, syntaxCheck); return 1; }, problem);
        if (!ok) error = "Auto Assembler prologue: " + problem;
        return ok;
    }, postAob);
    std::lock_guard lock(stateHooksMutex());
    stateHooks()[main].prologues.push_back(id);
    lua_pushinteger(L, id);
    return 1;
}

// registerAssembler(function(address, instruction) -> bytetable or nil) -> id
// Asked for every instruction line before the built-in assembler. At most 64
// bytes per line are taken; anything else (nil, an error) leaves the line to
// the next assembler.
int l_registerAssembler(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_pushvalue(L, 1);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    const int id = AutoAssembler::registerGlobalAssembler([main, ref](uintptr_t address, const std::string& line)
                                                              -> std::optional<std::vector<uint8_t>> {
        const int top = lua_gettop(main);
        lua_rawgeti(main, LUA_REGISTRYINDEX, ref);
        lua_pushinteger(main, static_cast<lua_Integer>(address));
        lua_pushstring(main, line.c_str());
        std::optional<std::vector<uint8_t>> bytes;
        if (lua_pcall(main, 2, 1, 0) == LUA_OK && lua_istable(main, -1)) {
            const lua_Integer count = luaL_len(main, -1);
            if (count > 0 && count <= 64) {
                std::vector<uint8_t> out;
                for (lua_Integer i = 1; i <= count; ++i) {
                    lua_rawgeti(main, -1, i);
                    if (!lua_isinteger(main, -1)) { lua_pop(main, 1); out.clear(); break; }
                    out.push_back(static_cast<uint8_t>(lua_tointeger(main, -1) & 0xff));
                    lua_pop(main, 1);
                }
                if (!out.empty()) bytes = std::move(out);
            }
        }
        lua_settop(main, top);
        return bytes;
    });
    std::lock_guard lock(stateHooksMutex());
    stateHooks()[main].assemblers.push_back(id);
    lua_pushinteger(L, id);
    return 1;
}

int l_unregisterAssembler(lua_State* L) {
    lua_pushboolean(L, AutoAssembler::unregisterGlobalAssembler(static_cast<int>(luaL_checkinteger(L, 1))));
    return 1;
}

int l_unregisterAutoAssemblerPrologue(lua_State* L) {
    lua_pushboolean(L, AutoAssembler::unregisterGlobalPrologue(static_cast<int>(luaL_checkinteger(L, 1))));
    return 1;
}

// registerAutoAssemblerTemplate(name, function(script, sender), shortcut) -> id
// Shown in the script editor's Templates menu; the function changes the
// editor's script through the StringList. `sender` is nil here (CE passes
// its editor form).
int l_registerAutoAssemblerTemplate(lua_State* L) {
    const std::string name = luaL_checkstring(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);
    const std::string shortcut = luaL_optstring(L, 3, "");
    lua_pushvalue(L, 2);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    const int id = registerUserAaTemplate(name, [main, ref, name](std::string& script) {
        std::string problem;
        if (callWithScriptList(main, ref, script, [](lua_State* S) { lua_pushnil(S); return 1; }, problem)) return true;
        reportLuaCallbackError("Auto Assembler template " + name + ": " + problem);
        return false;
    }, shortcut);
    std::lock_guard lock(stateHooksMutex());
    stateHooks()[main].templates.push_back(id);
    lua_pushinteger(L, id);
    return 1;
}

int l_unregisterAutoAssemblerTemplate(lua_State* L) {
    lua_pushboolean(L, unregisterUserAaTemplate(static_cast<int>(luaL_checkinteger(L, 1))));
    return 1;
}

// registerSymbolLookupCallback(function(symbol, fullstring):integer, location) -> id
int l_registerSymbolLookupCallback(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    auto* resolver = getResolver(L);
    if (!resolver) { lua_pushnil(L); return 1; }
    lua_pushvalue(L, 1);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    const int id = resolver->addLookupCallback([main, ref](const std::string& name) -> uintptr_t {
        const int top = lua_gettop(main);
        lua_rawgeti(main, LUA_REGISTRYINDEX, ref);
        lua_pushstring(main, name.c_str());
        lua_pushstring(main, name.c_str());
        uintptr_t address = 0;
        if (lua_pcall(main, 2, 1, 0) == LUA_OK && lua_isinteger(main, -1)) address = static_cast<uintptr_t>(lua_tointeger(main, -1));
        lua_settop(main, top);
        return address;
    });
    lua_pushinteger(L, id);
    return 1;
}

// registerAddressLookupCallback(function(address):string, first) -> id
int l_registerAddressLookupCallback(lua_State* L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    const bool first = lua_toboolean(L, 2);
    auto* resolver = getResolver(L);
    if (!resolver) { lua_pushnil(L); return 1; }
    lua_pushvalue(L, 1);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_State* main = mainState(L);
    const int id = resolver->addAddressCallback([main, ref](uintptr_t address) -> std::string {
        const int top = lua_gettop(main);
        lua_rawgeti(main, LUA_REGISTRYINDEX, ref);
        lua_pushinteger(main, static_cast<lua_Integer>(address));
        std::string name;
        if (lua_pcall(main, 1, 1, 0) == LUA_OK && lua_type(main, -1) == LUA_TSTRING) name = lua_tostring(main, -1);
        lua_settop(main, top);
        return name;
    }, first);
    lua_pushinteger(L, id);
    return 1;
}

int l_unregisterLookupCallback(lua_State* L) {
    if (auto* resolver = getResolver(L)) resolver->removeCallback(static_cast<int>(luaL_checkinteger(L, 1)));
    return 0;
}

// enumRegisteredSymbols() -> {{symbolname=, address=}, ...}
int l_enumRegisteredSymbols(lua_State* L) {
    lua_newtable(L);
    auto* resolver = getResolver(L);
    int n = 0;
    if (!resolver) {
        // No symbol handler (no process yet): registerSymbol kept them in
        // the state's own table.
        lua_getfield(L, LUA_REGISTRYINDEX, "ce_user_symbols");
        if (lua_istable(L, -1)) {
            lua_pushnil(L);
            while (lua_next(L, -2)) {
                if (lua_type(L, -2) == LUA_TSTRING && lua_isinteger(L, -1)) {
                    lua_createtable(L, 0, 2);
                    lua_pushvalue(L, -3); lua_setfield(L, -2, "symbolname");
                    lua_pushvalue(L, -2); lua_setfield(L, -2, "address");
                    lua_rawseti(L, -5, ++n);
                }
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
        return 1;
    }
    for (const auto& [name, address] : resolver->registeredSymbols()) {
        lua_createtable(L, 0, 2);
        lua_pushstring(L, name.c_str()); lua_setfield(L, -2, "symbolname");
        lua_pushinteger(L, static_cast<lua_Integer>(address)); lua_setfield(L, -2, "address");
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int l_deleteAllRegisteredSymbols(lua_State* L) {
    if (auto* resolver = getResolver(L)) resolver->clearRegisteredSymbols();
    lua_pushnil(L);
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_user_symbols");
    return 0;
}

// getMemoryProtection(address) -> {r=, w=, x=}
int l_getMemoryProtection(lua_State* L) {
    auto* p = getProc(L);
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    if (!p) { lua_pushnil(L); return 1; }
    for (const auto& r : p->queryRegions()) {
        if (address < r.base || address - r.base >= r.size) continue;
        lua_createtable(L, 0, 3);
        lua_pushboolean(L, r.protection & MemProt::Read); lua_setfield(L, -2, "r");
        lua_pushboolean(L, r.protection & MemProt::Write); lua_setfield(L, -2, "w");
        lua_pushboolean(L, r.protection & MemProt::Exec); lua_setfield(L, -2, "x");
        return 1;
    }
    lua_pushnil(L);
    return 1;
}

// setMemoryProtection(address, size, {r=, w=, x=}) -> true, or nil and why
int l_setMemoryProtection(lua_State* L) {
    auto* p = getProc(L);
    if (!p) { lua_pushnil(L); lua_pushstring(L, "no process attached"); return 2; }
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    const auto size = static_cast<size_t>(luaL_checkinteger(L, 2));
    luaL_checktype(L, 3, LUA_TTABLE);
    MemProt protection = MemProt::None;
    for (auto [key, bit] : {std::pair{"r", MemProt::Read}, std::pair{"w", MemProt::Write}, std::pair{"x", MemProt::Exec}}) {
        lua_getfield(L, 3, key);
        if (lua_toboolean(L, -1)) protection = protection | bit;
        lua_pop(L, 1);
    }
    if (auto r = p->protect(address, size, protection); !r) {
        lua_pushnil(L);
        lua_pushstring(L, r.error().message().c_str());
        return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

// A module of the system rather than the game: the C library and other
// system libraries natively, Wine's own DLLs under Wine and Proton.
bool systemPath(std::string path) {
    for (auto& c : path) c = (char)std::tolower((unsigned char)c);
    for (const char* part : {"/usr/lib", "/lib/x86_64-linux-gnu", "/lib64/", "/usr/lib64", "/lib/wine/", "/files/lib/",
                             "/windows/system32/", "/windows/syswow64/", "/pressure-vessel/"})
        if (path.find(part) != std::string::npos) return true;
    return path.rfind("/lib/", 0) == 0;
}

int l_inSystemModule(lua_State* L) {
    auto* p = getProc(L);
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    bool system = false;
    if (p)
        for (const auto& m : p->modules())
            if (address >= m.base && address - m.base < m.size) { system = systemPath(m.path); break; }
    lua_pushboolean(L, system);
    return 1;
}

// enumSectionsOfModule(base or name) -> {{name=, address=, size=}, ...}: a
// PE module's sections (read from the game's memory).
int l_enumSectionsOfModule(lua_State* L) {
    auto* p = getProc(L);
    lua_newtable(L);
    if (!p) return 1;
    uintptr_t base = 0;
    if (lua_type(L, 1) == LUA_TSTRING) {
        std::string wanted = lua_tostring(L, 1);
        for (auto& c : wanted) c = (char)std::tolower((unsigned char)c);
        for (const auto& m : p->modules()) {
            std::string name = m.name;
            for (auto& c : name) c = (char)std::tolower((unsigned char)c);
            if (name == wanted) { base = m.base; break; }
        }
    } else {
        base = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    }
    if (!base) return 1;
    std::vector<uint8_t> header(0x1000);
    if (auto r = p->read(base, header.data(), header.size()); !r || *r < header.size()) return 1;
    auto info = parsePEHeaderInfo(header);
    if (!info) return 1;
    int n = 0;
    for (const auto& s : info->sections) {
        lua_createtable(L, 0, 3);
        lua_pushstring(L, s.name.c_str()); lua_setfield(L, -2, "name");
        lua_pushinteger(L, static_cast<lua_Integer>(base + s.rva)); lua_setfield(L, -2, "address");
        lua_pushinteger(L, static_cast<lua_Integer>(s.virtualSize)); lua_setfield(L, -2, "size");
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

// injectDLL(path) -> true, or false and why. Under Wine/Proton the game's
// LoadLibraryW loads it (the path as Wine sees it, Z:\...); natively, the
// .so is loaded with dlopen (injectLibrary).
int l_injectDLL(lua_State* L) {
    auto* p = getProc(L);
    const std::string path = luaL_checkstring(L, 1);
    if (!p) { lua_pushboolean(L, 0); lua_pushstring(L, "no process attached"); return 2; }
    if (p->targetDescription().runtime == TargetRuntime::Wine) {
        auto loaded = os::wineLoadLibrary(p->pid(), path);
        if (!loaded) { lua_pushboolean(L, 0); lua_pushstring(L, loaded.error().c_str()); return 2; }
        if (auto* resolver = getResolver(L)) resolver->loadProcess(*p);   // its exports become symbols
        lua_pushboolean(L, 1);
        return 1;
    }
    lua_getglobal(L, "injectLibrary");
    if (!lua_isfunction(L, -1)) { lua_pushboolean(L, 0); lua_pushstring(L, "injectLibrary is not available"); return 2; }
    lua_pushvalue(L, 1);
    lua_call(L, 1, 2);
    return 2;
}

// Small CE helpers written in Lua over the bindings above.
// getSettings(path): CE's settings store (the registry on Windows), kept in
// ~/.config/WolfCE/lua-settings.txt as "path<TAB>name<TAB>value" lines with
// \\, \t and \n escaped. Bounded, so a script cannot fill the disk.
namespace {
constexpr size_t kSettingsMaxValue = 64 * 1024, kSettingsMaxEntries = 4096, kSettingsMaxFile = 4 << 20;

std::string settingsFile() {
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return std::string(x) + "/WolfCE/lua-settings.txt";
    if (const char* h = std::getenv("HOME"); h && *h) return std::string(h) + "/.config/WolfCE/lua-settings.txt";
    return {};
}

std::string escapeSetting(const std::string& text) {
    std::string out;
    for (char c : text) {
        if (c == '\\') out += "\\\\";
        else if (c == '\t') out += "\\t";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out += c;
    }
    return out;
}

std::string unescapeSetting(const std::string& text) {
    std::string out;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\\' || i + 1 == text.size()) { out += text[i]; continue; }
        const char c = text[++i];
        out += c == 't' ? '\t' : c == 'n' ? '\n' : c == 'r' ? '\r' : c;
    }
    return out;
}

using SettingsStore = std::map<std::string, std::map<std::string, std::string>>;
std::mutex settingsMutex;

SettingsStore& settingsStore() {
    static SettingsStore store;
    static bool loaded = false;
    if (!loaded) {
        loaded = true;
        const auto file = settingsFile();
        std::error_code ec;
        if (!file.empty() && std::filesystem::file_size(file, ec) <= kSettingsMaxFile && !ec) {
            std::ifstream in(file);
            std::string line;
            size_t entries = 0;
            while (std::getline(in, line) && entries < kSettingsMaxEntries) {
                const auto a = line.find('\t'), b = a == std::string::npos ? a : line.find('\t', a + 1);
                if (b == std::string::npos) continue;
                store[unescapeSetting(line.substr(0, a))][unescapeSetting(line.substr(a + 1, b - a - 1))] =
                    unescapeSetting(line.substr(b + 1));
                ++entries;
            }
        }
    }
    return store;
}

bool saveSettingsStore(const SettingsStore& store) {
    const auto file = settingsFile();
    if (file.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(file).parent_path(), ec);
    const auto temporary = file + ".tmp";
    {
        std::ofstream out(temporary, std::ios::trunc);
        for (const auto& [path, values] : store)
            for (const auto& [name, value] : values)
                out << escapeSetting(path) << '\t' << escapeSetting(name) << '\t' << escapeSetting(value) << '\n';
        if (!out.flush()) return false;
    }
    std::filesystem::rename(temporary, file, ec);
    return !ec;
}

std::string settingsPath(lua_State* L, int index) {
    return lua_isstring(L, index) ? lua_tostring(L, index) : "";
}

// __wolfce_settings_get(path, name) -> string or nil
int l_settingsGet(lua_State* L) {
    const std::string path = settingsPath(L, 1), name = luaL_checkstring(L, 2);
    std::lock_guard lock(settingsMutex);
    const auto& store = settingsStore();
    auto section = store.find(path);
    if (section == store.end()) return 0;
    auto value = section->second.find(name);
    if (value == section->second.end()) return 0;
    lua_pushlstring(L, value->second.data(), value->second.size());
    return 1;
}

// __wolfce_settings_set(path, name, value or nil): nil deletes it.
int l_settingsSet(lua_State* L) {
    const std::string path = settingsPath(L, 1), name = luaL_checkstring(L, 2);
    const bool remove = lua_isnoneornil(L, 3);
    std::string value;
    if (!remove) {
        if (lua_isboolean(L, 3)) value = lua_toboolean(L, 3) ? "1" : "0";
        else value = luaL_checkstring(L, 3);
    }
    if (value.size() > kSettingsMaxValue || name.size() > 1024 || path.size() > 1024)
        return luaL_error(L, "settings: a value is at most 64 KiB, a name and a path 1024 bytes");
    std::lock_guard lock(settingsMutex);
    auto& store = settingsStore();
    if (remove) {
        auto section = store.find(path);
        if (section == store.end() || !section->second.erase(name)) return 0;
        if (section->second.empty()) store.erase(section);
    } else {
        size_t entries = 0;
        for (const auto& [p, values] : store) entries += values.size();
        auto& section = store[path];
        if (!section.count(name) && entries >= kSettingsMaxEntries)
            return luaL_error(L, "settings: at most %d values", static_cast<int>(kSettingsMaxEntries));
        section[name] = value;
    }
    lua_pushboolean(L, saveSettingsStore(store));
    return 1;
}

// __wolfce_settings_list(path) -> {name, ...}
int l_settingsList(lua_State* L) {
    const std::string path = settingsPath(L, 1);
    std::lock_guard lock(settingsMutex);
    const auto& store = settingsStore();
    lua_newtable(L);
    auto section = store.find(path);
    if (section == store.end()) return 1;
    lua_Integer i = 1;
    for (const auto& [name, value] : section->second) {
        lua_pushlstring(L, name.data(), name.size());
        lua_rawseti(L, -2, i++);
    }
    return 1;
}
} // namespace

const char* kLuaHelpers = R"lua(
local function define(name, f) if rawget(_G, name) == nil then _G[name] = f end end
ctBoolean = ctBoolean or 0
ctString = ctString or 1

-- Memory record hotkeys (CE's MemoryRecordHotkey), made from Lua with
-- mr.createHotkey(keys, action, value, description): a generic hotkey whose
-- press does the action to the record. mrhToggleActivation 0, with increase
-- 1, with decrease 2, mrhActivate 3, mrhDeactivate 4, mrhSetValue 5,
-- mrhIncreaseValue 6, mrhDecreaseValue 7.
mrhToggleActivation = mrhToggleActivation or 0
mrhToggleActivationAllowIncrease = mrhToggleActivationAllowIncrease or 1
mrhToggleActivationAllowDecrease = mrhToggleActivationAllowDecrease or 2
mrhActivate = mrhActivate or 3
mrhDeactivate = mrhDeactivate or 4
mrhSetValue = mrhSetValue or 5
mrhIncreaseValue = mrhIncreaseValue or 6
mrhDecreaseValue = mrhDecreaseValue or 7
do
  local byRecord, nextId = {}, 1
  local function act(hk)
    local mr = hk.Owner
    if not hk.Active then return end
    if type(hk.OnHotkey) == "function" then hk.OnHotkey(hk) end
    local a = hk.action
    if a == 0 or a == 1 or a == 2 then mr.Active = not mr.Active
    elseif a == 3 then mr.Active = true
    elseif a == 4 then mr.Active = false
    elseif a == 5 then mr.Value = tostring(hk.value)
    elseif a == 6 or a == 7 then
      local now, by = tonumber(mr.Value) or 0, tonumber(hk.value) or 0
      mr.Value = tostring(a == 6 and now + by or now - by)
    end
    if type(hk.OnPostHotkey) == "function" then hk.OnPostHotkey(hk) end
  end
  function __wolfce_memrec_createHotkey(mr, keys, action, value, description)
    if type(keys) ~= "table" then keys = {keys} end
    local hk = {Owner = mr, Keys = keys, action = action or 0, value = value or "", ID = nextId, Active = true,
                Description = description or "", ActivateSound = "", DeactivateSound = ""}
    nextId = nextId + 1
    local names = {}
    for _, k in ipairs(keys) do names[#names + 1] = convertKeyComboToString and convertKeyComboToString({k}) or tostring(k) end
    hk.HotkeyString = table.concat(names, "+")
    hk.doHotkey = function() act(hk) end
    hk.generic = createHotkey and createHotkey(function() act(hk) end, keys) or nil
    hk.destroy = function()
      if hk.generic then hk.generic.destroy() hk.generic = nil end
      local list = byRecord[mr.ID] or {}
      for i, other in ipairs(list) do if other == hk then table.remove(list, i) break end end
    end
    local list = byRecord[mr.ID] or {}
    byRecord[mr.ID] = list
    list[#list + 1] = hk
    return hk
  end
  function __wolfce_memrec_hotkeys(mr) return byRecord[mr.ID] or {} end
end

-- ms.scan(): a scan made from the scan's properties, as Cheat Engine's
-- TMemScan does: the first scan when it has no results, else the next one.
function __wolfce_memscan_scan(ms)
  local function flag(v) if v == nil then return "*" elseif v then return "+" else return "-" end end
  local option = ms.ScanOption or soExactValue or 0
  local rounding = ms.Roundingtype or rtRounded or 0
  local v1 = ms.Scanvalue1 or ms.Scanvalue or ""
  local v2 = ms.Scanvalue2 or ""
  local ok, err
  if (ms.FoundCount or 0) == 0 and not ms.__scanned then
    local protection = flag(ms.ScanWritable) .. "W" .. flag(ms.ScanExecutable) .. "X" .. flag(ms.ScanCopyOnWrite) .. "C"
    ok, err = ms.firstScan(option, ms.VarType or ms.VariableType or vtDword or 2, rounding, tostring(v1), tostring(v2),
                           ms.Startaddress or 0, ms.Stopaddress or 0x7fffffffffffffff, protection,
                           ms.Fastscanmethod or fsmAligned or 1, tostring(ms.Fastscanparameter or "4"),
                           ms.Hexadecimal or false, not ms.BinaryStringAsDecimal, ms.UTF16 or false, ms.Casesensitive or false)
  else
    ok, err = ms.nextScan(option, rounding, tostring(v1), tostring(v2), ms.Hexadecimal or false,
                          not ms.BinaryStringAsDecimal, ms.UTF16 or false, ms.Casesensitive or false, false)
  end
  ms.__scanned = true
  ms.LastScanType = option
  ms.LastScanValue = v1
  ms.ErrorString = ok and "" or tostring(err or "")
  return ok, err
end

-- ("text"):startsWith("te"), ("a,b"):split(","), and the same as globals.
string.startsWith = string.startsWith or function(s, prefix) return s:sub(1, #prefix) == prefix end
string.endsWith = string.endsWith or function(s, suffix) return suffix == "" or s:sub(-#suffix) == suffix end
string.split = string.split or function(s, separator)
  local parts, at = {}, 1
  separator = separator or ","
  while true do
    local i, j = s:find(separator, at, true)
    if not i then parts[#parts + 1] = s:sub(at) break end
    parts[#parts + 1] = s:sub(at, i - 1)
    at = j + 1
  end
  return parts
end
define("startsWith", string.startsWith)
define("endsWith", string.endsWith)
define("split", string.split)

define("getTimeStamp", function()
  local ms = getTickCount and (getTickCount() % 1000) or 0
  return os.date("%H:%M:%S") .. string.format(".%03d", ms)
end)
define("isPaused", function() return false end)
define("getOpenedProcessHandle", function() return getOpenedProcessID and getOpenedProcessID() or 0 end)
define("getGlobalVariable", function(name) return _G[name] end)
define("setGlobalVariable", function(name, value) _G[name] = value end)

-- speedhack_getSpeed: the last speed set.
if rawget(_G, "speedhack_getSpeed") == nil and speedhack_setSpeed then
  local set, last = speedhack_setSpeed, 1.0
  speedhack_setSpeed = function(speed, ...) last = speed return set(speed, ...) end
  speedhack_getSpeed = function() return last end
end

-- errorOnLookupFailure(false): getAddress returns nil instead of raising.
if rawget(_G, "errorOnLookupFailure") == nil and getAddress then
  local raising, original = true, getAddress
  errorOnLookupFailure = function(state) raising = state and true or false end
  getAddress = function(...)
    if raising then return original(...) end
    local ok, result = pcall(original, ...)
    if ok then return result end
    return nil
  end
end

-- Table and settings options (kept for this session).
local tableOptions, settingsOptions = {}, {}
local function emptyValue(kind) if kind == ctBoolean then return false end return "" end
define("createTableOption", function(name, display, kind)
  if tableOptions[name] == nil then tableOptions[name] = emptyValue(kind) end
end)
define("getTableOption", function(name) return tableOptions[name] end)
define("setTableOption", function(name, value) tableOptions[name] = value end)
define("deleteTableOption", function(name) tableOptions[name] = nil end)
define("createSettingsOption", function(name, description, kind, tab, index, initial)
  if settingsOptions[name] == nil then
    if initial ~= nil then settingsOptions[name] = initial else settingsOptions[name] = emptyValue(kind) end
  end
end)
define("getSettingsOption", function(name) return settingsOptions[name] end)

-- SymbolList (createSymbolList, getMainSymbolList, enumRegisteredSymbolLists):
-- CE's list of symbols with sizes; register() puts its symbols in the symbol
-- handler (registerSymbol), unregister() takes them out again.
if rawget(_G, "createSymbolList") == nil then
  local registeredLists = {}
  local SymbolList = {}
  SymbolList.__index = SymbolList
  local function bind(list)
    -- list.method() as well as list:method()
    local proxy = {}
    return setmetatable(proxy, {
      __index = function(_, key)
        local value = rawget(list, key)
        if value ~= nil then return value end
        local method = SymbolList[key]
        if type(method) ~= "function" then return nil end
        return function(first, ...)
          if first == proxy or first == list then return method(list, ...) end
          return method(list, first, ...)
        end
      end,
      __newindex = function(_, key, value) rawset(list, key, value) end,
    })
  end
  local function symbolTable(s)
    return {modulename = s.modulename, searchkey = s.searchkey, address = s.address, symbolsize = s.symbolsize,
            returntype = s.returntype, parameters = s.parameters}
  end
  function SymbolList.clear(self)
    if self.registered then for key in pairs(self.symbols) do pcall(unregisterSymbol, key) end end
    self.symbols, self.modules = {}, {}
  end
  function SymbolList.addSymbol(self, modulename, searchkey, address, symbolsize, skipAddressToSymbol, extradata)
    if type(searchkey) ~= "string" or searchkey == "" then error("addSymbol: a searchkey is needed", 2) end
    address = tonumber(address) or getAddressSafe(address)
    if address == nil then error("addSymbol: no address", 2) end
    local s = {modulename = modulename or "", searchkey = searchkey, address = address, symbolsize = symbolsize or 1,
               skip = skipAddressToSymbol and true or false}
    if type(extradata) == "table" then s.returntype, s.parameters = extradata.returntype, extradata.parameters end
    self.symbols[searchkey] = s
    if self.registered then registerSymbol(searchkey, address, true) end
  end
  function SymbolList.deleteSymbol(self, key)
    for name, s in pairs(self.symbols) do
      if name == key or s.address == key then
        self.symbols[name] = nil
        if self.registered then pcall(unregisterSymbol, name) end
      end
    end
  end
  function SymbolList.getSymbolFromString(self, key)
    local s = self.symbols[key]
    return s and symbolTable(s) or nil
  end
  function SymbolList.getSymbolFromAddress(self, address)
    for _, s in pairs(self.symbols) do
      if not s.skip and address >= s.address and address < s.address + math.max(1, s.symbolsize) then return symbolTable(s) end
    end
    return nil
  end
  function SymbolList.addModule(self, modulename, modulepath, address, size, is64bit)
    self.modules[#self.modules + 1] = {modulename = modulename, modulepath = modulepath, address = address,
                                       size = size, is64bit = is64bit and true or false}
  end
  function SymbolList.deleteModule(self, key)
    for i = #self.modules, 1, -1 do
      local m = self.modules[i]
      if m.modulename == key or m.address == key then table.remove(self.modules, i) end
    end
  end
  function SymbolList.getModuleList(self)
    local out = {}
    for i, m in ipairs(self.modules) do out[i] = {modulename = m.modulename, modulepath = m.modulepath, address = m.address,
                                                   size = m.size, is64bit = m.is64bit} end
    return out
  end
  function SymbolList.getSymbolList(self)
    local out = {}
    for name, s in pairs(self.symbols) do out[name] = s.address end
    return out
  end
  function SymbolList.register(self)
    for name, s in pairs(self.symbols) do registerSymbol(name, s.address, true) end
    self.registered = true
    registeredLists[self] = true
  end
  function SymbolList.unregister(self)
    if self.registered then for name in pairs(self.symbols) do pcall(unregisterSymbol, name) end end
    self.registered = false
    registeredLists[self] = nil
  end
  function SymbolList.destroy(self) SymbolList.unregister(self) self.symbols, self.modules = {}, {} end
  local function newList(name)
    local list = setmetatable({symbols = {}, modules = {}, registered = false, Name = name or "",
                               PID = getOpenedProcessID and getOpenedProcessID() or 0}, SymbolList)
    return list
  end
  function createSymbolList(init, name)
    local list = newList(name)
    if type(init) == "table" then
      for key, address in pairs(init) do
        if type(key) == "string" and tonumber(address) then SymbolList.addSymbol(list, "", key, address, 1) end
      end
    end
    if name ~= nil then SymbolList.register(list) end
    return bind(list)
  end
  function enumRegisteredSymbolLists()
    local out = {}
    for list in pairs(registeredLists) do out[#out + 1] = bind(list) end
    return out
  end
  -- The symbol handler's registered symbols, as a list (a copy).
  function getMainSymbolList()
    local list = newList("main")
    for _, s in ipairs(enumRegisteredSymbols() or {}) do
      if s.symbolname then SymbolList.addSymbol(list, "", s.symbolname, s.address, 1) end
    end
    return bind(list)
  end
end

-- getInternet(name): CE's Internet object. getURL(url) and postURL(url, data)
-- return the answer (nil and why on failure); Header and ReceiveTimeout as in
-- CE. Only localhost unless unsafe Lua is allowed (see __wolfce_http).
if rawget(_G, "getInternet") == nil and __wolfce_http then
  local http = __wolfce_http
  function getInternet(name)
    local inet = {Name = name or "", Header = "", ReceiveTimeout = 120000}
    local function self_of(first) return first == inet end
    function inet.getURL(first, url)
      if not self_of(first) then url = first end
      return http(url, nil, inet.Header, inet.ReceiveTimeout)
    end
    function inet.postURL(first, url, data)
      if not self_of(first) then url, data = first, url end
      return http(url, data or "", inet.Header, inet.ReceiveTimeout)
    end
    function inet.destroy() end
    inet.Destroy = inet.destroy
    return inet
  end
end

-- getSettings(path, nilInsteadOfEmpty): CE's Settings object over Wolf CE's
-- own settings file. s.Value[name] or s[name] reads and writes ("" or nil
-- when unset), setting nil deletes; getValueList(); binary values as byte
-- tables.
if rawget(_G, "getSettings") == nil and __wolfce_settings_get then
  local get, set, list = __wolfce_settings_get, __wolfce_settings_set, __wolfce_settings_list
  local methods = {}
  function methods.getValueList(self) return list(rawget(self, "__path")) end
  function methods.getBinaryValue(self, name)
    local text = get(rawget(self, "__path"), name)
    if text == nil then return nil end
    local bytes = {}
    for hex in text:gmatch("%x%x") do bytes[#bytes + 1] = tonumber(hex, 16) end
    return bytes
  end
  function methods.setBinaryValue(self, name, bytes)
    if type(bytes) ~= "table" then error("setBinaryValue takes a byte table here", 2) end
    local parts = {}
    for i = 1, #bytes do parts[i] = string.format("%02X", bytes[i] & 0xFF) end
    set(rawget(self, "__path"), name, table.concat(parts))
  end
  local function read(self, name)
    local v = get(rawget(self, "__path"), name)
    if v == nil and not rawget(self, "__nil") then return "" end
    return v
  end
  local settingsMeta = {}
  settingsMeta.__index = function(self, key)
    if key == "Path" then
      local p = rawget(self, "__path")
      if p == "" then return nil end
      return p
    end
    if key == "Value" then
      return setmetatable({}, {__index = function(_, name) return read(self, name) end,
                               __newindex = function(_, name, value) set(rawget(self, "__path"), name, value) end})
    end
    if methods[key] then   -- s.getValueList() as well as s:getValueList()
      local method = methods[key]
      return function(first, ...)
        if first == self then return method(self, ...) end
        return method(self, first, ...)
      end
    end
    if type(key) == "string" then return read(self, key) end
  end
  settingsMeta.__newindex = function(self, key, value)
    if key == "Path" then rawset(self, "__path", value or "") return end
    set(rawget(self, "__path"), key, value)
  end
  function getSettings(path, nilInsteadOfEmpty)
    return setmetatable({__path = path or "", __nil = nilInsteadOfEmpty and true or false}, settingsMeta)
  end
  reloadSettingsFromRegistry = reloadSettingsFromRegistry or function() end
end
define("setSettingsOption", function(name, value) settingsOptions[name] = value end)

-- A native struct from the game's debug info (CE reads PDBs; here DWARF):
-- getStructureElementsFromName(name) -> {{offset, name, vartype}, ...};
-- createStructureFromName(name) -> a Structure with those elements.
local dwarfVartypes = {byte = vtByte, int16 = vtWord, int32 = vtDword, int64 = vtQword, float = vtSingle,
                       double = vtDouble, string = vtString, pointer = vtPointer, aob = vtByteArray}
define("getStructureElementsFromName", function(name)
  if not getDwarfStructure then return nil end
  local ok, s = pcall(getDwarfStructure, name)
  if not ok or not s then return nil end
  local out = {}
  for i, f in ipairs(s.fields) do
    out[i] = {offset = f.offset, name = f.name, vartype = dwarfVartypes[f.typeName] or vtDword}
  end
  return out
end)
define("createStructureFromName", function(name)
  local elements = getStructureElementsFromName(name)
  if not elements or not createStructure then return nil end
  local s = createStructure(name)
  for _, e in ipairs(elements) do
    local element = s:addElement()
    element:setOffset(e.offset)
    element:setName(e.name)
    element:setVartype(e.vartype)
  end
  return s
end)

-- createImageList(owner): a list of pictures for forms and menus. Add(bitmap)
-- returns its index (from 0), getBitmap(index [, bitmap]) gives it back (into
-- bitmap when it can assign), Delete, Clear, Count, Width, Height.
define("createImageList", function(owner)
  local items = {}
  local list = {Width = 16, Height = 16, ClassName = "TImageList", DrawingStyle = "dsNormal", Masked = false, Scaled = false}
  local function changed() if type(rawget(list, "OnChange")) == "function" then pcall(list.OnChange, list) end end
  local function args(first, ...)
    if first == list then return ... end
    return first, ...
  end
  list.Add = function(...)
    local bitmap = args(...)
    if bitmap == nil then error("createImageList: Add needs a bitmap or picture") end
    items[#items + 1] = bitmap
    changed()
    return #items - 1
  end
  list.add = list.Add
  -- draw(canvas, x, y, index): the picture at index drawn on the canvas.
  list.draw = function(...)
    local canvas, x, y, index = args(...)
    local bitmap = items[(index or -1) + 1]
    if bitmap == nil or canvas == nil then return end
    canvas.draw(x, y, bitmap)
  end
  list.Draw = list.draw
  list.getBitmap = function(...)
    local index, into = args(...)
    local bitmap = items[(index or -1) + 1]
    if bitmap == nil then return nil end
    if into ~= nil and type(into) ~= "number" then
      local ok = pcall(function() into.assign(bitmap) end)
      if ok then return into end
    end
    return bitmap
  end
  list.Delete = function(...)
    local index = args(...)
    if index and items[index + 1] ~= nil then table.remove(items, index + 1) changed() end
  end
  list.Clear = function() items = {} changed() end
  list.destroy = function() items = {} end
  return setmetatable(list, {__index = function(_, key)
    if key == "Count" then return #items end
  end})
end)

-- User comments and headers on addresses (memory view).
local comments, headers = {}, {}
define("getComment", function(address) return comments[address] end)
define("setComment", function(address, text) comments[address] = text end)
define("getHeader", function(address) return headers[address] end)
define("setHeader", function(address, text) headers[address] = text end)

-- Batch 14 (2026-11-22). Class objects by name: createClass("TStringList")
-- calls createStringList(), createComponentClass("TButton", form) calls
-- createButton(form); the window's control constructors are there only in
-- the window's Lua.
local function constructorFor(caller, name)
  local short = (tostring(name):gsub("^T", ""))
  local f = rawget(_G, "create" .. short)
  if type(f) ~= "function" then error(caller .. ": no class named " .. tostring(name) .. " here", 3) end
  return f
end
define("createClass", function(name) return constructorFor("createClass", name)() end)
define("createComponentClass", function(name, owner) return constructorFor("createComponentClass", name)(owner) end)

-- Event properties (OnClick, OnTimer, ...) as CE's method properties.
define("setMethodProperty", function(object, name, f) object[name] = f end)
define("getMethodProperty", function(object, name) return object[name] end)

-- The published properties an object has, as a StringList (free it when done):
-- the common ones that read as something on this object.
local published = {"Name", "Caption", "Text", "Left", "Top", "Width", "Height", "ClientWidth", "ClientHeight",
  "Align", "Anchors", "Visible", "Enabled", "Color", "Font", "Hint", "ShowHint", "Tag", "Checked", "State",
  "Items", "ItemIndex", "Lines", "ReadOnly", "Position", "Min", "Max", "Interval", "Picture", "Stretch",
  "AutoSize", "BorderStyle", "Cursor", "Parent", "PopupMenu", "Constraints", "Value", "Selected", "ShortCut",
  "ImageIndex", "WordWrap", "Transparent", "FormStyle", "Menu", "Icon", "Active", "Count", "Description",
  "Address", "Type", "Size", "Bitmap", "Canvas", "Brush", "Pen", "Style"}
define("getPropertyList", function(object)
  local list = createStringList()
  for _, name in ipairs(published) do
    local ok, value = pcall(function() return object[name] end)
    if ok and value ~= nil then list.add(name) end
  end
  return list
end)

-- Wolf CE's editors do not highlight Lua function names, so, as
-- registerLuaFunctionHighlight, this is accepted and does nothing.
define("unregisterLuaFunctionHighlight", function(name) end)

-- getCurrentMemscan(): one memory scan object shared by the scripts of this
-- engine (Wolf CE's own Hunt a value page keeps its own scan).
do
  local current
  define("getCurrentMemscan", function()
    if current == nil and createMemScan then current = createMemScan() end
    return current
  end)
end

-- Process and module list overrides: the newest callback that returns a
-- table is used by getProcessList / getProcesslist and enumModules (for the
-- opened process); Wolf CE's own process window does not ask them.
do
  local processCallbacks, moduleCallbacks, nextId = {}, {}, 1
  local function register(list, f, caller)
    if type(f) ~= "function" then error(caller .. ": a function is needed", 3) end
    local id = nextId
    nextId = nextId + 1
    list[#list + 1] = {id = id, f = f}
    return id
  end
  local function override(list)
    for i = #list, 1, -1 do
      local ok, result = pcall(list[i].f)
      if ok and type(result) == "table" then return result end
    end
  end
  define("registerProcessListCallback", function(f) return register(processCallbacks, f, "registerProcessListCallback") end)
  define("registerModuleListCallback", function(f) return register(moduleCallbacks, f, "registerModuleListCallback") end)
  if getProcessList then
    local native = getProcessList
    getProcessList = function(...)
      local list = override(processCallbacks)
      if not list then return native(...) end
      local out = {}
      for _, p in ipairs(list) do
        local pid = p.Pid or p.pid
        if pid then out[pid] = {pid = pid, name = p.Name or p.name or ""} end
      end
      return out
    end
  end
  if enumModules then
    local native = enumModules
    enumModules = function(pid, ...)
      local opened = getOpenedProcessID and getOpenedProcessID() or nil
      if pid == nil or pid == opened then
        local list = override(moduleCallbacks)
        if list then return list end
      end
      return native(pid, ...)
    end
  end
end

-- registerSpeedhackCallbacks(OnActivate, OnSetSpeed): the newest callback
-- that says it handled the speedhack wins; otherwise Wolf CE's own runs.
if speedhack_setSpeed then
  local callbacks, nextId, activated, native = {}, 1, false, speedhack_setSpeed
  define("registerSpeedhackCallbacks", function(onActivate, onSetSpeed)
    local id = nextId
    nextId = nextId + 1
    callbacks[#callbacks + 1] = {id = id, onActivate = onActivate, onSetSpeed = onSetSpeed}
    return id
  end)
  define("unregisterSpeedhackCallbacks", function(id)
    for i = #callbacks, 1, -1 do if callbacks[i].id == id then table.remove(callbacks, i) end end
  end)
  speedhack_setSpeed = function(speed, ...)
    for i = #callbacks, 1, -1 do
      local c = callbacks[i]
      if not activated and type(c.onActivate) == "function" then
        local handled, result, message = c.onActivate()
        if handled then
          if not result then error(message or "the speedhack could not be activated", 2) end
          activated = true
        end
      end
      if type(c.onSetSpeed) == "function" then
        local handled, result, message = c.onSetSpeed(speed)
        if handled then
          if not result then error(message or "the speed could not be set", 2) end
          return true
        end
      end
    end
    return native(speed, ...)
  end
end

-- Batch 15 (2026-11-22). CE's Auto Assembler and Lua engine windows as
-- objects scripts fill: in the window's Lua a real window (createForm, an
-- editor and an Execute button), in wolfce-cli the same object without a
-- window. Each object reads its own fields first, then the window's.
local function editorObject(owner, name)
  local make = rawget(_G, "createSynEdit") or rawget(_G, "createMemo")
  if owner and make then
    local e = make(owner)
    e.Name = name
    return e
  end
  return {Name = name, Lines = createStringList()}
end
local function scriptWindow(caption, own)
  local form = rawget(_G, "createForm") and createForm(false) or nil
  local object = {}
  if form then form.Caption = caption else
    object.Left, object.Top, object.Width, object.Height, object.Visible, object.Caption = 0, 0, 640, 480, false, caption
    object.show = function() object.Visible = true end
    object.hide = function() object.Visible = false end
    object.close = object.hide
    object.destroy = function() end
  end
  own(object, form)
  return setmetatable(object, {
    __index = function(_, k) if form then return form[k] end end,
    __newindex = function(t, k, v)
      if form and rawget(t, k) == nil then
        local ok = pcall(function() form[k] = v end)
        if ok then return end
      end
      rawset(t, k, v)
    end})
end
local function addButton(form, caption, onClick)
  if not form or not rawget(_G, "createButton") then return end
  local b = createButton(form)
  b.Caption = caption
  if alBottom then b.Align = alBottom end
  b.OnClick = onClick
  return b
end

define("createAutoAssemblerForm", function(script)
  return scriptWindow("Auto Assembler", function(object, form)
    local editor = editorObject(form, "Assemblescreen")
    if form and alClient then editor.Align = alClient end
    editor.Lines.Text = script or ""
    object.Assemblescreen = editor
    object.SaveDialog1 = {FileName = ""}
    -- Tabs: tab 0 is the editor, the others are kept as text.
    local tabs = {}
    object.TabScript = setmetatable({}, {
      __index = function(_, i) if i == 0 then return editor.Lines.Text end return tabs[i] end,
      __newindex = function(_, i, v) if i == 0 then editor.Lines.Text = v else tabs[i] = v end end})
    object.addTab = function() local n = object.TabCount object.TabCount = n + 1 return n end
    object.deleteTab = function(i) tabs[i] = nil end
    object.TabCount = 1
    addButton(form, "Execute", function()
      local ok, message = autoAssemble(editor.Lines.Text)
      if showMessage then showMessage(ok and "The code was injected" or ("Not all code is injectable: " .. tostring(message))) end
    end)
  end)
end)

-- The main Lua engine window is the first one created (getLuaEngine creates
-- it when there is none). Execute runs the script with print going to mOutput.
do
  local main
  define("createLuaEngine", function()
    local window = scriptWindow("Lua Engine", function(object, form)
      local output = editorObject(form, "mOutput")
      local editor = editorObject(form, "mScript")
      if form then
        if alTop then output.Align = alTop end
        if alClient then editor.Align = alClient end
      end
      object.mOutput, object.mScript = output, editor
      object.SaveDialog1 = {FileName = ""}
      object.cbShowOnPrint = (form and rawget(_G, "createCheckBox")) and createCheckBox(form) or {Checked = true}
      object.cbShowOnPrint.Caption = "Show on print"
      if form and alBottom then object.cbShowOnPrint.Align = alBottom end
      addButton(form, "Execute", function()
        local chunk, problem = load(editor.Lines.Text, "Lua Engine")
        if not chunk then output.Lines.add(tostring(problem)) return end
        local saved = print
        print = function(...)
          local parts = {}
          for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
          output.Lines.add(table.concat(parts, " "))
        end
        local ok, err = pcall(chunk)
        print = saved
        if not ok then output.Lines.add("Error: " .. tostring(err)) end
      end)
    end)
    main = main or window
    return window
  end)
  define("getLuaEngine", function() return main or createLuaEngine() end)
end

-- registerEXETrainerFeature(name, function): kept so the scripts that add
-- one load. Wolf CE builds trainers as data for its own runner, not CE .exe
-- trainers, so the function is not called.
do
  local features, nextId = {}, 1
  define("registerEXETrainerFeature", function(name, f)
    local id = nextId
    nextId = nextId + 1
    features[id] = {name = name, f = f}
    return id
  end)
  define("unregisterEXETrainerFeature", function(id) features[id] = nil end)
end

-- No Patreon session in Wolf CE.
define("getCEPatreonSessionID", function() return nil end)

-- Batch 17. createHotkeyEx(down, up, keys...): down once per press (no
-- repeat while held), up when isKeyPressed sees the keys let go (checked
-- every 50 ms by a CE thread).
define("createHotkeyEx", function(onDown, onUp, ...)
  local keys = {...}
  if type(keys[1]) == "table" then keys = keys[1] end
  local held, hotkey = false, nil
  hotkey = createHotkey(function(...)
    if held then return end
    held = true
    if type(onDown) == "function" then onDown(hotkey, ...) end
    createThread(function()
      while true do
        local all = true
        for _, k in ipairs(keys) do if not isKeyPressed(k) then all = false break end end
        if not all then break end
        sleep(50)
      end
      held = false
      if type(onUp) == "function" then onUp(hotkey) end
    end)
  end, keys)
  return hotkey
end)

-- createCECustomButton(owner): a button that keeps CE's custom button
-- settings; ButtonColor is the button's Color, the others are kept (Wolf
-- CE draws it as a normal button). OnPaint runs on start/stopAnimatorTimer
-- only when the window's Lua has createTimer.
define("createCECustomButton", function(owner)
  if not rawget(_G, "createButton") then error("createCECustomButton: there are no windows in wolfce-cli", 2) end
  local button = createButton(owner)
  -- The face colours answer clDefault (0x20000000, the theme's) until set.
  local own = {ShowPrefix = true, BorderColor = 0, BorderSize = 1, ButtonColor = 0x20000000,
               ButtonHighlightedColor = 0x20000000, ButtonDownColor = 0x20000000, DrawFocusRect = true, DrawBorder = true, FocusedSize = 1,
               FocusElipseColor = 0, GrowFont = false, RoundingX = 5, RoundingY = 5, CustomDrawn = false,
               FramesPerSecond = 30, ButtonAnimationSpeed = 200}
  local object, timer = {}, nil
  local function start()
    if timer or not rawget(_G, "createTimer") then return end
    timer = createTimer(nil)
    timer.Interval = math.max(1, math.floor(1000 / math.max(1, own.FramesPerSecond)))
    timer.OnTimer = function() local f = own.OnPaint if type(f) == "function" then f(object) end end
  end
  local function stop() if timer then timer.destroy() timer = nil end end
  object.startAnimatorTimer = start
  object.stopAnimatorTimer = stop
  return setmetatable(object, {
    __index = function(_, k)
      if k == "OnPaint" then return own.OnPaint end
      local v = own[k]
      if v ~= nil then return v end
      return button[k]
    end,
    __newindex = function(_, k, v)
      if k == "ButtonColor" then own.ButtonColor = v if v ~= 0x20000000 then pcall(function() button.Color = v end) end return end
      if k == "OnPaint" or own[k] ~= nil or k:match("Color$") then own[k] = v return end
      button[k] = v
    end})
end)

-- Batch 19. getDissectCode(): CE's code dissector over Wolf CE's code
-- analysis. dissect(module) or dissect(base, size) adds the references
-- found there; getReferences(address) is {[from] = jt type};
-- getReferencedStrings() {[address] = string}; getReferencedFunctions()
-- the called addresses, sorted. saveToFile and loadFromFile keep one
-- "from to type isstring" line per reference.
jtCall = jtCall or 0
jtUnconditional = jtUnconditional or 1
jtConditional = jtConditional or 2
jtMemory = jtMemory or 3
do
  local current
  local function newDissectCode()
    local refs, strings = {}, {}   -- refs[to][from] = type; strings[to] = true
    local dc = {}
    local function add(from, to, kind, isString)
      refs[to] = refs[to] or {}
      refs[to][from] = kind
      if isString then strings[to] = true end
    end
    dc.clear = function() refs, strings = {}, {} end
    dc.dissect = function(a, b)
      local list, why = dissectCodeReferences(a, b)
      if not list then error("dissect: " .. tostring(why), 2) end
      for _, r in ipairs(list) do
        if r.kind == "call" then add(r.from, r.to, jtCall)
        elseif r.kind == "jump" then
          add(r.from, r.to, (r.text or ""):match("^%s*jmp") and jtUnconditional or jtConditional)
        elseif r.kind == "string" then add(r.from, r.to, jtMemory, true)
        elseif r.kind == "riprel" then add(r.from, r.to, jtMemory) end
      end
    end
    dc.addReference = function(from, to, kind, isString) add(from, to, kind or jtMemory, isString and true or false) end
    dc.deleteReference = function(from, to)
      if refs[to] then refs[to][from] = nil if next(refs[to]) == nil then refs[to] = nil strings[to] = nil end end
    end
    dc.getReferences = function(address)
      local out = {}
      for from, kind in pairs(refs[address] or {}) do out[from] = kind end
      return out
    end
    dc.getReferencedStrings = function()
      local out = {}
      for to in pairs(strings) do
        local text = readString and readString(to, 256) or nil
        out[to] = text or ""
      end
      return out
    end
    dc.getReferencedFunctions = function()
      local out = {}
      for to, froms in pairs(refs) do
        for _, kind in pairs(froms) do if kind == jtCall then out[#out + 1] = to break end end
      end
      table.sort(out)
      return out
    end
    dc.saveToFile = function(file)
      local lines = createStringList()
      for to, froms in pairs(refs) do
        for from, kind in pairs(froms) do
          lines.add(string.format("%X %X %d %d", from, to, kind, strings[to] and 1 or 0))
        end
      end
      lines.saveToFile(file)
      lines.destroy()
    end
    dc.loadFromFile = function(file)
      local lines = createStringList()
      lines.loadFromFile(file)
      for i = 0, lines.Count - 1 do
        local from, to, kind, isString = lines[i]:match("^(%x+) (%x+) (%d+) (%d)")
        if from then add(tonumber(from, 16), tonumber(to, 16), tonumber(kind), isString == "1") end
      end
      lines.destroy()
    end
    dc.destroy = function() end
    return dc
  end
  define("getDissectCode", function()
    current = current or newDissectCode()
    return current
  end)
end

-- Batch 16. loadModule(path): the library loaded into the opened process,
-- as injectDLL (on Linux its constructors run as it loads, so
-- executeEntryPoint and the timeout are not needed). A stream or table file
-- is not supported here.
define("loadModule", function(file)
  if type(file) ~= "string" then return nil, "loadModule: give the file's path (a stream or table file is not supported here)" end
  if not injectDLL then return nil, "loadModule: no library loading for this process" end
  return injectDLL(file)
end)
)lua";

} // namespace

void forgetLuaGlobalHooks(lua_State* L) {
    StateHooks hooks;
    {
        std::lock_guard lock(stateHooksMutex());
        auto it = stateHooks().find(L);
        if (it == stateHooks().end()) return;
        hooks = std::move(it->second);
        stateHooks().erase(it);
    }
    for (const auto& name : hooks.commands) AutoAssembler::unregisterGlobalCommand(name, L);
    for (int id : hooks.prologues) AutoAssembler::unregisterGlobalPrologue(id);
    for (int id : hooks.assemblers) AutoAssembler::unregisterGlobalAssembler(id);
    for (int id : hooks.templates) unregisterUserAaTemplate(id);
}

void registerMoreCompatBindings(lua_State* L) {
    static const luaL_Reg functions[] = {
        {"registerAutoAssemblerCommand", l_registerAutoAssemblerCommand},
        {"registerAssembler", l_registerAssembler},
        {"unregisterAssembler", l_unregisterAssembler},
        {"unregisterAutoAssemblerCommand", l_unregisterAutoAssemblerCommand},
        {"registerSymbolLookupCallback", l_registerSymbolLookupCallback},
        {"unregisterSymbolLookupCallback", l_unregisterLookupCallback},
        {"registerAddressLookupCallback", l_registerAddressLookupCallback},
        {"unregisterAddressLookupCallback", l_unregisterLookupCallback},
        {"enumRegisteredSymbols", l_enumRegisteredSymbols},
        {"deleteAllRegisteredSymbols", l_deleteAllRegisteredSymbols},
        {"getMemoryProtection", l_getMemoryProtection},
        {"setMemoryProtection", l_setMemoryProtection},
        {"inSystemModule", l_inSystemModule},
        {"enumSectionsOfModule", l_enumSectionsOfModule},
        {"injectDLL", l_injectDLL},
        {"registerAutoAssemblerPrologue", l_registerAutoAssemblerPrologue},
        {"unregisterAutoAssemblerPrologue", l_unregisterAutoAssemblerPrologue},
        {"registerAutoAssemblerTemplate", l_registerAutoAssemblerTemplate},
        {"unregisterAutoAssemblerTemplate", l_unregisterAutoAssemblerTemplate},
        {"__wolfce_settings_get", l_settingsGet},
        {"__wolfce_settings_set", l_settingsSet},
        {"__wolfce_settings_list", l_settingsList},
        {nullptr, nullptr},
    };
    for (const auto* f = functions; f->name; ++f) {
        lua_getglobal(L, f->name);
        const bool exists = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (exists) continue;
        lua_pushcfunction(L, f->func);
        lua_setglobal(L, f->name);
    }
    if (luaL_dostring(L, kLuaHelpers) != LUA_OK) {
        reportLuaCallbackError(std::string("CE helpers: ") + lua_tostring(L, -1));
        lua_pop(L, 1);
    }
}

} // namespace ce
