// Unreal Engine 4 and 5 from Lua (Wolf CE's own functions; Cheat Engine has
// none): tables find their values by class and property name, so an entry
// keeps working after the game restarts or updates.
//
//   unrealGlobals([names, objects, legacy])  {Names=, Objects=, ObjectCount=, NameTable=, EngineVersion=} or nil, error
//   unrealFindClass(name)                    a class or struct's address, or nil
//   unrealFindObject(name)                   an object by name, path or full name, or nil
//   unrealInstances(class [, limit])         the live objects of a class (addresses)
//   unrealInstance(class)                    the first live object of a class, or nil
//   unrealOffset(class, property)            offset (and bit for a bitfield bool), or nil
//   unrealProperties(class)                  {Name, Type, Owner, Offset, Size, Count, Bit, Target} per property
//   unrealObjectName(address)                an object's full name ("Class /Script/Engine.Actor")
//   unrealSearch(text [, limit])             classes whose name contains text: {Address, Name, FullName}
//   unrealRegister(class, symbol [, n])      symbol = the n-th live object, symbol.Property for each field
//   unrealUnregister(symbol)                 removes those symbols
//
// A class is a name ("Unit_Player_Wukong_C"), a full name or an address.
// The tables are found once per process and kept (unrealGlobals with
// addresses sets them by hand).
#include "analysis/unreal_finder.hpp"
#include "analysis/unreal_reader.hpp"
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_long_call.hpp"

extern "C" {
#include <new>
#include <type_traits>
#include <lauxlib.h>
#include <lua.h>
}

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce::lua_detail {

namespace {

constexpr const char* kCache = "ce_unreal_globals";

struct Globals {
    uintptr_t names = 0, objects = 0;
    bool legacy = false;
    int32_t objectCount = 0;
    // The layout found for the game (UStruct base, FField or UProperty, a
    // tagged FField owner), not just the name table's preset.
    UnrealLayout layout;
};
static_assert(std::is_trivially_copyable_v<UnrealLayout>, "kept as a Lua userdata copy");

// The cached tables for the current process (or nothing).
std::optional<Globals> cached(lua_State* L, ProcessHandle* process) {
    lua_getfield(L, LUA_REGISTRYINDEX, kCache);
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return std::nullopt; }
    lua_getfield(L, -1, "pid");
    const bool same = lua_tointeger(L, -1) == process->pid();
    lua_pop(L, 1);
    if (!same) { lua_pop(L, 1); return std::nullopt; }
    Globals globals;
    lua_getfield(L, -1, "names"); globals.names = static_cast<uintptr_t>(lua_tointeger(L, -1)); lua_pop(L, 1);
    lua_getfield(L, -1, "objects"); globals.objects = static_cast<uintptr_t>(lua_tointeger(L, -1)); lua_pop(L, 1);
    lua_getfield(L, -1, "legacy"); globals.legacy = lua_toboolean(L, -1); lua_pop(L, 1);
    lua_getfield(L, -1, "count"); globals.objectCount = static_cast<int32_t>(lua_tointeger(L, -1)); lua_pop(L, 1);
    lua_getfield(L, -1, "layout");
    if (auto* layout = static_cast<const UnrealLayout*>(lua_touserdata(L, -1))) globals.layout = *layout;
    else globals.layout = globals.legacy ? UnrealLayout::nameArray() : UnrealLayout::namePool();
    lua_pop(L, 2);
    return globals;
}

void store(lua_State* L, ProcessHandle* process, const Globals& globals) {
    lua_newtable(L);
    lua_pushinteger(L, process->pid()); lua_setfield(L, -2, "pid");
    lua_pushinteger(L, static_cast<lua_Integer>(globals.names)); lua_setfield(L, -2, "names");
    lua_pushinteger(L, static_cast<lua_Integer>(globals.objects)); lua_setfield(L, -2, "objects");
    lua_pushboolean(L, globals.legacy); lua_setfield(L, -2, "legacy");
    lua_pushinteger(L, globals.objectCount); lua_setfield(L, -2, "count");
    new (lua_newuserdata(L, sizeof(UnrealLayout))) UnrealLayout(globals.layout);
    lua_setfield(L, -2, "layout");
    lua_setfield(L, LUA_REGISTRYINDEX, kCache);
}

ProcessHandle* process(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) luaL_error(L, "no process is open (openProcess first)");
    return proc;
}

// The tables for the open process, found and cached on first use. Raises a
// Lua error when the game has none, so callers get a plain message.
Globals globals(lua_State* L) {
    auto* proc = process(L);
    if (auto known = cached(L, proc)) return *known;
    auto found = findUnrealGlobalsInGame(*proc);
    if (!found)
        luaL_error(L, "no Unreal Engine GNames and GObjects in the game's code and data (unrealGlobals(\"all\") "
                      "searches all memory, slowly; unrealGlobals(names, objects) sets them)");
    Globals result{found->names, found->objects, found->layout.names == UnrealNameTable::NameArray, found->objectCount,
                   found->layout};
    store(L, proc, result);
    return result;
}

UnrealReader reader(lua_State* L) {
    const Globals g = globals(L);
    return UnrealReader(*process(L), g.names, g.objects, g.layout);
}

// A class argument: an address, or a name or full name (one whose own class
// is a ...Class or ScriptStruct first). 0 when there is no such class.
uintptr_t classArg(lua_State* L, int index, const UnrealReader& unreal) {
    if (lua_isinteger(L, index)) return static_cast<uintptr_t>(lua_tointeger(L, index));
    const std::string name = luaL_checkstring(L, index);
    auto found = unreal.findObjects(name, 50);
    for (const auto& item : found) {
        const std::string& kind = item.className;
        if (kind == "ScriptStruct" || (kind.size() >= 5 && kind.compare(kind.size() - 5, 5, "Class") == 0)) return item.address;
    }
    return 0;
}

int l_unrealGlobals(lua_State* L) {
    auto* proc = process(L);
    Globals g;
    // unrealGlobals("all"): also search all writable memory when the tables
    // are not in the game module (slow; Remnant 1 crashed soon after it).
    const bool searchAll = lua_type(L, 1) == LUA_TSTRING && std::string(lua_tostring(L, 1)) == "all";
    if (!lua_isnoneornil(L, 1) && !searchAll) {
        g.names = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
        g.objects = static_cast<uintptr_t>(luaL_checkinteger(L, 2));
        g.legacy = lua_toboolean(L, 3);
        UnrealReader check(*proc, g.names, g.objects, g.legacy ? UnrealLayout::nameArray() : UnrealLayout::namePool());
        auto count = check.objectCount();
        if (!count || check.name(0).value_or("") != "None") {
            lua_pushnil(L);
            lua_pushstring(L, "those addresses are not GNames and GObjects (name 0 is not None)");
            return 2;
        }
        g.objectCount = *count;
        // Fit the UStruct and property offsets to the game, as found tables are.
        UnrealGlobals given{g.names, g.objects, g.legacy ? UnrealLayout::nameArray() : UnrealLayout::namePool(), g.objectCount};
        refineUnrealLayout(*proc, given, unrealEngineVersion(*proc, unrealModuleRanges(*proc)));
        g.layout = given.layout;
        store(L, proc, g);
    } else {
        auto known = cached(L, proc);
        if (!known) {
            auto found = runPumped([&] { return findUnrealGlobalsInGame(*proc, nullptr, searchAll); });
            if (!found) {
                lua_pushnil(L);
                lua_pushstring(L, searchAll ? "no Unreal Engine GNames and GObjects in this process"
                                            : "no Unreal Engine GNames and GObjects in the game's code and data "
                                              "(unrealGlobals(\"all\") searches all memory)");
                return 2;
            }
            known = Globals{found->names, found->objects, found->layout.names == UnrealNameTable::NameArray, found->objectCount,
                            found->layout};
            store(L, proc, *known);
        }
        g = *known;
    }
    lua_newtable(L);
    lua_pushinteger(L, static_cast<lua_Integer>(g.names)); lua_setfield(L, -2, "Names");
    lua_pushinteger(L, static_cast<lua_Integer>(g.objects)); lua_setfield(L, -2, "Objects");
    lua_pushinteger(L, g.objectCount); lua_setfield(L, -2, "ObjectCount");
    lua_pushstring(L, g.legacy ? "TNameEntryArray" : "FNamePool"); lua_setfield(L, -2, "NameTable");
    if (auto version = unrealEngineVersion(*proc, unrealModuleRanges(*proc))) {
        lua_pushstring(L, version->c_str());
        lua_setfield(L, -2, "EngineVersion");   // "++UE4+Release-4.27", when the game has it
    }
    return 1;
}

int l_unrealFindClass(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t address = classArg(L, 1, unreal);
    if (address) lua_pushinteger(L, static_cast<lua_Integer>(address)); else lua_pushnil(L);
    return 1;
}

int l_unrealFindObject(lua_State* L) {
    auto unreal = reader(L);
    auto found = unreal.findObjects(luaL_checkstring(L, 1), 1);
    if (found.empty()) lua_pushnil(L); else lua_pushinteger(L, static_cast<lua_Integer>(found.front().address));
    return 1;
}

int l_unrealInstances(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t cls = classArg(L, 1, unreal);
    const lua_Integer limit = luaL_optinteger(L, 2, 64);
    if (limit < 1 || limit > 100000) return luaL_error(L, "unrealInstances: limit must be 1 to 100000");
    lua_newtable(L);
    if (!cls) return 1;
    lua_Integer i = 0;
    for (const auto& item : unreal.instances(cls, static_cast<size_t>(limit))) {
        lua_pushinteger(L, static_cast<lua_Integer>(item.address));
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_unrealInstance(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t cls = classArg(L, 1, unreal);
    auto found = cls ? unreal.instances(cls, 1) : std::vector<UnrealObject>{};
    if (found.empty()) lua_pushnil(L); else lua_pushinteger(L, static_cast<lua_Integer>(found.front().address));
    return 1;
}

int l_unrealOffset(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t cls = classArg(L, 1, unreal);
    const std::string wanted = luaL_checkstring(L, 2);
    if (cls)
        for (const auto& property : unreal.properties(cls))
            if (property.name == wanted) {
                lua_pushinteger(L, property.offset);
                if (property.bit >= 0) lua_pushinteger(L, property.bit); else lua_pushnil(L);
                return 2;
            }
    lua_pushnil(L);
    return 1;
}

int l_unrealProperties(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t cls = classArg(L, 1, unreal);
    lua_newtable(L);
    if (!cls) return 1;
    lua_Integer i = 0;
    for (const auto& property : unreal.properties(cls)) {
        lua_newtable(L);
        lua_pushstring(L, property.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushstring(L, property.type.c_str()); lua_setfield(L, -2, "Type");
        lua_pushstring(L, property.owner.c_str()); lua_setfield(L, -2, "Owner");
        lua_pushinteger(L, property.offset); lua_setfield(L, -2, "Offset");
        lua_pushinteger(L, property.elementSize); lua_setfield(L, -2, "Size");
        lua_pushinteger(L, property.arrayDim); lua_setfield(L, -2, "Count");
        if (property.bit >= 0) { lua_pushinteger(L, property.bit); lua_setfield(L, -2, "Bit"); }
        if (!property.target.empty()) { lua_pushstring(L, property.target.c_str()); lua_setfield(L, -2, "Target"); }
        if (!property.inner.empty()) { lua_pushstring(L, property.inner.c_str()); lua_setfield(L, -2, "Inner"); }
        lua_pushstring(L, property.displayType().c_str()); lua_setfield(L, -2, "CppType");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_unrealObjectName(lua_State* L) {
    auto unreal = reader(L);
    auto item = unreal.object(static_cast<uintptr_t>(luaL_checkinteger(L, 1)));
    if (!item) lua_pushnil(L); else lua_pushstring(L, item->fullName().c_str());
    return 1;
}

int l_unrealSearch(lua_State* L) {
    auto unreal = reader(L);
    const std::string text = luaL_checkstring(L, 1);
    const lua_Integer limit = luaL_optinteger(L, 2, 50);
    if (limit < 1 || limit > 20000) return luaL_error(L, "unrealSearch: limit must be 1 to 20000");
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& item : unreal.searchClasses(text, static_cast<size_t>(limit))) {
        lua_newtable(L);
        lua_pushinteger(L, static_cast<lua_Integer>(item.address)); lua_setfield(L, -2, "Address");
        lua_pushstring(L, item.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushstring(L, item.fullName().c_str()); lua_setfield(L, -2, "FullName");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

// Calls the global registerSymbol or unregisterSymbol (so the symbols are
// the same ones Auto Assembler and address expressions see).
void callSymbolFunction(lua_State* L, const char* function, const std::string& name, uintptr_t address, bool withAddress) {
    lua_getglobal(L, function);
    if (!lua_isfunction(L, -1)) luaL_error(L, "%s is not available", function);
    lua_pushstring(L, name.c_str());
    if (withAddress) lua_pushinteger(L, static_cast<lua_Integer>(address));
    lua_call(L, withAddress ? 2 : 1, 0);
}

// unrealRegister(class, symbol [, n]): registers `symbol` as the n-th live
// object of the class (1 by default) and `symbol.Property` for each of its
// properties, so table entries can use "player.Health" and keep working
// when the game restarts (enable the script again). Returns the object's
// address and the number of symbols, or nil when there is no such object.
int l_unrealRegister(lua_State* L) {
    auto unreal = reader(L);
    const uintptr_t cls = classArg(L, 1, unreal);
    const std::string symbol = luaL_checkstring(L, 2);
    const lua_Integer n = luaL_optinteger(L, 3, 1);
    if (symbol.empty() || symbol.find_first_of(" \t+-*[]") != std::string::npos)
        return luaL_error(L, "unrealRegister: '%s' cannot be a symbol name", symbol.c_str());
    if (n < 1 || n > 100000) return luaL_error(L, "unrealRegister: n must be 1 to 100000");
    auto live = cls ? unreal.instances(cls, static_cast<size_t>(n)) : std::vector<UnrealObject>{};
    if (live.size() < static_cast<size_t>(n)) { lua_pushnil(L); return 1; }
    const uintptr_t address = live[static_cast<size_t>(n - 1)].address;
    std::vector<std::pair<std::string, uintptr_t>> symbols{{symbol, address}};
    for (const auto& property : unreal.properties(cls))
        symbols.push_back({symbol + "." + property.name, address + static_cast<uintptr_t>(property.offset)});
    live.clear();
    // Remember the names for unrealUnregister.
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_unreal_symbols");
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "ce_unreal_symbols");
    }
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& [name, at] : symbols) {
        lua_pushstring(L, name.c_str());
        lua_rawseti(L, -2, ++i);
    }
    lua_setfield(L, -2, symbol.c_str());
    lua_pop(L, 1);
    const lua_Integer count = static_cast<lua_Integer>(symbols.size());
    for (const auto& [name, at] : symbols) callSymbolFunction(L, "registerSymbol", name, at, true);
    lua_pushinteger(L, static_cast<lua_Integer>(address));
    lua_pushinteger(L, count);
    return 2;
}

// unrealUnregister(symbol): removes what unrealRegister(class, symbol) made.
int l_unrealUnregister(lua_State* L) {
    const char* symbol = luaL_checkstring(L, 1);
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_unreal_symbols");
    if (!lua_istable(L, -1)) return 0;
    lua_getfield(L, -1, symbol);
    if (!lua_istable(L, -1)) return 0;
    const lua_Integer count = static_cast<lua_Integer>(lua_rawlen(L, -1));
    for (lua_Integer i = 1; i <= count; ++i) {
        lua_rawgeti(L, -1, i);
        lua_getglobal(L, "unregisterSymbol");
        lua_insert(L, -2);
        lua_call(L, 1, 0);
    }
    lua_pop(L, 1);
    lua_pushnil(L);
    lua_setfield(L, -2, symbol);
    return 0;
}

// unrealPlayer([n]) -> pawn address, pawn class name, controller address | nil
// The n-th local player's pawn (its character), through its PlayerController.
int l_unrealPlayer(lua_State* L) {
    const lua_Integer n = luaL_optinteger(L, 1, 1);
    if (n < 1 || n > 16) return luaL_error(L, "unrealPlayer: n must be 1 to 16");
    const auto players = reader(L).players(static_cast<size_t>(n));
    if (players.size() < static_cast<size_t>(n)) { lua_pushnil(L); return 1; }
    const auto& p = players[static_cast<size_t>(n - 1)];
    lua_pushinteger(L, static_cast<lua_Integer>(p.pawn.address));
    lua_pushstring(L, p.pawn.className.c_str());
    lua_pushinteger(L, static_cast<lua_Integer>(p.controller.address));
    return 3;
}

} // namespace

void registerUnrealBindings(lua_State* L) {
    static const luaL_Reg functions[] = {
        {"unrealGlobals", l_unrealGlobals},       {"unrealFindClass", l_unrealFindClass},
        {"unrealFindObject", l_unrealFindObject}, {"unrealInstances", l_unrealInstances},
        {"unrealInstance", l_unrealInstance},     {"unrealOffset", l_unrealOffset},
        {"unrealProperties", l_unrealProperties}, {"unrealObjectName", l_unrealObjectName},
        {"unrealSearch", l_unrealSearch},         {"unrealRegister", l_unrealRegister},
        {"unrealUnregister", l_unrealUnregister}, {"unrealPlayer", l_unrealPlayer},
        {nullptr, nullptr}};
    for (const luaL_Reg* f = functions; f->name; ++f) lua_register(L, f->name, f->func);
}

} // namespace ce::lua_detail
