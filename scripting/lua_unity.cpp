// Unity IL2CPP classes and their live objects for table scripts, read only
// (analysis/il2cpp_bridge for the fields, analysis/il2cpp_instances for the
// objects):
//
//   unityClasses(text [, limit])       {"Ns.Class", ...} whose name holds text
//   unityPlayerClasses([limit])        {"Ns.Class", ...} likely to hold the player's
//                                      state, best first (by name)
//   unityFields(class)                 {Name, Offset, Type, Owner, Static} per field,
//                                      base classes' fields included
//   unityInstances(class [, limit])    the live objects' addresses
//   unityRegister(class, symbol [, n]) registers symbol as the n-th live object
//                                      and symbol.Field for each instance field,
//                                      so a table can use "player.Health" and keep
//                                      working after the game restarts
//   unityUnregister(symbol)            removes them
//
// A class is "Ns.Class" or a plain name when only one class has it.
//
// unityInstances and unityRegister also work for Mono games (native or under
// Proton), through the same helper in the game as the mono_* functions.
// unityClasses and unityFields ask that helper too, for a Mono game and for an
// IL2CPP game whose files cannot be read (the IL2CPP runtime's own classes).
#include "scripting/lua_bindings_internal.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/il2cpp_instances.hpp"
#include "analysis/unity_player.hpp"
#include "platform/linux/wine_mono.hpp"

#include <lua.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <string>
#include <vector>

namespace ce {
namespace {

using lua_detail::getProc;

std::shared_ptr<Il2CppBridge> bridge(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) { luaL_error(L, "no process is opened"); return nullptr; }
    auto found = il2cppBridgeFor(*proc);
    if (!found) { luaL_error(L, "not a Unity IL2CPP game: %s", found.error().c_str()); return nullptr; }
    return *found;
}

// A Mono game's class "Ns.Class": the bridge, the class and its vtable, or
// a Lua error.
struct MonoClassRef { std::shared_ptr<os::WineMono> mono; uintptr_t klass = 0, vtable = 0; };
MonoClassRef monoClass(lua_State* L, const std::string& il2cppError, const std::string& cls) {
    auto* proc = getProc(L);
    auto mono = os::wineMonoAttach(proc->pid());
    if (!mono) {
        if (mono.error().find("no Mono runtime") != std::string::npos)
            luaL_error(L, "not a Unity IL2CPP or Mono game: %s", il2cppError.c_str());
        luaL_error(L, "Mono: %s", mono.error().c_str());
    }
    const size_t dot = cls.rfind('.');
    const std::string ns = dot == std::string::npos ? "" : cls.substr(0, dot);
    const std::string name = dot == std::string::npos ? cls : cls.substr(dot + 1);
    auto klass = (*mono)->findClass(ns, name);
    if (!klass) luaL_error(L, "Mono: %s", klass.error().c_str());
    if (!*klass) luaL_error(L, "no class named '%s' in this game", cls.c_str());
    auto vtable = (*mono)->classVTable(*klass);
    if (!vtable) luaL_error(L, "Mono: %s", vtable.error().c_str());
    return {*mono, *klass, *vtable};
}

// The class's full name: as given when it exists, else the one class with that name.
std::string fullNameArg(lua_State* L, int index, const Il2CppBridge& il2cpp) {
    const std::string given = luaL_checkstring(L, index);
    std::string found;
    int matches = 0;
    for (const auto& c : il2cpp.layout().classes) {
        if (c.fullName() == given) return given;
        if (c.name == given) { found = c.fullName(); ++matches; }
    }
    if (matches == 1) return found;
    if (matches > 1) luaL_error(L, "'%s' names %d classes; give the namespace too (Ns.%s)", given.c_str(), matches, given.c_str());
    else luaL_error(L, "no class named '%s' in this game", given.c_str());
    return {};
}

// Whether objects of exactly this class can exist: false for an interface or
// an abstract or static class (Vampire Survivors' static
// CharacterController_CreationUtils gave a few junk "objects").
bool canHaveObjects(const Il2CppBridge& il2cpp, const std::string& fullName) {
    for (const auto& c : il2cpp.layout().classes)
        if (c.fullName() == fullName) return c.canHaveObjects;
    return true;
}

// A Mono game, or an IL2CPP game whose files cannot be read: the runtime
// itself, through the helper in the game. Null (and nothing pushed) when the
// game's files can be read.
std::shared_ptr<os::WineMono> runtimeAgent(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) { luaL_error(L, "no process is opened"); return nullptr; }
    auto files = il2cppBridgeFor(*proc);
    if (files) return nullptr;
    const bool noIl2Cpp = files.error().find("no Mono or IL2CPP") != std::string::npos;
    auto agent = noIl2Cpp ? os::wineMonoAttach(proc->pid()) : os::wineIl2CppAttach(proc->pid());
    if (!agent) {
        luaL_error(L, "not a Unity game Wolf CE can read: %s; %s", files.error().c_str(), agent.error().c_str());
        return nullptr;
    }
    return *agent;
}

std::string lowered(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}

const char* runtimeTypeName(uint32_t code) {
    switch (code) {
        case 0x02: return "System.Boolean"; case 0x03: return "System.Char"; case 0x04: return "System.SByte";
        case 0x05: return "System.Byte"; case 0x06: return "System.Int16"; case 0x07: return "System.UInt16";
        case 0x08: return "System.Int32"; case 0x09: return "System.UInt32"; case 0x0a: return "System.Int64";
        case 0x0b: return "System.UInt64"; case 0x0c: return "System.Single"; case 0x0d: return "System.Double";
        case 0x0e: return "System.String"; case 0x11: return "struct"; case 0x12: return "class";
        case 0x14: case 0x1d: return "array"; case 0x15: return "generic"; case 0x18: return "System.IntPtr";
        case 0x19: return "System.UIntPtr"; case 0x1c: return "System.Object";
        default: return "other";
    }
}

int runtimeClasses(lua_State* L, os::WineMono& agent, const std::string& text, lua_Integer limit) {
    const std::string wanted = lowered(text);
    auto images = agent.enumImages();
    if (!images) return luaL_error(L, "%s", images.error().c_str());
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& image : *images) {
        auto table = agent.typeDefTable(image.handle);
        if (!table) continue;
        for (const auto& row : *table) {
            if (row.name.empty() || row.name.front() == '<') continue;
            const std::string full = row.ns.empty() ? row.name : row.ns + "." + row.name;
            if (lowered(full).find(wanted) == std::string::npos) continue;
            lua_pushstring(L, full.c_str());
            lua_rawseti(L, -2, ++i);
            if (i >= limit) return 1;
        }
    }
    return 1;
}

int runtimeFields(lua_State* L, os::WineMono& agent, const std::string& cls) {
    auto images = agent.enumImages();
    if (!images) return luaL_error(L, "%s", images.error().c_str());
    uintptr_t klass = 0;
    for (const auto& image : *images) {
        auto table = agent.typeDefTable(image.handle);
        if (!table) continue;
        for (const auto& row : *table)
            if ((row.ns.empty() ? row.name : row.ns + "." + row.name) == cls || (row.name == cls && !klass)) {
                auto found = agent.classOfRow(image.handle, row.row);
                if (found && *found) klass = *found;
            }
        if (klass) break;
    }
    if (!klass) return luaL_error(L, "no class named '%s' in this game", cls.c_str());
    auto fields = agent.enumFields(klass, true);
    if (!fields) return luaL_error(L, "%s", fields.error().c_str());
    std::map<uintptr_t, std::string> owners;
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& field : *fields) {
        if (field.isConst) continue;
        if (!owners.contains(field.klass)) {
            const std::string ns = agent.classNamespace(field.klass), name = agent.className(field.klass);
            owners[field.klass] = ns.empty() ? name : ns + "." + name;
        }
        lua_newtable(L);
        lua_pushstring(L, field.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, field.offset); lua_setfield(L, -2, "Offset");
        lua_pushstring(L, runtimeTypeName(field.monotype)); lua_setfield(L, -2, "Type");
        lua_pushstring(L, owners[field.klass].c_str()); lua_setfield(L, -2, "Owner");
        lua_pushboolean(L, field.isStatic); lua_setfield(L, -2, "Static");
        if (field.staticAddress) { lua_pushinteger(L, static_cast<lua_Integer>(field.staticAddress)); lua_setfield(L, -2, "Address"); }
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_unityClasses(lua_State* L) {
    if (auto agent = runtimeAgent(L))
        return runtimeClasses(L, *agent, luaL_checkstring(L, 1), luaL_optinteger(L, 2, 200));
    auto il2cpp = bridge(L);
    std::string text = luaL_checkstring(L, 1);
    const lua_Integer limit = luaL_optinteger(L, 2, 200);
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& c : il2cpp->layout().classes) {
        std::string name = c.fullName();
        std::string folded = name;
        std::transform(folded.begin(), folded.end(), folded.begin(), [](unsigned char ch) { return char(std::tolower(ch)); });
        if (folded.find(text) == std::string::npos) continue;
        lua_pushstring(L, name.c_str());
        lua_rawseti(L, -2, ++i);
        if (i >= limit) break;
    }
    return 1;
}

int l_unityPlayerClasses(lua_State* L) {
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 1, 20), 1, 1000);
    std::vector<std::string> names;
    if (auto agent = runtimeAgent(L)) {
        auto images = agent->enumImages();
        if (!images) return luaL_error(L, "%s", images.error().c_str());
        for (const auto& image : *images)
            if (auto table = agent->typeDefTable(image.handle))
                for (const auto& row : *table) names.push_back(row.ns.empty() ? row.name : row.ns + "." + row.name);
    } else {
        auto il2cpp = bridge(L);
        for (const auto& c : il2cpp->layout().classes) names.push_back(c.canHaveObjects ? c.fullName() : std::string());
    }
    lua_newtable(L);
    lua_Integer i = 0;
    for (size_t index : likelyPlayerClasses(names, static_cast<size_t>(limit))) {
        lua_pushstring(L, names[index].c_str());
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_unityFields(lua_State* L) {
    if (auto agent = runtimeAgent(L)) return runtimeFields(L, *agent, luaL_checkstring(L, 1));
    auto il2cpp = bridge(L);
    const std::string cls = fullNameArg(L, 1, *il2cpp);
    // The object's fields (base classes first), then the class's own statics.
    auto fields = il2cppObjectFieldLayout(il2cpp->layout(), cls);
    for (const auto& c : il2cpp->layout().classes)
        if (c.fullName() == cls)
            for (auto field : c.fields)
                if (field.isStatic && !field.isConst) { field.declaringType = cls; fields.push_back(field); }
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& field : fields) {
        if (field.isConst) continue;
        lua_newtable(L);
        lua_pushstring(L, field.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, field.offset); lua_setfield(L, -2, "Offset");
        lua_pushstring(L, field.typeName.c_str()); lua_setfield(L, -2, "Type");
        lua_pushstring(L, field.declaringType.c_str()); lua_setfield(L, -2, "Owner");
        lua_pushboolean(L, field.isStatic); lua_setfield(L, -2, "Static");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_unityInstances(lua_State* L) {
    if (auto* proc = getProc(L); proc) {
        if (auto found = il2cppBridgeFor(*proc); !found) {
            const auto mono = monoClass(L, found.error(), luaL_checkstring(L, 1));
            const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 64), 1, 100000);
            lua_newtable(L);
            lua_Integer i = 0;
            for (uintptr_t object : findMonoInstances(*proc, mono.vtable, mono.klass, static_cast<size_t>(limit))) {
                lua_pushinteger(L, static_cast<lua_Integer>(object));
                lua_rawseti(L, -2, ++i);
            }
            return 1;
        }
    }
    auto il2cpp = bridge(L);
    const std::string cls = fullNameArg(L, 1, *il2cpp);
    const lua_Integer limit = std::clamp<lua_Integer>(luaL_optinteger(L, 2, 64), 1, 100000);
    lua_newtable(L);
    lua_Integer i = 0;
    if (!canHaveObjects(*il2cpp, cls)) return 1;   // none of its own; unityInstances of a subclass finds those
    const auto [minSize, references] = il2cppObjectShape(il2cppObjectFieldLayout(il2cpp->layout(), cls));
    for (uintptr_t object : findIl2CppInstancesOf(*getProc(L), cls, static_cast<size_t>(limit), minSize, references)) {
        lua_pushinteger(L, static_cast<lua_Integer>(object));
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

void callSymbolFunction(lua_State* L, const char* function, const std::string& name, uintptr_t address, bool withAddress) {
    lua_getglobal(L, function);
    if (!lua_isfunction(L, -1)) luaL_error(L, "%s is not available", function);
    lua_pushstring(L, name.c_str());
    if (withAddress) lua_pushinteger(L, static_cast<lua_Integer>(address));
    lua_call(L, withAddress ? 2 : 1, 0);
}

int l_unityRegister(lua_State* L) {
    const std::string symbol = luaL_checkstring(L, 2);
    const lua_Integer n = luaL_optinteger(L, 3, 1);
    if (symbol.empty() || symbol.find_first_of(" \t+-*[]") != std::string::npos)
        return luaL_error(L, "unityRegister: '%s' cannot be a symbol name", symbol.c_str());
    if (n < 1 || n > 100000) return luaL_error(L, "unityRegister: n must be 1 to 100000");
    auto* proc = getProc(L);
    if (!proc) return luaL_error(L, "no process is opened");
    std::vector<std::pair<std::string, uintptr_t>> symbols;
    if (auto found = il2cppBridgeFor(*proc); found) {
        const std::string cls = fullNameArg(L, 1, **found);
        if (!canHaveObjects(**found, cls)) { lua_pushnil(L); return 1; }
        const auto [minSize, references] = il2cppObjectShape(il2cppObjectFieldLayout((*found)->layout(), cls));
        auto live = findIl2CppInstancesOf(*proc, cls, static_cast<size_t>(n), minSize, references);
        if (live.size() < static_cast<size_t>(n)) { lua_pushnil(L); return 1; }
        const uintptr_t address = live[static_cast<size_t>(n - 1)];
        symbols.push_back({symbol, address});
        for (const auto& field : il2cppObjectFieldLayout((*found)->layout(), cls))
            if (!field.isStatic && !field.isConst && field.offset >= 0)
                symbols.push_back({symbol + "." + field.name, address + static_cast<uintptr_t>(field.offset)});
    } else {
        const auto mono = monoClass(L, found.error(), luaL_checkstring(L, 1));
        auto live = findMonoInstances(*proc, mono.vtable, mono.klass, static_cast<size_t>(n));
        if (live.size() < static_cast<size_t>(n)) { lua_pushnil(L); return 1; }
        const uintptr_t address = live[static_cast<size_t>(n - 1)];
        auto fields = mono.mono->enumFields(mono.klass, true);
        if (!fields) return luaL_error(L, "Mono: %s", fields.error().c_str());
        symbols.push_back({symbol, address});
        for (const auto& field : *fields)
            if (!field.isStatic && !field.isConst) symbols.push_back({symbol + "." + field.name, address + field.offset});
    }
    const uintptr_t address = symbols.front().second;
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_unity_symbols");   // for unityUnregister
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "ce_unity_symbols");
    }
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& [name, at] : symbols) {
        lua_pushstring(L, name.c_str());
        lua_rawseti(L, -2, ++i);
    }
    lua_setfield(L, -2, symbol.c_str());
    lua_pop(L, 1);
    for (const auto& [name, at] : symbols) callSymbolFunction(L, "registerSymbol", name, at, true);
    lua_pushinteger(L, static_cast<lua_Integer>(address));
    lua_pushinteger(L, static_cast<lua_Integer>(symbols.size()));
    return 2;
}

int l_unityUnregister(lua_State* L) {
    const char* symbol = luaL_checkstring(L, 1);
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_unity_symbols");
    if (!lua_istable(L, -1)) return 0;
    lua_getfield(L, -1, symbol);
    if (!lua_istable(L, -1)) return 0;
    const lua_Integer count = static_cast<lua_Integer>(lua_rawlen(L, -1));
    for (lua_Integer i = 1; i <= count; ++i) {
        lua_rawgeti(L, -1, i);
        callSymbolFunction(L, "unregisterSymbol", lua_tostring(L, -1), 0, false);
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
    lua_pushnil(L);
    lua_setfield(L, -2, symbol);
    return 0;
}

} // namespace

namespace lua_detail {
void registerUnityBindings(lua_State* L) {
    static const luaL_Reg functions[] = {
        {"unityClasses", l_unityClasses},   {"unityPlayerClasses", l_unityPlayerClasses},   {"unityFields", l_unityFields},
        {"unityInstances", l_unityInstances}, {"unityRegister", l_unityRegister},
        {"unityUnregister", l_unityUnregister},
    };
    for (const auto& f : functions) lua_register(L, f.name, f.func);
}
} // namespace lua_detail

} // namespace ce
