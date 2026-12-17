// Godot 3 and 4 from Lua (Wolf CE's own functions; Cheat Engine has none): tables
// find a value by node name and script variable, so an entry keeps working
// after the game restarts.
//
//   godotObjects([text [, limit]])     {Address, Id, Slot, Class, Name} per live object
//                                      whose class or node name contains text
//   godotFindNode(name)                the address of the first node with this name, or nil
//   godotMembers(object)               {Name, Type, Address, Value[, Elements][, Object]} per GDScript
//                                      variable; Elements: an Array's items, a Dictionary's values
//   godotMemberAddress(object, name)   the address of one variable's value, or nil
//   godotRegister(object, symbol)      symbol = the object, symbol.<variable> for each
//                                      script variable; the address and count, or nil
//   godotUnregister(symbol)            removes those symbols
//
// An object is a node name, an ObjectID (as get_instance_id() gives it) or
// an address. ObjectDB and the layout are found once per process and kept.
#include "analysis/godot_reader.hpp"
#include "analysis/unreal_finder.hpp"
#include "scripting/lua_bindings_internal.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce::lua_detail {

namespace {

constexpr const char* kCache = "ce_godot_db";

struct State {
    GodotObjectDb db;
    GodotLayout layout;
};

ProcessHandle* process(lua_State* L) {
    auto* proc = getProc(L);
    if (!proc) luaL_error(L, "no process is open (openProcess first)");
    return proc;
}

lua_Integer field(lua_State* L, const char* name) {
    lua_getfield(L, -1, name);
    const lua_Integer value = lua_tointeger(L, -1);
    lua_pop(L, 1);
    return value;
}

void setField(lua_State* L, const char* name, uint64_t value) {
    lua_pushinteger(L, static_cast<lua_Integer>(value));
    lua_setfield(L, -2, name);
}

// ObjectDB and the layout for the open process, found on first use. Raises
// a Lua error when the game has none.
State state(lua_State* L, std::vector<GodotObject>& objects) {
    auto* proc = process(L);
    RttiReader rtti(*proc);
    lua_getfield(L, LUA_REGISTRYINDEX, kCache);
    if (lua_istable(L, -1) && field(L, "pid") == proc->pid()) {
        State s;
        s.db.slotsPointer = static_cast<uintptr_t>(field(L, "pointer"));
        s.db.slotArray = static_cast<uintptr_t>(field(L, "slots"));
        s.db.idOffset = static_cast<size_t>(field(L, "id"));
        s.db.major = static_cast<int>(field(L, "major"));
        s.layout.major = s.db.major;
        s.layout.membersInMap = field(L, "map") != 0;
        s.layout.membersLocal = field(L, "local") != 0;
        s.layout.nodeName = static_cast<size_t>(field(L, "name"));
        s.layout.scriptInstance = static_cast<size_t>(field(L, "instance"));
        s.layout.instanceScript = static_cast<size_t>(field(L, "script"));
        s.layout.instanceMembers = static_cast<size_t>(field(L, "members"));
        s.layout.scriptMembers = static_cast<size_t>(field(L, "names"));
        lua_pop(L, 1);
        // The array can move when it grows: read the pointer again.
        uint64_t array = 0;
        auto r = proc->read(s.db.slotsPointer, &array, sizeof array);
        if (r && *r == sizeof array) s.db.slotArray = static_cast<uintptr_t>(array);
        objects = godotObjects(*proc, s.db, rtti);
        // A layout learned before the scripts existed: learn it again.
        if (!s.layout.instanceMembers || !s.layout.nodeName) {
            auto again = learnGodotLayout(*proc, objects, s.db.major);
            if (again.nodeName) s.layout.nodeName = again.nodeName;
            if (again.instanceMembers) s.layout = again;
        }
        return s;
    }
    lua_pop(L, 1);
    GodotFindOptions options;
    options.ranges = unrealModuleRanges(*proc);
    auto db = findGodotObjectDb(*proc, options);
    if (!db && !options.ranges.empty()) {
        options.ranges.clear();
        db = findGodotObjectDb(*proc, options);
    }
    if (!db) luaL_error(L, "no Godot 3 or 4 ObjectDB in this process");
    State s;
    s.db = *db;
    objects = godotObjects(*proc, s.db, rtti);
    s.layout = learnGodotLayout(*proc, objects, s.db.major);
    lua_newtable(L);
    setField(L, "pid", static_cast<uint64_t>(proc->pid()));
    setField(L, "pointer", s.db.slotsPointer);
    setField(L, "slots", s.db.slotArray);
    setField(L, "id", s.db.idOffset);
    setField(L, "major", static_cast<uint64_t>(s.db.major));
    setField(L, "map", s.layout.membersInMap ? 1 : 0);
    setField(L, "local", s.layout.membersLocal ? 1 : 0);
    setField(L, "name", s.layout.nodeName);
    setField(L, "instance", s.layout.scriptInstance);
    setField(L, "script", s.layout.instanceScript);
    setField(L, "members", s.layout.instanceMembers);
    setField(L, "names", s.layout.scriptMembers);
    lua_setfield(L, LUA_REGISTRYINDEX, kCache);
    return s;
}

// The object an argument names: a node name, an ObjectID or an address.
const GodotObject* objectArg(lua_State* L, int index, const std::vector<GodotObject>& objects, const State& s) {
    auto* proc = process(L);
    if (lua_isinteger(L, index)) {
        const uint64_t value = static_cast<uint64_t>(lua_tointeger(L, index));
        for (const auto& o : objects)
            if (o.id == value || o.address == value) return &o;
        return nullptr;
    }
    const std::string name = luaL_checkstring(L, index);
    for (const auto& o : objects) {
        if (!o.isNode) continue;
        auto text = godotNodeName(*proc, s.layout, o.address);
        if (text && *text == name) return &o;
    }
    return nullptr;
}

int l_godotObjects(lua_State* L) {
    const std::string text = luaL_optstring(L, 1, "");
    const lua_Integer limit = luaL_optinteger(L, 2, 1000);
    std::vector<GodotObject> objects;
    const State s = state(L, objects);
    auto* proc = process(L);
    lua_newtable(L);
    lua_Integer n = 0;
    for (const auto& o : objects) {
        if (n >= limit) break;
        std::optional<std::string> name;
        if (o.isNode) name = godotNodeName(*proc, s.layout, o.address);
        if (!text.empty() && o.className.find(text) == std::string::npos && (!name || name->find(text) == std::string::npos))
            continue;
        lua_newtable(L);
        setField(L, "Address", o.address);
        setField(L, "Id", o.id);
        setField(L, "Slot", o.slot);
        lua_pushstring(L, o.className.c_str());
        lua_setfield(L, -2, "Class");
        if (name) { lua_pushstring(L, name->c_str()); lua_setfield(L, -2, "Name"); }
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int l_godotFindNode(lua_State* L) {
    luaL_checkstring(L, 1);
    std::vector<GodotObject> objects;
    const State s = state(L, objects);
    const GodotObject* o = objectArg(L, 1, objects, s);
    if (!o) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, static_cast<lua_Integer>(o->address));
    return 1;
}

// {Name, Type, Address, Value[, Elements]} for a variable or an element.
void pushMember(lua_State* L, const GodotMember& m) {
    lua_newtable(L);
    lua_pushstring(L, m.name.c_str()); lua_setfield(L, -2, "Name");
    lua_pushstring(L, m.typeName.c_str()); lua_setfield(L, -2, "Type");
    setField(L, "Address", m.address);
    lua_pushstring(L, m.value.c_str()); lua_setfield(L, -2, "Value");
    if (m.object) setField(L, "Object", m.object);   // the object an Object value holds
    if (!m.elements.empty()) {
        lua_newtable(L);
        lua_Integer n = 0;
        for (const auto& e : m.elements) {
            pushMember(L, e);
            lua_rawseti(L, -2, ++n);
        }
        lua_setfield(L, -2, "Elements");
    }
}

int l_godotMembers(lua_State* L) {
    std::vector<GodotObject> objects;
    const State s = state(L, objects);
    const GodotObject* o = objectArg(L, 1, objects, s);
    if (!o) { lua_pushnil(L); lua_pushstring(L, "no such Godot object"); return 2; }
    lua_newtable(L);
    lua_Integer n = 0;
    auto members = godotScriptMembers(*process(L), s.layout, o->address);
    nameGodotObjectMembers(*process(L), s.layout, objects, members);
    for (const auto& m : members) {
        pushMember(L, m);
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int l_godotMemberAddress(lua_State* L) {
    const std::string wanted = luaL_checkstring(L, 2);
    std::vector<GodotObject> objects;
    const State s = state(L, objects);
    const GodotObject* o = objectArg(L, 1, objects, s);
    if (o)
        for (const auto& m : godotScriptMembers(*process(L), s.layout, o->address))
            if (m.name == wanted) { lua_pushinteger(L, static_cast<lua_Integer>(m.address)); return 1; }
    lua_pushnil(L);
    return 1;
}

constexpr const char* kSymbols = "ce_godot_symbols";

void callSymbol(lua_State* L, const char* function, const std::string& name, uintptr_t address, bool withAddress) {
    lua_getglobal(L, function);
    if (!lua_isfunction(L, -1)) luaL_error(L, "%s is not available", function);
    lua_pushstring(L, name.c_str());
    if (withAddress) lua_pushinteger(L, static_cast<lua_Integer>(address));
    lua_call(L, withAddress ? 2 : 1, 0);
}

int l_godotUnregister(lua_State* L) {
    const char* symbol = luaL_checkstring(L, 1);
    lua_getfield(L, LUA_REGISTRYINDEX, kSymbols);
    if (!lua_istable(L, -1)) return 0;
    lua_getfield(L, -1, symbol);
    if (!lua_istable(L, -1)) return 0;
    const lua_Integer count = static_cast<lua_Integer>(lua_rawlen(L, -1));
    for (lua_Integer i = 1; i <= count; ++i) {
        lua_rawgeti(L, -1, i);
        const std::string name = lua_tostring(L, -1) ? lua_tostring(L, -1) : "";
        lua_pop(L, 1);
        if (!name.empty()) callSymbol(L, "unregisterSymbol", name, 0, false);
    }
    lua_pop(L, 1);
    lua_pushnil(L);
    lua_setfield(L, -2, symbol);
    return 0;
}

// godotRegister(object, symbol): registers `symbol` as the object and
// `symbol.<variable>` as each GDScript variable's value, so table entries can
// use "player.health" and keep working when the game restarts (enable the
// script again). Returns the object's address and the number of symbols, or
// nil when there is no such object.
int l_godotRegister(lua_State* L) {
    const std::string symbol = luaL_checkstring(L, 2);
    if (symbol.empty() || symbol.find_first_of(" \t+-*[].") != std::string::npos)
        return luaL_error(L, "godotRegister: '%s' cannot be a symbol name", symbol.c_str());
    std::vector<GodotObject> objects;
    const State s = state(L, objects);
    const GodotObject* o = objectArg(L, 1, objects, s);
    if (!o) { lua_pushnil(L); return 1; }
    std::vector<std::pair<std::string, uintptr_t>> symbols{{symbol, o->address}};
    for (const auto& m : godotScriptMembers(*process(L), s.layout, o->address))
        symbols.push_back({symbol + "." + m.name, m.address});
    lua_pushcfunction(L, l_godotUnregister);   // a second register replaces the first
    lua_pushstring(L, symbol.c_str());
    lua_call(L, 1, 0);
    lua_getfield(L, LUA_REGISTRYINDEX, kSymbols);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, kSymbols);
    }
    lua_newtable(L);
    lua_Integer i = 0;
    for (const auto& entry : symbols) {
        lua_pushstring(L, entry.first.c_str());
        lua_rawseti(L, -2, ++i);
    }
    lua_setfield(L, -2, symbol.c_str());
    lua_pop(L, 1);
    for (const auto& [name, at] : symbols) callSymbol(L, "registerSymbol", name, at, true);
    lua_pushinteger(L, static_cast<lua_Integer>(o->address));
    lua_pushinteger(L, static_cast<lua_Integer>(symbols.size()));
    return 2;
}

} // namespace

void registerGodotBindings(lua_State* L) {
    static const luaL_Reg functions[] = {
        {"godotObjects", l_godotObjects},   {"godotFindNode", l_godotFindNode},
        {"godotMembers", l_godotMembers},   {"godotMemberAddress", l_godotMemberAddress},
        {"godotRegister", l_godotRegister}, {"godotUnregister", l_godotUnregister},
        {nullptr, nullptr}};
    for (const luaL_Reg* f = functions; f->name; ++f) lua_register(L, f->name, f->func);
}

} // namespace ce::lua_detail
