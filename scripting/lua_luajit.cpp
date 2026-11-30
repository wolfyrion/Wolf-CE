// LuaJIT games (LÖVE, Defold) from Lua (Wolf CE's own functions; Cheat
// Engine has none), over analysis/luajit_reader.
//
//   luajitVariables([path])        {Name, Type, Value[, Table][, Address]} per entry of the
//                                  game's globals, or of the table at a dotted path
//                                  ("player"); Address is a number's or boolean's slot.
//                                  nil and why without a LuaJIT state or that table.
//   luajitSetValue(address, text)  changes a number or boolean slot in place; true, or
//                                  nil and why.
#include "analysis/luajit_reader.hpp"
#include "scripting/lua_bindings_internal.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

namespace ce::lua_detail {

namespace {

int fail(lua_State* L, const std::string& why) {
    lua_pushnil(L);
    lua_pushstring(L, why.c_str());
    return 2;
}

int l_luajitVariables(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return fail(L, "no process is opened");
    const char* path = luaL_optstring(L, 1, "");
    const auto states = findLuaJitStates(*p);
    if (states.empty()) return fail(L, "no LuaJIT state in this process");
    auto table = luaTableAt(*p, states.front(), path);
    if (!table) return fail(L, std::string("no table at ") + path);
    const auto variables = luaTableVariables(*p, states.front(), *table);
    lua_createtable(L, static_cast<int>(variables.size()), 0);
    lua_Integer i = 0;
    for (const auto& v : variables) {
        lua_createtable(L, 0, 5);
        lua_pushlstring(L, v.name.data(), v.name.size()); lua_setfield(L, -2, "Name");
        lua_pushstring(L, v.type.c_str()); lua_setfield(L, -2, "Type");
        lua_pushlstring(L, v.value.data(), v.value.size()); lua_setfield(L, -2, "Value");
        if (v.table) { lua_pushinteger(L, static_cast<lua_Integer>(v.table)); lua_setfield(L, -2, "Table"); }
        if (v.valueAddress) { lua_pushinteger(L, static_cast<lua_Integer>(v.valueAddress)); lua_setfield(L, -2, "Address"); }
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_luajitSetValue(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return fail(L, "no process is opened");
    const auto address = static_cast<uintptr_t>(luaL_checkinteger(L, 1));
    size_t length = 0;
    const char* text = luaL_tolstring(L, 2, &length);
    auto done = writeLuaValue(*p, address, std::string_view(text, length));
    if (!done) return fail(L, done.error());
    lua_pushboolean(L, 1);
    return 1;
}

} // namespace

void registerLuaJitBindings(lua_State* L) {
    lua_register(L, "luajitVariables", l_luajitVariables);
    lua_register(L, "luajitSetValue", l_luajitSetValue);
}

} // namespace ce::lua_detail
