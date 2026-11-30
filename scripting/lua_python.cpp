// Python 3 games from Lua (Wolf CE's own functions; Cheat Engine has none),
// over analysis/python_reader. Ren'Py keeps a game's variables in the
// "store" module.
//
//   pythonModules()           {Name, Address, Dict} per module of the opened process
//   pythonVariables(module)   {Name, Type, Value, Object[, Address]} per variable of that
//                             module (a name, or a module's dict address); Address is a
//                             float's double. nil and why without an interpreter or module.
//
//   pythonSetValue(module, name, number)   writes a float variable's number in
//                             place; true, or nil and why (ints, strings and bools
//                             are shared, immutable objects and are refused).
#include "analysis/python_reader.hpp"
#include "scripting/lua_bindings_internal.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <optional>
#include <string>

namespace ce::lua_detail {

namespace {

int noRuntime(lua_State* L, const char* why) {
    lua_pushnil(L);
    lua_pushstring(L, why);
    return 2;
}

int l_pythonModules(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return noRuntime(L, "no process is opened");
    auto runtime = findPythonRuntime(*p);
    if (!runtime) return noRuntime(L, "no Python interpreter in this process");
    const auto modules = pythonModules(*p, *runtime);
    lua_createtable(L, static_cast<int>(modules.size()), 0);
    lua_Integer i = 0;
    for (const auto& m : modules) {
        lua_createtable(L, 0, 3);
        lua_pushstring(L, m.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushinteger(L, static_cast<lua_Integer>(m.address)); lua_setfield(L, -2, "Address");
        lua_pushinteger(L, static_cast<lua_Integer>(m.dict)); lua_setfield(L, -2, "Dict");
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_pythonVariables(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return noRuntime(L, "no process is opened");
    auto runtime = findPythonRuntime(*p);
    if (!runtime) return noRuntime(L, "no Python interpreter in this process");
    uintptr_t dict = 0;
    if (lua_type(L, 1) == LUA_TNUMBER) {
        dict = static_cast<uintptr_t>(lua_tointeger(L, 1));
    } else {
        const char* wanted = luaL_checkstring(L, 1);
        for (const auto& m : pythonModules(*p, *runtime))
            if (m.name == wanted) { dict = m.dict; break; }
        if (!dict) return noRuntime(L, "no module with that name");
    }
    const auto variables = pythonDictVariables(*p, *runtime, dict);
    lua_createtable(L, static_cast<int>(variables.size()), 0);
    lua_Integer i = 0;
    for (const auto& v : variables) {
        lua_createtable(L, 0, 5);
        lua_pushstring(L, v.name.c_str()); lua_setfield(L, -2, "Name");
        lua_pushstring(L, v.type.c_str()); lua_setfield(L, -2, "Type");
        lua_pushlstring(L, v.value.data(), v.value.size()); lua_setfield(L, -2, "Value");
        lua_pushinteger(L, static_cast<lua_Integer>(v.object)); lua_setfield(L, -2, "Object");
        if (v.valueAddress) { lua_pushinteger(L, static_cast<lua_Integer>(v.valueAddress)); lua_setfield(L, -2, "Address"); }
        lua_rawseti(L, -2, ++i);
    }
    return 1;
}

int l_pythonSetValue(lua_State* L) {
    auto* p = getProc(L);
    if (!p) return noRuntime(L, "no process is opened");
    auto runtime = findPythonRuntime(*p);
    if (!runtime) return noRuntime(L, "no Python interpreter in this process");
    const char* module = luaL_checkstring(L, 1);
    const char* name = luaL_checkstring(L, 2);
    const std::string value = lua_type(L, 3) == LUA_TNUMBER ? std::to_string(lua_tonumber(L, 3)) : luaL_checkstring(L, 3);
    uintptr_t dict = 0;
    for (const auto& m : pythonModules(*p, *runtime))
        if (m.name == module) { dict = m.dict; break; }
    if (!dict) return noRuntime(L, "no module with that name");
    for (const auto& v : pythonDictVariables(*p, *runtime, dict)) {
        if (v.name != name) continue;
        auto done = writePythonFloat(*p, *runtime, v.object, value);
        if (!done) return noRuntime(L, done.error().c_str());
        lua_pushboolean(L, 1);
        return 1;
    }
    return noRuntime(L, "no variable with that name in the module");
}

} // namespace

void registerPythonBindings(lua_State* L) {
    lua_register(L, "pythonModules", l_pythonModules);
    lua_register(L, "pythonVariables", l_pythonVariables);
    lua_register(L, "pythonSetValue", l_pythonSetValue);
}

} // namespace ce::lua_detail
