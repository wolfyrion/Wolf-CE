#pragma once
/// Cheat Engine's named numbers for Lua scripts (scripting/lua_constants.cpp).
#include <cstddef>

struct lua_State;

namespace ce {

/// Set every named number this state does not define yet. Returns how many were set.
size_t registerCeConstants(lua_State* L);

} // namespace ce
