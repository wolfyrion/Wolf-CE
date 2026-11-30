#pragma once
/// The global names the Wolf CE window's Lua adds to the core bindings: the
/// form and control functions (createForm, getMainForm, ...) and their
/// constants (alClient, ...). wolfce-cli has no window, so its Lua lacks them;
/// the table check counts them as present, since a table's Lua runs in the
/// window. gui_luaconsole_smoke checks that every name here is a global there.
#include <string>
#include <vector>

namespace ce {

bool isGuiLuaGlobal(const std::string& name);
/// Every name on the list, for the test that checks them against the window's Lua.
std::vector<std::string> guiLuaGlobals();

} // namespace ce
