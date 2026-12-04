#pragma once
/// Lua GUI bindings — create Qt widgets from Lua scripts.

#include <functional>
#include <string>

struct lua_State;
class QMainWindow;
class QWidget;

namespace ce {
void registerLuaGuiBindings(lua_State* L);
/// Set the QMainWindow that getMainForm() returns from Lua scripts.
void setLuaMainForm(QMainWindow* w);
/// Drop all Lua GUI callback bindings and forget the lua_State. MUST be called
/// before the owning LuaEngine's lua_State is closed, otherwise a Qt widget/timer
/// callback firing afterwards dereferences a freed lua_State (use-after-free).
void shutdownLuaGuiBindings();
/// The window getMemoryViewForm() ("MemoryView") or getSettingsForm()
/// ("Settings") returns; the provider may open it.
void setLuaFormProvider(const char* name, std::function<QWidget*()> provider);
/// setProgressState/setProgressValue: the main window shows them on its
/// taskbar or dock entry. state is CE's tbps value (0 none, 1 indeterminate,
/// 2 normal, 4 error, 8 paused); fraction is 0 to 1.
void setLuaProgressHandler(std::function<void(int state, double fraction)> handler);
/// Builds the forms of a table's <Forms> section (CheatTable::rawFormsXml),
/// hidden, as globals by their names (UDF1, CETrainer), and deletes the
/// forms of the table before. Returns how many were made; a form that
/// cannot be read adds a line "name: reason" to `problems`.
int createTableForms(lua_State* L, const std::string& rawFormsXml, std::string* problems = nullptr);
} // namespace ce
