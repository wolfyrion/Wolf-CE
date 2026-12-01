#include "scripting/gui_lua_globals.hpp"

#include <algorithm>
#include <array>
#include <string_view>

namespace ce {

namespace {
// Sorted, for binary search. From the GUI's Lua globals minus wolfce-cli's
// (tools/lua_compat_audit.py), without dofile, loadfile, require, package and
// debug, which are held back unless WOLFCE_LUA_ALLOW_UNSAFE is set.
constexpr std::array<std::string_view, 80> kGuiGlobals = {
        "addMainMenuItem",
        "alBottom",
        "alClient",
        "alLeft",
        "alNone",
        "alRight",
        "alTop",
        "closeCE",
        "createBitmap",
        "createButton",
        "createCalendar",
        "createCanvas",
        "createCheckBox",
        "createColorBox",
        "createColorDialog",
        "createComboBox",
        "createDiagram",
        "createEdit",
        "createFindDialog",
        "createFont",
        "createForm",
        "createFormFromFile",
        "createFormFromStream",
        "createGroupBox",
        "createIcon",
        "createImage",
        "createJpeg",
        "createLabel",
        "createListBox",
        "createListView",
        "createMainMenu",
        "createMarkDownViewer",
        "createMemo",
        "createMemoryView",
        "createMenuItem",
        "createOpenDialog",
        "createPNG",
        "createPageControl",
        "createPaintBox",
        "createPanel",
        "createPicture",
        "createPopupMenu",
        "createProgressBar",
        "createRadioGroup",
        "createSaveDialog",
        "createSelectDirectoryDialog",
        "createSplitter",
        "createSynEdit",
        "createToggleBox",
        "createTrackBar",
        "createTreeView",
        "createVirtualStringTree",
        "getApplication",
        "getForm",
        "getFormCount",
        "getFreezeTimer",
        "getMainForm",
        "getMemoryViewForm",
        "getProperty",
        "getSettingsForm",
        "getSystemMetrics",
        "getUpdateTimer",
        "getWorkAreaHeight",
        "getWorkAreaWidth",
        "hideAllCEWindows",
        "loadBitmap",
        "loadFontFromStream",
        "registerActiveControlChangeNotification",
        "registerActiveFormChangeNotification",
        "registerFormAddNotification",
        "registerFormRemoveNotification",
        "setProgressState",
        "setProgressValue",
        "setProperty",
        "unhideMainCEwindow",
        "unloadLoadedFont",
        "unregisterActiveControlChangeNotification",
        "unregisterActiveFormChangeNotification",
        "unregisterFormAddNotification",
        "unregisterFormRemoveNotification",
};
} // namespace

std::vector<std::string> guiLuaGlobals() { return {kGuiGlobals.begin(), kGuiGlobals.end()}; }

bool isGuiLuaGlobal(const std::string& name) {
    return std::binary_search(kGuiGlobals.begin(), kGuiGlobals.end(), std::string_view(name));
}

} // namespace ce
