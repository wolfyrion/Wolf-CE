// The named numbers Cheat Engine's Lua scripts use for forms, controls,
// colors, cursors, files and Windows calls (clRed, bsNone, mbLeft,
// poScreenCenter, crHandPoint, fmOpenRead...). They are the values of the
// LCL's and the Windows API's enumerations, which a script written for
// Cheat Engine expects by name. Each is set only where this build does not
// define the name already.
//
// Not here: the scan options (so...) and the message dialog buttons (mb...
// other than the mouse buttons), which this build numbers its own way in
// scripting/lua_bindings.cpp; a script that uses them by name gets this
// build's numbers.
#include "scripting/lua_constants.hpp"

extern "C" {
#include <lua.h>
}

namespace ce {

namespace {
struct NamedNumber { const char* name; long long value; };
constexpr NamedNumber kConstants[] = {
    {"CLR_DEFAULT", 4278190080}, {"CLR_INVALID", 4294967295}, {"CLR_NONE", 4294967295}, {"COLOR_3DDKSHADOW", 21},
    {"COLOR_3DFACE", 15}, {"COLOR_3DHIGHLIGHT", 20}, {"COLOR_3DHILIGHT", 20}, {"COLOR_3DLIGHT", 22},
    {"COLOR_3DSHADOW", 16}, {"COLOR_ACTIVEBORDER", 10}, {"COLOR_ACTIVECAPTION", 2}, {"COLOR_APPWORKSPACE", 12},
    {"COLOR_BACKGROUND", 1}, {"COLOR_BTNFACE", 15}, {"COLOR_BTNHIGHLIGHT", 20}, {"COLOR_BTNHILIGHT", 20},
    {"COLOR_BTNSHADOW", 16}, {"COLOR_BTNTEXT", 18}, {"COLOR_CAPTIONTEXT", 9}, {"COLOR_DESKTOP", 1},
    {"COLOR_ENDCOLORS", 31}, {"COLOR_FORM", 31}, {"COLOR_GRADIENTACTIVECAPTION", 27},
    {"COLOR_GRADIENTINACTIVECAPTION", 28}, {"COLOR_GRAYTEXT", 17}, {"COLOR_HIGHLIGHT", 13},
    {"COLOR_HIGHLIGHTTEXT", 14}, {"COLOR_HOTLIGHT", 26}, {"COLOR_INACTIVEBORDER", 11}, {"COLOR_INACTIVECAPTION", 3},
    {"COLOR_INACTIVECAPTIONTEXT", 19}, {"COLOR_INFOBK", 24}, {"COLOR_INFOTEXT", 23}, {"COLOR_MENU", 4},
    {"COLOR_MENUBAR", 30}, {"COLOR_MENUHILIGHT", 29}, {"COLOR_MENUTEXT", 7}, {"COLOR_SCROLLBAR", 0},
    {"COLOR_WINDOW", 5}, {"COLOR_WINDOWFRAME", 6}, {"COLOR_WINDOWTEXT", 8}, {"DT_BLK", 6}, {"DT_CHR", 2},
    {"DT_DIR", 4}, {"DT_FIFO", 1}, {"DT_LNK", 10}, {"DT_REG", 8}, {"DT_SOCK", 12}, {"DT_UNKNOWN", 0}, {"DT_WHT", 14},
    {"ExtendedColorCount", 4}, {"GW_CHILD", 5}, {"GW_ENABLEDPOPUP", 6}, {"GW_HWNDFIRST", 0}, {"GW_HWNDLAST", 1},
    {"GW_HWNDNEXT", 2}, {"GW_HWNDOWNER", 4}, {"GW_HWNDPREV", 3}, {"GW_OWNER", 4}, {"LWA_ALPHA", 2},
    {"LWA_COLORKEY", 1}, {"MAX_SYS_COLORS", 31}, {"PAGE_EXECUTE", 16}, {"PAGE_EXECUTE_READ", 32},
    {"PAGE_EXECUTE_READWRITE", 64}, {"PAGE_EXECUTE_WRITECOPY", 128}, {"PAGE_READONLY", 2}, {"PAGE_READWRITE", 4},
    {"PAGE_WRITECOPY", 8}, {"SPF_ASYNC", 1}, {"SPF_DEFAULT", 0}, {"SPF_IS_FILENAME", 4}, {"SPF_IS_NOT_XML", 16},
    {"SPF_IS_XML", 8}, {"SPF_NLP_SPEAK_PUNC", 64}, {"SPF_PARSE_AUTODETECT", 0}, {"SPF_PARSE_SAPI", 128},
    {"SPF_PARSE_SSML", 256}, {"SPF_PERSIST_XML", 32}, {"SPF_PURGEBEFORESPEAK", 2}, {"SW_HIDE", 0}, {"SW_MAXIMIZE", 3},
    {"SW_MINIMIZE", 6}, {"SW_NORMAL", 1}, {"SW_RESTORE", 9}, {"SW_SHOW", 5}, {"SW_SHOWDEFAULT", 10},
    {"SW_SHOWMAXIMIZED", 3}, {"SW_SHOWMINIMIZED", 2}, {"SW_SHOWMINNOACTIVE", 7}, {"SW_SHOWNA", 8},
    {"SW_SHOWNOACTIVATE", 4}, {"SW_SHOWNORMAL", 1}, {"SYS_COLOR_BASE", 2147483648}, {"StandardColorsCount", 16},
    {"VK_OEM1", 186}, {"VK_OEM2", 191}, {"VK_OEM3", 192}, {"afAOBModuleNotFound", 7}, {"afAOBNotFound", 8},
    {"afAllocateFailure", 2}, {"afAssertFailure", 6}, {"afDLLInjectionFailure", 10}, {"afGenericAutoAssembler", 1},
    {"afInaccessible", 0}, {"afIncludeNotFound", 9}, {"afStructureDefinitionError", 5}, {"afSyntaxError", 3},
    {"afSyntaxErrorInLua", 4}, {"alBottom", 2}, {"alClient", 5}, {"alLeft", 3}, {"alNone", 0}, {"alRight", 4},
    {"alTop", 1}, {"asrBottom", 1}, {"asrCenter", 2}, {"asrLeft", 0}, {"asrRight", 1}, {"asrTop", 0},
    {"bpmException", 2}, {"bsDialog", 3}, {"bsNone", 0}, {"bsSingle", 1}, {"bsSizeToolWin", 5}, {"bsSizeable", 2},
    {"bsToolWindow", 4}, {"caFree", 2}, {"caHide", 1}, {"caMinimize", 3}, {"caNone", 0}, {"cbChecked", 1},
    {"cbGrayed", 2}, {"cbUnchecked", 0}, {"cdPostErase", 3}, {"cdPostPaint", 1}, {"cdPreErase", 2}, {"cdPrePaint", 0},
    {"cdsChecked", 3}, {"cdsDefault", 5}, {"cdsDisabled", 2}, {"cdsFocused", 4}, {"cdsGrayed", 1}, {"cdsHot", 6},
    {"cdsIndeterminate", 8}, {"cdsMarked", 7}, {"cdsSelected", 0}, {"cl3DDkShadow", 2147483669},
    {"cl3DFace", 2147483663}, {"cl3DHiLight", 2147483668}, {"cl3DLight", 2147483670}, {"cl3DShadow", 2147483664},
    {"clActiveBorder", 2147483658}, {"clActiveCaption", 2147483650}, {"clAppWorkspace", 2147483660},
    {"clAqua", 16776960}, {"clBackground", 2147483649}, {"clBlack", 0}, {"clBlue", 16711680},
    {"clBtnFace", 2147483663}, {"clBtnHiLight", 2147483668}, {"clBtnHighlight", 2147483668},
    {"clBtnShadow", 2147483664}, {"clBtnText", 2147483666}, {"clCaptionText", 2147483657},
    {"clColorDesktop", 2147483649}, {"clCream", 15793151}, {"clDefault", 536870912}, {"clDkGray", 8421504},
    {"clDontMask", 0}, {"clFirstSpecialColor", 2147483668}, {"clForm", 2147483679}, {"clFuchsia", 16711935},
    {"clGradientActiveCaption", 2147483675}, {"clGradientInactiveCaption", 2147483676}, {"clGray", 8421504},
    {"clGrayText", 2147483665}, {"clGreen", 32768}, {"clHighlight", 2147483661}, {"clHighlightText", 2147483662},
    {"clHotLight", 2147483674}, {"clInactiveBorder", 2147483659}, {"clInactiveCaption", 2147483651},
    {"clInactiveCaptionText", 2147483667}, {"clInfoBk", 2147483672}, {"clInfoText", 2147483671}, {"clLime", 65280},
    {"clLtGray", 12632256}, {"clMaroon", 128}, {"clMask", 16777215}, {"clMedGray", 10789024}, {"clMenu", 2147483652},
    {"clMenuBar", 2147483678}, {"clMenuHighlight", 2147483677}, {"clMenuText", 2147483655},
    {"clMoneyGreen", 12639424}, {"clNavy", 8388608}, {"clNone", 536870911}, {"clOlive", 32896}, {"clOrange", 33023},
    {"clPurple", 8388736}, {"clRed", 255}, {"clScrollBar", 2147483648}, {"clSilver", 12632256},
    {"clSkyBlue", 15780518}, {"clTeal", 8421376}, {"clWhite", 16777215}, {"clWindow", 2147483653},
    {"clWindowFrame", 2147483654}, {"clWindowText", 2147483656}, {"clYellow", 65535}, {"co_run", 0},
    {"co_stepinto", 1}, {"co_stepover", 2}, {"crAppStart", -19}, {"crArrow", -2}, {"crCross", -3}, {"crDefault", 0},
    {"crDrag", -12}, {"crHSplit", -14}, {"crHandPoint", -21}, {"crHelp", -20}, {"crHourGlass", -11}, {"crIBeam", -4},
    {"crMultiDrag", -16}, {"crNo", -18}, {"crNoDrop", -13}, {"crNone", -1}, {"crSQLWait", -17}, {"crSize", -22},
    {"crSizeAll", -22}, {"crSizeE", -27}, {"crSizeN", -24}, {"crSizeNE", -25}, {"crSizeNESW", -6}, {"crSizeNS", -7},
    {"crSizeNW", -23}, {"crSizeNWSE", -8}, {"crSizeS", -29}, {"crSizeSE", -30}, {"crSizeSW", -28}, {"crSizeW", -26},
    {"crSizeWE", -9}, {"crUpArrow", -10}, {"crVSplit", -15}, {"drBounds", 0}, {"drIcon", 1}, {"drLabel", 2},
    {"drSelectBounds", 3}, {"dupAccept", 1}, {"dupError", 2}, {"dupIgnore", 0}, {"dvtAddress", 1}, {"dvtNone", 0},
    {"dvtValue", 2}, {"fmCreate", 65280}, {"fmOpenRead", 0}, {"fmOpenReadWrite", 2}, {"fmOpenWrite", 1},
    {"fmShareCompat", 0}, {"fmShareDenyNone", 64}, {"fmShareDenyRead", 48}, {"fmShareDenyWrite", 32},
    {"fmShareExclusive", 16}, {"fsBorder", 1}, {"fsSurface", 0}, {"mbExtra1", 3}, {"mbExtra2", 4}, {"mbLeft", 0},
    {"mbMiddle", 2}, {"mbRight", 1}, {"mrAbort", 3}, {"mrAll", 8}, {"mrIgnore", 5}, {"mrLast", 10}, {"mrNoToAll", 9},
    {"mrNone", 0}, {"mrRetry", 4}, {"mrYesToAll", 10}, {"pf15bit", 4}, {"pf16bit", 5}, {"pf1bit", 1}, {"pf24bit", 6},
    {"pf32bit", 7}, {"pf4bit", 2}, {"pf8bit", 3}, {"pfCustom", 8}, {"pfDevice", 0}, {"pmBlack", 0}, {"pmCopy", 4},
    {"pmMask", 12}, {"pmMaskNotPen", 9}, {"pmMaskPenNot", 7}, {"pmMerge", 10}, {"pmMergeNotPen", 8},
    {"pmMergePenNot", 6}, {"pmNop", 2}, {"pmNot", 3}, {"pmNotCopy", 5}, {"pmNotMask", 13}, {"pmNotMerge", 11},
    {"pmNotXor", 15}, {"pmWhite", 1}, {"pmXor", 14}, {"poDefault", 1}, {"poDefaultPosOnly", 2},
    {"poDefaultSizeOnly", 3}, {"poDesigned", 0}, {"poDesktopCenter", 5}, {"poMainFormCenter", 6},
    {"poOwnerFormCenter", 7}, {"poScreenCenter", 4}, {"slFailure", 5}, {"slNotInt", 1}, {"slNotModule", 2},
    {"slNotSymbol", 4}, {"slNotUserdefinedSymbol", 3}, {"slStart", 0}, {"ssAutoBoth", 6}, {"ssAutoHorizontal", 4},
    {"ssAutoVertical", 5}, {"ssBoth", 3}, {"ssHorizontal", 1}, {"ssNone", 0}, {"ssVertical", 2}, {"tbpsError", 3},
    {"tbpsIndeterminate", 1}, {"tbpsNone", 0}, {"tbpsNormal", 2}, {"tbpsPaused", 4}, {"vsIcon", 0}, {"vsList", 2},
    {"vsReport", 3}, {"vsSmallIcon", 1},
};
} // namespace

size_t registerCeConstants(lua_State* L) {
    size_t added = 0;
    for (const auto& constant : kConstants) {
        if (lua_getglobal(L, constant.name) == LUA_TNIL) {
            lua_pushinteger(L, static_cast<lua_Integer>(constant.value));
            lua_setglobal(L, constant.name);
            ++added;
        }
        lua_pop(L, 1);
    }
    return added;
}

} // namespace ce
