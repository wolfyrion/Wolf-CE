// Small Cheat Engine 7.7.1 Lua functions that CE's own scripts and many tables
// call (docs/LUA_COMPAT.md, tier 1). Definitions follow celua.txt. Functions
// that need a window (clipboard, screen DPI, dark mode, selection lists) have
// plain fallbacks here; the GUI replaces them (scripting/lua_gui.cpp).
#include "analysis/pe_exports.hpp"
#include "scripting/lua_bindings_internal.hpp"
#include "scripting/lua_safe.hpp"
#include "core/target_machine.hpp"
#include "core/ct_file.hpp"
#include "platform/process_api.hpp"
#include "platform/linux/game_detect.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <unistd.h>

namespace ce::lua_detail {

namespace fs = std::filesystem;

namespace {

TargetDescription describe(lua_State* L) {
    if (auto* p = getProc(L)) return p->targetDescription();
    TargetDescription d;
    d.program = nativeTargetMachine();
    d.host = d.program;
    return d;
}

std::string configDir() {
    // ~/.config/WolfCE, as the GUI's (gui/app_paths.hpp).
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return std::string(x) + "/WolfCE";
    if (const char* h = std::getenv("HOME"); h && *h) return std::string(h) + "/.config/WolfCE";
    return "/tmp";
}

// The clipboard without a window: kept inside this Lua state.
constexpr const char* kClipboardKey = "ce_clipboard_text";

// Run `fill(push)` against either a Strings object (calls its add method) or
// a plain table; returns the number of items.
template <class Fill>
int fillList(lua_State* L, int index, Fill fill) {
    int n = 0;
    if (lua_istable(L, index) && !lua_getmetatable(L, index)) {
        fill([&](const std::string& s) { lua_pushstring(L, s.c_str()); lua_rawseti(L, index, ++n); });
        return n;
    }
    if (lua_getmetatable(L, index)) lua_pop(L, 1);
    fill([&](const std::string& s) {
        lua_getfield(L, index, "add");
        if (!lua_isfunction(L, -1)) { lua_pop(L, 1); return; }
        lua_pushvalue(L, index);
        lua_pushstring(L, s.c_str());
        lua_call(L, 2, 0);
        ++n;
    });
    return n;
}

int t1_translate(lua_State* L) {   // no translation catalogue for scripts: the text itself
    luaL_checkany(L, 1);
    lua_pushvalue(L, 1);
    return 1;
}
int t1_translateID(lua_State* L) {
    if (!lua_isnoneornil(L, 2)) lua_pushvalue(L, 2); else lua_pushvalue(L, 1);
    return 1;
}
int t1_getTranslationFolder(lua_State* L) { lua_pushstring(L, ""); return 1; }
int t1_loadPOFile(lua_State* L) {
    std::error_code ec;
    ce::checkLuaFileRead(L, luaL_checkstring(L, 1));
    lua_pushboolean(L, fs::is_regular_file(luaL_checkstring(L, 1), ec));
    return 1;
}
int t1_getScreenDPI(lua_State* L) { lua_pushinteger(L, 96); return 1; }
int t1_darkMode(lua_State* L) { lua_pushboolean(L, 0); return 1; }

int t1_userDataToInteger(lua_State* L) {
    const void* p = lua_touserdata(L, 1);
    if (!p) p = lua_topointer(L, 1);
    lua_pushinteger(L, (lua_Integer)(uintptr_t)p);
    return 1;
}

int t1_targetIsX86(lua_State* L) { lua_pushboolean(L, describe(L).program.isX86()); return 1; }
int t1_targetIsArm(lua_State* L) {
    const auto a = describe(L).program.architecture;
    lua_pushboolean(L, a == CpuArchitecture::Arm32 || a == CpuArchitecture::Arm64);
    return 1;
}
int t1_targetIsAndroid(lua_State* L) { lua_pushboolean(L, 0); return 1; }
int t1_getSystemArchitecture(lua_State* L) {
    const auto a = nativeTargetMachine().architecture;
    lua_pushinteger(L, a == CpuArchitecture::X86_32 ? 0 : a == CpuArchitecture::Arm32 ? 2
                     : a == CpuArchitecture::Arm64 ? 3 : 1);
    return 1;
}
int t1_getABI(lua_State* L) {
    switch (describe(L).program.abi) {
        case TargetAbi::WindowsI386: case TargetAbi::WindowsX64: case TargetAbi::WindowsArm:
        case TargetAbi::WindowsArm64: case TargetAbi::WindowsArm64EC: case TargetAbi::WindowsArm64X:
            lua_pushinteger(L, 0); break;
        default: lua_pushinteger(L, 1); break;
    }
    return 1;
}
int t1_getCheatEngineProcessID(lua_State* L) { lua_pushinteger(L, getpid()); return 1; }
int t1_isConnectedToCEServer(lua_State* L) {
    lua_pushboolean(L, getProc(L) && describe(L).transport == TargetTransport::CEServer);
    return 1;
}

int t1_writeToClipboard(lua_State* L) {
    lua_pushstring(L, luaL_checkstring(L, 1));
    lua_setfield(L, LUA_REGISTRYINDEX, kClipboardKey);
    return 0;
}
int t1_readFromClipboard(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, kClipboardKey);
    if (lua_isnil(L, -1)) { lua_pop(L, 1); lua_pushstring(L, ""); }
    return 1;
}
int t1_beep(lua_State*) { std::fputc('\a', stderr); std::fflush(stderr); return 0; }
int t1_showSelectionList(lua_State* L) {   // no window to ask in
    lua_pushinteger(L, -1);
    lua_pushstring(L, "");
    return 2;
}

int t1_getAutorunPath(lua_State* L) { lua_pushstring(L, (configDir() + "/autorun/").c_str()); return 1; }
int t1_getTempFolder(lua_State* L) {
    std::error_code ec;
    auto dir = fs::temp_directory_path(ec);
    std::string s = ec ? "/tmp" : dir.string();
    if (s.empty() || s.back() != '/') s += '/';
    lua_pushstring(L, s.c_str());
    return 1;
}
int t1_getCurrentScriptPath(lua_State* L) {
    lua_Debug ar;
    for (int level = 1; lua_getstack(L, level, &ar); ++level) {
        if (!lua_getinfo(L, "S", &ar) || !ar.source || ar.source[0] != '@') continue;
        lua_pushstring(L, ar.source + 1);
        return 1;
    }
    lua_pushstring(L, "");
    return 1;
}
int t1_dirExists(lua_State* L) {
    std::error_code ec;
    lua_pushboolean(L, fs::is_directory(luaL_checkstring(L, 1), ec));
    return 1;
}
int listDirectory(lua_State* L, bool files) {
    const std::string root = luaL_checkstring(L, 1);
    ce::checkLuaFileRead(L, root.c_str());
    const bool recursive = lua_toboolean(L, files ? 3 : 2);
    const std::string mask = files && lua_isstring(L, 2) ? lua_tostring(L, 2) : "*";
    auto matches = [&](const std::string& name) {
        if (mask == "*" || mask == "*.*" || mask.empty()) return true;
        if (mask.size() > 1 && mask[0] == '*') {
            const std::string tail = mask.substr(1);
            return name.size() >= tail.size() && name.compare(name.size() - tail.size(), tail.size(), tail) == 0;
        }
        return name == mask;
    };
    lua_newtable(L);
    int n = 0;
    std::error_code ec;
    auto add = [&](const fs::directory_entry& entry) {
        std::error_code e;
        const bool dir = entry.is_directory(e);
        if (files ? (dir || !matches(entry.path().filename().string())) : !dir) return;
        lua_pushstring(L, entry.path().string().c_str());
        lua_rawseti(L, -2, ++n);
    };
    const auto opts = fs::directory_options::skip_permission_denied;
    if (recursive) {
        for (fs::recursive_directory_iterator it(root, opts, ec), end; !ec && it != end; it.increment(ec)) add(*it);
    } else {
        for (fs::directory_iterator it(root, opts, ec), end; !ec && it != end; it.increment(ec)) add(*it);
    }
    return 1;
}
int t1_getDirectoryList(lua_State* L) { return listDirectory(L, false); }
int t1_getFileList(lua_State* L) { return listDirectory(L, true); }

// deleteFile writes to the user's files: blocked unless unsafe Lua is allowed.
int t1_deleteFileImpl(lua_State* L) {
    std::error_code ec;
    const std::string path = luaL_checkstring(L, 1);
    const bool existed = fs::exists(path, ec);
    lua_pushboolean(L, existed && fs::remove(path, ec) && !ec);
    return 1;
}

int t1_md5file(lua_State* L) {
    ce::checkLuaFileRead(L, luaL_checkstring(L, 1));
    std::ifstream in(luaL_checkstring(L, 1), std::ios::binary);
    if (!in) { lua_pushnil(L); return 1; }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    lua_getglobal(L, "stringToMD5String");
    lua_pushlstring(L, data.data(), data.size());
    lua_call(L, 1, 1);
    return 1;
}

void pushVersionTable(lua_State* L, int major, int minor, int release, int build) {
    lua_pushinteger(L, ((lua_Integer)major << 48) | ((lua_Integer)minor << 32) | ((lua_Integer)release << 16) | build);
    lua_newtable(L);
    lua_pushinteger(L, major); lua_setfield(L, -2, "major");
    lua_pushinteger(L, minor); lua_setfield(L, -2, "minor");
    lua_pushinteger(L, release); lua_setfield(L, -2, "release");
    lua_pushinteger(L, build); lua_setfield(L, -2, "build");
}
int t1_getCheatEngineFileVersion(lua_State* L) {
    int major = 0, minor = 0, release = 0;
    std::sscanf(CECORE_VERSION, "%d.%d.%d", &major, &minor, &release);
    pushVersionTable(L, major, minor, release, 0);
    return 2;
}
// getFileVersion(path): a Windows program's version (a Wine or Proton game's
// .exe or DLL): the 64-bit file version, and a table with major, minor,
// release and build and, as in Cheat Engine 7.7, the strings of the version
// resource (ProductName, ProductVersion, ...). nil for a file without one:
// Linux programs carry no version resource.
int t1_getFileVersion(lua_State* L) {
    const char* path = luaL_checkstring(L, 1);
    const auto info = ce::parsePEVersionInfo(path);
    if (!info.hasFileVersion && info.strings.empty()) { lua_pushnil(L); return 1; }
    pushVersionTable(L, info.major, info.minor, info.release, info.build);   // the 64-bit version, then the table
    for (const auto& [key, value] : info.strings) {
        // The four numbers keep their names; a string of the same name does not replace one.
        if (key == "major" || key == "minor" || key == "release" || key == "build") continue;
        lua_pushlstring(L, value.data(), value.size());
        lua_setfield(L, -2, key.c_str());
    }
    return 2;
}

int t1_createRef(lua_State* L) {
    if (lua_gettop(L) == 0) lua_pushnil(L);
    if (lua_gettop(L) > 1) {   // several values: keep them together
        const int n = lua_gettop(L);
        lua_createtable(L, n, 1);
        for (int i = 1; i <= n; ++i) { lua_pushvalue(L, i); lua_rawseti(L, -2, i); }
        lua_pushinteger(L, n); lua_setfield(L, -2, "__ce_ref_n");
    } else {
        lua_pushvalue(L, 1);
    }
    lua_pushinteger(L, luaL_ref(L, LUA_REGISTRYINDEX));
    return 1;
}
int t1_getRef(lua_State* L) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, (lua_Integer)luaL_checkinteger(L, 1));
    if (lua_istable(L, -1)) {
        lua_getfield(L, -1, "__ce_ref_n");
        if (lua_isinteger(L, -1)) {
            const int n = (int)lua_tointeger(L, -1);
            lua_pop(L, 1);
            const int table = lua_gettop(L);
            for (int i = 1; i <= n; ++i) lua_rawgeti(L, table, i);
            return n;
        }
        lua_pop(L, 1);
    }
    return 1;
}
int t1_destroyRef(lua_State* L) {
    luaL_unref(L, LUA_REGISTRYINDEX, (int)luaL_checkinteger(L, 1));
    return 0;
}

int t1_getProcesslist(lua_State* L) {
    // getProcesslist(Strings) fills it "%x-name"; without an argument a table
    // {pid=name} is returned, as tables also use it that way.
    const bool wantTable = lua_isnoneornil(L, 1);   // before anything is pushed
    if (wantTable) lua_settop(L, 0);
    lua_getglobal(L, "getProcessList");
    lua_call(L, 0, 1);
    const int all = lua_gettop(L);
    if (wantTable) {
        lua_newtable(L);
        lua_pushnil(L);
        while (lua_next(L, all)) {
            lua_getfield(L, -1, "name");
            lua_rawseti(L, all + 1, (lua_Integer)lua_tointeger(L, -3));
            lua_pop(L, 1);
        }
        return 1;
    }
    std::vector<std::pair<lua_Integer, std::string>> rows;
    lua_pushnil(L);
    while (lua_next(L, all)) {
        lua_getfield(L, -1, "name");
        rows.push_back({lua_tointeger(L, -3), lua_tostring(L, -1) ? lua_tostring(L, -1) : ""});
        lua_pop(L, 2);
    }
    fillList(L, 1, [&](auto push) {
        char line[64];
        for (const auto& [pid, name] : rows) {
            std::snprintf(line, sizeof(line), "%08llX-", (unsigned long long)pid);
            push(line + name);
        }
    });
    return 0;
}
int t1_getThreadlist(lua_State* L) {
    auto* p = getProc(L);
    std::vector<ThreadInfo> threads;
    if (p) threads = p->threads();
    if (lua_isnoneornil(L, 1)) lua_newtable(L), lua_replace(L, 1);
    fillList(L, 1, [&](auto push) {
        char line[32];
        for (const auto& t : threads) { std::snprintf(line, sizeof(line), "%x", (unsigned)t.tid); push(line); }
    });
    lua_pushvalue(L, 1);
    return 1;
}

// Wolf CE: getGameInfo(pid) -> {title, appId, launcher, proton, wine, prefix}
// or nil; getSteamGameName(appId) -> the name from the Steam library or nil.
int t1_getGameInfo(lua_State* L) {
    const auto game = ce::os::detectGame((pid_t)luaL_checkinteger(L, 1));
    if (!game) { lua_pushnil(L); return 1; }
    lua_newtable(L);
    lua_pushstring(L, game->title.c_str()); lua_setfield(L, -2, "title");
    lua_pushstring(L, game->appId.c_str()); lua_setfield(L, -2, "appId");
    lua_pushstring(L, game->launcher.c_str()); lua_setfield(L, -2, "launcher");
    lua_pushboolean(L, game->proton); lua_setfield(L, -2, "proton");
    lua_pushboolean(L, game->wine); lua_setfield(L, -2, "wine");
    lua_pushstring(L, game->prefix.c_str()); lua_setfield(L, -2, "prefix");
    lua_pushstring(L, game->label().c_str()); lua_setfield(L, -2, "label");
    return 1;
}
int t1_getSteamGameName(lua_State* L) {
    const std::string name = ce::os::steamGameName(luaL_checkstring(L, 1));
    if (name.empty()) lua_pushnil(L); else lua_pushstring(L, name.c_str());
    return 1;
}

// getProcessAge(): milliseconds since the opened process started (0 without one).
int t1_getProcessAge(lua_State* L) {
    auto* p = getProc(L);
    long long age = 0;
    if (p) {
        std::ifstream st("/proc/" + std::to_string(p->pid()) + "/stat");
        std::string text((std::istreambuf_iterator<char>(st)), std::istreambuf_iterator<char>());
        const size_t close = text.rfind(')');
        std::ifstream up("/proc/uptime");
        double uptime = 0;
        up >> uptime;
        if (close != std::string::npos) {
            std::istringstream fields(text.substr(close + 2));
            std::string field;
            for (int i = 3; i <= 22 && fields >> field; ++i) {}
            const double started = std::strtod(field.c_str(), nullptr) / double(sysconf(_SC_CLK_TCK));
            age = (long long)((uptime - started) * 1000.0);
        }
    }
    lua_pushinteger(L, age > 0 ? age : 0);
    return 1;
}
// x87 80-bit extended values (a 64-bit mantissa with its integer bit, a
// 15-bit exponent biased by 16383, a sign), converted by hand so the result
// is the same where long double is not this format (ARM).
double extendedToDouble(const uint8_t b[10]) {
    uint64_t mantissa = 0;
    std::memcpy(&mantissa, b, 8);
    const unsigned top = b[8] | (unsigned(b[9]) << 8);
    const bool negative = top & 0x8000;
    const int exponent = int(top & 0x7FFF);
    double value;
    if (exponent == 0x7FFF) value = (mantissa << 1) ? std::nan("") : INFINITY;
    else if (!mantissa) value = 0.0;
    else value = std::ldexp(double(mantissa), (exponent ? exponent : 1) - 16383 - 63);
    return negative ? -value : value;
}
void doubleToExtended(double d, uint8_t out[10]) {
    uint64_t mantissa = 0;
    unsigned top = std::signbit(d) ? 0x8000 : 0;
    if (std::isnan(d)) { top |= 0x7FFF; mantissa = 0xC000000000000000ull; }
    else if (std::isinf(d)) { top |= 0x7FFF; mantissa = 0x8000000000000000ull; }
    else if (d != 0) {
        int e = 0;
        const double m = std::frexp(std::fabs(d), &e);                 // d = m * 2^e, m in [0.5, 1)
        mantissa = uint64_t(std::ldexp(m, 64));                        // exact: m has 53 bits
        top |= unsigned(e - 1 + 16383);                                // no double is below the extended range
    }
    std::memcpy(out, &mantissa, 8);
    out[8] = uint8_t(top);
    out[9] = uint8_t(top >> 8);
}

// byteTableToExtended(table, OPTIONAL tableindex=1): the ten bytes from tableindex.
int t1_byteTableToExtended(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    const lua_Integer start = luaL_optinteger(L, 2, 1);
    uint8_t b[10];
    for (int i = 0; i < 10; ++i) {
        lua_geti(L, 1, start + i);
        int isNumber = 0;
        const lua_Integer v = lua_tointegerx(L, -1, &isNumber);
        lua_pop(L, 1);
        if (!isNumber) return luaL_error(L, "byteTableToExtended: the table needs 10 bytes from index %d", (int)start);
        b[i] = uint8_t(v);
    }
    lua_pushnumber(L, extendedToDouble(b));
    return 1;
}
int t1_extendedToByteTable(lua_State* L) {
    uint8_t b[10];
    doubleToExtended(luaL_checknumber(L, 1), b);
    lua_createtable(L, 10, 0);
    for (int i = 0; i < 10; ++i) { lua_pushinteger(L, b[i]); lua_rawseti(L, -2, i + 1); }
    return 1;
}

int t1_integerToUserData(lua_State* L) {
    lua_pushlightuserdata(L, reinterpret_cast<void*>(uintptr_t(luaL_checkinteger(L, 1))));
    return 1;
}
// A TColor is 0x00BBGGRR: the colour channels are inverted, the top byte kept.
int t1_invertColor(lua_State* L) {
    const uint32_t color = uint32_t(luaL_checkinteger(L, 1));
    lua_pushinteger(L, (color & 0xFF000000u) | (~color & 0x00FFFFFFu));
    return 1;
}
// cpuid(EAX, ECX): this machine's CPUID leaf, as CE answers it (nil off x86).
int t1_cpuid(lua_State* L) {
#if defined(__x86_64__) || defined(__i386__)
    const unsigned leaf = unsigned(luaL_checkinteger(L, 1)), sub = unsigned(luaL_optinteger(L, 2, 0));
    unsigned a = 0, b = 0, c = 0, d = 0;
    __cpuid_count(leaf, sub, a, b, c, d);
    lua_createtable(L, 0, 4);
    lua_pushinteger(L, a); lua_setfield(L, -2, "EAX");
    lua_pushinteger(L, b); lua_setfield(L, -2, "EBX");
    lua_pushinteger(L, c); lua_setfield(L, -2, "ECX");
    lua_pushinteger(L, d); lua_setfield(L, -2, "EDX");
    return 1;
#else
    lua_pushnil(L);
    return 1;
#endif
}
int t1_false(lua_State* L) { lua_pushboolean(L, 0); return 1; }
int t1_true(lua_State* L) { lua_pushboolean(L, 1); return 1; }

// UTF8ToAnsi: to Windows-1252, the "Ansi" code page CE's tables are written in;
// a character it lacks becomes '?'. Invalid UTF-8 bytes become '?' too.
int t1_UTF8ToAnsi(lua_State* L) {
    size_t length = 0;
    const auto* text = reinterpret_cast<const unsigned char*>(luaL_checklstring(L, 1, &length));
    static const uint16_t high[32] = {0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030,
                                      0x0160, 0x2039, 0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D,
                                      0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178};
    std::string out;
    out.reserve(length);
    for (size_t i = 0; i < length;) {
        uint32_t c = text[i];
        size_t extra = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : 4;
        if (extra == 4 || i + extra >= length + (extra ? 0 : 1)) { out += '?'; ++i; continue; }
        if (extra) c &= 0x3F >> extra;
        bool valid = true;
        for (size_t k = 1; k <= extra; ++k) {
            if ((text[i + k] & 0xC0) != 0x80) { valid = false; break; }
            c = (c << 6) | (text[i + k] & 0x3F);
        }
        if (!valid) { out += '?'; ++i; continue; }
        i += extra + 1;
        if (c < 0x80 || (c >= 0xA0 && c <= 0xFF)) { out += char(c); continue; }
        char mapped = '?';
        for (int k = 0; k < 32; ++k) if (high[k] && high[k] == c) { mapped = char(0x80 + k); break; }
        out += mapped;
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

// Keys as CE's hotkey handler writes them: VK codes to "Ctrl+Shift+F1".
int t1_convertKeyComboToString(lua_State* L) {
    std::vector<int> keys;
    if (lua_istable(L, 1)) {
        const lua_Integer n = luaL_len(L, 1);
        for (lua_Integer i = 1; i <= n && i <= 16; ++i) {
            lua_geti(L, 1, i);
            if (lua_isinteger(L, -1)) keys.push_back(int(lua_tointeger(L, -1)));
            lua_pop(L, 1);
        }
    } else {
        for (int i = 1, top = lua_gettop(L); i <= top && i <= 16; ++i) keys.push_back(int(luaL_checkinteger(L, i)));
    }
    const std::string text = ce::ceKeysToKeySequence(keys);
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}
// Lazarus TShortCut: the VK code in the low byte, Shift 0x2000, Ctrl 0x4000,
// Alt 0x8000, Meta 0x1000.
int t1_shortCutToText(lua_State* L) {
    const lua_Integer shortcut = luaL_checkinteger(L, 1);
    std::vector<int> keys;
    if (shortcut & 0x4000) keys.push_back(17);
    if (shortcut & 0x8000) keys.push_back(18);
    if (shortcut & 0x2000) keys.push_back(16);
    if (shortcut & 0x1000) keys.push_back(91);
    if (shortcut & 0xFF) keys.push_back(int(shortcut & 0xFF));
    const std::string text = ce::ceKeysToKeySequence(keys);
    lua_pushlstring(L, text.data(), text.size());
    return 1;
}
int t1_textToShortCut(lua_State* L) {
    // Case does not matter, as in Lazarus: "ctrl+x" is "Ctrl+X".
    std::string text = luaL_checkstring(L, 1), normal;
    size_t start = 0;
    while (start <= text.size()) {
        size_t plus = text.find('+', start);
        if (plus == start && plus + 1 == text.size()) plus = std::string::npos;   // "Ctrl++"
        std::string token = text.substr(start, plus == std::string::npos ? std::string::npos : plus - start);
        std::string lower;
        for (char c : token) lower += char(std::tolower((unsigned char)c));
        if (lower == "ctrl" || lower == "alt" || lower == "shift" || lower == "meta" || lower == "num") token = char(std::toupper((unsigned char)lower[0])) + lower.substr(1);
        else if (token.size() == 1) token = char(std::toupper((unsigned char)token[0]));
        else if ((lower[0] == 'f') && token.size() <= 3 && std::isdigit((unsigned char)token[1])) token = "F" + token.substr(1);
        if (!normal.empty()) normal += '+';
        normal += token;
        if (plus == std::string::npos) break;
        start = plus + 1;
    }
    lua_Integer shortcut = 0;
    for (int vk : ce::keySequenceToCeKeys(normal)) {
        if (vk == 17) shortcut |= 0x4000;
        else if (vk == 18) shortcut |= 0x8000;
        else if (vk == 16) shortcut |= 0x2000;
        else if (vk == 91) shortcut |= 0x1000;
        else if (!(shortcut & 0xFF)) shortcut |= vk & 0xFF;
    }
    lua_pushinteger(L, shortcut);
    return 1;
}

// inheritsFromObject(x): any Wolf CE object (a userdata with a metatable, as
// memory records, streams, string lists and the GUI's objects are). Outside
// the GUI there are no components or controls, so the other three are false
// here; the GUI registers its own.
int t1_inheritsFromObject(lua_State* L) {
    lua_pushboolean(L, lua_type(L, 1) == LUA_TUSERDATA && lua_getmetatable(L, 1));
    return 1;
}
int t1_falseOutsideGui(lua_State* L) { lua_pushboolean(L, 0); return 1; }

// setPointerSize(4 or 8): what getPointerSize answers from now on, as in CE
// for a 64-bit process that uses 32-bit addresses. nil goes back to the
// target's own width.
int t1_setPointerSize(lua_State* L) {
    if (lua_isnoneornil(L, 1)) {
        lua_pushnil(L);
    } else {
        const lua_Integer size = luaL_checkinteger(L, 1);
        if (size != 4 && size != 8) return luaL_error(L, "setPointerSize: the size must be 4 or 8");
        lua_pushinteger(L, size);
    }
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_pointer_size");
    return 0;
}

// gc_setPassive(state): Lua's own collector on or off, as CE's passive one.
int t1_gc_setPassive(lua_State* L) {
    lua_gc(L, lua_toboolean(L, 1) ? LUA_GCRESTART : LUA_GCSTOP, 0);
    return 0;
}

// gc_setActive(state, interval, minsize): CE collects on a timer. Here an
// active collector means Lua's own runs (restarted) and a full collection
// now; the interval and the minimum size are kept for the GUI.
int t1_gc_setActive(lua_State* L) {
    const bool on = lua_toboolean(L, 1) != 0;
    lua_pushboolean(L, on);
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_gc_active");
    lua_pushinteger(L, luaL_optinteger(L, 2, 0));
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_gc_interval");
    lua_pushinteger(L, luaL_optinteger(L, 3, 0));
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_gc_minsize");
    if (on) { lua_gc(L, LUA_GCRESTART, 0); lua_gc(L, LUA_GCCOLLECT, 0); }
    return 0;
}

// The Windows user registry's environment (HKCU\Environment) has no Linux
// counterpart that programs read, so these keep the values in Wolf CE's
// own config folder (user-environment, NAME=value lines). Nothing is
// exported to any process's environment.
fs::path userEnvironmentFile() { return fs::path(configDir()) / "user-environment"; }

bool validEnvironmentName(const std::string& name) {
    return !name.empty() && name.size() <= 256 && name.find_first_of("=\n\r") == std::string::npos;
}

int t1_getUserRegistryEnvironmentVariable(lua_State* L) {
    const std::string name = luaL_checkstring(L, 1);
    std::ifstream in(userEnvironmentFile());
    for (std::string line; std::getline(in, line);) {
        if (line.size() > name.size() && line.compare(0, name.size(), name) == 0 && line[name.size()] == '=') {
            lua_pushstring(L, line.c_str() + name.size() + 1);
            return 1;
        }
    }
    lua_pushnil(L);
    return 1;
}

int t1_setUserRegistryEnvironmentVariable(lua_State* L) {
    const std::string name = luaL_checkstring(L, 1);
    const bool clear = lua_isnoneornil(L, 2);
    const std::string value = clear ? std::string() : luaL_checkstring(L, 2);
    if (!validEnvironmentName(name)) return luaL_error(L, "setUserRegistryEnvironmentVariable: invalid name");
    if (value.find_first_of("\n\r") != std::string::npos || value.size() > 32768)
        return luaL_error(L, "setUserRegistryEnvironmentVariable: invalid value");
    std::vector<std::string> lines;
    {
        std::ifstream in(userEnvironmentFile());
        for (std::string line; std::getline(in, line);)
            if (!(line.size() > name.size() && line.compare(0, name.size(), name) == 0 && line[name.size()] == '='))
                lines.push_back(line);
    }
    if (!clear) lines.push_back(name + "=" + value);
    if (lines.size() > 1024) return luaL_error(L, "setUserRegistryEnvironmentVariable: too many variables");
    std::error_code ec;
    fs::create_directories(configDir(), ec);
    const fs::path file = userEnvironmentFile(), temporary = file.string() + ".tmp";
    {
        std::ofstream out(temporary, std::ios::trunc);
        for (const auto& line : lines) out << line << '\n';
        if (!out) return luaL_error(L, "setUserRegistryEnvironmentVariable: cannot write %s", file.c_str());
    }
    fs::rename(temporary, file, ec);
    if (ec) return luaL_error(L, "setUserRegistryEnvironmentVariable: cannot write %s", file.c_str());
    return 0;
}

// Symbols load with the process here: nothing to wait for.
int t1_waitForExports(lua_State* L) { lua_pushboolean(L, 1); return 1; }
int t1_noop(lua_State*) { return 0; }

} // namespace

void registerTier1Bindings(lua_State* L) {
    const luaL_Reg functions[] = {
        {"translate", t1_translate}, {"translateID", t1_translateID},
        {"getTranslationFolder", t1_getTranslationFolder}, {"loadPOFile", t1_loadPOFile},
        {"getScreenDPI", t1_getScreenDPI}, {"darkMode", t1_darkMode},
        {"userDataToInteger", t1_userDataToInteger},
        {"targetIsX86", t1_targetIsX86}, {"targetIsArm", t1_targetIsArm}, {"targetIsAndroid", t1_targetIsAndroid},
        {"getSystemArchitecture", t1_getSystemArchitecture}, {"getABI", t1_getABI},
        {"getCheatEngineProcessID", t1_getCheatEngineProcessID}, {"isConnectedToCEServer", t1_isConnectedToCEServer},
        {"writeToClipboard", t1_writeToClipboard}, {"readFromClipboard", t1_readFromClipboard},
        {"beep", t1_beep}, {"showSelectionList", t1_showSelectionList},
        {"getAutorunPath", t1_getAutorunPath}, {"getTempFolder", t1_getTempFolder},
        {"getCurrentScriptPath", t1_getCurrentScriptPath}, {"dirExists", t1_dirExists},
        {"getDirectoryList", t1_getDirectoryList}, {"getFileList", t1_getFileList},
        {"deleteFile", guardFileWrite<t1_deleteFileImpl>}, {"md5file", t1_md5file},
        {"getCheatEngineFileVersion", t1_getCheatEngineFileVersion}, {"getFileVersion", t1_getFileVersion},
        {"createRef", t1_createRef}, {"getRef", t1_getRef}, {"destroyRef", t1_destroyRef},
        {"getProcesslist", t1_getProcesslist}, {"getThreadlist", t1_getThreadlist},
        {"getGameInfo", t1_getGameInfo}, {"getSteamGameName", t1_getSteamGameName},
        {"getProcessAge", t1_getProcessAge}, {"waitForExports", t1_waitForExports}, {"waitForDotNet", t1_waitForExports},
        {"waitForPDB", t1_waitForExports}, {"disableLuaDebug", t1_noop}, {"enableLuaDebug", t1_noop},
        {"byteTableToExtended", t1_byteTableToExtended}, {"extendedToByteTable", t1_extendedToByteTable},
        {"integerToUserData", t1_integerToUserData}, {"invertColor", t1_invertColor}, {"cpuid", t1_cpuid},
        {"targetIsRosetta", t1_false}, {"UTF8ToAnsi", t1_UTF8ToAnsi},
        {"symbolsDoneLoading", t1_true}, {"waitforsymbols", t1_noop}, {"waitForSections", t1_noop},
        {"convertKeyComboToString", t1_convertKeyComboToString},
        {"shortCutToText", t1_shortCutToText}, {"textToShortCut", t1_textToShortCut},
        {"inheritsFromObject", t1_inheritsFromObject}, {"inheritsFromComponent", t1_falseOutsideGui},
        {"inheritsFromControl", t1_falseOutsideGui}, {"inheritsFromWinControl", t1_falseOutsideGui},
        {"setPointerSize", t1_setPointerSize}, {"gc_setPassive", t1_gc_setPassive}, {"gc_setActive", t1_gc_setActive},
        {"getUserRegistryEnvironmentVariable", t1_getUserRegistryEnvironmentVariable},
        {"setUserRegistryEnvironmentVariable", t1_setUserRegistryEnvironmentVariable},
        {nullptr, nullptr}};
    for (const luaL_Reg* f = functions; f->name; ++f) {
        // Never replace a function another binding already provides.
        lua_getglobal(L, f->name);
        const bool present = !lua_isnil(L, -1);
        lua_pop(L, 1);
        if (!present) lua_register(L, f->name, f->func);
    }
}

} // namespace ce::lua_detail
