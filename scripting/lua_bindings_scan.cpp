/// Lua bindings: memory scans, pointer scans and structure dissection.
#include "core/target_capabilities.hpp"
#include "core/local_target.hpp"
#include "core/module_files.hpp"
#include "arch/target_arch.hpp"
/// Extended Lua API bindings — CE-compatible function set.
#include <charconv>
#include <bit>
#include <array>
#include <csignal>
#include "scripting/lua_engine.hpp"
#include "scripting/lua_safe.hpp"
#include "core/ct_file.hpp"
#include "core/trainer.hpp"
#include "core/address_list.hpp"
#include "analysis/managed_runtime.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/il2cpp_metadata.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/signature.hpp"
#include "analysis/pe_exports.hpp"
#include "symbols/dwarf_symbols.hpp"
#include "core/simple_hook.hpp"
#include "analysis/structure_tools.hpp"
#include "analysis/code_analysis.hpp"
#include "scripting/lua_memrec.hpp"
#include "scanner/memory_scanner.hpp"
#include "scanner/pointer_scanner.hpp"
#include "core/autoasm.hpp"
#include "core/value_io.hpp"
#include "core/value_transform.hpp"
#include "core/expression.hpp"
#include "core/injection_gen.hpp"
#include "arch/disassembler.hpp"
#include "arch/assembler.hpp"
#include "debug/patch.hpp"
#include "debug/debug_session.hpp"
#include "debug/code_finder.hpp"
#include "debug/tracer.hpp"
#include "debug/lbr_tracer.hpp"
#include "platform/linux/ptrace_wrapper.hpp"
#include "symbols/elf_symbols.hpp"
#include "platform/linux/linux_process.hpp"
#include "platform/linux/injector.hpp"
#include "platform/linux/target_syscall.hpp"
#include <climits>
#include "platform/linux/ceserver_client.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/gdb_process.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

#include <cstring>
#include <sys/uio.h>
#include <cerrno>
#include <iconv.h>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <linux/input.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <filesystem>
#include <limits>
#include <cmath>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>
#include <algorithm>
#include <stdexcept>
#include <unordered_map>
#include <cctype>

#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))

#include <map>
#include "scripting/lua_bindings_internal.hpp"
namespace ce::lua_detail {

// ── Scanning from Lua ──

struct LuaScanData {
    ValueType valueType=ValueType::Int32;
    int rawValueType=2;   // the Lua vt* of the first scan (CE's nextScan has none)
    std::string encoding;
    MemoryScanner scanner;
    std::unique_ptr<ScanResult> result;
    // saveCurrentResults(name): copies of earlier results, for a next scan
    // with CompareToSavedScan and SavedScanName.
    std::map<std::string, std::unique_ptr<ScanResult>> saved;
};

struct LuaScanRef { LuaScanData* data; };

static LuaScanData* checkScan(lua_State* L, int index) {
    auto* ref = static_cast<LuaScanRef*>(luaL_checkudata(L, index, "MemScan"));
    if (!ref->data) luaL_error(L, "scan is destroyed");
    return ref->data;
}

static ValueType mapLuaValueType(int raw) { return valueTypeFromCe(raw); }

static size_t luaValueTypeSize(ValueType vt) {
    switch (vt) {
        case ValueType::Byte: return 1;
        case ValueType::Int16: return 2;
        case ValueType::Int32:
        case ValueType::Float: return 4;
        case ValueType::Int64:
        case ValueType::Pointer:
        case ValueType::Double: return 8;
        default: return 4;
    }
}

static ScanCompare mapLuaScanType(int raw, bool& customFormula) {
    customFormula = false;
    switch (raw) {
        case 0: return ScanCompare::Exact;
        case 1: return ScanCompare::Between;
        case 2: return ScanCompare::Greater;
        case 3: return ScanCompare::Less;
        case 4: return ScanCompare::Unknown;
        case 5: return ScanCompare::Increased;
        case 6: return ScanCompare::Decreased;
        case 7: return ScanCompare::Changed;
        case 8: return ScanCompare::Unchanged;
        case 9: return ScanCompare::SameAsFirst;
        case 10:
            customFormula = true;
            return ScanCompare::Exact;
        case 11: return ScanCompare::IncreasedBy;
        case 12: return ScanCompare::DecreasedBy;
        default:
            return static_cast<ScanCompare>(raw);
    }
}

static ScanConfig luaScanConfig(lua_State* L, int scanTypeIndex, int valueTypeIndex, int valueIndex) {
    int scanType = (int)luaL_checkinteger(L, scanTypeIndex);
    int valueTypeRaw = (int)luaL_checkinteger(L, valueTypeIndex);
    size_t valueLength = 0;
    const char* value = luaL_checklstring(L, valueIndex, &valueLength);

    // Validate Lua arguments before constructing C++ objects so a type error
    // cannot longjmp past their destructors.
    const auto start=luaL_optinteger(L,valueIndex+1,0);
    const auto stop=luaL_optinteger(L,valueIndex+2,static_cast<lua_Integer>(UINTPTR_MAX));
    const auto alignment=luaL_optinteger(L,valueIndex+3,4);
    ScanConfig cfg;
    std::string upperValue;
    bool customFormula = false;
    cfg.compareType = mapLuaScanType(scanType, customFormula);
    cfg.valueType = mapLuaValueType(valueTypeRaw);
    cfg.alignment=static_cast<size_t>(std::max<lua_Integer>(1,alignment));
    cfg.startAddress=static_cast<uintptr_t>(start);cfg.stopAddress=static_cast<uintptr_t>(stop);
    if (lua_isstring(L, valueIndex + 4))
        cfg.stringEncoding = lua_tostring(L, valueIndex + 4);

    const int options=valueIndex+5;
    if (!lua_isnoneornil(L,options)) {
        if (!lua_istable(L,options)) throw std::invalid_argument("Scan format options must be a table");
        auto field=[&](const char* name) {
            auto result=gdbOptionField(L,options,name);
            if (!result) throw std::invalid_argument(result.error());
        };
        field("byteOrder");
        if (!lua_isnil(L,-1)) {
            if (lua_type(L,-1)!=LUA_TSTRING) {lua_pop(L,1);throw std::invalid_argument("Scan byte order must be auto, little or big");}
            const std::string order=lua_tostring(L,-1);lua_pop(L,1);
            if (order=="little") cfg.byteOrder=ByteOrder::Little;
            else if (order=="big") cfg.byteOrder=ByteOrder::Big;
            else if (order!="auto") throw std::invalid_argument("Scan byte order must be auto, little or big");
        } else lua_pop(L,1);
        field("pointerWidth");
        if (!lua_isnil(L,-1)) {
            int integer=0;const auto width=lua_tointegerx(L,-1,&integer);lua_pop(L,1);
            if (!integer || (width!=4 && width!=8)) throw std::invalid_argument("Scan pointer width must be 4 or 8");
            cfg.pointerWidth=static_cast<uint8_t>(width);
        } else lua_pop(L,1);
        const bool floating=cfg.valueType==ValueType::All || cfg.valueType==ValueType::Float || cfg.valueType==ValueType::Double;
        if (floating) {
            field("rounding");
            if (!lua_isnil(L,-1)) {
                if (lua_type(L,-1)!=LUA_TSTRING) {lua_pop(L,1);throw std::invalid_argument("Scan rounding must be exact, rounded, truncated or extreme");}
                const std::string mode=lua_tostring(L,-1);lua_pop(L,1);
                if (mode=="exact") cfg.roundingType=0;
                else if (mode=="rounded") cfg.roundingType=1;
                else if (mode=="truncated") cfg.roundingType=2;
                else if (mode=="extreme") cfg.roundingType=3;
                else throw std::invalid_argument("Scan rounding must be exact, rounded, truncated or extreme");
            } else lua_pop(L,1);
            field("tolerance");
            if (!lua_isnil(L,-1)) {
                int number=0;const auto tolerance=lua_tonumberx(L,-1,&number);lua_pop(L,1);
                if (!number || !std::isfinite(tolerance) || tolerance<0) throw std::invalid_argument("Scan tolerance must be a finite nonnegative number");
                cfg.floatTolerance=tolerance;
            } else lua_pop(L,1);
        }
        const bool integer=cfg.valueType==ValueType::Byte || cfg.valueType==ValueType::Int16 || cfg.valueType==ValueType::Int32 ||
            cfg.valueType==ValueType::Int64 || cfg.valueType==ValueType::Pointer;
        if ((floating || integer) && cfg.compareType==ScanCompare::Between) {
            field("value2");
            if (!lua_isnil(L,-1)) {
                if (!lua_isstring(L,-1)) {lua_pop(L,1);throw std::invalid_argument("Scan upper value must be a number or string");}
                size_t length=0;const char* upper=lua_tolstring(L,-1,&length);
                upperValue.assign(upper,length);lua_pop(L,1);
            } else lua_pop(L,1);
        }
    }
    if (customFormula)
        cfg.valueType = ValueType::Custom;

    auto integerValue=[&]() {
        bool valid=false;const auto parsed=parseIntegerScalar(value,false,valid);
        if (!valid) throw std::invalid_argument("Invalid scan integer or pointer");
        return parsed;
    };
    auto upperInteger=[&]() {
        bool valid=false;const auto parsed=parseIntegerScalar(upperValue,false,valid);
        if (!valid) throw std::invalid_argument("Invalid scan integer or pointer upper bound (format.value2)");
        return parsed;
    };
    // Changed, Unchanged, Increased, Decreased, Same as first and Unknown take
    // no value: CE's nextScan(soChanged, rtRounded, '') is not a parse error.
    const bool valueless = cfg.compareType == ScanCompare::Unknown || cfg.compareType == ScanCompare::Changed ||
                           cfg.compareType == ScanCompare::Unchanged || cfg.compareType == ScanCompare::Increased ||
                           cfg.compareType == ScanCompare::Decreased || cfg.compareType == ScanCompare::SameAsFirst;
    const bool numeric = cfg.valueType != ValueType::String && cfg.valueType != ValueType::UnicodeString &&
                         cfg.valueType != ValueType::ByteArray && cfg.valueType != ValueType::Binary &&
                         cfg.valueType != ValueType::Grouped && cfg.valueType != ValueType::Custom;
    if (valueless && numeric && valueLength == 0) {}
    else switch (cfg.valueType) {
        case ValueType::String:
        case ValueType::UnicodeString:
            cfg.stringValue = value;
            cfg.alignment = 1;
            break;
        case ValueType::ByteArray:
            if (!cfg.parseAOB(value)) throw std::invalid_argument("Invalid scan byte pattern");
            cfg.alignment = 1;
            break;
        case ValueType::Binary:
            cfg.parseBinary(value);
            cfg.alignment = 1;
            break;
        case ValueType::Float:
        case ValueType::Double:
            if (!cfg.parseFloatingValues(std::string_view(value,valueLength),upperValue))
                throw std::invalid_argument("Invalid floating scan value or Between upper bound (format.value2)");
            break;
        case ValueType::Pointer:
            cfg.intValue = integerValue();
            if (cfg.compareType==ScanCompare::Between) cfg.intValue2=upperInteger();
            break;
        case ValueType::All:
            if (!cfg.parseAllValues(std::string_view(value,valueLength),upperValue))
                throw std::invalid_argument("Invalid All scan value or Between upper bound (format.value2)");
            break;
        case ValueType::Grouped: {
            std::string error;
            if (!cfg.parseGrouped(value, &error))
                throw std::invalid_argument("Invalid grouped scan expression: " + error);
            cfg.alignment = 1;
            break;
        }
        case ValueType::Custom:
            cfg.customFormula = value;
            if (mapLuaValueType(valueTypeRaw)==ValueType::Pointer) {
                auto* process=getProc(L);
                const auto width=cfg.pointerWidth ? cfg.pointerWidth : process ? process->targetDescription().program.pointerWidth : 0;
                if (width!=4 && width!=8) throw std::invalid_argument("Custom pointer scan requires a known program pointer width");
                cfg.customValueSize=width;
            } else cfg.customValueSize=luaValueTypeSize(mapLuaValueType(valueTypeRaw));
            cfg.alignment = 1;
            break;
        default:
            cfg.intValue = integerValue();
            if (cfg.compareType==ScanCompare::Between) cfg.intValue2=upperInteger();
            break;
    }

    // setSpecialScanOptionsOverride: the memory kinds a scan covers.
    lua_getfield(L, LUA_REGISTRYINDEX, "wolfce_scan_override");
    if (lua_istable(L, -1)) {
        auto flag = [&](const char* name, bool& target) {
            lua_getfield(L, -1, name);
            if (lua_isboolean(L, -1)) target = lua_toboolean(L, -1);
            lua_pop(L, 1);
        };
        flag("MEM_PRIVATE", cfg.scanPrivate);
        flag("MEM_IMAGE", cfg.scanImage);
        flag("MEM_MAPPED", cfg.scanMapped);
    }
    lua_pop(L, 1);
    return cfg;
}

// CE's memscan.firstScan(scanoption, vartype, roundingtype, input1, input2,
// startAddress, stopAddress, protectionflags, alignmenttype, alignmentparam,
// isHexadecimalInput, isNotABinaryString, isunicodescan, iscasesensitive) and
// nextScan(scanoption, roundingtype, input1, input2, isHexadecimalInput, ...):
// rewritten on the stack to this build's form (scanoption, vartype, value,
// start, stop, alignment, encoding, {rounding, value2}); the rest is kept
// here and applied to the config afterwards.
struct CeScanExtras {
    bool used = false;
    ProtMatch writable = ProtMatch::Any, executable = ProtMatch::Any;
    bool caseSensitive = true;
};
static CeScanExtras ceScanArgs(lua_State* L, bool next, int previousValueType) {
    CeScanExtras e;
    const int top = lua_gettop(L);
    const bool ce = next ? (lua_type(L, 6) == LUA_TBOOLEAN || lua_type(L, 5) == LUA_TSTRING ||
                            (lua_isnoneornil(L, 3) && lua_type(L, 4) == LUA_TSTRING))
                         // Nine values are also this build's own form with its options
                         // table last (self, ..., encoding, {rounding, value2}).
                         : ((top >= 9 && !lua_istable(L, 9)) || (lua_type(L, 4) != LUA_TSTRING && lua_type(L, 5) == LUA_TSTRING));
    if (!ce) return e;
    e.used = true;
    // Only non-raising reads here: no C++ object may be skipped by an error.
    auto text = [&](int i) { return lua_type(L, i) == LUA_TSTRING || lua_type(L, i) == LUA_TNUMBER ? std::string(lua_tostring(L, i)) : std::string(); };
    auto integer = [&](int i, lua_Integer fallback) { return lua_isinteger(L, i) ? lua_tointeger(L, i) : lua_isnumber(L, i) ? (lua_Integer)lua_tonumber(L, i) : fallback; };
    const lua_Integer scanOption = integer(2, 0);
    const lua_Integer valueType = next ? previousValueType : integer(3, 2);
    const int at = next ? 3 : 4;   // roundingtype
    const lua_Integer rounding = integer(at, 0);
    std::string input1 = text(at + 1), input2 = text(at + 2);
    lua_Integer start = 0, stop = -1, alignment = -1;
    std::string flags;
    int flagsAt = 0;
    if (!next) {
        start = integer(7, 0);
        stop = lua_isnoneornil(L, 8) ? -1 : integer(8, -1);
        flags = text(9);
        const lua_Integer alignType = integer(10, -1);
        const std::string param = text(11);
        if (alignType == 0) alignment = 1;                              // fsmNotAligned
        else if (alignType == 1) alignment = std::max<lua_Integer>(1, std::strtoll(param.c_str(), nullptr, 16));   // fsmAligned
        else if (alignType == 2) alignment = 1;                         // fsmLastDigits: every address
        flagsAt = 12;
    } else {
        flagsAt = 6;   // isHexadecimalInput
    }
    const bool hex = lua_toboolean(L, flagsAt);
    const bool unicode = lua_toboolean(L, flagsAt + 2);
    e.caseSensitive = lua_isnoneornil(L, flagsAt + 3) ? true : lua_toboolean(L, flagsAt + 3);
    for (size_t i = 0; i + 1 < flags.size(); ++i) {
        const char mode = flags[i], what = (char)std::toupper((unsigned char)flags[i + 1]);
        if (mode != '+' && mode != '-' && mode != '*') continue;
        const ProtMatch m = mode == '+' ? ProtMatch::Yes : mode == '-' ? ProtMatch::No : ProtMatch::Any;
        if (what == 'W') e.writable = m;
        else if (what == 'X') e.executable = m;
    }
    const bool integerType = valueType >= 0 && valueType <= 3;
    auto hexed = [&](const std::string& v) { return hex && integerType && !v.empty() && v.rfind("0x", 0) != 0 ? "0x" + v : v; };
    input1 = hexed(input1);
    input2 = hexed(input2);
    lua_settop(L, 1);
    lua_pushinteger(L, scanOption);
    lua_pushinteger(L, valueType);
    lua_pushlstring(L, input1.data(), input1.size());
    lua_pushinteger(L, start);
    if (stop < 0) lua_pushnil(L); else lua_pushinteger(L, stop);
    if (alignment < 0) lua_pushnil(L); else lua_pushinteger(L, alignment);
    if (unicode && valueType == 6) lua_pushliteral(L, "UTF-16LE"); else lua_pushnil(L);
    lua_createtable(L, 0, 2);
    lua_pushstring(L, rounding == 1 ? "extreme" : rounding == 2 ? "truncated" : "rounded");
    lua_setfield(L, -2, "rounding");
    if (!input2.empty()) { lua_pushlstring(L, input2.data(), input2.size()); lua_setfield(L, -2, "value2"); }
    return e;
}
// setSpecialScanOptionsOverride({MEM_PRIVATE=, MEM_IMAGE=, MEM_MAPPED=}):
// which memory later scans cover; a missing entry is back to scanning it.
int l_setSpecialScanOptionsOverride(lua_State* L) {
    lua_newtable(L);
    if (lua_istable(L, 1))
        for (const char* name : {"MEM_PRIVATE", "MEM_IMAGE", "MEM_MAPPED"}) {
            lua_getfield(L, 1, name);
            if (lua_isboolean(L, -1)) lua_setfield(L, -2, name);
            else lua_pop(L, 1);
        }
    lua_setfield(L, LUA_REGISTRYINDEX, "wolfce_scan_override");
    return 0;
}

static void applyCeScanExtras(const CeScanExtras& e, ScanConfig& cfg) {
    if (!e.used) return;
    cfg.writableMatch = e.writable;
    cfg.executableMatch = e.executable;
    cfg.caseSensitive = e.caseSensitive;
}

// ms.method(...) as well as ms:method(...): methods carry their scan, as in CE.
static int memscan_bound(lua_State* L) {
    if (lua_gettop(L) == 0 || !lua_rawequal(L, 1, lua_upvalueindex(1))) {
        lua_pushvalue(L, lua_upvalueindex(1));
        lua_insert(L, 1);
    }
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
    return lua_gettop(L);
}
// A scan's settings and events (OnScanDone, OnlyOneResult, VarType, ...):
// kept in a table that is the scan's user value, as CE's properties.
static void pushScanProperties(lua_State* L, int scan) {
    scan = lua_absindex(L, scan);
    if (lua_getuservalue(L, scan) != LUA_TTABLE) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setuservalue(L, scan);
    }
}

// After a scan: OnScanDone(scan), as CE calls it when its scan thread ends
// (here the scan is over before firstScan returns). An error in the handler
// is reported, not raised into the scan's caller.
static void memscanDone(lua_State* L, int scan) {
    scan = lua_absindex(L, scan);
    pushScanProperties(L, scan);
    lua_getfield(L, -1, "OnScanDone");
    if (lua_isfunction(L, -1)) {
        lua_pushvalue(L, scan);
        if (lua_pcall(L, 1, 0, 0) != LUA_OK) {
            std::fprintf(stderr, "[Lua] OnScanDone: %s\n", lua_tostring(L, -1) ? lua_tostring(L, -1) : "error");
            lua_pop(L, 1);
        }
    } else {
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
}

static int memscan_index(lua_State* L) {
    if (lua_type(L, 2) == LUA_TSTRING) {
        const char* key = lua_tostring(L, 2);
        if (!std::strcmp(key, "FoundCount")) {
            auto* sd = checkScan(L, 1);
            lua_pushinteger(L, sd->result ? (lua_Integer)sd->result->count() : 0);
            return 1;
        }
        // Result: the address an OnlyOneResult scan found (nil when none).
        if (!std::strcmp(key, "Result")) {
            auto* sd = checkScan(L, 1);
            if (sd->result && sd->result->count() > 0) lua_pushinteger(L, (lua_Integer)sd->result->address(0));
            else lua_pushnil(L);
            return 1;
        }
        if (!std::strcmp(key, "Percentage")) {
            auto* sd = checkScan(L, 1);
            lua_pushinteger(L, sd->result ? 100 : 0);
            return 1;
        }
        if (!std::strcmp(key, "scan")) {   // the properties' scan (lua_compat_more)
            lua_pushvalue(L, 1);
            lua_pushcclosure(L, [](lua_State* S) -> int {
                lua_settop(S, 0);
                lua_getglobal(S, "__wolfce_memscan_scan");
                if (!lua_isfunction(S, -1)) return luaL_error(S, "MemScan.scan is not available here");
                lua_pushvalue(S, lua_upvalueindex(1));
                lua_call(S, 1, 2);
                return 2;
            }, 1);
            return 1;
        }
        if (!std::strcmp(key, "Results") || !std::strcmp(key, "FoundList")) {
            // FoundList comes from createFoundList; Results is CE's count of them.
            if (key[0] == 'R') {
                auto* sd = checkScan(L, 1);
                lua_pushinteger(L, sd->result ? (lua_Integer)sd->result->count() : 0);
                return 1;
            }
        }
    }
    lua_pushvalue(L, 2);
    lua_rawget(L, lua_upvalueindex(1));
    if (lua_isfunction(L, -1)) {
        lua_pushvalue(L, 1);
        lua_insert(L, -2);
        lua_pushcclosure(L, memscan_bound, 2);
        return 1;
    }
    lua_pop(L, 1);
    pushScanProperties(L, 1);
    lua_pushvalue(L, 2);
    lua_rawget(L, -2);
    if (lua_isnil(L, -1) && lua_type(L, 2) == LUA_TSTRING) {
        // What CE reports for a setting nobody changed.
        const char* key = lua_tostring(L, 2);
        // CE's scans come with their found list (ms.FoundList): made on first use.
        if (!std::strcmp(key, "FoundList")) {
            lua_settop(L, 1);
            return l_createFoundList(L);
        }
        static const char* const falseByDefault[] = {"OnlyOneResult", "IsUnique", "Hexadecimal", "UTF16", "Casesensitive",
                                                     "BinaryStringAsDecimal", "ScanCopyOnWrite", "ScanExecutable",
                                                     "CompareToSavedScan", "LastScanWasRegionScan"};
        for (const char* k : falseByDefault)
            if (!std::strcmp(key, k)) { lua_pushboolean(L, 0); return 1; }
        if (!std::strcmp(key, "ScanWritable")) { lua_pushboolean(L, 1); return 1; }
        // The settings' first values, as a new TMemScan has them.
        static const struct { const char* name; lua_Integer value; } numbers[] = {
            {"ScanOption", 0}, {"VarType", 2}, {"VariableType", 2}, {"Roundingtype", 0}, {"Fastscanmethod", 1},
            {"Startaddress", 0}, {"Stopaddress", 0x7fffffffffffffffLL}, {"Priority", 3}, {"CodePage", 0},
            {"LastScanType", 0}};
        for (const auto& n : numbers)
            if (!std::strcmp(key, n.name)) { lua_pushinteger(L, n.value); return 1; }
        if (!std::strcmp(key, "Fastscanparameter")) { lua_pushliteral(L, "4"); return 1; }
        if (!std::strcmp(key, "Scanvalue") || !std::strcmp(key, "Scanvalue1") || !std::strcmp(key, "Scanvalue2") ||
            !std::strcmp(key, "LastScanValue") || !std::strcmp(key, "ScanresultFolder")) {
            lua_pushliteral(L, "");
            return 1;
        }
        if (!std::strcmp(key, "ErrorString") || !std::strcmp(key, "SavedScanName")) { lua_pushliteral(L, ""); return 1; }
    }
    return 1;
}

// ms.Name = value: CE's settable properties are kept (OnScanDone runs after
// each scan; the others are read back and used by ms.scan()).
static int memscan_newindex(lua_State* L) {
    checkScan(L, 1);
    const char* key = luaL_checkstring(L, 2);
    if ((!std::strcmp(key, "OnScanDone") || !std::strcmp(key, "OnGuiUpdate")) && !lua_isnil(L, 3) && !lua_isfunction(L, 3))
        return luaL_error(L, "MemScan.%s takes a function or nil", key);
    if (!std::strcmp(key, "FoundCount") || !std::strcmp(key, "Result") || !std::strcmp(key, "Percentage"))
        return luaL_error(L, "MemScan.%s cannot be set", key);
    // Customtype: a type from getCustomType (kept; nil until set).
    if (!std::strcmp(key, "Customtype") && !lua_isnil(L, 3) && !lua_istable(L, 3) && !lua_isuserdata(L, 3))
        return luaL_error(L, "MemScan.Customtype takes a custom type (getCustomType) or nil");
    pushScanProperties(L, 1);
    lua_pushvalue(L, 2);
    lua_pushvalue(L, 3);
    lua_rawset(L, -3);
    return 0;
}

int l_createMemScan(lua_State* L) {
    auto* ref = static_cast<LuaScanRef*>(lua_newuserdata(L, sizeof(LuaScanRef)));
    ref->data = nullptr;
    luaL_getmetatable(L, "MemScan");
    if (lua_isnil(L, -1)) {
        lua_pop(L, 1);
        luaL_newmetatable(L, "MemScan");
        lua_pushvalue(L, -1); lua_setfield(L, -2, "__index");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* ref = static_cast<LuaScanRef*>(luaL_checkudata(L, 1, "MemScan"));
            delete ref->data;
            ref->data = nullptr;
            return 0;
        });
        lua_setfield(L, -2, "__gc");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            checkScan(L, 1);
            const CeScanExtras extras = ceScanArgs(L, false, 2);
            const int rawType = lua_isinteger(L, 3) ? (int)lua_tointeger(L, 3) : 2;
            // The options can run Lua (metatables) that frees this scan or the
            // process: read them before taking either pointer.
            ScanConfig cfg;
            try { cfg = luaScanConfig(L, 2, 3, 4); }
            catch (const std::exception& ex) { lua_pushboolean(L, 0); lua_pushstring(L, ex.what()); return 2; }
            applyCeScanExtras(extras, cfg);
            auto* sd = checkScan(L, 1);
            sd->rawValueType = rawType;
            auto* p = getProc(L);
            if (!p) { lua_pushboolean(L, 0); return 1; }
            try {
                auto result=std::make_unique<ScanResult>(sd->scanner.firstScan(*p, cfg));
                if (result->hasWriteError()) throw std::runtime_error("Incomplete scan result files: " + result->writeErrorReason());
                sd->encoding=cfg.stringEncoding;sd->valueType=cfg.valueType;sd->result=std::move(result);
            } catch (const std::exception& ex) {
                lua_pushboolean(L, 0);
                lua_pushstring(L, ex.what());
                return 2;
            } catch (...) {
                lua_pushboolean(L, 0);
                lua_pushstring(L, "scan failed");
                return 2;
            }
            memscanDone(L, 1);   // after the scan, with its C++ objects already done
            lua_pushboolean(L, 1);
            lua_pushnil(L);
            return 2;
        });
        lua_setfield(L, -2, "firstScan");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            const CeScanExtras extras = ceScanArgs(L, true, checkScan(L, 1)->rawValueType);
            ScanConfig cfg;   // read first: the options can run Lua (see firstScan)
            try { cfg = luaScanConfig(L, 2, 3, 4); }
            catch (const std::exception& ex) { lua_pushboolean(L, 0); lua_pushstring(L, ex.what()); return 2; }
            applyCeScanExtras(extras, cfg);
            auto* sd = checkScan(L, 1);
            auto* p = getProc(L);
            if (!p || !sd->result) { lua_pushboolean(L, 0); return 1; }
            try {
                // CompareToSavedScan: compare against the values a saved scan recorded.
                std::unique_ptr<ScanResult> previous;
                pushScanProperties(L, 1);
                const bool toSaved = lua_getfield(L, -1, "CompareToSavedScan") != LUA_TNIL && lua_toboolean(L, -1);
                lua_getfield(L, -2, "SavedScanName");
                const std::string savedName = lua_isstring(L, -1) ? lua_tostring(L, -1) : "";
                lua_pop(L, 3);
                if (toSaved) {
                    auto it = sd->saved.find(savedName);
                    if (it == sd->saved.end()) throw std::runtime_error("no saved scan named '" + savedName + "' (saveCurrentResults)");
                    previous = withSavedValues(*sd->result, *it->second, sd->result->valueSize());
                }
                auto result=std::make_unique<ScanResult>(sd->scanner.nextScan(*p, cfg, previous ? *previous : *sd->result));
                if (result->hasWriteError()) throw std::runtime_error("Incomplete scan result files: " + result->writeErrorReason());
                sd->encoding=cfg.stringEncoding;sd->valueType=cfg.valueType;sd->result=std::move(result);
            } catch (const std::exception& ex) {
                lua_pushboolean(L, 0);
                lua_pushstring(L, ex.what());
                return 2;
            } catch (...) {
                lua_pushboolean(L, 0);
                lua_pushstring(L, "scan failed");
                return 2;
            }
            memscanDone(L, 1);
            lua_pushboolean(L, 1);
            lua_pushnil(L);
            return 2;
        });
        lua_setfield(L, -2, "nextScan");

        // saveCurrentResults(name): keeps a copy of the current results under
        // that name; getSavedResultList() names them.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            const std::string name = luaL_checkstring(L, 2);
            if (!sd->result) return luaL_error(L, "saveCurrentResults: no scan results yet");
            if (sd->saved.size() >= 16 && !sd->saved.count(name)) return luaL_error(L, "saveCurrentResults: at most 16 saved scans");
            std::string error;
            try {
                auto copy = pruneScanResult(*sd->result, sd->result->valueSize(), {});
                if (copy->hasWriteError()) error = copy->writeErrorReason();
                else sd->saved[name] = std::move(copy);
            } catch (const std::exception& ex) {
                error = ex.what();
            }
            if (!error.empty()) return luaL_error(L, "saveCurrentResults: %s", error.c_str());
            return 0;
        });
        lua_setfield(L, -2, "saveCurrentResults");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            lua_newtable(L);
            lua_Integer i = 1;
            for (const auto& [name, result] : sd->saved) {
                lua_pushlstring(L, name.data(), name.size());
                lua_rawseti(L, -2, i++);
            }
            return 1;
        });
        lua_setfield(L, -2, "getSavedResultList");

        // getSavedResultHandler(name): CE's handler object; here a table with
        // the saved scan's Name and Count (nil when there is none).
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            auto it = sd->saved.find(luaL_checkstring(L, 2));
            if (it == sd->saved.end()) { lua_pushnil(L); return 1; }
            lua_newtable(L);
            lua_pushlstring(L, it->first.data(), it->first.size());
            lua_setfield(L, -2, "Name");
            lua_pushinteger(L, static_cast<lua_Integer>(it->second->count()));
            lua_setfield(L, -2, "Count");
            return 1;
        });
        lua_setfield(L, -2, "getSavedResultHandler");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            lua_pushinteger(L, sd->result ? sd->result->count() : 0);
            return 1;
        });
        lua_setfield(L, -2, "getFoundCount");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            lua_Integer idx = luaL_checkinteger(L, 2);
            if (!sd->result || idx < 0 || static_cast<uint64_t>(idx) >= sd->result->count()) { lua_pushnil(L); return 1; }
            lua_pushinteger(L, (lua_Integer)sd->result->address(idx));
            return 1;
        });
        lua_setfield(L, -2, "getAddress");

        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd=checkScan(L,1);
            const auto index=luaL_checkinteger(L,2);
            const bool first=lua_toboolean(L,3);
            const auto selectedType=luaL_optinteger(L,4,-1);
            if (!sd->result || index<0 || static_cast<uint64_t>(index)>=sd->result->count()) {lua_pushnil(L);return 1;}
            if (sd->result->hasWriteError() || sd->result->recordStride()!=sd->result->valueSize()) {
                lua_pushnil(L);lua_pushliteral(L,"Invalid scan result files");return 2;
            }
            std::vector<uint8_t> bytes(sd->result->valueSize());
            if (first) sd->result->firstValue(index,bytes.data(),bytes.size());
            else sd->result->value(index,bytes.data(),bytes.size());
            auto type=sd->valueType;
            if (selectedType!=-1) {
                if (!sd->result->hasAllTypeCandidates() || selectedType<0 || selectedType>5 ||
                    !(sd->result->allTypeCandidates(index)&(1u<<selectedType))) {
                    lua_pushnil(L);lua_pushliteral(L,"Select a surviving All-type numeric candidate");return 2;
                }
                type=mapLuaValueType(selectedType);
                bytes.resize(luaValueTypeSize(type));
            } else if (sd->result->hasAllTypeCandidates()) {
                const size_t size=sd->result->allTypeValueSize(index);
                if (!size) {lua_pushnil(L);lua_pushliteral(L,"Invalid All-type candidate metadata");return 2;}
                bytes.resize(size);
            }
            if (type==ValueType::Binary || type==ValueType::Grouped || type==ValueType::Custom || type==ValueType::All) type=ValueType::ByteArray;
            ValueIoOptions options;options.byteOrder=sd->result->byteOrder();options.pointerWidth=sd->result->pointerWidth();options.encoding=sd->encoding;
            auto value=decodeTypedValue(type,bytes,options);
            if (!value) {lua_pushnil(L);lua_pushlstring(L,value.error().data(),value.error().size());return 2;}
            lua_pushlstring(L,value->data(),value->size());return 1;
        });
        lua_setfield(L,-2,"getValue");
        lua_pushcfunction(L,[](lua_State* L) -> int {
            auto* sd=checkScan(L,1);const auto index=luaL_checkinteger(L,2);
            if (!sd->result || index<0 || static_cast<uint64_t>(index)>=sd->result->count()) {lua_pushnil(L);return 1;}
            const auto mask=sd->result->allTypeCandidates(index);
            if (sd->result->hasWriteError() || !mask) {lua_pushnil(L);lua_pushliteral(L,"No valid All-type candidate metadata");return 2;}
            lua_newtable(L);int slot=1;
            for (int type=0;type<6;++type) if (mask&(1u<<type)) {lua_pushinteger(L,type);lua_rawseti(L,-2,slot++);}
            return 1;
        });
        lua_setfield(L,-2,"getValueTypes");
        // Scans run to the end before firstScan returns: nothing to wait for.
        lua_pushcfunction(L, [](lua_State* L) -> int { checkScan(L, 1); return 0; });
        lua_setfield(L, -2, "waitTillDone");
        // A scan cannot be stopped half way here (it is over before firstScan returns).
        lua_pushcfunction(L, [](lua_State* L) -> int { checkScan(L, 1); return 0; });
        lua_setfield(L, -2, "terminateScan");
        // newScan(): forget the results, so the next scan is a first scan.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            sd->result.reset();
            pushScanProperties(L, 1);
            lua_pushnil(L);
            lua_setfield(L, -2, "__scanned");   // ms.scan() starts over with a first scan
            return 0;
        });
        lua_setfield(L, -2, "newScan");
        // getProgress(): addresses to scan, addresses scanned, results (a finished scan).
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            const lua_Integer found = sd->result ? (lua_Integer)sd->result->count() : 0;
            lua_pushinteger(L, sd->result ? 1 : 0);
            lua_pushinteger(L, sd->result ? 1 : 0);
            lua_pushinteger(L, found);
            return 3;
        });
        lua_setfield(L, -2, "getProgress");
        // OnlyOneResult scans: getOnlyResult() is the address found, or nil.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* sd = checkScan(L, 1);
            if (sd->result && sd->result->count() > 0) lua_pushinteger(L, (lua_Integer)sd->result->address(0));
            else lua_pushnil(L);
            return 1;
        });
        lua_setfield(L, -2, "getOnlyResult");
        lua_pushcfunction(L, [](lua_State* L) -> int {
            checkScan(L, 1);
            pushScanProperties(L, 1);
            lua_pushboolean(L, lua_toboolean(L, 2));
            lua_setfield(L, -2, "OnlyOneResult");
            return 0;
        });
        lua_setfield(L, -2, "setOnlyOneResult");
        // The found list createFoundList made for this scan.
        lua_pushcfunction(L, [](lua_State* L) -> int {
            checkScan(L, 1);
            pushScanProperties(L, 1);
            lua_getfield(L, -1, "FoundList");
            return 1;
        });
        lua_setfield(L, -2, "getAttachedFoundlist");
        lua_pushcfunction(L, [](lua_State* L) -> int {
            auto* ref = static_cast<LuaScanRef*>(luaL_checkudata(L, 1, "MemScan"));
            delete ref->data;
            ref->data = nullptr;
            return 0;
        });
        lua_setfield(L, -2, "destroy");
        lua_pushvalue(L, -1);
        lua_pushcclosure(L, memscan_index, 1);
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, memscan_newindex);
        lua_setfield(L, -2, "__newindex");
    }
    lua_setmetatable(L, -2);
    ref->data = new LuaScanData();
    lua_newtable(L);
    lua_setuservalue(L, -2);
    return 1;
}

// createFoundList(memscan): CE's view of a scan's results. Address[i] is the
// address as hex text (as CE gives it), Value[i] the value as text.
// The scan is the found list's user value (kept alive with it).
static int foundlist_column(lua_State* L) {
    // upvalue 1: the found list, 2: true for Value; arguments (proxy, index)
    lua_getuservalue(L, lua_upvalueindex(1));
    const int scan = lua_gettop(L);
    auto* sd = checkScan(L, scan);
    if (!lua_isinteger(L, 2)) { lua_pushnil(L); return 1; }
    const lua_Integer i = lua_tointeger(L, 2);
    if (!sd->result || i < 0 || static_cast<uint64_t>(i) >= sd->result->count()) { lua_pushnil(L); return 1; }
    if (!lua_toboolean(L, lua_upvalueindex(2))) {
        char text[32];
        std::snprintf(text, sizeof(text), "%llX", static_cast<unsigned long long>(sd->result->address(static_cast<uint64_t>(i))));
        lua_pushstring(L, text);
        return 1;
    }
    luaL_getmetatable(L, "MemScan");
    lua_pushliteral(L, "getValue");
    lua_rawget(L, -2);
    lua_pushvalue(L, scan);
    lua_pushinteger(L, i);
    lua_call(L, 2, 1);
    return 1;
}
static int foundlist_index(lua_State* L) {
    const char* key = luaL_checkstring(L, 2);
    auto method = [&](lua_CFunction f) {
        lua_pushvalue(L, 1);
        lua_pushcfunction(L, f);
        lua_pushcclosure(L, memscan_bound, 2);
        return 1;
    };
    if (!std::strcmp(key, "Count")) {
        lua_getuservalue(L, 1);
        auto* sd = checkScan(L, -1);
        lua_pushinteger(L, sd->result ? (lua_Integer)sd->result->count() : 0);
        return 1;
    }
    if (!std::strcmp(key, "Address") || !std::strcmp(key, "Value")) {
        lua_newtable(L);
        lua_createtable(L, 0, 1);
        lua_pushvalue(L, 1);
        lua_pushboolean(L, key[0] == 'V');
        lua_pushcclosure(L, foundlist_column, 2);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        return 1;
    }
    if (!std::strcmp(key, "initialize") || !std::strcmp(key, "deinitialize") || !std::strcmp(key, "destroy") ||
        !std::strcmp(key, "Initialize") || !std::strcmp(key, "Deinitialize") || !std::strcmp(key, "Destroy"))
        return method([](lua_State*) -> int { return 0; });   // the results are read live
    if (!std::strcmp(key, "getAddress") || !std::strcmp(key, "GetAddress"))
        return method([](lua_State* L) -> int {
            lua_getfield(L, 1, "Address");
            lua_pushvalue(L, 2);
            lua_gettable(L, -2);
            return 1;
        });
    if (!std::strcmp(key, "getValue") || !std::strcmp(key, "GetValue"))
        return method([](lua_State* L) -> int {
            lua_getfield(L, 1, "Value");
            lua_pushvalue(L, 2);
            lua_gettable(L, -2);
            return 1;
        });
    if (!std::strcmp(key, "getCount") || !std::strcmp(key, "GetCount"))
        return method([](lua_State* L) -> int {
            lua_getfield(L, 1, "Count");
            return 1;
        });
    lua_pushnil(L);
    return 1;
}
int l_createFoundList(lua_State* L) {
    checkScan(L, 1);
    lua_newuserdata(L, 1);
    if (luaL_newmetatable(L, "FoundList")) {
        lua_pushcfunction(L, foundlist_index);
        lua_setfield(L, -2, "__index");
    }
    lua_setmetatable(L, -2);
    lua_pushvalue(L, 1);
    lua_setuservalue(L, -2);
    // The scan knows its found list (getAttachedFoundlist, FoundList).
    pushScanProperties(L, 1);
    lua_pushvalue(L, -2);
    lua_setfield(L, -2, "FoundList");
    lua_pop(L, 1);
    return 1;
}

// ── Pointer scanner ──
// pointerScan(target [, maxDepth [, maxOffset [, {negativeOffsets,staticOnly,alignedOnly}]]])
//   -> array of { path, module, baseOffset, moduleBase, offsets={...} }
int l_pointerScan(lua_State* L) {
    // Read every argument first: an option's __index can run Lua that closes
    // the process (freeing the handle), and a raise must not skip the
    // destructors of the C++ objects below.
    const auto target = (uintptr_t)luaL_checkinteger(L, 1);
    std::optional<int> maxDepth, maxOffset;
    std::optional<bool> negativeOffsets, staticOnly, alignedOnly;
    // The work grows as fanout^depth and the scan cannot be interrupted from
    // Lua, so out-of-range limits are an error rather than a hang.
    if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) {
        const lua_Integer depth = luaL_checkinteger(L, 2);
        luaL_argcheck(L, depth >= 1 && depth <= ce::kPointerScanMaxDepth, 2, "maxDepth must be 1 to 7");
        maxDepth = static_cast<int>(depth);
    }
    if (lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
        const lua_Integer offset = luaL_checkinteger(L, 3);
        luaL_argcheck(L, offset >= 0 && offset <= ce::kPointerScanMaxOffset, 3, "maxOffset must be 0 to 1048576");
        maxOffset = static_cast<int>(offset);
    }
    if (lua_istable(L, 4)) {
        lua_getfield(L, 4, "negativeOffsets"); if (lua_isboolean(L, -1)) negativeOffsets = lua_toboolean(L, -1); lua_pop(L, 1);
        lua_getfield(L, 4, "staticOnly");      if (lua_isboolean(L, -1)) staticOnly      = lua_toboolean(L, -1); lua_pop(L, 1);
        lua_getfield(L, 4, "alignedOnly");     if (lua_isboolean(L, -1)) alignedOnly     = lua_toboolean(L, -1); lua_pop(L, 1);
    }
    auto* p = getProc(L);
    if (!p) { lua_pushnil(L); return 1; }
    ce::PointerScanConfig cfg;
    cfg.targetAddress = target;
    if (maxDepth) cfg.maxDepth = *maxDepth;
    if (maxOffset) cfg.maxOffset = *maxOffset;
    if (negativeOffsets) cfg.negativeOffsets = *negativeOffsets;
    if (staticOnly) cfg.staticOnly = *staticOnly;
    if (alignedOnly) cfg.alignedOnly = *alignedOnly;
    ce::PointerScanner scanner;
    auto paths = scanner.scan(*p, cfg);
    lua_newtable(L);
    for (size_t i = 0; i < paths.size(); ++i) {
        const auto& pp = paths[i];
        lua_newtable(L);
        lua_pushstring(L, pp.toString().c_str());       lua_setfield(L, -2, "path");
        lua_pushstring(L, pp.module.c_str());           lua_setfield(L, -2, "module");
        lua_pushinteger(L, (lua_Integer)pp.baseOffset); lua_setfield(L, -2, "baseOffset");
        lua_pushinteger(L, (lua_Integer)pp.moduleBase); lua_setfield(L, -2, "moduleBase");
        lua_newtable(L);
        for (size_t j = 0; j < pp.offsets.size(); ++j) {
            lua_pushinteger(L, pp.offsets[j]);
            lua_rawseti(L, -2, (int)j + 1);
        }
        lua_setfield(L, -2, "offsets");
        lua_rawseti(L, -2, (int)i + 1);
    }
    return 1;
}

// ── Structure dissect (discriminating-field detector across N instances) ──
static const char* structFieldTypeName(ce::ValueType t) {
    switch (t) {
        case ce::ValueType::Byte:          return "Byte";
        case ce::ValueType::Int16:         return "2 Bytes";
        case ce::ValueType::Int32:         return "4 Bytes";
        case ce::ValueType::Int64:         return "8 Bytes";
        case ce::ValueType::Float:         return "Float";
        case ce::ValueType::Double:        return "Double";
        case ce::ValueType::String:        return "String";
        case ce::ValueType::UnicodeString: return "Unicode String";
        case ce::ValueType::Pointer:       return "Pointer";
        default:                           return "Array of byte";
    }
}
// dissectStructure(address | {addresses...}, size)
//   -> array of { offset, size, changed, type }
// One address: shows the layout. N addresses: flags fields that differ across
// instances (the discriminating-field detector).
int l_dissectStructure(lua_State* L) {
    auto* p = getProc(L);
    if (!p) { lua_pushnil(L); return 1; }
    // Check every argument before any C++ container exists (a raise longjmps
    // past destructors), and bound the work: a size per address is read.
    const lua_Integer requested = luaL_checkinteger(L, 2);
    luaL_argcheck(L, requested >= 0 && requested <= (lua_Integer(1) << 20), 2, "size must be 0..1MB");
    const bool many = lua_istable(L, 1);
    const lua_Integer count = many ? (lua_Integer)lua_rawlen(L, 1) : 1;
    luaL_argcheck(L, count <= 256, 1, "at most 256 addresses");
    if (many)
        for (lua_Integer i = 1; i <= count; ++i) {
            lua_rawgeti(L, 1, i);
            if (!lua_isinteger(L, -1)) return luaL_error(L, "address %d is not an integer", (int)i);
            lua_pop(L, 1);
        }
    else luaL_checkinteger(L, 1);
    const size_t size = static_cast<size_t>(requested);
    std::vector<uintptr_t> addrs;
    for (lua_Integer i = 1; i <= count; ++i) {
        if (many) { lua_rawgeti(L, 1, i); addrs.push_back((uintptr_t)lua_tointeger(L, -1)); lua_pop(L, 1); }
        else addrs.push_back((uintptr_t)lua_tointeger(L, 1));
    }
    if (addrs.empty() || size == 0) { lua_pushnil(L); return 1; }
    std::vector<std::vector<uint8_t>> snapshots;
    for (auto a : addrs) {
        std::vector<uint8_t> buf(size);
        // A short read would present the unread zeros as fields.
        if (!readExact(p, a, buf.data(), size)) { lua_pushnil(L); lua_pushstring(L, "read failed"); return 2; }
        snapshots.push_back(std::move(buf));
    }
    auto fields = ce::autoDetectStructureFieldsMulti(snapshots);
    lua_newtable(L);
    for (size_t i = 0; i < fields.size(); ++i) {
        const auto& f = fields[i];
        lua_newtable(L);
        lua_pushinteger(L, (lua_Integer)f.offset);         lua_setfield(L, -2, "offset");
        lua_pushinteger(L, (lua_Integer)f.size);           lua_setfield(L, -2, "size");
        lua_pushboolean(L, f.changed);                     lua_setfield(L, -2, "changed");
        lua_pushstring(L, structFieldTypeName(f.suggestedType)); lua_setfield(L, -2, "type");
        lua_rawseti(L, -2, (int)i + 1);
    }
    return 1;
}
} // namespace ce::lua_detail
