/// MemoryRecord and AddressList Lua bindings — the live cheat-table surface.
///
/// MemoryRecord userdata stores only the entry's stable int id. The IAddressList* is
/// fetched from LUA_REGISTRYINDEX["ce_addresslist"] on every call; if the list has been
/// torn down the calls fail gracefully with nil.
///
/// Property syntax (mr.Active = true, mr.Description = "x",
/// mr.OnActivate = function(sender, before, currentstate) end) is handled through
/// __index/__newindex metamethods, mapping CE property names to method calls.
/// OnActivate and OnDeactivate are stored in
/// LUA_REGISTRYINDEX["ce_memrec_callbacks"][id].OnActivate / .OnDeactivate and dispatched
/// by the activation callback registered in LuaEngine::setAddressList.

#include <charconv>
#include <cctype>
#include "scripting/lua_memrec.hpp"
#include "scripting/lua_bindings_internal.hpp"
#include "core/address_list.hpp"
#include "core/ct_file.hpp"
#include "core/types.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
}

#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "scripting/lua_safe.hpp"

#undef lua_pushcfunction
#define lua_pushcfunction(L, f) ce::pushSafeLuaFunction((L), (f))
#undef lua_register
#define lua_register(L, n, f) ce::registerSafeLuaFunction((L), (n), (f))
#define luaL_setfuncs(L, f, n) ce::setSafeLuaFunctions((L), (f), (n))

namespace ce {

namespace {

constexpr const char* MEMREC_MT = "ce.MemoryRecord";
constexpr const char* ADDRLIST_MT = "ce.AddressList";
constexpr const char* ADDRESSLIST_KEY = "ce_addresslist";
constexpr const char* MEMREC_CALLBACKS_KEY = "ce_memrec_callbacks";

struct MemRecRef {
    int id;
    lua_Integer generation;
    std::uint64_t replaceGeneration;
};

struct AddrListRef {
    char _placeholder;  // userdata needs nonzero size
};

IAddressList* currentList(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, ADDRESSLIST_KEY);
    auto* list = static_cast<IAddressList*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    return list;
}

} // namespace

void pushMemRecCallbacks(lua_State* L) {
    auto* list = currentList(L);
    const lua_Integer generation = list ? (lua_Integer)list->replaceGeneration() : 0;
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_memrec_callbacks_generation");
    const bool current = lua_isinteger(L, -1) && lua_tointeger(L, -1) == generation;
    lua_pop(L, 1);
    lua_getfield(L, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);
    if (current && lua_istable(L, -1)) return;
    lua_pop(L, 1);
    lua_newtable(L);
    lua_pushvalue(L, -1);
    lua_setfield(L, LUA_REGISTRYINDEX, MEMREC_CALLBACKS_KEY);
    lua_pushinteger(L, generation);
    lua_setfield(L, LUA_REGISTRYINDEX, "ce_memrec_callbacks_generation");
}

namespace {
void pushMemRec(lua_State* L, int id);
}

void pushMemoryRecord(lua_State* L, int id) { pushMemRec(L, id); }

int dispatchMemoryRecordActivation(lua_State* L) {
    const int id = static_cast<int>(lua_tointeger(L, 1));
    const bool active = lua_toboolean(L, 2);
    pushMemRecCallbacks(L);
    lua_rawgeti(L, -1, id);
    if (!lua_istable(L, -1)) return 0;
    lua_pushstring(L, active ? "OnActivate" : "OnDeactivate");
    lua_rawget(L, -2);
    if (!lua_isfunction(L, -1)) return 0;
    pushMemRec(L, id);           // sender
    lua_pushboolean(L, 0);       // before: the change has already happened
    lua_pushboolean(L, active);  // currentstate
    lua_call(L, 3, 0);
    return 0;
}

namespace {

MemRecRef* checkMemRec(lua_State* L, int idx) {
    auto* ref = static_cast<MemRecRef*>(luaL_checkudata(L, idx, MEMREC_MT));
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_addresslist_generation");
    lua_Integer generation = lua_tointeger(L, -1);
    lua_pop(L, 1);
    if (generation != ref->generation) luaL_error(L, "memory record belongs to a previous address list");
    auto* list = currentList(L);
    if (list && list->replaceGeneration() != ref->replaceGeneration)
        luaL_error(L, "memory record belongs to a previous table");
    return ref;
}

[[maybe_unused]] AddrListRef* checkAddrList(lua_State* L, int idx) {
    return static_cast<AddrListRef*>(luaL_checkudata(L, idx, ADDRLIST_MT));
}

void pushMemRec(lua_State* L, int id) {
    auto* ref = static_cast<MemRecRef*>(lua_newuserdata(L, sizeof(MemRecRef)));
    ref->id = id;
    lua_getfield(L, LUA_REGISTRYINDEX, "ce_addresslist_generation");
    ref->generation = lua_tointeger(L, -1);
    lua_pop(L, 1);
    auto* list = currentList(L);
    ref->replaceGeneration = list ? list->replaceGeneration() : 0;
    luaL_getmetatable(L, MEMREC_MT);
    lua_setmetatable(L, -2);
}

void pushAddressListSingleton(lua_State* L) {
    auto* ref = static_cast<AddrListRef*>(lua_newuserdata(L, sizeof(AddrListRef)));
    (void)ref;
    luaL_getmetatable(L, ADDRLIST_MT);
    lua_setmetatable(L, -2);
}

ValueType parseTypeName(const char* s) {
    if (!s) return ValueType::Int32;
    std::string n = s;
    for (auto& c : n) c = (char)tolower((unsigned char)c);
    if (n == "byte" || n == "1 byte") return ValueType::Byte;
    if (n == "i16" || n == "2 bytes" || n == "word") return ValueType::Int16;
    if (n == "i32" || n == "4 bytes" || n == "dword") return ValueType::Int32;
    if (n == "i64" || n == "8 bytes" || n == "qword") return ValueType::Int64;
    if (n == "float") return ValueType::Float;
    if (n == "double") return ValueType::Double;
    if (n == "string") return ValueType::String;
    if (n == "unicode" || n == "unicodestring") return ValueType::UnicodeString;
    if (n == "aob" || n == "array of byte" || n == "bytearray") return ValueType::ByteArray;
    if (n == "binary") return ValueType::Binary;
    if (n == "pointer") return ValueType::Pointer;
    if (n == "all") return ValueType::All;
    if (n == "grouped") return ValueType::Grouped;
    if (n == "custom") return ValueType::Custom;
    return ValueType::Int32;
}

const char* typeName(ValueType t) {
    switch (t) {
        case ValueType::Byte:   return "Byte";
        case ValueType::Int16:  return "2 Bytes";
        case ValueType::Int32:  return "4 Bytes";
        case ValueType::Int64:  return "8 Bytes";
        case ValueType::Float:  return "Float";
        case ValueType::Double: return "Double";
        case ValueType::String: return "String";
        case ValueType::UnicodeString: return "Unicode";
        case ValueType::ByteArray: return "Array of byte";
        case ValueType::Binary: return "Binary";
        case ValueType::Pointer: return "Pointer";
        case ValueType::All: return "All";
        case ValueType::Grouped: return "Grouped";
        case ValueType::Custom: return "Custom";
    }
    return "4 Bytes";
}

// ── MemoryRecord methods ──

int l_mr_getID(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    lua_pushinteger(L, ref->id);
    return 1;
}

int l_mr_getDescription(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    lua_pushstring(L, snap->description.c_str());
    return 1;
}

// memrec.appendToEntry(parent): the record (with what is under it) becomes
// the last child of parent, as in Cheat Engine. A script uses it to put the
// records it makes under a header (the Expedition 33 table's character stats).
int l_mr_appendToEntry(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* parent = checkMemRec(L, 2);
    auto* list = currentList(L);
    if (!list) return luaL_error(L, "appendToEntry: no address list");
    if (!list->moveUnder(ref->id, parent->id))
        return luaL_error(L, "appendToEntry: the record could not go there (the parent is the record itself or under it, "
                             "or the list is being changed)");
    return 0;
}

int l_mr_setDescription(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const char* v = luaL_checkstring(L, 2);
    auto* list = currentList(L);
    if (list) list->setDescription(ref->id, v);
    return 0;
}

// A pointer record's chain: its base and offsets in CE's order (Offset[0]
// is the last one added, the first in the table file), from the record's
// pointer expression. Empty offsets for a plain address.
struct RecordChain {
    std::string base;
    std::vector<int64_t> offsets;
};
std::optional<RecordChain> recordChain(lua_State* L, int id) {
    auto* list = currentList(L);
    if (!list) return std::nullopt;
    auto snap = list->byId(id);
    if (!snap) return std::nullopt;
    if (auto chain = parsePointerExpression(snap->addressExpression); chain && !chain->offsets.empty())
        return RecordChain{chain->base, chain->offsets};
    char text[32];
    std::snprintf(text, sizeof text, "%llX", static_cast<unsigned long long>(snap->address));
    return RecordChain{snap->addressExpression.empty() ? std::string(text) : snap->addressExpression, {}};
}

void storeChain(lua_State* L, int id, const RecordChain& chain) {
    if (auto* list = currentList(L)) list->setAddressExpression(id, buildPointerExpression(chain.base, chain.offsets));
}

int l_mr_getOffsetCount(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto chain = recordChain(L, ref->id);
    lua_pushinteger(L, chain ? static_cast<lua_Integer>(chain->offsets.size()) : 0);
    return 1;
}

// OffsetCount = n: adds zero offsets or drops the last-added ones, as CE does.
int l_mr_setOffsetCount(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const lua_Integer n = luaL_checkinteger(L, 2);
    if (n < 0 || n > 64) return luaL_error(L, "OffsetCount must be 0 to 64");
    auto chain = recordChain(L, ref->id);
    if (!chain) return 0;
    chain->offsets.resize(static_cast<size_t>(n), 0);
    storeChain(L, ref->id, *chain);
    return 0;
}

int l_mr_getOffset(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const lua_Integer i = luaL_checkinteger(L, 2);
    auto chain = recordChain(L, ref->id);
    if (!chain || i < 0 || static_cast<size_t>(i) >= chain->offsets.size()) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, static_cast<lua_Integer>(chain->offsets[static_cast<size_t>(i)]));
    return 1;
}

int l_mr_setOffset(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const lua_Integer i = luaL_checkinteger(L, 2);
    const lua_Integer v = luaL_checkinteger(L, 3);
    auto chain = recordChain(L, ref->id);
    if (!chain || i < 0 || static_cast<size_t>(i) >= chain->offsets.size())
        return luaL_error(L, "Offset[%d]: the record has %d offsets", static_cast<int>(i),
                          chain ? static_cast<int>(chain->offsets.size()) : 0);
    chain->offsets[static_cast<size_t>(i)] = v;
    storeChain(L, ref->id, *chain);
    return 0;
}

// memrec.Offset: a proxy whose [i] reads and writes the record's offsets.
int l_mr_offsetProxyIndex(lua_State* L) {
    lua_getfield(L, 1, "__record");
    lua_replace(L, 1);
    return l_mr_getOffset(L);
}
int l_mr_offsetProxyNewIndex(lua_State* L) {
    lua_getfield(L, 1, "__record");
    lua_replace(L, 1);
    return l_mr_setOffset(L);
}
int l_mr_pushOffsetProxy(lua_State* L) {
    lua_newtable(L);
    lua_pushvalue(L, 1);
    lua_setfield(L, -2, "__record");
    lua_newtable(L);
    lua_pushcfunction(L, l_mr_offsetProxyIndex);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_mr_offsetProxyNewIndex);
    lua_setfield(L, -2, "__newindex");
    lua_setmetatable(L, -2);
    return 1;
}

// memrec.OffsetText[i]: an offset as text ("1C", "-8"); setting it takes a
// number in hex, as CE's offset boxes do.
int l_mr_getOffsetText(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const lua_Integer i = luaL_checkinteger(L, 2);
    auto chain = recordChain(L, ref->id);
    if (!chain || i < 0 || static_cast<size_t>(i) >= chain->offsets.size()) { lua_pushnil(L); return 1; }
    const int64_t v = chain->offsets[static_cast<size_t>(i)];
    char text[24];
    std::snprintf(text, sizeof text, v < 0 ? "-%llX" : "%llX",
                  static_cast<unsigned long long>(v < 0 ? -static_cast<unsigned long long>(v) : static_cast<unsigned long long>(v)));
    lua_pushstring(L, text);
    return 1;
}
int l_mr_setOffsetText(lua_State* L) {
    std::string text = luaL_checkstring(L, 3);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.erase(0, 1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
    bool negative = false;
    if (!text.empty() && (text[0] == '-' || text[0] == '+')) { negative = text[0] == '-'; text.erase(0, 1); }
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text.erase(0, 2);
    uint64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, 16);
    if (text.empty() || ec != std::errc() || end != text.data() + text.size())
        return luaL_error(L, "OffsetText: '%s' is not a hex number (symbolic offsets are not supported)", luaL_checkstring(L, 3));
    lua_pushinteger(L, static_cast<lua_Integer>(negative ? -static_cast<int64_t>(value) : static_cast<int64_t>(value)));
    lua_replace(L, 3);
    return l_mr_setOffset(L);
}
int l_mr_offsetTextProxyIndex(lua_State* L) {
    lua_getfield(L, 1, "__record");
    lua_replace(L, 1);
    return l_mr_getOffsetText(L);
}
int l_mr_offsetTextProxyNewIndex(lua_State* L) {
    lua_getfield(L, 1, "__record");
    lua_replace(L, 1);
    return l_mr_setOffsetText(L);
}
int l_mr_pushOffsetTextProxy(lua_State* L) {
    lua_newtable(L);
    lua_pushvalue(L, 1);
    lua_setfield(L, -2, "__record");
    lua_newtable(L);
    lua_pushcfunction(L, l_mr_offsetTextProxyIndex);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_mr_offsetTextProxyNewIndex);
    lua_setfield(L, -2, "__newindex");
    lua_setmetatable(L, -2);
    return 1;
}

// memrec.AddressString: the address as CE's list shows it, "P->" before a
// pointer's.
int l_mr_getAddressString(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    auto snap = list ? list->byId(ref->id) : std::nullopt;
    if (!snap) { lua_pushnil(L); return 1; }
    auto chain = recordChain(L, ref->id);
    char text[40];
    std::snprintf(text, sizeof text, "%s%08llX", chain && !chain->offsets.empty() ? "P->" : "",
                  static_cast<unsigned long long>(snap->address));
    lua_pushstring(L, text);
    return 1;
}

int l_mr_getAddress(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, (lua_Integer)snap->address);
    return 1;
}

int l_mr_setAddress(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) return 0;
    if (lua_type(L, 2) == LUA_TSTRING) {
        const char* s = lua_tostring(L, 2);
        char* endp = nullptr;
        uintptr_t v = (uintptr_t)strtoull(s, &endp, 0);
        // A fully-numeric string is a plain address; anything else (pointer deref
        // "[base]+off", module+offset, arithmetic) is a live-resolved expression.
        if (endp && *endp == '\0' && endp != s)
            list->setAddress(ref->id, v);
        else
            list->setAddressExpression(ref->id, s);
    } else {
        list->setAddress(ref->id, (uintptr_t)luaL_checkinteger(L, 2));
    }
    return 0;
}

int l_mr_getCurrentAddress(lua_State* L) {
    // For simple records (no offset chain) this is the same as Address.
    return l_mr_getAddress(L);
}

int l_mr_getType(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    // CE's number: a script record is vtAutoAssembler.
    lua_pushinteger(L, !snap->script.empty() ? lua_detail::kCeAutoAssembler : lua_detail::ceValueTypeNumber(snap->type));
    return 1;
}

int l_mr_setType(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    ValueType t;
    if (lua_type(L, 2) == LUA_TSTRING)
        t = parseTypeName(lua_tostring(L, 2));
    else {
        const lua_Integer number = luaL_checkinteger(L, 2);
        if (number == lua_detail::kCeAutoAssembler) return 0;   // a script record: its Script makes it one
        t = lua_detail::valueTypeFromCe(number);
    }
    auto* list = currentList(L);
    if (list) list->setType(ref->id, t);
    return 0;
}

int l_mr_getValue(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    // CE's mr.Value does a live read on access; prefer that so a synchronous
    // mr.Address=...; x=mr.Value works without waiting for the refresh timer.
    std::string live = list->liveValue(ref->id);
    if (!live.empty()) { lua_pushstring(L, live.c_str()); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    lua_pushstring(L, snap->value.c_str());
    return 1;
}

int l_mr_setValue(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    std::string v;
    if (lua_type(L, 2) == LUA_TNUMBER) {
        // Format locale-independently with '.': std::to_string honours the C
        // locale, which Qt sets to comma-decimal, and QString::toFloat (C locale,
        // '.') then rejects "2,5" and writes 0. std::to_chars always uses '.'.
        // Integers must format without a fractional part or the int parser rejects.
        char buf[64];
        char* end = lua_isinteger(L, 2)
            ? std::to_chars(buf, buf + sizeof(buf), (long long)lua_tointeger(L, 2)).ptr
            : std::to_chars(buf, buf + sizeof(buf), lua_tonumber(L, 2)).ptr;
        v.assign(buf, end);
    } else {
        v = luaL_checkstring(L, 2);
    }
    auto* list = currentList(L);
    if (list) list->setValue(ref->id, v);
    return 0;
}

int l_mr_getActive(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushboolean(L, 0); return 1; }
    auto snap = list->byId(ref->id);
    lua_pushboolean(L, snap && snap->active);
    return 1;
}

int l_mr_setActive(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    bool active = lua_toboolean(L, 2);
    auto* list = currentList(L);
    if (list) {
        bool ok = list->setActive(ref->id, active);
        lua_pushboolean(L, ok);
        return 1;
    }
    lua_pushboolean(L, 0);
    return 1;
}

int l_mr_disableWithoutExecute(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) return 0;
    // Bypass setActive so no enable/disable script runs — call setValue("") would be wrong;
    // best we can do without a dedicated API is set active false through the model. Real CE
    // skips the [DISABLE] script, but our model only fires the script on toggle paths through
    // setEntryActive. For now this is equivalent to setActive(false); upgrade later when we
    // expose a "raw" deactivation hook.
    list->setActive(ref->id, false);
    return 0;
}

int l_mr_getColor(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    lua_pushstring(L, snap->color.c_str());
    return 1;
}

int l_mr_setColor(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const char* v = luaL_checkstring(L, 2);
    auto* list = currentList(L);
    if (list) list->setColor(ref->id, v);
    return 0;
}

int l_mr_getScript(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushnil(L); return 1; }
    lua_pushstring(L, snap->script.c_str());
    return 1;
}

int l_mr_setScript(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    const char* v = luaL_checkstring(L, 2);
    auto* list = currentList(L);
    if (list) list->setScript(ref->id, v);
    return 0;
}

int l_mr_isGroup(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushboolean(L, 0); return 1; }
    auto snap = list->byId(ref->id);
    lua_pushboolean(L, snap && snap->isGroup);
    return 1;
}

int l_mr_getShowAsHex(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushboolean(L, 0); return 1; }
    auto snap = list->byId(ref->id);
    lua_pushboolean(L, snap && snap->showAsHex);
    return 1;
}

int l_mr_getIndent(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushinteger(L, 0); return 1; }
    auto snap = list->byId(ref->id);
    lua_pushinteger(L, snap ? snap->indent : 0);
    return 1;
}

int l_mr_setIndent(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) return 0;
    list->setIndent(ref->id, (int)luaL_checkinteger(L, 2));
    return 0;
}

// The record events tables set. OnActivate and OnDeactivate run when the record
// is toggled and OnDestroy when it is deleted; the others are kept so tables
// that set them (and read them back) work, but Wolf CE does not call them yet.
bool isMemRecEvent(const char* key) {
    static const char* const events[] = {"OnActivate", "OnDeactivate", "OnDestroy", "OnActivationFailure",
                                         "OnValueChanged", "OnValueChangedByUser", "OnGetDisplayValue"};
    for (const char* e : events)
        if (std::strcmp(key, e) == 0) return true;
    return false;
}

int l_mr_delete(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    // OnDestroy(sender) first, while the record still exists.
    pushMemRecCallbacks(L);
    lua_rawgeti(L, -1, ref->id);
    if (lua_istable(L, -1)) {
        lua_getfield(L, -1, "OnDestroy");
        if (lua_isfunction(L, -1)) {
            lua_pushvalue(L, 1);
            if (lua_pcall(L, 1, 0, 0) != LUA_OK) lua_pop(L, 1);   // a failing handler does not stop the delete
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 2);
    if (list) list->deleteById(ref->id);
    // Clear the record's callbacks.
    pushMemRecCallbacks(L);
    lua_pushnil(L);
    lua_rawseti(L, -2, ref->id);
    lua_pop(L, 1);
    return 0;
}

// ── Group hierarchy navigation ──
// The address list is a flat, ordered list with an `indent` per row (group
// nesting depth). A group's DIRECT children are the following rows at
// indent+1, up to the next row whose indent drops back to the group's level.
// This reads that structure so scripts can walk group hierarchies.
static int indexOfId(IAddressList* list, int id) {
    int n = list->count();
    for (int i = 0; i < n; ++i) {
        auto s = list->at(i);
        if (s && s->id == id) return i;
    }
    return -1;
}

int l_mr_getChildCount(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    int count = 0;
    if (list) {
        int idx = indexOfId(list, ref->id);
        auto self = idx >= 0 ? list->at(idx) : std::nullopt;
        if (self) {
            int d = self->indent, n = list->count();
            for (int i = idx + 1; i < n; ++i) {
                auto s = list->at(i);
                if (!s || s->indent <= d) break;   // block ended
                if (s->indent == d + 1) ++count;   // a direct child
            }
        }
    }
    lua_pushinteger(L, count);
    return 1;
}

// getChild(index) -> memrec | nil. 0-based, direct children only (CE-style).
int l_mr_getChild(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    int want = (int)luaL_checkinteger(L, 2);
    auto* list = currentList(L);
    if (list && want >= 0) {
        int idx = indexOfId(list, ref->id);
        auto self = idx >= 0 ? list->at(idx) : std::nullopt;
        if (self) {
            int d = self->indent, n = list->count(), c = 0;
            for (int i = idx + 1; i < n; ++i) {
                auto s = list->at(i);
                if (!s || s->indent <= d) break;
                if (s->indent == d + 1) {
                    if (c == want) { pushMemRec(L, s->id); return 1; }
                    ++c;
                }
            }
        }
    }
    lua_pushnil(L);
    return 1;
}

// getParent() -> memrec | nil. The nearest preceding row at a shallower indent.
int l_mr_getParent(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (list) {
        int idx = indexOfId(list, ref->id);
        auto self = idx >= 0 ? list->at(idx) : std::nullopt;
        if (self && self->indent > 0) {
            for (int i = idx - 1; i >= 0; --i) {
                auto s = list->at(i);
                if (s && s->indent < self->indent) { pushMemRec(L, s->id); return 1; }
            }
        }
    }
    lua_pushnil(L);
    return 1;
}

// Properties Wolf CE keeps for a table's scripts without a meaning of its
// own (CE's drop-down settings, Async, Options and the like): a Lua table per
// record in the registry, so a table that sets them reads them back instead
// of stopping on an error.
static void pushMemRecExtra(lua_State* L, int id) {
    lua_getfield(L, LUA_REGISTRYINDEX, "wolfce_memrec_extra");
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "wolfce_memrec_extra");
    }
    lua_rawgeti(L, -1, id);
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_rawseti(L, -3, id);
    }
    lua_remove(L, -2);
}

// CE's vt* number of a value type (vtByte 0 ... vtGrouped 14).
static int ceVarType(ValueType t) { return lua_detail::ceValueTypeNumber(t); }

// mr.Child[i]: the record's i-th direct child (0-based), as getChild.
static int memRecChildIndex(lua_State* L) {
    lua_pushcfunction(L, l_mr_getChild);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_pushvalue(L, 2);
    lua_call(L, 2, 1);
    return 1;
}

// The record's own properties beyond the basic ones; false when `key` is not one.
static void pushMemRecHotkeys(lua_State* L, int index);
static bool memRecMoreProperty(lua_State* L, const char* key) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    auto snap = list ? list->byId(ref->id) : std::nullopt;
    if (strcmp(key, "Index") == 0) {
        lua_pushinteger(L, list ? indexOfId(list, ref->id) : -1);
        return true;
    }
    if (strcmp(key, "Parent") == 0) { lua_settop(L, 1); l_mr_getParent(L); return true; }
    if (strcmp(key, "Child") == 0) {
        lua_newtable(L);
        lua_newtable(L);
        lua_pushvalue(L, 1);
        lua_pushcclosure(L, memRecChildIndex, 1);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        return true;
    }
    if (strcmp(key, "ShowAsSigned") == 0) { lua_pushboolean(L, snap && snap->showAsSigned); return true; }
    if (strcmp(key, "VarType") == 0) { lua_pushinteger(L, snap ? ceVarType(snap->type) : 2); return true; }
    if (strcmp(key, "AllowIncrease") == 0) { lua_pushboolean(L, !snap || (snap->freezeMode != 2 && snap->freezeMode != 3)); return true; }
    if (strcmp(key, "AllowDecrease") == 0) { lua_pushboolean(L, !snap || (snap->freezeMode != 1 && snap->freezeMode != 4)); return true; }
    if (strcmp(key, "IsAddressGroupHeader") == 0) { lua_pushboolean(L, snap && snap->isGroup && snap->address != 0); return true; }
    if (strcmp(key, "IsReadable") == 0) {
        const std::string value = list ? list->liveValue(ref->id) : std::string();
        lua_pushboolean(L, !value.empty() && value != "??");
        return true;
    }
    if (strcmp(key, "NumericalValue") == 0) {
        const std::string value = list ? list->liveValue(ref->id) : std::string();
        lua_pushstring(L, value.c_str());
        if (!lua_stringtonumber(L, value.c_str())) lua_pushnil(L);
        lua_remove(L, -2);
        return true;
    }
    if (strcmp(key, "HotkeyCount") == 0) {
        pushMemRecHotkeys(L, 1);
        const lua_Integer made = static_cast<lua_Integer>(lua_rawlen(L, -1));
        lua_pop(L, 1);
        lua_pushinteger(L, (snap && !snap->hotkeyKeys.empty() ? 1 : 0) + made);
        return true;
    }
    if (strcmp(key, "Hotkey") == 0) {   // mr.Hotkey[i]: the hotkeys made from Lua
        pushMemRecHotkeys(L, 1);
        lua_newtable(L);
        lua_newtable(L);
        lua_pushvalue(L, -3);
        lua_pushcclosure(L, [](lua_State* S) -> int {
            lua_rawgeti(S, lua_upvalueindex(1), luaL_checkinteger(S, 2) + 1);
            return 1;
        }, 1);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        lua_remove(L, -2);
        return true;
    }
    return false;
}

// Defaults for the kept properties CE gives every record.
static void pushMemRecExtraDefault(lua_State* L, const char* key) {
    if (strcmp(key, "DropDownList") == 0) {
        // A Stringlist like CE's (its Text holds "value:description" lines).
        lua_getglobal(L, "createStringlist");
        if (lua_isfunction(L, -1) && lua_pcall(L, 0, 1, 0) == LUA_OK) return;
        lua_pop(L, 1);
        lua_pushnil(L);
        return;
    }
    static const char* const falses[] = {"Async", "AsyncProcessing", "Collapsed", "DropDownReadOnly", "DropDownDescriptionOnly",
                                         "DisplayAsDropDownListItem", "DropDownLinked", "HasMouseOver", "Selected"};
    for (const char* f : falses) if (strcmp(key, f) == 0) { lua_pushboolean(L, 0); return; }
    if (strcmp(key, "Options") == 0) { lua_pushstring(L, "[]"); return; }
    if (strcmp(key, "CustomTypeName") == 0 || strcmp(key, "DropDownLinkedMemrec") == 0 ||
        strcmp(key, "DropDownValue") == 0 || strcmp(key, "DropDownDescription") == 0) { lua_pushstring(L, ""); return; }
    if (strcmp(key, "DropDownCount") == 0 || strcmp(key, "AsyncProcessingTime") == 0) { lua_pushinteger(L, 0); return; }
    lua_pushnil(L);
}

// MemoryRecord __index: method first, then property getter.
// Memory record hotkeys made from Lua (lua_compat_more's helpers): the
// list of record `index`'s hotkeys on the stack.
static void pushMemRecHotkeys(lua_State* L, int index) {
    index = lua_absindex(L, index);
    lua_getglobal(L, "__wolfce_memrec_hotkeys");
    if (!lua_isfunction(L, -1)) { lua_pop(L, 1); lua_newtable(L); return; }
    lua_pushvalue(L, index);
    lua_call(L, 1, 1);
}

static int l_mr_createHotkey(lua_State* L) {
    lua_getglobal(L, "__wolfce_memrec_createHotkey");
    if (!lua_isfunction(L, -1)) return luaL_error(L, "createHotkey: hotkeys are not available here");
    lua_insert(L, 1);
    lua_call(L, lua_gettop(L) - 1, 1);
    return 1;
}
static int l_mr_getHotkey(lua_State* L) {
    const lua_Integer at = luaL_checkinteger(L, 2);
    pushMemRecHotkeys(L, 1);
    lua_rawgeti(L, -1, at + 1);
    return 1;
}
static int l_mr_getHotkeyByID(lua_State* L) {
    const lua_Integer id = luaL_checkinteger(L, 2);
    pushMemRecHotkeys(L, 1);
    const int list = lua_gettop(L);
    for (lua_Integer i = 1; lua_rawgeti(L, list, i) == LUA_TTABLE; ++i) {
        lua_getfield(L, -1, "ID");
        if (lua_tointeger(L, -1) == id) { lua_pop(L, 1); return 1; }
        lua_pop(L, 2);
    }
    lua_pushnil(L);
    return 1;
}

int l_mr__index(lua_State* L) {
    luaL_checkudata(L, 1, MEMREC_MT);
    const char* key = luaL_checkstring(L, 2);

    // Look up methods table (stored as uvalue 1 of the metatable, but easier via fields_table)
    luaL_getmetatable(L, MEMREC_MT);
    lua_getfield(L, -1, "__methods");
    lua_getfield(L, -1, key);
    if (!lua_isnil(L, -1)) {
        // Stack: ud, key, mt, methods, fn. Return fn bound to the record so
        // mr.getValue() works as well as mr:getValue().
        bindMethod(L, 1);
        return 1;
    }
    lua_pop(L, 3);  // pop nil, methods, mt — back to ud, key

    // Property getters
    if (strcmp(key, "ID") == 0) return l_mr_getID(L);
    if (strcmp(key, "Description") == 0) return l_mr_getDescription(L);
    if (strcmp(key, "Address") == 0) return l_mr_getAddress(L);
    if (strcmp(key, "CurrentAddress") == 0) return l_mr_getCurrentAddress(L);
    if (strcmp(key, "OffsetCount") == 0) return l_mr_getOffsetCount(L);
    if (strcmp(key, "Offset") == 0) return l_mr_pushOffsetProxy(L);
    if (strcmp(key, "OffsetText") == 0) return l_mr_pushOffsetTextProxy(L);
    if (strcmp(key, "AddressString") == 0) return l_mr_getAddressString(L);
    if (strcmp(key, "Type") == 0) return l_mr_getType(L);
    if (strcmp(key, "Value") == 0) return l_mr_getValue(L);
    if (strcmp(key, "NumericalValue") == 0) {
        // The value as a number, nil when it does not read as one (a string record).
        l_mr_getValue(L);
        if (lua_type(L, -1) == LUA_TSTRING && lua_stringtonumber(L, lua_tostring(L, -1)) == 0) lua_pushnil(L);
        else if (lua_type(L, -1) != LUA_TSTRING && lua_type(L, -1) != LUA_TNUMBER) lua_pushnil(L);
        return 1;
    }
    if (strcmp(key, "Active") == 0) return l_mr_getActive(L);
    if (strcmp(key, "Color") == 0) return l_mr_getColor(L);
    if (strcmp(key, "Script") == 0) return l_mr_getScript(L);
    if (strcmp(key, "IsGroupHeader") == 0) return l_mr_isGroup(L);
    if (strcmp(key, "ShowAsHex") == 0) return l_mr_getShowAsHex(L);
    if (strcmp(key, "DontSave") == 0) {
        auto* ref = checkMemRec(L, 1);
        auto* list = currentList(L);
        auto snap = list ? list->byId(ref->id) : std::nullopt;
        lua_pushboolean(L, snap && snap->dontSave);
        return 1;
    }
    if (strcmp(key, "Indent") == 0) return l_mr_getIndent(L);
    if (strcmp(key, "Count") == 0) return l_mr_getChildCount(L);  // direct child count
    if (isMemRecEvent(key)) {
        auto* ref = checkMemRec(L, 1);
        pushMemRecCallbacks(L);
        lua_rawgeti(L, -1, ref->id);
        if (!lua_istable(L, -1)) { lua_pushnil(L); return 1; }
        lua_pushvalue(L, 2);
        lua_rawget(L, -2);
        return 1;
    }
    if (memRecMoreProperty(L, key)) return 1;
    // A kept property: what a script set, else CE's default (a DropDownList
    // is made once and kept, so its Text sticks).
    {
        auto* ref = checkMemRec(L, 1);
        pushMemRecExtra(L, ref->id);
        const int extra = lua_gettop(L);
        lua_getfield(L, extra, key);
        if (!lua_isnil(L, -1)) return 1;
        lua_pop(L, 1);
        pushMemRecExtraDefault(L, key);
        if (strcmp(key, "DropDownList") == 0 && !lua_isnil(L, -1)) {
            lua_pushvalue(L, -1);
            lua_setfield(L, extra, key);
        }
        return 1;
    }
}

int l_mr__newindex(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    // Copy the key: lua_remove(L, 2) below drops the stack reference, and a long
    // dynamically-built key would otherwise be collectible before the dispatch
    // (and luaL_error's %s) reads it. A fixed buffer, because the setters and
    // luaL_error longjmp past C++ destructors; no property name is this long.
    size_t keyLen = 0;
    const char* keyArg = luaL_checklstring(L, 2, &keyLen);
    char key[64];
    if (keyLen >= sizeof(key)) return luaL_error(L, "unknown MemoryRecord property");
    std::memcpy(key, keyArg, keyLen + 1);

    // Events (OnActivate, OnDeactivate, OnDestroy, ...): each in its own slot
    // of the record's entry in the registry callbacks table.
    if (isMemRecEvent(key)) {
        if (!lua_isnil(L, 3)) luaL_checktype(L, 3, LUA_TFUNCTION);
        pushMemRecCallbacks(L);
        lua_rawgeti(L, -1, ref->id);
        if (!lua_istable(L, -1)) {
            lua_pop(L, 1);
            lua_newtable(L);
            lua_pushvalue(L, -1);
            lua_rawseti(L, -3, ref->id);
        }
        lua_pushvalue(L, 2);
        lua_pushvalue(L, 3);
        lua_rawset(L, -3);
        lua_pop(L, 2);
        return 0;
    }

    // Property setters expect stack [self, value]. __newindex hands us [self, key, value],
    // so drop the key, then dispatch by name.
    lua_remove(L, 2);
    if (strcmp(key, "Description") == 0) { l_mr_setDescription(L); return 0; }
    if (strcmp(key, "Address") == 0)     { l_mr_setAddress(L);     return 0; }
    if (strcmp(key, "OffsetCount") == 0) { l_mr_setOffsetCount(L); return 0; }
    if (strcmp(key, "Type") == 0)        { l_mr_setType(L);        return 0; }
    if (strcmp(key, "Value") == 0)       { l_mr_setValue(L);       return 0; }
    // NumericalValue: the value as a number (setValue formats numbers itself).
    if (strcmp(key, "NumericalValue") == 0) { (void)luaL_checknumber(L, 2); l_mr_setValue(L); return 0; }
    if (strcmp(key, "Active") == 0)      { l_mr_setActive(L);      return 0; }
    if (strcmp(key, "Color") == 0)       { l_mr_setColor(L);       return 0; }
    if (strcmp(key, "Script") == 0)      { l_mr_setScript(L);      return 0; }
    // Freeze direction (CE-style): FreezeDirection is the raw mode (0=locked,
    // 1=IncreaseOnly, 2=DecreaseOnly, 3=NeverIncrease, 4=NeverDecrease);
    // AllowIncrease=false blocks increases, AllowDecrease=false blocks decreases.
    // NOTE: the key was removed above, so the assigned value is now at index 2.
    if (strcmp(key, "FreezeDirection") == 0) {
        if (auto* list = currentList(L)) list->setFreezeMode(ref->id, (int)luaL_checkinteger(L, 2));
        return 0;
    }
    if (strcmp(key, "ShowAsHex") == 0) {
        if (auto* list = currentList(L)) list->setHexView(ref->id, lua_toboolean(L, 2));
        return 0;
    }
    if (strcmp(key, "DontSave") == 0) {
        if (auto* list = currentList(L)) list->setDontSave(ref->id, lua_toboolean(L, 2));
        return 0;
    }
    if (strcmp(key, "Indent") == 0) {
        if (auto* list = currentList(L)) list->setIndent(ref->id, (int)luaL_checkinteger(L, 2));
        return 0;
    }
    if (strcmp(key, "AllowDecrease") == 0) {
        if (auto* list = currentList(L)) list->setFreezeMode(ref->id, lua_toboolean(L, 2) ? 0 : 1);
        return 0;
    }
    if (strcmp(key, "AllowIncrease") == 0) {
        if (auto* list = currentList(L)) list->setFreezeMode(ref->id, lua_toboolean(L, 2) ? 0 : 3);
        return 0;
    }

    if (strcmp(key, "ShowAsSigned") == 0) {
        if (auto* list = currentList(L)) list->setSigned(ref->id, lua_toboolean(L, 2));
        return 0;
    }
    if (strcmp(key, "Collapsed") == 0 || strcmp(key, "Async") == 0 || strcmp(key, "Options") == 0 ||
        std::strncmp(key, "DropDown", 8) == 0 || strcmp(key, "DisplayAsDropDownListItem") == 0 ||
        strcmp(key, "CustomTypeName") == 0 || strcmp(key, "Selected") == 0 || strcmp(key, "AsyncProcessing") == 0) {
        // Kept for the script (the GUI does not show these yet).
        pushMemRecExtra(L, ref->id);
        lua_pushvalue(L, 2);
        lua_setfield(L, -2, key);
        return 0;
    }
    return luaL_error(L, "unknown MemoryRecord property '%s'", key);
}

// CE's edit bracket and re-reading: Wolf CE applies each change at once.
static int l_mr_noop(lua_State* L) { (void)L; return 0; }

int l_mr__tostring(lua_State* L) {
    auto* ref = checkMemRec(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushfstring(L, "MemoryRecord(id=%d, detached)", ref->id); return 1; }
    auto snap = list->byId(ref->id);
    if (!snap) { lua_pushfstring(L, "MemoryRecord(id=%d, deleted)", ref->id); return 1; }
    // lua_pushfstring supports only %s %c %d %I %f %p %U %% — a %llx here made
    // tostring(mr) raise "invalid option '%l'". Format the address first.
    char addr[32];
    std::snprintf(addr, sizeof(addr), "0x%llx", static_cast<unsigned long long>(snap->address));
    lua_pushfstring(L, "MemoryRecord(id=%d, addr=%s, type=%s, desc=%s)",
        ref->id, addr, typeName(snap->type), snap->description.c_str());
    return 1;
}

// ── AddressList methods ──

int l_al_getCount(lua_State* L) {
    (void)checkAddrList(L, 1);
    auto* list = currentList(L);
    lua_pushinteger(L, list ? list->count() : 0);
    return 1;
}

int l_al_getMemoryRecord(lua_State* L) {
    (void)checkAddrList(L, 1);
    int idx = (int)luaL_checkinteger(L, 2);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->at(idx);
    if (!snap) { lua_pushnil(L); return 1; }
    pushMemRec(L, snap->id);
    return 1;
}

int l_al_getMemoryRecordByID(lua_State* L) {
    (void)checkAddrList(L, 1);
    int id = (int)luaL_checkinteger(L, 2);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    auto snap = list->byId(id);
    if (!snap) { lua_pushnil(L); return 1; }
    pushMemRec(L, snap->id);
    return 1;
}

int l_al_getMemoryRecordByDescription(lua_State* L) {
    (void)checkAddrList(L, 1);
    const char* desc = luaL_checkstring(L, 2);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    int id = list->findIdByDescription(desc);
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

int l_al_createMemoryRecord(lua_State* L) {
    (void)checkAddrList(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    int id = list->createEntry(0, ValueType::Int32, "No description");
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

// createGroup([description]) -> a group-header memory record (IsGroupHeader=true).
// Child records are nested under it via their .Indent property.
int l_al_createGroup(lua_State* L) {
    (void)checkAddrList(L, 1);
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    const char* desc = (lua_gettop(L) >= 2 && lua_isstring(L, 2)) ? lua_tostring(L, 2) : "New Group";
    int id = list->createGroup(desc);
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

int l_al_disableAllWithoutExecute(lua_State* L) {
    (void)checkAddrList(L, 1);
    auto* list = currentList(L);
    if (list) list->disableAllWithoutExecute();
    return 0;
}

// The address list's script-side state: the selected record (Wolf CE's
// table view does not share its selection with Lua, so a script selects for
// itself with setSelectedRecord), the event handlers a table sets
// (OnValueChange and the others: kept and returned, not called by the view)
// and LoadedTableVersion.
void pushAddressListState(lua_State* L) {
    if (lua_getfield(L, LUA_REGISTRYINDEX, "ce_addresslist_state") != LUA_TTABLE) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "ce_addresslist_state");
    }
}

// The selected record's id, or -1 when none is selected or it was deleted.
int selectedRecordId(lua_State* L) {
    pushAddressListState(L);
    lua_getfield(L, -1, "selected");
    int id = lua_isinteger(L, -1) ? (int)lua_tointeger(L, -1) : -1;
    lua_pop(L, 2);
    auto* list = currentList(L);
    if (id < 0 || !list || !list->byId(id)) return -1;
    return id;
}

int l_al_getSelectedRecords(lua_State* L) {
    (void)checkAddrList(L, 1);
    lua_newtable(L);
    int id = selectedRecordId(L);
    if (id >= 0) {
        pushMemRec(L, id);
        lua_rawseti(L, -2, 1);
    }
    return 1;
}

int l_al_getSelectedRecord(lua_State* L) {
    (void)checkAddrList(L, 1);
    int id = selectedRecordId(L);
    if (id < 0) lua_pushnil(L);
    else pushMemRec(L, id);
    return 1;
}

int l_al_setSelectedRecord(lua_State* L) {
    (void)checkAddrList(L, 1);
    int id = -1;
    if (!lua_isnoneornil(L, 2)) id = checkMemRec(L, 2)->id;
    pushAddressListState(L);
    if (id < 0) lua_pushnil(L);
    else lua_pushinteger(L, id);
    lua_setfield(L, -2, "selected");
    lua_pop(L, 1);
    return 0;
}

// getMemoryRecordsWithDescription(desc): every record with that description, in list order.
int l_al_getMemoryRecordsWithDescription(lua_State* L) {
    (void)checkAddrList(L, 1);
    const char* desc = luaL_checkstring(L, 2);
    lua_newtable(L);
    auto* list = currentList(L);
    if (!list) return 1;
    int n = 0;
    for (int i = 0, count = list->count(); i < count; ++i) {
        auto snap = list->at(i);
        if (!snap || snap->description != desc) continue;
        pushMemRec(L, snap->id);
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

// doValueChange and the other do*Change methods open Cheat Engine's edit
// dialogs for the selected record; a script cannot answer a dialog, so they
// do nothing here. rebuildDescriptionCache: descriptions are always looked
// up directly.
int l_al_noop(lua_State* L) {
    (void)checkAddrList(L, 1);
    return 0;
}

const char* const kAddressListEvents[] = {
    "OnAddressChange", "OnAutoAssemblerEdit", "OnDescriptionChange", "OnTypeChange", "OnValueChange"};

bool isAddressListEvent(const char* key) {
    for (const char* k : kAddressListEvents)
        if (std::strcmp(key, k) == 0) return true;
    return false;
}

// The address list's colours and other look-only properties: kept, so a table
// that sets them (a theme) and reads them back works, but they do not change
// Wolf CE's own table view. Control[0] (CE's tree view) takes the same kind
// of settings and ignores them.
const char* const kAddressListLook[] = {
    "CheckboxActiveColor", "CheckboxActiveSelectedColor", "CheckboxColor", "CheckboxSelectedColor",
    "DecreaseArrowColor", "ExpandSignColor", "IncreaseArrowColor", "SelectedBackgroundColor",
    "SelectedSecondaryBackgroundColor", "BackgroundColor", "Color"};

bool isAddressListLook(const char* key) {
    for (const char* k : kAddressListLook)
        if (std::strcmp(key, k) == 0) return true;
    return false;
}

void pushAddressListLook(lua_State* L) {
    if (lua_getfield(L, LUA_REGISTRYINDEX, "ce_addresslist_look") != LUA_TTABLE) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, LUA_REGISTRYINDEX, "ce_addresslist_look");
    }
}

// The GUI's cheat table view as a control (scripting/lua_gui registers the
// function that gives it); false, with nothing pushed, without a GUI.
bool pushAddressListWidget(lua_State* L) {
    if (lua_getfield(L, LUA_REGISTRYINDEX, "ce_addresslist_widget") != LUA_TFUNCTION) { lua_pop(L, 1); return false; }
    if (lua_pcall(L, 0, 1, 0) != LUA_OK || lua_isnil(L, -1)) { lua_pop(L, 1); return false; }
    return true;
}

int l_al__newindex(lua_State* L) {
    luaL_checkudata(L, 1, ADDRLIST_MT);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "SelectedRecord") == 0) {
        lua_settop(L, 3);
        lua_remove(L, 2);
        return l_al_setSelectedRecord(L);
    }
    if (isAddressListEvent(key) || std::strcmp(key, "LoadedTableVersion") == 0) {
        if (isAddressListEvent(key) && !lua_isnil(L, 3) && !lua_isfunction(L, 3))
            return luaL_error(L, "AddressList.%s takes a function or nil", key);
        if (!isAddressListEvent(key)) (void)luaL_checkinteger(L, 3);
        pushAddressListState(L);
        lua_pushvalue(L, 2);
        lua_pushvalue(L, 3);
        lua_rawset(L, -3);
        return 0;
    }
    if (!isAddressListLook(key)) {
        if (pushAddressListWidget(L)) {   // a control's property (PopupMenu, Visible...)
            lua_pushvalue(L, 2);
            lua_pushvalue(L, 3);
            lua_settable(L, -3);
            return 0;
        }
        return luaL_error(L, "the AddressList property '%s' cannot be set", key);
    }
    pushAddressListLook(L);
    lua_pushvalue(L, 2);
    lua_pushvalue(L, 3);
    lua_rawset(L, -3);
    return 0;
}

// al.Control[0]: an object that takes look settings (BackgroundColor = c) and keeps them.
void pushAddressListControls(lua_State* L) {
    lua_newtable(L);
    pushAddressListLook(L);
    lua_getfield(L, -1, "ce_view");
    if (!lua_istable(L, -1)) {
        lua_pop(L, 1);
        lua_newtable(L);
        lua_pushvalue(L, -1);
        lua_setfield(L, -3, "ce_view");
    }
    lua_remove(L, -2);   // the look table
    lua_rawseti(L, -2, 0);
}

int l_al__index(lua_State* L) {
    luaL_checkudata(L, 1, ADDRLIST_MT);
    if (lua_type(L, 2) == LUA_TNUMBER) {
        int idx = (int)lua_tointeger(L, 2);
        auto* list = currentList(L);
        if (!list) { lua_pushnil(L); return 1; }
        auto snap = list->at(idx);
        if (!snap) { lua_pushnil(L); return 1; }
        pushMemRec(L, snap->id);
        return 1;
    }
    const char* key = luaL_checkstring(L, 2);

    luaL_getmetatable(L, ADDRLIST_MT);
    lua_getfield(L, -1, "__methods");
    lua_getfield(L, -1, key);
    if (!lua_isnil(L, -1)) { bindMethod(L, 1); return 1; }   // '.' and ':' calls
    lua_pop(L, 3);

    if (strcmp(key, "Count") == 0) return l_al_getCount(L);
    if (strcmp(key, "Control") == 0) { pushAddressListControls(L); return 1; }
    if (strcmp(key, "ControlCount") == 0) { lua_pushinteger(L, 1); return 1; }
    if (strcmp(key, "SelectedRecord") == 0) return l_al_getSelectedRecord(L);
    if (strcmp(key, "SelCount") == 0) { lua_pushinteger(L, selectedRecordId(L) >= 0 ? 1 : 0); return 1; }
    if (strcmp(key, "MemoryRecord") == 0) {
        // al.MemoryRecord[i] is al[i].
        lua_newtable(L);
        lua_newtable(L);
        lua_pushvalue(L, 1);
        lua_setfield(L, -2, "__index");
        lua_setmetatable(L, -2);
        return 1;
    }
    if (isAddressListEvent(key) || strcmp(key, "LoadedTableVersion") == 0) {
        pushAddressListState(L);
        lua_getfield(L, -1, key);
        if (lua_isnil(L, -1) && key[0] == 'L') lua_pushinteger(L, 0);
        return 1;
    }
    if (isAddressListLook(key)) {
        pushAddressListLook(L);
        // Unset: clDefault, the colour the theme gives (CE answers its own default).
        if (lua_getfield(L, -1, key) == LUA_TNIL) { lua_pop(L, 1); lua_pushinteger(L, 0x20000000); }
        return 1;
    }
    // The rest of a control's members (PopupMenu, Canvas, Width, Font...),
    // from the GUI's cheat table view when there is one.
    if (pushAddressListWidget(L)) {
        lua_getfield(L, -1, key);
        return 1;
    }

    lua_pushnil(L);
    return 1;
}

// ── Globals ──

int l_getAddressList(lua_State* L) {
    pushAddressListSingleton(L);
    return 1;
}

int l_createMemoryRecord(lua_State* L) {
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    int id = list->createEntry(0, ValueType::Int32, "No description");
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

// Global convenience mirror of addresslist:createGroup().
int l_createGroup(lua_State* L) {
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    const char* desc = (lua_gettop(L) >= 1 && lua_isstring(L, 1)) ? lua_tostring(L, 1) : "New Group";
    int id = list->createGroup(desc);
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

int l_getMemoryRecord(lua_State* L) {
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    int idx = (int)luaL_checkinteger(L, 1);
    auto snap = list->at(idx);
    if (!snap) { lua_pushnil(L); return 1; }
    pushMemRec(L, snap->id);
    return 1;
}

// Global form of the address-list method: CE exposes both
// getMemoryRecordByDescription(desc) and addresslist:getMemoryRecordByDescription.
int l_getMemoryRecordByDescription(lua_State* L) {
    auto* list = currentList(L);
    if (!list) { lua_pushnil(L); return 1; }
    const char* desc = luaL_checkstring(L, 1);
    int id = list->findIdByDescription(desc);
    if (id < 0) { lua_pushnil(L); return 1; }
    pushMemRec(L, id);
    return 1;
}

void buildMemRecMetatable(lua_State* L) {
    luaL_newmetatable(L, MEMREC_MT);

    // __methods sub-table (looked up by __index for `mr:method()` syntax)
    lua_newtable(L);
    static const luaL_Reg methods[] = {
        {"getID",                 l_mr_getID},
        {"getDescription",        l_mr_getDescription},
        {"setDescription",        l_mr_setDescription},
        {"appendToEntry",         l_mr_appendToEntry},
        {"createHotkey",          l_mr_createHotkey},
        {"getHotkey",             l_mr_getHotkey},
        {"getHotkeyByID",         l_mr_getHotkeyByID},
        {"getAddress",            l_mr_getAddress},
        {"setAddress",            l_mr_setAddress},
        {"getCurrentAddress",     l_mr_getCurrentAddress},
        {"getOffsetCount",        l_mr_getOffsetCount},
        {"setOffsetCount",        l_mr_setOffsetCount},
        {"getOffset",             l_mr_getOffset},
        {"setOffset",             l_mr_setOffset},
        {"getType",               l_mr_getType},
        {"setType",               l_mr_setType},
        {"getValue",              l_mr_getValue},
        {"setValue",              l_mr_setValue},
        {"getActive",             l_mr_getActive},
        {"setActive",             l_mr_setActive},
        {"isActive",              l_mr_getActive},
        {"disableWithoutExecute", l_mr_disableWithoutExecute},
        {"getColor",              l_mr_getColor},
        {"setColor",              l_mr_setColor},
        {"getScript",             l_mr_getScript},
        {"setScript",             l_mr_setScript},
        {"isGroupHeader",         l_mr_isGroup},
        {"getIndent",             l_mr_getIndent},
        {"setIndent",             l_mr_setIndent},
        {"getChildCount",         l_mr_getChildCount},
        {"getChild",              l_mr_getChild},
        {"getParent",             l_mr_getParent},
        {"delete",                l_mr_delete},
        {"beginEdit",             l_mr_noop},
        {"endEdit",               l_mr_noop},
        {"reinterpret",           l_mr_noop},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, methods, 0);
    lua_setfield(L, -2, "__methods");

    lua_pushcfunction(L, l_mr__index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_mr__newindex);
    lua_setfield(L, -2, "__newindex");
    lua_pushcfunction(L, l_mr__tostring);
    lua_setfield(L, -2, "__tostring");

    lua_pop(L, 1);  // pop metatable
}

void buildAddrListMetatable(lua_State* L) {
    luaL_newmetatable(L, ADDRLIST_MT);

    lua_newtable(L);
    static const luaL_Reg methods[] = {
        {"getCount",                       l_al_getCount},
        {"getMemoryRecord",                l_al_getMemoryRecord},
        {"getMemoryRecordByID",            l_al_getMemoryRecordByID},
        {"getMemoryRecordByDescription",   l_al_getMemoryRecordByDescription},
        {"createMemoryRecord",             l_al_createMemoryRecord},
        {"createGroup",                    l_al_createGroup},
        {"disableAllWithoutExecute",       l_al_disableAllWithoutExecute},
        {"getSelectedRecords",             l_al_getSelectedRecords},
        {"getSelectedRecord",              l_al_getSelectedRecord},
        {"setSelectedRecord",              l_al_setSelectedRecord},
        {"getMemoryRecordsWithDescription", l_al_getMemoryRecordsWithDescription},
        {"doAddressChange",                l_al_noop},
        {"doDescriptionChange",            l_al_noop},
        {"doTypeChange",                   l_al_noop},
        {"doValueChange",                  l_al_noop},
        {"rebuildDescriptionCache",        l_al_noop},
        {nullptr, nullptr},
    };
    luaL_setfuncs(L, methods, 0);
    lua_setfield(L, -2, "__methods");

    lua_pushcfunction(L, l_al__index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, l_al__newindex);
    lua_setfield(L, -2, "__newindex");

    lua_pop(L, 1);
}

} // anonymous namespace

void registerMemoryRecordBindings(lua_State* L) {
    buildMemRecMetatable(L);
    buildAddrListMetatable(L);

    lua_register(L, "getAddressList",   l_getAddressList);
    lua_register(L, "createMemoryRecord", l_createMemoryRecord);
    lua_register(L, "createGroup",      l_createGroup);
    lua_register(L, "getMemoryRecord",  l_getMemoryRecord);
    lua_register(L, "getMemoryRecordByDescription", l_getMemoryRecordByDescription);

    // CE convention: `addresslist` / `AddressList` are also globals returning the singleton.
    pushAddressListSingleton(L);
    lua_setglobal(L, "addresslist");
    pushAddressListSingleton(L);
    lua_setglobal(L, "AddressList");
}

} // namespace ce
