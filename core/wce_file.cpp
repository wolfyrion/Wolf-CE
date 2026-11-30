// Wolf CE tables (.wce): see wce_file.hpp and docs/WCE_FORMAT.md.
#include "core/wce_file.hpp"

#include "core/json.hpp"

#include <algorithm>
#include <climits>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <optional>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <sstream>
#include <unistd.h>

namespace ce {
namespace {

using json::Value;

// A JSON number as a record id: a whole number that fits an int, else nothing
// (std::stoll would throw on 99999999999999999999 from an untrusted file).
std::optional<int> idValue(const Value& v) {
    if (!v.isNumber()) return std::nullopt;
    char* end = nullptr;
    errno = 0;
    const long long n = std::strtoll(v.stringValue.c_str(), &end, 10);
    if (errno || !end || *end || n < INT_MIN || n > INT_MAX) return std::nullopt;
    return static_cast<int>(n);
}

constexpr size_t kMaxFile = 64u << 20;
constexpr size_t kMaxCheats = 200000;
constexpr int kMaxDepth = 64;

struct TypeName { ValueType type; const char* name; };
constexpr TypeName kTypes[] = {
    {ValueType::Byte, "byte"},     {ValueType::Int16, "int16"},  {ValueType::Int32, "int32"},
    {ValueType::Int64, "int64"},   {ValueType::Float, "float"},  {ValueType::Double, "double"},
    {ValueType::String, "string"}, {ValueType::UnicodeString, "unicode"}, {ValueType::ByteArray, "bytes"},
    {ValueType::Binary, "binary"}, {ValueType::Pointer, "pointer"}, {ValueType::Custom, "custom"},
};
constexpr const char* kFreeze[] = {"normal", "increase-only", "decrease-only", "never-increase", "never-decrease"};

const char* typeName(ValueType t) {
    for (const auto& n : kTypes) if (n.type == t) return n.name;
    return nullptr;
}
std::optional<ValueType> typeFromName(const std::string& s) {
    for (const auto& n : kTypes) if (s == n.name) return n.type;
    return std::nullopt;
}

std::string hex(int64_t v) {
    char b[32];
    if (v < 0) std::snprintf(b, sizeof b, "-%llX", static_cast<unsigned long long>(-v));
    else std::snprintf(b, sizeof b, "%llX", static_cast<unsigned long long>(v));
    return b;
}
std::optional<int64_t> fromHex(std::string s) {
    bool negative = false;
    if (!s.empty() && s[0] == '-') { negative = true; s.erase(0, 1); }
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.erase(0, 2);
    if (s.empty() || s.size() > 16) return std::nullopt;
    uint64_t v = 0;
    for (char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return std::nullopt;
        v = v * 16 + static_cast<uint64_t>(std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : std::tolower(c) - 'a' + 10);
    }
    return negative ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
}

// Pretty JSON: two spaces per level, short arrays of scalars on one line.
void pretty(const Value& v, std::string& out, int depth) {
    const std::string pad(static_cast<size_t>(depth) * 2, ' '), inner(static_cast<size_t>(depth + 1) * 2, ' ');
    switch (v.type) {
    case Value::Type::Object: {
        if (v.objectOrder.empty()) { out += "{}"; return; }
        out += "{\n";
        for (size_t i = 0; i < v.objectOrder.size(); ++i) {
            const auto& key = v.objectOrder[i];
            out += inner + "\"" + json::escape(key) + "\": ";
            pretty(v.objectValue.at(key), out, depth + 1);
            out += i + 1 < v.objectOrder.size() ? ",\n" : "\n";
        }
        out += pad + "}";
        return;
    }
    case Value::Type::Array: {
        if (v.arrayValue.empty()) { out += "[]"; return; }
        const bool flat = std::all_of(v.arrayValue.begin(), v.arrayValue.end(),
                                      [](const Value& e) { return !e.isObject() && !e.isArray(); }) &&
                          v.arrayValue.size() <= 16;
        if (flat) {
            out += "[";
            for (size_t i = 0; i < v.arrayValue.size(); ++i) {
                if (i) out += ", ";
                out += json::dump(v.arrayValue[i]);
            }
            out += "]";
            return;
        }
        out += "[\n";
        for (size_t i = 0; i < v.arrayValue.size(); ++i) {
            out += inner;
            pretty(v.arrayValue[i], out, depth + 1);
            out += i + 1 < v.arrayValue.size() ? ",\n" : "\n";
        }
        out += pad + "]";
        return;
    }
    default:
        out += json::dump(v);
    }
}

void setIf(Value& o, const char* key, const std::string& s) { if (!s.empty()) o.set(key, Value::string(s)); }

Value recordToJson(const CheatEntry& e, const std::map<int, std::vector<const CheatEntry*>>& children, int depth, std::string* error);

Value childrenToJson(int id, const std::map<int, std::vector<const CheatEntry*>>& children, int depth, std::string* error) {
    Value list = Value::array();
    auto it = children.find(id);
    if (it == children.end()) return list;
    for (const auto* child : it->second) list.push(recordToJson(*child, children, depth + 1, error));
    return list;
}

Value recordToJson(const CheatEntry& e, const std::map<int, std::vector<const CheatEntry*>>& children, int depth, std::string* error) {
    Value o = Value::object();
    o.set("id", Value::number(static_cast<int64_t>(e.id)));
    o.set("name", Value::string(e.description));
    const bool script = !e.autoAsmScript.empty() || !e.luaScript.empty();
    o.set("kind", Value::string(e.isGroup ? "group" : script ? "script" : "value"));
    // The address as written; a plain number when the table had only that.
    if (!e.addressString.empty()) o.set("address", Value::string(e.addressString));
    else if (e.address && !e.isGroup) o.set("address", Value::string(hex(static_cast<int64_t>(e.address))));
    if (!e.offsets.empty()) {
        Value offsets = Value::array();
        for (auto it = e.offsets.rbegin(); it != e.offsets.rend(); ++it) offsets.push(Value::string(hex(*it)));   // first applied first
        o.set("offsets", offsets);
    }
    if (!e.isGroup && !script) {
        const char* t = typeName(e.type);
        if (!t) { if (error) *error = "record " + std::to_string(e.id) + " has a type a record cannot have"; return o; }
        o.set("type", Value::string(t));
    } else if (!e.isGroup && e.type != ValueType::Int32) {
        if (const char* t = typeName(e.type)) o.set("type", Value::string(t));
    }
    if (e.length > 0) o.set("length", Value::number(static_cast<int64_t>(e.length)));
    if (e.type == ValueType::Binary)
        o.set("bits", Value::object().set("start", Value::number(static_cast<int64_t>(e.bitStart)))
                                     .set("length", Value::number(static_cast<int64_t>(e.bitLength)))
                                     .set("showAsBinary", Value::boolean(e.showAsBinary)));
    setIf(o, "customType", e.customTypeName);
    setIf(o, "value", e.value);
    if (e.active) o.set("active", Value::boolean(true));
    if (e.collapsed) o.set("collapsed", Value::boolean(true));
    setIf(o, "color", e.color);
    if (e.freezeMode != FreezeMode::Normal) o.set("freeze", Value::string(kFreeze[static_cast<int>(e.freezeMode)]));
    Value display = Value::object();
    if (e.showAsHex) display.set("hex", Value::boolean(true));
    if (!e.showAsSigned) display.set("signed", Value::boolean(false));
    if (e.dataByteOrder != ByteOrder::Unknown) display.set("byteOrder", Value::string(e.dataByteOrder == ByteOrder::Big ? "big" : "little"));
    if (e.pointerWidth) display.set("pointerWidth", Value::number(static_cast<int64_t>(e.pointerWidth)));
    if (!display.objectOrder.empty()) o.set("display", display);
    if (!e.dropdownList.empty() || !e.dropdownAttributes.empty()) {
        Value d = Value::object();
        setIf(d, "list", e.dropdownList);
        setIf(d, "attributes", e.dropdownAttributes);
        o.set("dropdown", d);
    }
    if (script || e.asyncScript) {
        Value s = Value::object();
        setIf(s, "asm", e.autoAsmScript);
        setIf(s, "lua", e.luaScript);
        if (e.asyncScript) s.set("async", Value::boolean(true));
        o.set("script", s);
    }
    if (!e.activateChildren || !e.deactivateChildren)
        o.set("cascade", Value::object().set("activate", Value::boolean(e.activateChildren))
                                        .set("deactivate", Value::boolean(e.deactivateChildren)));
    Value hk = Value::object();
    setIf(hk, "toggle", e.hotkeyKeys);
    setIf(hk, "increase", e.increaseHotkeyKeys);
    setIf(hk, "decrease", e.decreaseHotkeyKeys);
    setIf(hk, "set", e.setValueHotkeyKeys);
    setIf(hk, "setValue", e.setValueHotkeyValue);
    setIf(hk, "step", e.hotkeyStep);
    if (!hk.objectOrder.empty()) o.set("hotkeys", hk);
    if (const auto modules = recordModules(e); !modules.empty()) {
        Value needs = Value::array();
        for (const auto& m : modules) needs.push(Value::string(m));
        o.set("needs", needs);
    }
    Value ceKeys = Value::object();
    setIf(ceKeys, "options", e.optionsXml);
    setIf(ceKeys, "extra", e.extraXml);
    setIf(ceKeys, "entryAttributes", e.entryAttributes);
    setIf(ceKeys, "extraHotkeys", e.extraHotkeysXml);
    setIf(ceKeys, "unparsedAddress", e.unparsedAddress);
    if (!e.unparsedOffsets.empty()) {
        Value list = Value::array();
        for (const auto& u : e.unparsedOffsets) list.push(Value::string(u));
        ceKeys.set("unparsedOffsets", list);
    }
    if (!ceKeys.objectOrder.empty()) o.set("ce", ceKeys);
    if (depth < kMaxDepth) {
        Value kids = childrenToJson(e.id, children, depth, error);
        if (!kids.arrayValue.empty()) o.set("children", kids);
    }
    return o;
}

// ── Reading ──

std::string str(const Value& o, const char* key) { return o.getString(key).value_or(""); }
bool flag(const Value& o, const char* key, bool fallback) { return o.getBool(key).value_or(fallback); }

bool readRecord(const Value& o, int parent, int depth, std::vector<CheatEntry>& out, std::set<int>& ids, std::string& error) {
    if (!o.isObject()) { error = "a cheat is not an object"; return false; }
    if (depth > kMaxDepth) { error = "cheats are nested more than 64 levels deep"; return false; }
    if (out.size() >= kMaxCheats) { error = "more than 200000 cheats"; return false; }
    CheatEntry e;
    const auto id = o.getInt("id");
    if (!id || *id < INT32_MIN || *id > INT32_MAX) { error = "a cheat has no valid id"; return false; }
    e.id = static_cast<int>(*id);
    if (!ids.insert(e.id).second) { error = "two cheats have the id " + std::to_string(e.id); return false; }
    e.description = str(o, "name");
    e.parentId = parent;
    e.isGroup = str(o, "kind") == "group";
    // As a .CT load does: the text is kept, and a plain hex address is also the number.
    e.addressString = str(o, "address");
    if (auto plain = fromHex(e.addressString); plain && *plain >= 0 && e.addressString[0] != '-') e.address = static_cast<uintptr_t>(*plain);
    if (const Value* offsets = o.get("offsets")) {
        if (!offsets->isArray()) { error = "offsets of cheat " + std::to_string(e.id) + " are not a list"; return false; }
        for (const auto& v : offsets->arrayValue) {
            auto n = v.isString() ? fromHex(v.stringValue) : std::nullopt;
            if (!n) { error = "an offset of cheat " + std::to_string(e.id) + " is not hex"; return false; }
            e.offsets.insert(e.offsets.begin(), *n);   // stored last applied first, as CheatEntry keeps them
        }
    }
    if (const auto t = o.getString("type")) {
        auto type = typeFromName(*t);
        if (!type) { error = "cheat " + std::to_string(e.id) + " has an unknown type '" + *t + "'"; return false; }
        e.type = *type;
    }
    e.length = static_cast<int>(std::clamp<int64_t>(o.getInt("length").value_or(0), 0, 1 << 24));
    if (const Value* bits = o.get("bits"); bits && bits->isObject()) {
        e.bitStart = static_cast<int>(std::clamp<int64_t>(bits->getInt("start").value_or(0), 0, 1 << 20));
        e.bitLength = static_cast<int>(std::clamp<int64_t>(bits->getInt("length").value_or(1), 1, 64));
        e.showAsBinary = flag(*bits, "showAsBinary", true);
    }
    e.customTypeName = str(o, "customType");
    e.value = str(o, "value");
    e.active = flag(o, "active", false);
    e.collapsed = flag(o, "collapsed", false);
    e.color = str(o, "color");
    if (const auto f = o.getString("freeze")) {
        bool known = false;
        for (int i = 0; i < 5; ++i) if (*f == kFreeze[i]) { e.freezeMode = static_cast<FreezeMode>(i); known = true; }
        if (!known) { error = "cheat " + std::to_string(e.id) + " has an unknown freeze '" + *f + "'"; return false; }
    }
    if (const Value* d = o.get("display"); d && d->isObject()) {
        e.showAsHex = flag(*d, "hex", false);
        e.showAsSigned = flag(*d, "signed", true);
        const std::string order = str(*d, "byteOrder");
        e.dataByteOrder = order == "big" ? ByteOrder::Big : order == "little" ? ByteOrder::Little : ByteOrder::Unknown;
        const int64_t width = d->getInt("pointerWidth").value_or(0);
        if (width != 0 && width != 4 && width != 8) { error = "cheat " + std::to_string(e.id) + " has a pointer width other than 4 or 8"; return false; }
        e.pointerWidth = static_cast<uint8_t>(width);
    }
    if (const Value* d = o.get("dropdown"); d && d->isObject()) {
        e.dropdownList = str(*d, "list");
        e.dropdownAttributes = str(*d, "attributes");
    }
    if (const Value* s = o.get("script"); s && s->isObject()) {
        e.autoAsmScript = str(*s, "asm");
        e.luaScript = str(*s, "lua");
        e.asyncScript = flag(*s, "async", false);
    }
    if (const Value* c = o.get("cascade"); c && c->isObject()) {
        e.activateChildren = flag(*c, "activate", true);
        e.deactivateChildren = flag(*c, "deactivate", true);
    }
    if (const Value* h = o.get("hotkeys"); h && h->isObject()) {
        e.hotkeyKeys = str(*h, "toggle");
        e.increaseHotkeyKeys = str(*h, "increase");
        e.decreaseHotkeyKeys = str(*h, "decrease");
        e.setValueHotkeyKeys = str(*h, "set");
        e.setValueHotkeyValue = str(*h, "setValue");
        e.hotkeyStep = str(*h, "step");
    }
    if (const Value* c = o.get("ce"); c && c->isObject()) {
        e.optionsXml = str(*c, "options");
        e.extraXml = str(*c, "extra");
        e.entryAttributes = str(*c, "entryAttributes");
        e.extraHotkeysXml = str(*c, "extraHotkeys");
        e.unparsedAddress = str(*c, "unparsedAddress");
        if (const Value* list = c->get("unparsedOffsets"); list && list->isArray())
            for (const auto& u : list->arrayValue) if (u.isString()) e.unparsedOffsets.push_back(u.stringValue);
    }
    const size_t self = out.size();
    out.push_back(std::move(e));
    if (const Value* kids = o.get("children")) {
        if (!kids->isArray()) { error = "children of cheat " + std::to_string(out[self].id) + " are not a list"; return false; }
        for (const auto& k : kids->arrayValue) {
            const size_t childIndex = out.size();
            if (!readRecord(k, out[self].id, depth + 1, out, ids, error)) return false;
            out[self].childIds.push_back(out[childIndex].id);
        }
    }
    return true;
}

} // namespace

namespace {
// A script without its comments, so a header such as "{ Game : x.exe }" names
// no program: Auto Assembler {...} blocks (not {$lua} and the like) and // lines,
// or Lua -- lines and --[[ ]] blocks.
std::string withoutComments(const std::string& text, bool lua) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        if (!lua && text[i] == '{' && (i + 1 >= text.size() || text[i + 1] != '$')) {
            const size_t end = text.find('}', i);
            if (end == std::string::npos) break;
            i = end + 1;
        } else if (!lua && text.compare(i, 2, "//") == 0) {
            while (i < text.size() && text[i] != '\n') ++i;
        } else if (lua && text.compare(i, 4, "--[[") == 0) {
            const size_t end = text.find("]]", i);
            if (end == std::string::npos) break;
            i = end + 2;
        } else if (lua && text.compare(i, 2, "--") == 0) {
            while (i < text.size() && text[i] != '\n') ++i;
        } else {
            out += text[i++];
        }
    }
    return out;
}
} // namespace

std::vector<std::string> recordModules(const CheatEntry& e) {
    std::set<std::string> modules;
    auto isNameChar = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.'; };
    // "Name.exe+..." / "Name.dll+..." / "name.so+..." anywhere in the text.
    // `prose` is false for an address: there a name may end the text. In a
    // script a name counts only where a program uses one (before +, a comma,
    // a bracket or a quote), not in a sentence: a Lua error message such as
    // "Attach to game.exe (version 1.09)" names no module the script needs
    // (a Bloodborne table's Open script said so, and the whole table was
    // listed as made for another game).
    auto scanText = [&](const std::string& text, bool prose) {
        static const char* const exts[] = {".exe", ".dll", ".so"};
        std::string lower = text;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (const char* ext : exts) {
            const size_t n = std::strlen(ext);
            for (size_t at = lower.find(ext); at != std::string::npos; at = lower.find(ext, at + 1)) {
                size_t end = at + n;
                // libfoo.so.6 counts as libfoo.so.6
                if (std::strcmp(ext, ".so") == 0)
                    while (end < lower.size() && (lower[end] == '.' || std::isdigit(static_cast<unsigned char>(lower[end])))) ++end;
                const bool spaced = end < lower.size() && (lower[end] == ' ' || lower[end] == '\n' || lower[end] == '\r');
                bool followedByOffset = end < lower.size() && (lower[end] == '+' || lower[end] == ',' || lower[end] == ')' ||
                                                               lower[end] == '"' || lower[end] == '\'' || lower[end] == ']');
                if (spaced) {
                    // "game.exe + 10" and "game.exe ,": the next thing that is not a space decides.
                    size_t next = end;
                    while (next < lower.size() && (lower[next] == ' ' || lower[next] == '\t')) ++next;
                    const bool operatorNext = next < lower.size() && (lower[next] == '+' || lower[next] == ',' || lower[next] == ')' ||
                                                                      lower[next] == ']' || lower[next] == '-');
                    followedByOffset = operatorNext || !prose;
                }
                if (end < lower.size() && !followedByOffset) continue;
                size_t start = at;
                while (start > 0 && isNameChar(text[start - 1])) --start;
                if (at - start < 1 || at - start > 120) continue;
                std::string name = text.substr(start, end - start);
                if (name.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos) continue;
                modules.insert(name);
            }
        }
    };
    scanText(withoutComments(e.autoAsmScript, false), true);
    scanText(withoutComments(e.luaScript, true), true);
    scanText(e.addressString + "\n", false);
    scanText(e.unparsedAddress + "\n", false);
    return {modules.begin(), modules.end()};
}

bool recordHasNothingToUndo(const CheatEntry& e) {
    if (e.autoAsmScript.empty()) return false;
    std::string lower = e.autoAsmScript;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const size_t disable = lower.find("[disable]");
    if (disable == std::string::npos) return false;
    std::istringstream rest(lower.substr(disable + 9));
    for (std::string line; std::getline(rest, line);) {
        const size_t first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos) continue;
        if (line.compare(first, 2, "//") == 0 || line.compare(first, 2, "--") == 0) continue;
        if (line.compare(first, 6, "{$asm}") == 0 || line.compare(first, 6, "{$lua}") == 0) continue;
        return false;
    }
    return true;
}

bool recordRunsOnce(const CheatEntry& e) {
    if (e.autoAsmScript.empty()) return false;
    std::string lower = e.autoAsmScript;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const size_t disable = lower.find("[disable]");
    if (disable == std::string::npos) return false;
    // Nothing to undo: only blank lines and comments after [DISABLE].
    std::istringstream rest(lower.substr(disable + 9));
    for (std::string line; std::getline(rest, line);) {
        const size_t first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos) continue;
        if (line.compare(first, 2, "//") == 0 || line.compare(first, 2, "--") == 0) continue;
        if (line.compare(first, 6, "{$asm}") == 0 || line.compare(first, 6, "{$lua}") == 0) continue;
        return false;
    }
    // The enable part switches its own record off: "<name>.Active = false"
    // in a script that takes its record from `memrec`.
    const std::string enable = lower.substr(0, disable);
    if (enable.find("memrec") == std::string::npos) return false;
    // Or it hands its record to a helper that does ("BB.giveCat('goods',
    // 'Chalices', memrec)"): `memrec` as an argument of a call.
    for (size_t at = enable.find("memrec"); at != std::string::npos; at = enable.find("memrec", at + 1)) {
        size_t before = at;
        while (before > 0 && (enable[before - 1] == ' ' || enable[before - 1] == '\t')) --before;
        size_t after = at + 6;
        while (after < enable.size() && (enable[after] == ' ' || enable[after] == '\t')) ++after;
        if (before > 0 && (enable[before - 1] == ',' || enable[before - 1] == '(') &&
            after < enable.size() && (enable[after] == ',' || enable[after] == ')'))
            return true;
    }
    for (size_t at = enable.find(".active"); at != std::string::npos; at = enable.find(".active", at + 1)) {
        size_t next = at + 7;
        while (next < enable.size() && (enable[next] == ' ' || enable[next] == '\t')) ++next;
        if (next >= enable.size() || enable[next] != '=' || (next + 1 < enable.size() && enable[next + 1] == '=')) continue;
        ++next;
        while (next < enable.size() && (enable[next] == ' ' || enable[next] == '\t')) ++next;
        if (enable.compare(next, 5, "false") == 0) return true;
    }
    return false;
}

bool writeWce(const CheatTable& table, const WceExtras& extras, std::string& out, std::string* error) {
    std::string problem;
    std::map<int, std::vector<const CheatEntry*>> children;
    std::set<int> known;
    for (const auto& e : table.entries) known.insert(e.id);
    std::vector<const CheatEntry*> roots;
    for (const auto& e : table.entries) {
        if (e.parentId != -1 && known.count(e.parentId) && e.parentId != e.id) children[e.parentId].push_back(&e);
        else roots.push_back(&e);
    }
    Value root = Value::object();
    root.set("format", Value::string("wolfce-table"));
    root.set("version", Value::number(static_cast<int64_t>(kWceVersion)));
    setIf(root, "title", table.gameName);
    setIf(root, "gameVersion", table.gameVersion);
    setIf(root, "author", table.author);
    setIf(root, "notes", table.comment);
    setIf(root, "lua", table.luaScript);
    std::set<std::string> programs;
    for (const auto& e : table.entries) for (const auto& m : recordModules(e)) programs.insert(m);
    if (!programs.empty()) {
        Value list = Value::array();
        for (const auto& p : programs) list.push(Value::string(p));
        root.set("games", Value::array().push(Value::object().set("programs", list)));
    }
    Value cheats = Value::array();
    for (const auto* r : roots) cheats.push(recordToJson(*r, children, 0, &problem));
    root.set("cheats", cheats);
    if (!table.structures.empty()) {
        Value list = Value::array();
        for (const auto& s : table.structures) {
            Value fields = Value::array();
            for (const auto& f : s.fields) {
                Value fo = Value::object().set("name", Value::string(f.name)).set("offset", Value::number(static_cast<uint64_t>(f.offset)))
                                          .set("type", Value::string(typeName(f.type) ? typeName(f.type) : "int32"))
                                          .set("size", Value::number(static_cast<uint64_t>(f.size)));
                setIf(fo, "display", f.displayMethod);
                setIf(fo, "nested", f.nestedStructure);
                fields.push(fo);
            }
            list.push(Value::object().set("name", Value::string(s.name)).set("size", Value::number(static_cast<uint64_t>(s.size)))
                                     .set("fields", fields));
        }
        root.set("structures", list);
    }
    if (!table.disassemblerComments.empty()) {
        Value list = Value::array();
        for (const auto& c : table.disassemblerComments) {
            Value co = Value::object().set("address", Value::string(c.address));
            setIf(co, "comment", c.comment);
            setIf(co, "label", c.label);
            list.push(co);
        }
        root.set("comments", list);
    }
    Value wolf = Value::object();
    if (!extras.favorites.empty()) {
        Value list = Value::array();
        for (int id : extras.favorites) list.push(Value::number(static_cast<int64_t>(id)));
        wolf.set("favorites", list);
    }
    setIf(wolf, "source", extras.source);
    if (!extras.presets.empty()) {
        Value list = Value::array();
        for (const auto& p : extras.presets) {
            Value on = Value::array();
            for (int id : p.on) on.push(Value::number(static_cast<int64_t>(id)));
            Value values = Value::object();
            for (const auto& [id, v] : p.values) values.set(std::to_string(id), Value::string(v));
            list.push(Value::object().set("name", Value::string(p.name)).set("on", on).set("values", values));
        }
        wolf.set("presets", list);
    }
    if (!extras.checks.empty()) {
        auto names = [](const std::vector<std::string>& list) {
            Value v = Value::array();
            for (const auto& n : list) v.push(Value::string(n));
            return v;
        };
        Value list = Value::array();
        for (const auto& c : extras.checks) {
            Value check = Value::object().set("program", Value::string(c.program)).set("build", Value::string(c.build))
                                     .set("checked", Value::string(c.checked)).set("patterns", Value::number(static_cast<int64_t>(c.patterns)))
                                     .set("broken", names(c.broken)).set("wrongRestore", names(c.wrongRestore));
            if (!c.version.empty()) check.set("version", Value::string(c.version));
            list.push(std::move(check));
        }
        wolf.set("checks", list);
    }
    if (!extras.trainer.title.empty()) {
        Value programs = Value::array();
        for (const auto& p : extras.trainer.programs) programs.push(Value::string(p));
        Value trainer = Value::object().set("title", Value::string(extras.trainer.title)).set("programs", programs);
        if (!extras.trainer.author.empty()) trainer.set("author", Value::string(extras.trainer.author));
        wolf.set("trainer", trainer);
    }
    if (!extras.signature.key.empty())
        wolf.set("signature", Value::object().set("key", Value::string(extras.signature.key))
                                             .set("signature", Value::string(extras.signature.signature)));
    if (!wolf.objectOrder.empty()) root.set("wolf", wolf);
    Value ceKeys = Value::object();
    setIf(ceKeys, "forms", table.rawFormsXml);
    setIf(ceKeys, "sections", table.rawSectionsXml);
    if (!ceKeys.objectOrder.empty()) root.set("ce", ceKeys);
    if (!problem.empty()) { if (error) *error = problem; return false; }
    out.clear();
    pretty(root, out, 0);
    out += "\n";
    return true;
}

bool saveWce(const std::string& path, const CheatTable& table, const WceExtras& extras, std::string* error) {
    std::string text;
    if (!writeWce(table, extras, text, error)) return false;
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) { if (error) *error = "cannot write " + tmp; return false; }
        f << text;
        f.flush();
        if (!f) { if (error) *error = "cannot write " + tmp; ::unlink(tmp.c_str()); return false; }
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        if (error) *error = "cannot replace " + path;
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool looksLikeWce(const std::string& head) {
    const size_t at = head.find("\"format\"");
    if (at == std::string::npos) return false;
    const size_t value = head.find("\"wolfce-table\"", at);
    return value != std::string::npos && value - at < 40;
}

bool readWce(const std::string& text, CheatTable& table, WceExtras& extras, std::string* error) {
    auto fail = [&](const std::string& why) { if (error) *error = why; return false; };
    if (text.size() > kMaxFile) return fail("the file is larger than 64 MB");
    Value root;
    if (!json::parse(text, root) || !root.isObject()) return fail("not valid JSON");
    if (root.getString("format").value_or("") != "wolfce-table") return fail("not a Wolf CE table (format is not wolfce-table)");
    const auto version = root.getInt("version");
    if (!version || *version < 1) return fail("the table has no valid version");
    if (*version > kWceVersion) return fail("the table was written by a newer Wolf CE (format version " + std::to_string(*version) + ")");
    CheatTable t;
    WceExtras x;
    t.gameName = str(root, "title");
    t.gameVersion = str(root, "gameVersion");
    t.author = str(root, "author");
    t.comment = str(root, "notes");
    t.luaScript = str(root, "lua");
    std::string problem;
    std::set<int> ids;
    if (const Value* cheats = root.get("cheats")) {
        if (!cheats->isArray()) return fail("cheats is not a list");
        for (const auto& c : cheats->arrayValue)
            if (!readRecord(c, -1, 0, t.entries, ids, problem)) return fail(problem);
    }
    if (const Value* list = root.get("structures"); list && list->isArray()) {
        for (const auto& s : list->arrayValue) {
            if (!s.isObject()) continue;
            StructureDefinition def;
            def.name = str(s, "name");
            def.size = static_cast<size_t>(std::clamp<int64_t>(s.getInt("size").value_or(0), 0, 1 << 24));
            if (const Value* fields = s.get("fields"); fields && fields->isArray())
                for (const auto& f : fields->arrayValue) {
                    if (!f.isObject()) continue;
                    StructureField field;
                    field.name = str(f, "name");
                    field.offset = static_cast<size_t>(std::clamp<int64_t>(f.getInt("offset").value_or(0), 0, 1 << 24));
                    field.type = typeFromName(str(f, "type")).value_or(ValueType::Int32);
                    field.size = static_cast<size_t>(std::clamp<int64_t>(f.getInt("size").value_or(4), 0, 1 << 20));
                    field.displayMethod = str(f, "display");
                    field.nestedStructure = str(f, "nested");
                    def.fields.push_back(std::move(field));
                }
            t.structures.push_back(std::move(def));
        }
    }
    if (const Value* list = root.get("comments"); list && list->isArray())
        for (const auto& c : list->arrayValue)
            if (c.isObject()) t.disassemblerComments.push_back({str(c, "address"), str(c, "comment"), str(c, "label")});
    if (const Value* wolf = root.get("wolf"); wolf && wolf->isObject()) {
        if (const Value* fav = wolf->get("favorites"); fav && fav->isArray())
            for (const auto& f : fav->arrayValue)
                if (auto n = idValue(f); n && ids.count(*n)) x.favorites.push_back(*n);
        x.source = str(*wolf, "source");
        if (const Value* sig = wolf->get("signature"); sig && sig->isObject()) {
            x.signature.key = str(*sig, "key").substr(0, 64);
            x.signature.signature = str(*sig, "signature").substr(0, 128);
        }
        if (const Value* trainer = wolf->get("trainer"); trainer && trainer->isObject()) {
            x.trainer.title = str(*trainer, "title").substr(0, 200);
            x.trainer.author = str(*trainer, "author").substr(0, 100);
            if (const Value* programs = trainer->get("programs"); programs && programs->isArray())
                for (const auto& p : programs->arrayValue)
                    if (p.isString() && !p.stringValue.empty() && p.stringValue.size() <= 260 && x.trainer.programs.size() < 16)
                        x.trainer.programs.push_back(p.stringValue);
        }
        if (const Value* checks = wolf->get("checks"); checks && checks->isArray())
            for (const auto& c : checks->arrayValue) {
                if (!c.isObject()) continue;
                WceGameCheck g;
                g.program = str(c, "program");
                g.build = str(c, "build");
                g.checked = str(c, "checked");
                g.version = str(c, "version").substr(0, 128);
                g.patterns = static_cast<int>(std::clamp<int64_t>(c.getInt("patterns").value_or(0), 0, 1 << 24));
                auto names = [&](const char* key, std::vector<std::string>& out) {
                    if (const Value* v = c.get(key); v && v->isArray())
                        for (const auto& n : v->arrayValue) if (n.isString() && out.size() < 10000) out.push_back(n.stringValue);
                };
                names("broken", g.broken);
                names("wrongRestore", g.wrongRestore);
                if (!g.program.empty()) x.checks.push_back(std::move(g));
            }
        if (const Value* presets = wolf->get("presets"); presets && presets->isArray())
            for (const auto& p : presets->arrayValue) {
                if (!p.isObject()) continue;
                WcePreset preset;
                preset.name = str(p, "name");
                if (const Value* on = p.get("on"); on && on->isArray())
                    for (const auto& id : on->arrayValue) if (auto n = idValue(id)) preset.on.push_back(*n);
                if (const Value* values = p.get("values"); values && values->isObject())
                    for (const auto& key : values->objectOrder) {
                        const Value& v = values->objectValue.at(key);
                        char* end = nullptr;
                        errno = 0;
                        const long id = std::strtol(key.c_str(), &end, 10);
                        if (!errno && end && *end == 0 && id >= INT_MIN && id <= INT_MAX && v.isString())
                            preset.values.emplace_back(static_cast<int>(id), v.stringValue);
                    }
                x.presets.push_back(std::move(preset));
            }
    }
    if (const Value* c = root.get("ce"); c && c->isObject()) {
        t.rawFormsXml = str(*c, "forms");
        t.rawSectionsXml = str(*c, "sections");
    }
    table = std::move(t);
    extras = std::move(x);
    return true;
}

bool loadWce(const std::string& path, CheatTable& table, WceExtras& extras, std::string* error) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { if (error) *error = "cannot open " + path; return false; }
    f.seekg(0, std::ios::end);
    const auto size = f.tellg();
    if (size < 0 || static_cast<size_t>(size) > kMaxFile) { if (error) *error = "the file is larger than 64 MB"; return false; }
    f.seekg(0);
    std::string text(static_cast<size_t>(size), '\0');
    f.read(text.data(), size);
    return readWce(text, table, extras, error);
}

} // namespace ce
