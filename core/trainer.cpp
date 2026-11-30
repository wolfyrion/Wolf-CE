#include <charconv>
#include <cmath>
#include "core/trainer.hpp"
#include "core/value_io.hpp"
#include "core/text_util.hpp"
#include "core/wce_file.hpp"
#include "scanner/memory_scanner.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <cctype>
#include <string_view>
#include <sstream>
#include <fstream>
#include <cstdlib>
#include <cstdio>
#include <cstdint>
#include <cerrno>
#include <climits>
#include <optional>
#include <filesystem>
#include <cstring>
#include <unistd.h>

namespace ce {
namespace {

std::string cString(const std::string& text) {
    std::string escaped;
    escaped.reserve(text.size() + 2);
    escaped.push_back('"');
    for (unsigned char c : text) {
        switch (c) {
            case '\\': escaped += "\\\\"; break;
            case '"': escaped += "\\\""; break;
            case '\n': escaped += "\\n"; break;
            case '\r': escaped += "\\r"; break;
            case '\t': escaped += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7f) {
                    char buf[8];
                    // Three octal digits cannot consume a following hex digit.
                    snprintf(buf, sizeof(buf), "\\%03o", c);
                    escaped += buf;
                } else {
                    escaped.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    escaped.push_back('"');
    return escaped;
}

std::string shellQuote(const std::string& text) {
    std::string quoted = "'";
    for (char c : text) {
        if (c == '\'')
            quoted += "'\\''";
        else
            quoted.push_back(c);
    }
    quoted.push_back('\'');
    return quoted;
}

std::string lineCommentText(std::string text) {
    for (char& c : text) {
        if (c == '\r' || c == '\n')
            c = ' ';
    }
    // C splices a backslash, even one followed by spaces, with the next line
    // before parsing comments, so no backslash may end up in the comment.
    for (char& c : text)
        if (c == '\\') c = '/';
    return text;
}

// Build the C freeze-write body for an entry: a sanitized typed declaration plus
// the matching-width wpm() call. The CheatEntry::value comes from an untrusted
// .CT/.CETRAINER <Value> tag and MUST NOT be spliced into generated C verbatim
// (that is arbitrary code injection / RCE since the result is compiled with gcc).
// We strictly parse the value into a typed numeric, emit a canonical literal we
// produce ourselves, and pick the write size from the entry type instead of
// always writing 4 bytes. Returns nullopt to skip entries whose value is not a
// well-formed numeric literal or whose type is unsupported for freezing.
std::optional<std::string> freezeWriteBody(const CheatEntry& e, const std::string& addressExpr) {
    std::ostringstream body;
    std::string ctype, literal;
    int width = 0;

    auto fullySigned = [&](long long& out) -> bool {
        if (e.value.empty()) return false;
        errno = 0;
        char* end = nullptr;
        long long v = std::strtoll(e.value.c_str(), &end, 0);
        if (errno != 0 || end == e.value.c_str() || *end != '\0') return false;
        out = v;
        return true;
    };
    auto inRange = [](long long v, long long lo, long long hi) {
        return v >= lo && v <= hi;
    };

    switch (e.type) {
        case ValueType::Byte: {
            long long v;
            if (!fullySigned(v) || !inRange(v, -128, 255)) return std::nullopt;
            ctype = "uint8_t"; width = 1;
            literal = std::to_string(static_cast<unsigned>(static_cast<uint8_t>(v))) + "u";
            break;
        }
        case ValueType::Int16: {
            long long v;
            if (!fullySigned(v) || !inRange(v, -32768, 65535)) return std::nullopt;
            ctype = "int16_t"; width = 2;
            literal = std::to_string(static_cast<int16_t>(v));
            break;
        }
        case ValueType::Int32: {
            long long v;
            if (!fullySigned(v) || !inRange(v, INT32_MIN, UINT32_MAX)) return std::nullopt;
            ctype = "int32_t"; width = 4;
            literal = std::to_string(static_cast<int32_t>(v));
            break;
        }
        case ValueType::Int64:
        case ValueType::Pointer: {
            // strtoll covers the full signed 64-bit range; out-of-range sets errno.
            long long v;
            if (!fullySigned(v)) return std::nullopt;
            // A pointer is as wide as the record says (a 32-bit game's is 4
            // bytes; writing 8 would clobber the next field).
            if (e.type == ValueType::Pointer && e.pointerWidth == 4) {
                if (!inRange(v, INT32_MIN, UINT32_MAX)) return std::nullopt;
                ctype = "uint32_t"; width = 4;
                literal = std::to_string(static_cast<uint32_t>(v)) + "u";
                break;
            }
            ctype = "int64_t"; width = 8;
            literal = v == LLONG_MIN ? std::string("(-9223372036854775807LL - 1)") : std::to_string(v) + "LL";
            break;
        }
        case ValueType::Float: {
            if (e.value.empty()) return std::nullopt;
            std::string norm = e.value;
            for (auto& c : norm) if (c == ',') c = '.';
            float v = 0;
            auto [ptr, ec] = std::from_chars(norm.data(), norm.data() + norm.size(), v);
            if (ec != std::errc() || ptr != norm.data() + norm.size()) return std::nullopt;
            if (!std::isfinite(v)) return std::nullopt;   // inf/nan is not a freezable target
            // Re-emit a canonical literal we generate (never the raw input string).
            // to_chars is locale-independent ('.'); snprintf("%g") would emit "3,14"
            // under Qt's comma-decimal C locale, producing invalid C in the trainer.
            char buf[64];
            auto fr = std::to_chars(buf, buf + sizeof(buf) - 1, v);
            *fr.ptr = '\0';
            std::string lit(buf);
            // to_chars emits the shortest round-trip form, so a whole number is
            // "9999" (no '.') — then "9999f" is an INVALID integer-with-f-suffix.
            // Ensure a fractional part so the 'f' attaches to a floating constant.
            if (lit.find_first_of(".eE") == std::string::npos) lit += ".0";
            ctype = "float"; width = 4; literal = lit + "f";
            break;
        }
        case ValueType::Double: {
            if (e.value.empty()) return std::nullopt;
            // Locale-independent parse: from_chars always uses '.', unlike strtod
            // which would honour Qt's comma-decimal C locale. Accept both ',' and '.'.
            std::string norm = e.value;
            for (auto& c : norm) if (c == ',') c = '.';
            double v = 0;
            auto [ptr, ec] = std::from_chars(norm.data(), norm.data() + norm.size(), v);
            if (ec != std::errc() || ptr != norm.data() + norm.size()) return std::nullopt;
            if (!std::isfinite(v)) return std::nullopt;   // inf/nan is not a freezable target
            char buf[64];
            auto dr = std::to_chars(buf, buf + sizeof(buf) - 1, v);
            *dr.ptr = '\0';
            // A whole-number double emits as "9999" — valid C (int->double), so no
            // fractional part is required here (unlike the float 'f'-suffix case).
            ctype = "double"; width = 8; literal = buf;
            break;
        }
        case ValueType::String:
        case ValueType::UnicodeString:
        case ValueType::ByteArray: {
            // Encoded here into bytes and written from a byte list the
            // generator prints itself, so the record's text never reaches the
            // C source. A record's <Length> bounds the bytes, as Cheat Engine
            // writes no further than the field; "more or less than" has no
            // meaning for text and bytes, so a directional freeze is left out.
            if (e.freezeMode != FreezeMode::Normal) return std::nullopt;
            ValueIoOptions options;
            options.bigEndian = e.dataByteOrder == ByteOrder::Big;
            auto bytes = encodeTypedValue(e.type, e.value, options);
            if (!bytes || bytes->empty()) return std::nullopt;
            if (e.length > 0 && bytes->size() > static_cast<size_t>(e.length)) bytes->resize(static_cast<size_t>(e.length));
            constexpr size_t kMaxFrozenBytes = 4096;
            if (bytes->size() > kMaxFrozenBytes) return std::nullopt;
            const std::string& address = addressExpr;
            body << "static unsigned char v[" << bytes->size() << "] = {";
            for (size_t i = 0; i < bytes->size(); ++i) body << (i ? "," : "") << static_cast<unsigned>((*bytes)[i]);
            body << "}; wpm(" << address << ", v, " << bytes->size() << ");";
            return body.str();
        }
        default:
            // Binary, Custom and the scan-only types have no value to write.
            return std::nullopt;
    }

    const bool big = e.dataByteOrder == ByteOrder::Big;
    const bool directional = e.freezeMode != FreezeMode::Normal;
    // A directional freeze compares the target's value with the frozen one;
    // in a big-endian record that needs a swap per type, which is not
    // generated: leave such a record out rather than write it unconditionally.
    if (big && directional) return std::nullopt;
    const std::string& address = addressExpr;
    body << ctype << " v = " << literal << ";";
    if (big && width > 1) {
        // Emulator memory in big-endian order: store the bytes reversed.
        body << " unsigned char b[" << width << "]; memcpy(b, &v, " << width << ");"
             << " for (int i = 0; i < " << width / 2 << "; ++i) { unsigned char t = b[i]; b[i] = b["
             << width - 1 << " - i]; b[" << width - 1 << " - i] = t; }"
             << " wpm(" << address << ", b, " << width << ");";
        return body.str();
    }
    if (directional) {
        // Floor (allow increase / never decrease) or ceiling (allow decrease /
        // never increase) at the frozen value, as Cheat Engine does.
        const bool floor = e.freezeMode == FreezeMode::IncreaseOnly || e.freezeMode == FreezeMode::NeverDecrease;
        body << " " << ctype << " cur; if (rpm(" << address << ", &cur, " << width << ") && cur "
             << (floor ? "<" : ">") << " v) wpm(" << address << ", &v, " << width << ");";
        return body.str();
    }
    body << " wpm(" << address << ", &v, " << width << ");";
    return body.str();
}

using text::lower;
using text::trim;

bool isHex(std::string_view s) {
    if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
    if (s.empty() || s.size() > 16) return false;
    return std::all_of(s.begin(), s.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); });
}

uint64_t hexValue(std::string_view s) {
    if (s.starts_with("0x") || s.starts_with("0X")) s.remove_prefix(2);
    return std::strtoull(std::string(s).c_str(), nullptr, 16);   // isHex() checked: at most 16 digits
}

// The names a table's scripts register (registersymbol), lower case: a record
// whose address names one only resolves while that script is on.
std::set<std::string> registeredSymbols(const CheatTable& table) {
    std::set<std::string> out;
    for (const auto& e : table.entries) {
        const std::string low = lower(text::stripAaComments(e.autoAsmScript));
        for (size_t at = low.find("registersymbol("); at != std::string::npos; at = low.find("registersymbol(", at + 1)) {
            if (at >= 2 && low.compare(at - 2, 2, "un") == 0) continue;
            const size_t close = low.find(')', at);
            if (close == std::string::npos) break;
            const std::string inside = low.substr(at + 15, close - at - 15);
            for (size_t p = 0, q; p <= inside.size(); p = q + 1) {
                q = inside.find_first_of(", ", p);
                if (q == std::string::npos) q = inside.size();
                if (q > p) out.insert(inside.substr(p, q - p));
            }
        }
    }
    return out;
}

// Where a value is: absolute (module empty), or a module's base plus an
// offset, then a pointer path: read a pointer, add the next offset, and so on.
struct AddressPlan {
    std::string module;
    uint64_t offset = 0;
    std::vector<int64_t> chain;
};

std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') s = s.substr(1, s.size() - 2);
    return s;
}

// "game.exe+1C", "\"Game.exe\"+1C", "7FF61234", "game+1C".
std::optional<AddressPlan> parseBase(const std::string& token, const std::set<std::string>& symbols, std::string& why) {
    AddressPlan p;
    const size_t plus = token.find('+');
    const std::string name = unquote(token.substr(0, plus));
    const std::string rest = plus == std::string::npos ? std::string() : trim(token.substr(plus + 1));
    if (!rest.empty() && !isHex(rest)) { why = "its address '" + token + "' is an expression a program cannot work out."; return std::nullopt; }
    const uint64_t off = rest.empty() ? 0 : hexValue(rest);
    if (name.empty()) { why = "it has no address."; return std::nullopt; }
    if (isHex(name)) { p.offset = hexValue(name) + off; return p; }
    if (symbols.count(lower(name))) {
        why = "its address uses '" + name + "', which a script of the table registers.";
        return std::nullopt;
    }
    if (name.find_first_of("[]*()") != std::string::npos) { why = "its address '" + token + "' is an expression a program cannot work out."; return std::nullopt; }
    p.module = name;
    p.offset = off;
    return p;
}

// [[game.exe+1C]+8]+10: read the pointer at game.exe+1C, add 8, read, add 10.
std::optional<AddressPlan> parseAddress(const std::string& s, size_t& pos, const std::set<std::string>& symbols, std::string& why, int depth = 0) {
    if (depth > 16) { why = "its pointer path is too deep."; return std::nullopt; }
    if (pos < s.size() && s[pos] == '[') {
        ++pos;
        auto inner = parseAddress(s, pos, symbols, why, depth + 1);
        if (!inner) return std::nullopt;
        if (pos >= s.size() || s[pos] != ']') { why = "its address has an unclosed '['."; return std::nullopt; }
        ++pos;
        int64_t add = 0;
        if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) {
            const bool minus = s[pos] == '-';
            const size_t from = ++pos;
            while (pos < s.size() && s[pos] != ']') ++pos;
            const std::string num = s.substr(from, pos - from);
            if (!isHex(num)) { why = "its pointer path has an offset that is not hex."; return std::nullopt; }
            add = static_cast<int64_t>(hexValue(num));
            if (minus) add = -add;
        }
        inner->chain.push_back(add);
        return inner;
    }
    const size_t from = pos;
    while (pos < s.size() && s[pos] != ']') ++pos;
    return parseBase(s.substr(from, pos - from), symbols, why);
}

std::optional<AddressPlan> addressPlan(const CheatEntry& e, const std::set<std::string>& symbols, std::string& why) {
    std::string text;
    for (char c : e.addressString) if (!std::isspace(static_cast<unsigned char>(c))) text += c;
    AddressPlan plan;
    if (text.empty()) {
        if (!e.address) { why = "it has no address."; return std::nullopt; }
        plan.offset = e.address;
    } else {
        size_t pos = 0;
        auto parsed = parseAddress(text, pos, symbols, why);
        if (!parsed) return std::nullopt;
        if (pos != text.size()) { why = "its address '" + e.addressString + "' is an expression a program cannot work out."; return std::nullopt; }
        plan = *parsed;
    }
    // CE keeps the offsets last applied first.
    for (auto it = e.offsets.rbegin(); it != e.offsets.rend(); ++it) plan.chain.push_back(*it);
    if (plan.chain.size() > 32) { why = "its pointer path is too deep."; return std::nullopt; }
    if (plan.module.empty() && plan.chain.empty() && plan.offset == 0) { why = "it has no address."; return std::nullopt; }
    return plan;
}

// A byte patch: patterns to find, then bytes to write at found places,
// module offsets or fixed addresses.
struct PatchScan {
    std::string name, module;   // module empty: every executable mapping
    std::vector<uint8_t> pattern, mask;
};
struct PatchWrite {
    int scan = -1;              // >= 0: that scan's address plus offset
    std::string module;         // else, when set: the module's base plus offset
    uint64_t offset = 0;        // else: a fixed address
    std::vector<uint8_t> bytes;
};
struct PatchPlan {
    std::vector<PatchScan> scans;
    std::vector<PatchWrite> writes;
};

std::optional<PatchPlan> patchPlan(const std::string& script, std::string& why) {
    const std::string low = lower(text::stripAaComments(script));
    if (low.find("{$lua") != std::string::npos) { why = "its script runs Lua."; return std::nullopt; }
    const size_t enable = low.find("[enable]");
    if (enable == std::string::npos) { why = "its script has no [ENABLE] part."; return std::nullopt; }
    const size_t disable = low.find("[disable]", enable);
    const std::string body = low.substr(enable + 8, disable == std::string::npos ? std::string::npos : disable - enable - 8);
    PatchPlan plan;
    bool placed = false;
    PatchWrite at;   // the current place; bytes go to writes as they come
    size_t total = 0;
    auto place = [&](const std::string& expr) -> bool {
        const size_t plus = expr.find('+');
        const std::string name = unquote(expr.substr(0, plus));
        const std::string rest = plus == std::string::npos ? std::string() : trim(expr.substr(plus + 1));
        if (!rest.empty() && !isHex(rest)) { why = "it writes at '" + expr + "', an expression a program cannot work out."; return false; }
        at = PatchWrite{};
        at.offset = rest.empty() ? 0 : hexValue(rest);
        for (size_t i = 0; i < plan.scans.size(); ++i)
            if (plan.scans[i].name == name) at.scan = static_cast<int>(i);
        if (at.scan < 0) {
            if (isHex(name)) at.offset += hexValue(name);
            else if (name.find('.') != std::string::npos) at.module = name;
            else { why = "it writes at '" + name + "', which a program cannot find."; return false; }
        }
        placed = true;
        return true;
    };
    auto emit = [&](std::vector<uint8_t> bytes) -> bool {
        if (!placed) { why = "its script writes bytes before naming a place."; return false; }
        total += bytes.size();
        if (total > 4096 || plan.writes.size() >= 64) { why = "its patch is too large."; return false; }
        PatchWrite w = at;
        w.bytes = std::move(bytes);
        at.offset += w.bytes.size();
        plan.writes.push_back(std::move(w));
        return true;
    };
    std::istringstream lines(body);
    for (std::string line; std::getline(lines, line);) {
        line = trim(line);
        if (line.empty()) continue;
        if (line.rfind("aobscanmodule(", 0) == 0 || line.rfind("aobscan(", 0) == 0) {
            const bool inModule = line.rfind("aobscanmodule(", 0) == 0;
            const size_t open = line.find('('), close = line.rfind(')');
            if (close == std::string::npos || close < open) { why = "its script has an unclosed aobscan."; return std::nullopt; }
            std::vector<std::string> args;
            const std::string inside = line.substr(open + 1, close - open - 1);
            for (size_t p = 0, q; p <= inside.size(); p = q + 1) {
                q = inside.find(',', p);
                if (q == std::string::npos) q = inside.size();
                args.push_back(trim(inside.substr(p, q - p)));
            }
            if (args.size() != (inModule ? 3u : 2u)) { why = "its script has an aobscan this program does not read."; return std::nullopt; }
            PatchScan scan;
            scan.name = args[0];
            if (inModule) scan.module = unquote(args[1]);
            ScanConfig cfg;
            if (!cfg.parseAOB(args.back()) || cfg.byteArray.empty() || cfg.byteArray.size() > 256) {
                why = "its pattern for '" + args[0] + "' is not valid.";
                return std::nullopt;
            }
            scan.pattern = cfg.byteArray;
            scan.mask = cfg.byteArrayMask;
            scan.mask.resize(scan.pattern.size(), 0xFF);
            if (plan.scans.size() >= 16) { why = "its script searches for too many patterns."; return std::nullopt; }
            plan.scans.push_back(std::move(scan));
            continue;
        }
        if (line.rfind("registersymbol(", 0) == 0 || line.rfind("unregistersymbol(", 0) == 0) continue;
        // "place:" (or "place: db 90 90" on one line).
        if (const size_t colon = line.find(':'); colon != std::string::npos && colon > 0 &&
                                                 line.substr(0, colon).find(' ') == std::string::npos) {
            if (!place(line.substr(0, colon))) return std::nullopt;
            line = trim(line.substr(colon + 1));
            if (line.empty()) continue;
        }
        if (line.rfind("db ", 0) == 0) {
            std::vector<uint8_t> bytes;
            std::istringstream tokens(line.substr(3));
            for (std::string t; tokens >> t;) {
                if (t.size() > 2 || !isHex(t)) { why = "its script writes 'db " + line.substr(3) + "', which is not plain bytes."; return std::nullopt; }
                bytes.push_back(static_cast<uint8_t>(hexValue(t)));
            }
            if (bytes.empty() || !emit(std::move(bytes))) { if (why.empty()) why = "its script has an empty db."; return std::nullopt; }
            continue;
        }
        if (line == "nop" || line.rfind("nop ", 0) == 0) {
            const std::string n = trim(line.substr(3));
            const uint64_t count = n.empty() ? 1 : (isHex(n) ? hexValue(n) : 0);
            if (count == 0 || count > 0x1000) { why = "its script has a nop this program does not read."; return std::nullopt; }
            if (!emit(std::vector<uint8_t>(count, 0x90))) return std::nullopt;
            continue;
        }
        const std::string word = line.substr(0, line.find_first_of(" (\t"));
        why = "its script has instructions ('" + word + "'), which need Wolf CE's assembler.";
        return std::nullopt;
    }
    if (plan.writes.empty()) { why = "its script changes nothing a program can write."; return std::nullopt; }
    return plan;
}

// A hotkey as a Linux key code and modifiers ("Ctrl+Shift+F1", "Num+5").
struct GlobalKey {
    int code = 0;
    bool ctrl = false, shift = false, alt = false;
};

int keyCode(const std::string& t, bool keypad) {
    static const std::map<std::string, int> named = {
        {"Space", 57}, {"Return", 28}, {"Enter", 28}, {"Esc", 1}, {"Tab", 15}, {"Backspace", 14},
        {"PgUp", 104}, {"PgDown", 109}, {"End", 107}, {"Home", 102}, {"Left", 105}, {"Up", 103},
        {"Right", 106}, {"Down", 108}, {"Ins", 110}, {"Del", 111}};
    if (keypad && t.size() == 1) {
        static const std::map<char, int> pad = {{'0', 82}, {'1', 79}, {'2', 80}, {'3', 81}, {'4', 75}, {'5', 76}, {'6', 77},
                                                {'7', 71}, {'8', 72}, {'9', 73}, {'*', 55}, {'+', 78}, {'-', 74}, {'.', 83}, {'/', 98}};
        auto it = pad.find(t[0]);
        return it == pad.end() ? 0 : it->second;
    }
    if (auto it = named.find(t); it != named.end()) return it->second;
    if (t.size() >= 2 && t[0] == 'F' && isdigit(static_cast<unsigned char>(t[1]))) {
        const int n = std::atoi(t.c_str() + 1);
        if (n >= 1 && n <= 10) return 58 + n;
        if (n == 11) return 87;
        if (n == 12) return 88;
        if (n >= 13 && n <= 24) return 170 + n;
        return 0;
    }
    if (t.size() == 1) {
        static const char* rows = "QWERTYUIOP";      // 16-25
        static const char* home = "ASDFGHJKL";       // 30-38
        static const char* low = "ZXCVBNM";          // 44-50
        const char c = static_cast<char>(std::toupper(static_cast<unsigned char>(t[0])));
        if (const char* p = std::strchr(rows, c); p && c) return 16 + static_cast<int>(p - rows);
        if (const char* p = std::strchr(home, c); p && c) return 30 + static_cast<int>(p - home);
        if (const char* p = std::strchr(low, c); p && c) return 44 + static_cast<int>(p - low);
        if (c >= '1' && c <= '9') return 2 + (c - '1');
        if (c == '0') return 11;
        static const std::map<char, int> punct = {{';', 39}, {'=', 13}, {',', 51}, {'-', 12}, {'.', 52}, {'/', 53},
                                                  {'`', 41}, {'[', 26}, {'\\', 43}, {']', 27}, {'\'', 40}};
        if (auto it = punct.find(c); it != punct.end()) return it->second;
    }
    return 0;
}

std::optional<GlobalKey> globalKey(const std::string& spec) {
    if (spec.empty()) return std::nullopt;
    GlobalKey k;
    bool keypad = false;
    std::vector<std::string> parts;
    for (size_t p = 0; p < spec.size();) {
        size_t q = spec.find('+', p + 1);   // "Ctrl++": the second '+' is the key
        if (q == std::string::npos) q = spec.size();
        parts.push_back(spec.substr(p, q - p));
        p = q + 1;
    }
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        if (parts[i] == "Ctrl") k.ctrl = true;
        else if (parts[i] == "Shift") k.shift = true;
        else if (parts[i] == "Alt") k.alt = true;
        else if (parts[i] == "Num") keypad = true;
        else return std::nullopt;   // Meta and others: not mapped
    }
    k.code = keyCode(parts.back(), keypad);
    if (!k.code) return std::nullopt;
    return k;
}

// What the generator does with each record, in table order.
struct CheatPlan {
    const CheatEntry* entry = nullptr;
    TrainerCheatSupport support;
    std::optional<AddressPlan> address;   // Freeze
    std::optional<PatchPlan> patch;       // Patch
    std::string body;                     // Freeze: the write, with "(void*)a" or a fixed address
};

std::vector<CheatPlan> planCheats(const CheatTable& table) {
    const auto symbols = registeredSymbols(table);
    std::vector<CheatPlan> out;
    for (const auto& e : table.entries) {
        if (e.isGroup) continue;
        CheatPlan c;
        c.entry = &e;
        c.support.recordId = e.id;
        c.support.name = e.description;
        std::string why;
        if (!e.autoAsmScript.empty()) {
            c.patch = patchPlan(e.autoAsmScript, why);
            if (c.patch) c.support.kind = TrainerCheatSupport::Kind::Patch;
        } else if (!e.luaScript.empty()) {
            why = "it runs Lua.";
        } else if (e.value.empty()) {
            why = "it has no value saved to keep.";
        } else if ((c.address = addressPlan(e, symbols, why))) {
            const bool fixed = c.address->module.empty() && c.address->chain.empty();
            char literal[40];
            std::snprintf(literal, sizeof(literal), "(void*)0x%llx", static_cast<unsigned long long>(c.address->offset));
            if (auto body = freezeWriteBody(e, fixed ? std::string(literal) : std::string("(void*)a"))) {
                c.body = *body;
                c.support.kind = TrainerCheatSupport::Kind::Freeze;
            } else {
                why = "its type or value cannot be kept by a program.";
            }
        }
        if (c.support.kind == TrainerCheatSupport::Kind::Unsupported) c.support.reason = why.empty() ? "it cannot be done by a program." : why;
        out.push_back(std::move(c));
    }
    return out;
}

std::string byteList(const std::vector<uint8_t>& bytes) {
    std::string s;
    for (size_t i = 0; i < bytes.size(); ++i) s += (i ? "," : "") + std::to_string(bytes[i]);
    return s;
}

// The fixed part of the generated program: finding the game, memory, modules,
// patterns, pointer size and keyboards.
const char* kRuntime = R"C(
static int target_pid = 0;
static int ptr_size = 8;
static int dirty = 1;

static int is_numeric_name(const char* s) {
    if (!s || !*s) return 0;
    while (*s) { if (!isdigit((unsigned char)*s++)) return 0; }
    return 1;
}

/* A process whose name is `name`: its comm (cut to 15 characters by the
   kernel, so a Wine game's long .exe name matches on its first 15) or the
   file name of its argv[0] (a Windows path under Wine). */
static int find_process_by_name(const char* name) {
    DIR* dir = opendir("/proc");
    if (!dir) return 0;
    struct dirent* ent;
    int found = 0;
    while (!found && (ent = readdir(dir)) != NULL) {
        if (!is_numeric_name(ent->d_name) || atoi(ent->d_name) == getpid()) continue;
        char path[300], comm[256] = {0}, cmd[4096] = {0};
        snprintf(path, sizeof(path), "/proc/%s/comm", ent->d_name);
        FILE* f = fopen(path, "r");
        if (f) { if (fgets(comm, sizeof(comm), f)) comm[strcspn(comm, "\r\n")] = 0; fclose(f); }
        snprintf(path, sizeof(path), "/proc/%s/cmdline", ent->d_name);
        f = fopen(path, "r");
        size_t got = 0;
        if (f) { got = fread(cmd, 1, sizeof(cmd) - 1, f); fclose(f); }
        cmd[got] = 0;
        const char* base = cmd;
        for (const char* p = cmd; *p; ++p) if (*p == '/' || *p == '\\') base = p + 1;
        size_t n = strlen(name);
        if (strcasecmp(base, name) == 0 || strcasecmp(comm, name) == 0 ||
            (n > 15 && strlen(comm) == 15 && strncasecmp(comm, name, 15) == 0))
            found = atoi(ent->d_name);
    }
    closedir(dir);
    return found;
}

static int rpm(void* addr, void* buf, size_t sz) {
    struct iovec l = {buf, sz}, r = {addr, sz};
    return process_vm_readv(target_pid, &l, 1, &r, 1, 0) == (ssize_t)sz;
}

static int wpm(void* addr, void* buf, size_t sz) {
    struct iovec l = {buf, sz}, r = {addr, sz};
    return process_vm_writev(target_pid, &l, 1, &r, 1, 0) == (ssize_t)sz;
}

/* Code pages are not writable; /proc/<pid>/mem writes them anyway (as a
   debugger does), with the same permission process_vm_writev needs. */
static int write_code(uintptr_t addr, const void* buf, size_t sz) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", target_pid);
    int fd = open(path, O_RDWR);
    if (fd < 0) return 0;
    ssize_t done = pwrite(fd, buf, sz, (off_t)addr);
    close(fd);
    return done == (ssize_t)sz;
}

static int mapping_matches(const char* path, const char* module) {
    const char* base = path;
    for (const char* p = path; *p; ++p) if (*p == '/') base = p + 1;
    return strcasecmp(base, module) == 0;
}

static uintptr_t module_base(const char* module) {
    char path[64], line[4096];
    snprintf(path, sizeof(path), "/proc/%d/maps", target_pid);
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    uintptr_t best = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        int at = 0;
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %n", &start, &end, perms, &at) < 3 || !at) continue;
        char* file = line + at;
        file[strcspn(file, "\n")] = 0;
        if (*file && mapping_matches(file, module) && (!best || start < best)) best = (uintptr_t)start;
    }
    fclose(f);
    return best;
}

/* The first place the pattern matches: in the module's mappings, or (no
   module) in every executable mapping. */
static uintptr_t aob_scan(const char* module, const unsigned char* pat, const unsigned char* mask, size_t n) {
    char path[64], line[4096];
    snprintf(path, sizeof(path), "/proc/%d/maps", target_pid);
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    static unsigned char buf[(1 << 20) + 256];
    uintptr_t found = 0;
    while (!found && fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        int at = 0;
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %n", &start, &end, perms, &at) < 3) continue;
        char* file = at ? line + at : line + strlen(line);
        file[strcspn(file, "\n")] = 0;
        if (perms[0] != 'r') continue;
        if (module ? !(*file && mapping_matches(file, module)) : perms[2] != 'x') continue;
        for (unsigned long long chunk = start; !found && chunk < end; chunk += 1 << 20) {
            size_t want = (size_t)(end - chunk < (1 << 20) + n - 1 ? end - chunk : (1 << 20) + n - 1);
            if (want < n || !rpm((void*)(uintptr_t)chunk, buf, want)) break;
            for (size_t off = 0; off + n <= want && off < (1 << 20); ++off) {
                size_t i = 0;
                while (i < n && (buf[off + i] & mask[i]) == (pat[i] & mask[i])) ++i;
                if (i == n) { found = (uintptr_t)(chunk + off); break; }
            }
        }
    }
    fclose(f);
    return found;
}

/* The game's pointer size, from its program file's header (PE or ELF). */
static void detect_ptr_size(const char* program) {
    ptr_size = 8;
    uintptr_t base = module_base(program);
    unsigned char head[0x40];
    if (!base || !rpm((void*)base, head, sizeof(head))) return;
    if (head[0] == 'M' && head[1] == 'Z') {
        uint32_t pe = 0;
        unsigned char sig[6];
        memcpy(&pe, head + 0x3c, 4);
        if (pe < 0x1000 && rpm((void*)(base + pe), sig, sizeof(sig)) && sig[0] == 'P' && sig[1] == 'E')
            ptr_size = (sig[4] == 0x4c && sig[5] == 0x01) ? 4 : 8;   /* IMAGE_FILE_MACHINE_I386 */
    } else if (head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') {
        ptr_size = head[4] == 1 ? 4 : 8;
    }
}

/* Follow a pointer path: read a pointer, add the next offset. 0 when a
   pointer cannot be read or is null. */
static uintptr_t follow(uintptr_t a, const long long* offs, int n) {
    for (int i = 0; i < n; ++i) {
        uint64_t p = 0;
        if (!rpm((void*)a, &p, (size_t)ptr_size) || !p) return 0;
        a = (uintptr_t)p + (uintptr_t)offs[i];
    }
    return a;
}

/* Keyboards, for hotkeys while the game has focus (needs read access to
   /dev/input, usually the "input" group). */
static int kbd[16], kbd_count = 0, mod_ctrl = 0, mod_shift = 0, mod_alt = 0;
static void open_keyboards(void) {
    for (int i = 0; i < 64 && kbd_count < 16; ++i) {
        char path[64];
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        unsigned long bits[(KEY_MAX + 1) / (8 * sizeof(unsigned long)) + 1] = {0};
        if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(bits)), bits) >= 0 &&
            (bits[KEY_A / (8 * sizeof(unsigned long))] >> (KEY_A % (8 * sizeof(unsigned long)))) & 1)
            kbd[kbd_count++] = fd;
        else
            close(fd);
    }
}
)C";

} // namespace

std::vector<std::string> trainerPrograms(const CheatTable& table, const std::vector<std::string>& given) {
    std::vector<std::string> programs = given;
    if (programs.empty()) {
        std::set<std::string> named;
        for (const auto& e : table.entries)
            for (const auto& m : recordModules(e)) named.insert(m);
        for (const auto& m : named) if (text::endsWith(lower(m), ".exe")) programs.push_back(m);
        for (const auto& m : named) if (!text::endsWith(lower(m), ".exe") && m.find(".so") == std::string::npos) programs.push_back(m);
        if (programs.empty() && !table.gameName.empty()) programs.push_back(table.gameName);
    }
    if (programs.size() > 8) programs.resize(8);
    return programs;
}

namespace {

// The value as the game stores it, for a record the generator can freeze.
std::optional<std::vector<uint8_t>> valueBytes(const CheatEntry& e) {
    std::string value = e.value;
    if (e.type == ValueType::Float || e.type == ValueType::Double)
        for (char& c : value) if (c == ',') c = '.';
    ValueIoOptions options;
    // Unknown means "the target's own"; trainers are for x86 games, which are little-endian.
    options.byteOrder = e.dataByteOrder == ByteOrder::Big ? ByteOrder::Big : ByteOrder::Little;
    if (e.type == ValueType::Pointer) options.pointerWidth = e.pointerWidth == 4 ? 4 : 8;
    if (e.type == ValueType::ByteArray && e.length > 0) options.size = static_cast<size_t>(e.length);
    auto bytes = encodeTypedValue(e.type, value, options);
    if (!bytes || bytes->empty() || bytes->size() > 4096) return std::nullopt;
    if ((e.type == ValueType::String || e.type == ValueType::UnicodeString || e.type == ValueType::ByteArray) && e.length > 0 &&
        bytes->size() > static_cast<size_t>(e.length))
        bytes->resize(static_cast<size_t>(e.length));
    return *bytes;
}

std::string compareType(const CheatEntry& e) {
    switch (e.type) {
        case ValueType::Byte: return "u8";
        case ValueType::Int16: return "i16";
        case ValueType::Int32: return "i32";
        case ValueType::Int64: return "i64";
        case ValueType::Pointer: return e.pointerWidth == 4 ? "u32" : "i64";
        case ValueType::Float: return "f32";
        case ValueType::Double: return "f64";
        default: return {};
    }
}

} // namespace

std::vector<TrainerCheatPlan> planTrainerCheats(const CheatTable& table) {
    std::vector<TrainerCheatPlan> out;
    for (auto& c : planCheats(table)) {
        TrainerCheatPlan p;
        p.support = c.support;
        p.hotkey = c.entry->hotkeyKeys;
        if (auto k = globalKey(c.entry->hotkeyKeys)) p.key = TrainerKey{k->code, k->ctrl, k->shift, k->alt};
        if (c.support.kind == TrainerCheatSupport::Kind::Freeze && c.address) {
            auto bytes = valueBytes(*c.entry);
            if (!bytes) {
                p.support.kind = TrainerCheatSupport::Kind::Unsupported;
                p.support.reason = "its type or value cannot be kept by a program.";
            } else {
                TrainerFreeze f;
                f.module = c.address->module;
                f.offset = c.address->offset;
                f.path = c.address->chain;
                f.bytes = *bytes;
                if (c.entry->freezeMode != FreezeMode::Normal) {
                    f.compare = compareType(*c.entry);
                    f.direction = c.entry->freezeMode == FreezeMode::IncreaseOnly || c.entry->freezeMode == FreezeMode::NeverDecrease ? 1 : -1;
                }
                p.freeze = std::move(f);
            }
        }
        if (c.support.kind == TrainerCheatSupport::Kind::Patch && c.patch) {
            TrainerPatch patch;
            for (const auto& s : c.patch->scans) patch.scans.push_back({s.module, s.pattern, s.mask});
            for (const auto& w : c.patch->writes) patch.writes.push_back({w.scan, w.module, w.offset, w.bytes});
            p.patch = std::move(patch);
        }
        out.push_back(std::move(p));
    }
    return out;
}

std::vector<TrainerCheatSupport> TrainerGenerator::support(const CheatTable& table) const {
    std::vector<TrainerCheatSupport> out;
    for (const auto& c : planCheats(table)) out.push_back(c.support);
    return out;
}

std::string TrainerGenerator::generateSource(const CheatTable& table, const TrainerProgramOptions& options) const {
    const auto cheats = planCheats(table);
    std::vector<const CheatPlan*> usable;
    for (const auto& c : cheats)
        if (c.support.kind != TrainerCheatSupport::Kind::Unsupported) usable.push_back(&c);
    const std::string title = options.title.empty() ? table.gameName : options.title;
    const std::vector<std::string> programs = trainerPrograms(table, options.programs);

    std::ostringstream src;
    src << "// Trainer for: " << lineCommentText(title) << ", made with Wolf CE\n";
    src << "// Author: " << lineCommentText(table.author) << "\n";
    // process_vm_readv/writev are GNU extensions; without _GNU_SOURCE they are
    // implicitly declared (assumed to return int), truncating the 64-bit return on
    // x86-64. Define it before any include so the real ssize_t prototype is used.
    src << "#define _GNU_SOURCE\n";
    for (const char* h : {"stdio.h", "stdlib.h", "string.h", "strings.h", "stdint.h", "ctype.h", "dirent.h", "unistd.h",
                          "fcntl.h", "sys/uio.h", "sys/select.h", "sys/ioctl.h", "sys/wait.h", "linux/input.h", "errno.h",
                          "signal.h", "termios.h"})
        src << "#include <" << h << ">\n";
    src << kRuntime << "\n";
    src << "static const char* programs[] = {";
    for (const auto& p : programs) src << cString(p) << ", ";
    src << "NULL};\n\n";

    // Each cheat: its state, where its value is, or its patch.
    for (size_t n = 0; n < usable.size(); ++n) {
        const CheatPlan& c = *usable[n];
        src << "// " << lineCommentText(c.entry->description) << "\n";
        src << "static int cheat_" << n << "_enabled = 0;\n";
        src << "static const char* cheat_" << n << "_status = \"\";\n";
        if (c.address && !(c.address->module.empty() && c.address->chain.empty())) {
            const auto& a = *c.address;
            src << "static uintptr_t addr_" << n << "(void) {\n";
            if (!a.module.empty())
                src << "    uintptr_t a = module_base(" << cString(a.module) << ");\n    if (!a) return 0;\n    a += 0x" << std::hex << a.offset << std::dec << "ull;\n";
            else
                src << "    uintptr_t a = 0x" << std::hex << a.offset << std::dec << "ull;\n";
            if (!a.chain.empty()) {
                src << "    static const long long offs[] = {";
                for (size_t i = 0; i < a.chain.size(); ++i) src << (i ? ", " : "") << a.chain[i] << "LL";
                src << "};\n    a = follow(a, offs, " << a.chain.size() << ");\n";
            }
            src << "    return a;\n}\n";
        }
        if (c.patch) {
            const auto& p = *c.patch;
            for (size_t k = 0; k < p.scans.size(); ++k)
                src << "static const unsigned char pat_" << n << "_" << k << "[] = {" << byteList(p.scans[k].pattern) << "}, msk_" << n << "_" << k
                    << "[] = {" << byteList(p.scans[k].mask) << "};\n";
            for (size_t w = 0; w < p.writes.size(); ++w)
                src << "static const unsigned char new_" << n << "_" << w << "[] = {" << byteList(p.writes[w].bytes) << "};\nstatic unsigned char old_"
                    << n << "_" << w << "[" << p.writes[w].bytes.size() << "];\nstatic uintptr_t at_" << n << "_" << w << " = 0;\n";
            src << "static int patch_on_" << n << "(void) {\n    uintptr_t s[" << std::max<size_t>(1, p.scans.size()) << "] = {0};\n";
            for (size_t k = 0; k < p.scans.size(); ++k)
                src << "    s[" << k << "] = aob_scan(" << (p.scans[k].module.empty() ? std::string("NULL") : cString(p.scans[k].module)) << ", pat_" << n
                    << "_" << k << ", msk_" << n << "_" << k << ", " << p.scans[k].pattern.size() << ");\n    if (!s[" << k << "]) return 0;\n";
            for (size_t w = 0; w < p.writes.size(); ++w) {
                const auto& wr = p.writes[w];
                src << "    at_" << n << "_" << w << " = ";
                const std::string off = "0x" + [&] { char b[20]; std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(wr.offset)); return std::string(b); }() + "ull";
                if (wr.scan >= 0) src << "s[" << wr.scan << "] + " << off << ";\n";
                else if (!wr.module.empty()) src << "module_base(" << cString(wr.module) << ");\n    if (at_" << n << "_" << w << ") at_" << n << "_" << w << " += " << off << ";\n";
                else src << off << ";\n";
                src << "    if (!at_" << n << "_" << w << " || !rpm((void*)at_" << n << "_" << w << ", old_" << n << "_" << w << ", sizeof(old_" << n << "_" << w
                    << "))) return 0;\n";
            }
            // Write all, or put back what was written and report failure.
            for (size_t w = 0; w < p.writes.size(); ++w) {
                src << "    if (!write_code(at_" << n << "_" << w << ", new_" << n << "_" << w << ", sizeof(new_" << n << "_" << w << "))) {\n";
                for (size_t back = 0; back < w; ++back)
                    src << "        write_code(at_" << n << "_" << back << ", old_" << n << "_" << back << ", sizeof(old_" << n << "_" << back << "));\n";
                src << "        return 0;\n    }\n";
            }
            src << "    return 1;\n}\n";
            src << "static void patch_off_" << n << "(void) {\n";
            for (size_t w = p.writes.size(); w-- > 0;)
                src << "    write_code(at_" << n << "_" << w << ", old_" << n << "_" << w << ", sizeof(old_" << n << "_" << w << "));\n";
            src << "}\n";
        }
        src << "static void toggle_cheat_" << n << "(void) {\n";
        if (c.patch) {
            src << "    if (cheat_" << n << "_enabled) { patch_off_" << n << "(); cheat_" << n << "_enabled = 0; cheat_" << n << "_status = \"\"; return; }\n"
                << "    if (target_pid <= 0) { cheat_" << n << "_status = \" (the game is not running)\"; return; }\n"
                << "    if (patch_on_" << n << "()) { cheat_" << n << "_enabled = 1; cheat_" << n << "_status = \"\"; }\n"
                << "    else cheat_" << n << "_status = \" (its code was not found in this game version)\";\n";
        } else {
            src << "    cheat_" << n << "_enabled = !cheat_" << n << "_enabled;\n";
        }
        src << "}\n\n";
    }

    // Keys: the table's hotkeys globally when keyboards can be read, else in
    // the terminal; cheats without a hotkey get 1 to 9 in the terminal.
    src << "struct gkey { int code, ctrl, shift, alt, cheat; };\nstatic const struct gkey gkeys[] = {";
    for (size_t n = 0; n < usable.size(); ++n)
        if (auto k = globalKey(usable[n]->entry->hotkeyKeys))
            src << "{" << k->code << ", " << k->ctrl << ", " << k->shift << ", " << k->alt << ", " << n << "}, ";
    src << "{0, 0, 0, 0, -1}};\n\n";
    src << "static void toggle(int n) {\n    switch (n) {\n";
    for (size_t n = 0; n < usable.size(); ++n) src << "        case " << n << ": toggle_cheat_" << n << "(); break;\n";
    src << "        default: break;\n    }\n    dirty = 1;\n}\n\n";

    src << "static int hotkey_matches(int c, const char* spec, int fallback) {\n";
    src << "    if (!spec || !*spec) return c == fallback;\n";
    src << "    if (strlen(spec) == 1) return tolower((unsigned char)c) == tolower((unsigned char)spec[0]);\n";
    src << "    if (strncmp(spec, \"Ctrl+\", 5) == 0 && spec[5] && !spec[6]) {\n";
    src << "        return c == (tolower((unsigned char)spec[5]) & 0x1f);\n";
    src << "    }\n";
    src << "    if (strncmp(spec, \"Shift+\", 6) == 0 && spec[6] && !spec[7]) {\n";
    src << "        return c == toupper((unsigned char)spec[6]);\n";
    src << "    }\n";
    src << "    return c == fallback;\n";
    src << "}\n\n";

    src << "static void print_trainer_ui(void) {\n";
    src << "    printf(\"\\033[2J\\033[H\");\n";
    src << "    printf(\"%s trainer\\n\", " << cString(title) << ");\n";
    src << "    if (target_pid > 0) printf(\"Game: %s (pid %d)\\n\", programs[0] ? programs[0] : \"\", target_pid);\n";
    src << "    else printf(\"Waiting for %s to start...\\n\", programs[0] ? programs[0] : \"the game\");\n";
    src << "    printf(kbd_count ? \"Hotkeys work while the game has focus.\\n\\n\"\n"
           "                     : \"Hotkeys work in this window (for keys in the game, add yourself to the 'input' group).\\n\\n\");\n";
    src << "    printf(\"Cheats:\\n\");\n";
    int key = 0;
    for (size_t n = 0; n < usable.size(); ++n) {
        const auto& e = *usable[n]->entry;
        std::string keyText = e.hotkeyKeys;
        if (keyText.empty()) keyText = key < 9 ? std::string(1, static_cast<char>('1' + key)) : std::string("-");
        if (e.hotkeyKeys.empty()) ++key;
        src << "    printf(\"  [%c] %-12s %s%s\\n\", cheat_" << n << "_enabled ? 'x' : ' ', " << cString(keyText) << ", "
            << cString(e.description) << ", cheat_" << n << "_status);\n";
    }
    src << "    printf(\"\\nCtrl+C quits and switches every cheat off.\\n\");\n";
    src << "    fflush(stdout);\n";
    src << "    dirty = 0;\n";
    src << "}\n\n";

    src << "static void freeze_all(void) {\n";
    for (size_t n = 0; n < usable.size(); ++n) {
        const CheatPlan& c = *usable[n];
        if (!c.address) continue;
        const bool fixed = c.address->module.empty() && c.address->chain.empty();
        src << "    if (cheat_" << n << "_enabled) {\n";
        if (fixed) {
            src << "        " << c.body << "\n";
        } else {
            src << "        uintptr_t a = addr_" << n << "();\n"
                << "        const char* st = a ? \"\" : \" (not found now)\";\n"
                << "        if (strcmp(st, cheat_" << n << "_status) != 0) { cheat_" << n << "_status = st; dirty = 1; }\n"
                << "        if (a) { " << c.body << " }\n";
        }
        src << "    }\n";
    }
    src << "}\n\n";

    // The game ended: its patches went with it.
    src << "static void game_lost(void) {\n";
    for (size_t n = 0; n < usable.size(); ++n)
        src << "    cheat_" << n << "_enabled = 0; cheat_" << n << "_status = \"\";\n";
    src << "    dirty = 1;\n}\n\n";
    // Quitting: patches go off, so the game's code is its own again.
    src << "static void all_off(void) {\n";
    for (size_t n = 0; n < usable.size(); ++n)
        if (usable[n]->patch) src << "    if (cheat_" << n << "_enabled) toggle_cheat_" << n << "();\n";
    src << "}\n\n";

    src << "static volatile sig_atomic_t running = 1;\n";
    src << "static void sighandler(int s) { (void)s; running = 0; }\n\n";

    src << R"C(int main(int argc, char** argv) {
    int fixed_pid = 0;
    pid_t launched = 0;
    if (argc >= 3 && strcmp(argv[1], "--launch") == 0) {
        /* The game as this trainer's child: allowed to change it under Yama ptrace_scope 1. */
        launched = fork();
        if (launched == 0) { execvp(argv[2], argv + 2); _exit(127); }
    } else if (argc >= 2) {
        fixed_pid = atoi(argv[1]);
    }
    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    const int tty = isatty(0);
    struct termios oldt, newt;
    if (tty) {
        tcgetattr(0, &oldt);
        newt = oldt;
        newt.c_lflag &= ~(ICANON | ECHO);
        tcsetattr(0, TCSANOW, &newt);
    }
    open_keyboards();
    while (running) {
        if (launched > 0 && waitpid(launched, NULL, WNOHANG) == launched) {
            if (target_pid == launched) target_pid = -1;
            launched = 0;
        }
        if (target_pid != 0 && (target_pid < 0 || kill(target_pid, 0) != 0)) {
            target_pid = 0;
            game_lost();
            if (fixed_pid) break;
        }
        if (target_pid == 0) {
            if (fixed_pid) target_pid = fixed_pid;
            else target_pid = find_process_by_name(programs[0] ? programs[0] : "");
            for (int k = 1; target_pid <= 0 && programs[0] && programs[k]; ++k) target_pid = find_process_by_name(programs[k]);
            if (target_pid > 0) { detect_ptr_size(programs[0] ? programs[0] : ""); dirty = 1; }
            else target_pid = 0;
        }
        if (dirty) print_trainer_ui();
        fd_set fds;
        FD_ZERO(&fds);
        int top = -1;
        if (tty) { FD_SET(0, &fds); top = 0; }
        for (int i = 0; i < kbd_count; ++i) { FD_SET(kbd[i], &fds); if (kbd[i] > top) top = kbd[i]; }
        struct timeval tv = {0, 100000};
        int ready = select(top + 1, &fds, NULL, NULL, &tv);
        if (ready < 0 && errno != EINTR) break;
        if (ready > 0 && tty && FD_ISSET(0, &fds)) {
            /* One unbuffered byte per wakeup: stdio would keep further keys out of
               select's sight, and a closed input must end the loop instead of spinning. */
            unsigned char c;
            ssize_t got = read(0, &c, 1);
            if (got == 0 || (got < 0 && errno != EINTR && errno != EAGAIN)) break;
            if (got > 0) {
)C";
    key = 0;
    for (size_t n = 0; n < usable.size(); ++n) {
        const auto& e = *usable[n]->entry;
        const int fallback = e.hotkeyKeys.empty() ? (key < 9 ? '1' + key : -1) : -1;
        if (e.hotkeyKeys.empty()) ++key;
        // A hotkey the keyboards report is not taken a second time from the terminal.
        src << "                if (" << (e.hotkeyKeys.empty() || !globalKey(e.hotkeyKeys) ? "1" : "!kbd_count") << " && hotkey_matches(c, "
            << cString(e.hotkeyKeys) << ", " << fallback << ")) toggle(" << n << ");\n";
    }
    src << R"C(            }
        }
        for (int i = 0; ready > 0 && i < kbd_count; ++i) {
            if (!FD_ISSET(kbd[i], &fds)) continue;
            struct input_event ev;
            while (read(kbd[i], &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
                if (ev.type != EV_KEY) continue;
                if (ev.code == KEY_LEFTCTRL || ev.code == KEY_RIGHTCTRL) mod_ctrl = ev.value != 0;
                else if (ev.code == KEY_LEFTSHIFT || ev.code == KEY_RIGHTSHIFT) mod_shift = ev.value != 0;
                else if (ev.code == KEY_LEFTALT || ev.code == KEY_RIGHTALT) mod_alt = ev.value != 0;
                else if (ev.value == 1)
                    for (int k = 0; gkeys[k].cheat >= 0; ++k)
                        if (gkeys[k].code == ev.code && gkeys[k].ctrl == mod_ctrl && gkeys[k].shift == mod_shift && gkeys[k].alt == mod_alt)
                            toggle(gkeys[k].cheat);
            }
        }
        if (target_pid > 0) freeze_all();
    }
    if (target_pid > 0) all_off();
    if (tty) tcsetattr(0, TCSANOW, &oldt);
    printf("\nTrainer exited.\n");
    return 0;
}
)C";
    return src.str();
}

std::string TrainerGenerator::generateBinary(const CheatTable& table, const std::string& outputPath,
                                             const TrainerProgramOptions& options) const {
    auto source = generateSource(table, options);
    // Compile from a private directory: a file beside the output could be the
    // user's own source or a symlink planted elsewhere.
    std::error_code ec;
    auto temporary = (std::filesystem::temp_directory_path(ec) / "wolfce-trainer-XXXXXX").string();
    if (ec) return "Failed to find a temporary directory: " + ec.message();
    if (!mkdtemp(temporary.data())) return std::string("Failed to create a temporary directory: ") + std::strerror(errno);
    const std::filesystem::path directory = temporary;
    const auto srcPath = (directory / "trainer.c").string();
    auto cleanup = [&] {
        std::filesystem::remove(srcPath, ec);
        std::filesystem::remove(directory, ec);
    };

    std::ofstream f(srcPath);
    f << source;
    f.close();
    if (!f) { cleanup(); return "Failed to write source file"; }

    auto cmd = "gcc -O2 -o " + shellQuote(outputPath) + " " + shellQuote(srcPath) + " 2>&1";
    auto* pipe = popen(cmd.c_str(), "r");
    if (!pipe) { cleanup(); return "Failed to run gcc"; }

    char buf[256];
    std::string output;
    while (fgets(buf, sizeof(buf), pipe)) output += buf;
    int ret = pclose(pipe);

    cleanup();

    if (ret != 0) return "Compilation failed: " + output;
    return {};
}

} // namespace ce
