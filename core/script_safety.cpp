// Auto Assembler script checks: see script_safety.hpp.
#include "core/script_safety.hpp"
#include "core/text_util.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <set>

namespace ce {
namespace {

using text::lower;
using text::trim;

bool isIdent(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// The script's lines without {...} comments (not {$lua}/{$asm}), // comments
// and {$lua} blocks, split into [ENABLE] and [DISABLE].
struct Sections { std::vector<std::string> enable, disable; };

Sections sections(const std::string& script) {
    std::string text;
    bool inLua = false;
    for (size_t i = 0; i < script.size();) {
        if (script.compare(i, 6, "{$lua}") == 0 || script.compare(i, 6, "{$LUA}") == 0) { inLua = true; i += 6; continue; }
        if (script.compare(i, 6, "{$asm}") == 0 || script.compare(i, 6, "{$ASM}") == 0) { inLua = false; i += 6; continue; }
        if (inLua) { if (script[i] == '\n') text += '\n'; ++i; continue; }
        if (script[i] == '{' && (i + 1 >= script.size() || script[i + 1] != '$')) {
            const size_t end = script.find('}', i);
            if (end == std::string::npos) break;
            for (size_t k = i; k < end; ++k) if (script[k] == '\n') text += '\n';   // keep line structure
            i = end + 1;
        } else if (script.compare(i, 2, "//") == 0) {
            while (i < script.size() && script[i] != '\n') ++i;
        } else {
            text += script[i++];
        }
    }
    Sections out;
    int where = 0;   // 0 before any section header: counts as [ENABLE]
    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        const std::string line = trim(text.substr(start, end - start));
        const std::string low = lower(line);
        if (low == "[enable]") where = 1;
        else if (low == "[disable]") where = 2;
        else if (!line.empty()) (where == 2 ? out.disable : out.enable).push_back(line);
        start = end + 1;
    }
    return out;
}

bool isLabelLine(const std::string& line, std::string& name) {
    if (line.size() < 2 || line.back() != ':') return false;
    name = trim(line.substr(0, line.size() - 1));
    return !name.empty() && name.find(' ') == std::string::npos;
}

std::string mnemonic(const std::string& line) {
    std::string low = lower(line);
    size_t i = 0;
    std::string word;
    // Prefixes do not decide the flow.
    for (;;) {
        while (i < low.size() && std::isspace(static_cast<unsigned char>(low[i]))) ++i;
        const size_t s = i;
        while (i < low.size() && (isIdent(low[i]) || low[i] == '.')) ++i;
        word = low.substr(s, i - s);
        if (word != "lock" && word != "rep" && word != "repe" && word != "repne" && word != "repz" && word != "repnz") break;
    }
    return word;
}

bool isData(const std::string& m) { return m == "db" || m == "dw" || m == "dd" || m == "dq" || m == "align"; }
bool isDirective(const std::string& line) {
    const std::string low = lower(line);
    return low.find('(') != std::string::npos &&
           (low.rfind("alloc", 0) == 0 || low.rfind("label", 0) == 0 || low.rfind("registersymbol", 0) == 0 ||
            low.rfind("unregistersymbol", 0) == 0 || low.rfind("define", 0) == 0 || low.rfind("aobscan", 0) == 0 ||
            low.rfind("dealloc", 0) == 0 || low.rfind("globalalloc", 0) == 0 || low.rfind("createthread", 0) == 0 ||
            low.rfind("assert", 0) == 0 || low.rfind("fullaccess", 0) == 0 || low.rfind("readmem", 0) == 0 ||
            low.rfind("loadlibrary", 0) == 0 || low.rfind("include", 0) == 0);
}

// The names declared with label(...): space or comma separated.
std::set<std::string> declaredLabels(const std::vector<std::string>& lines) {
    std::set<std::string> out;
    for (const auto& line : lines) {
        if (lower(line).rfind("label(", 0) != 0 || line.back() != ')') continue;
        std::string current;
        for (char c : line.substr(6, line.size() - 7)) {
            if (c == ',' || std::isspace(static_cast<unsigned char>(c))) { if (!current.empty()) out.insert(current); current.clear(); }
            else current += c;
        }
        if (!current.empty()) out.insert(current);
    }
    return out;
}


// Whether a jump or call goes to `name` (a way into the code under it).
bool referenced(const std::vector<std::string>& lines, const std::string& name) {
    for (const auto& line : lines) {
        std::string own;
        if (isLabelLine(line, own) && own == name) continue;
        const std::string m = mnemonic(line);
        if (m.empty() || (m[0] != 'j' && m != "call" && m.rfind("loop", 0) != 0)) continue;
        for (size_t at = line.find(name); at != std::string::npos; at = line.find(name, at + 1)) {
            const bool left = at == 0 || !isIdent(line[at - 1]);
            const bool right = at + name.size() >= line.size() || !isIdent(line[at + name.size()]);
            if (left && right) return true;
        }
    }
    return false;
}

// An instruction's destination (its first operand) in one spelling:
// "dword ptr [RBX+000000C0]" and "[rbx+c0]" are the same place.
std::string destination(const std::string& line) {
    std::string low = lower(line);
    const std::string m = mnemonic(low);
    const size_t at = low.find(m);
    std::string rest = trim(low.substr(at + m.size()));
    const size_t comma = rest.find(',');
    std::string op = comma == std::string::npos ? rest : rest.substr(0, comma);
    for (const char* word : {"qword", "dword", "word", "byte", "tword", "xmmword", "ymmword", "ptr"})
        for (size_t p = op.find(word); p != std::string::npos; p = op.find(word)) op.erase(p, std::strlen(word));
    std::string out, number;
    auto flush = [&] {
        if (number.empty()) return;
        const size_t nz = number.find_first_not_of('0');
        out += nz == std::string::npos ? "0" : number.substr(nz);
        number.clear();
    };
    for (size_t i = 0; i < op.size(); ++i) {
        const char c = op[i];
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        // A hex number inside brackets (not part of a register name like r8d).
        if (std::isxdigit(static_cast<unsigned char>(c)) && (!number.empty() || (i > 0 && (op[i - 1] == '+' || op[i - 1] == '-' || op[i - 1] == '['))))
            number += c;
        else { flush(); out += c; }
    }
    flush();
    if (out.size() > 2 && out.compare(0, 2, "0x") == 0) out.erase(0, 2);
    for (size_t p = out.find("+0x"); p != std::string::npos; p = out.find("+0x")) out.erase(p + 1, 2);
    return out;
}

// Instructions that do not write their first operand.
bool writesNothing(const std::string& m) {
    static const std::set<std::string> none = {"cmp", "test", "nop", "push", "jmp", "call", "ret", "retn", "ucomiss",
                                               "comiss", "ucomisd", "comisd", "bt", "pause", "int3", "ud2"};
    return none.count(m) || (!m.empty() && m[0] == 'j');
}

} // namespace

std::vector<std::string> scriptSafetyWarnings(const std::string& script) {
    std::vector<std::string> warnings;
    const Sections s = sections(script);
    const auto& lines = s.enable;
    const std::set<std::string> labels = declaredLabels(lines);

    // 1. A declared label holding instructions that nothing reaches.
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string name;
        if (!isLabelLine(lines[i], name) || !labels.count(name)) continue;
        // Instructions under it (up to the next label)?
        bool hasCode = false;
        for (size_t k = i + 1; k < lines.size(); ++k) {
            std::string other;
            if (isLabelLine(lines[k], other)) break;
            const std::string m = mnemonic(lines[k]);
            if (!m.empty() && !isData(m) && !isDirective(lines[k])) { hasCode = true; break; }
        }
        if (!hasCode || referenced(lines, name)) continue;
        // Fall-through: walk back over data and labels to the statement before.
        bool reachable = false, decided = false;
        for (size_t k = i; k-- > 0 && !decided;) {
            std::string other;
            if (isLabelLine(lines[k], other)) {
                // Code right after a label something jumps to runs from there.
                if (referenced(lines, other) || !labels.count(other)) { reachable = true; decided = true; }
                continue;
            }
            if (isDirective(lines[k])) continue;
            const std::string m = mnemonic(lines[k]);
            if (isData(m)) continue;
            reachable = !(m == "jmp" || m == "ret" || m == "retn" || m == "iret" || m == "ud2");
            decided = true;
        }
        if (!decided || reachable) continue;
        // What the skipped instructions write, against what the rest of the
        // script writes: a store the script makes itself is a replacement on
        // purpose (Move Faster writes its own speed); a register nothing else
        // sets is the game's work left undone.
        size_t blockEnd = i + 1;
        while (blockEnd < lines.size()) {
            std::string other;
            if (isLabelLine(lines[blockEnd], other)) break;
            ++blockEnd;
        }
        std::set<std::string> elsewhere;
        for (size_t k = 0; k < lines.size(); ++k) {
            if (k > i && k < blockEnd) continue;
            std::string other;
            if (isLabelLine(lines[k], other) || isDirective(lines[k])) continue;
            const std::string m = mnemonic(lines[k]);
            if (!m.empty() && !isData(m) && !writesNothing(m)) elsewhere.insert(destination(lines[k]));
        }
        std::vector<std::string> lost;
        for (size_t k = i + 1; k < blockEnd; ++k) {
            const std::string m = mnemonic(lines[k]);
            if (m.empty() || isData(m) || writesNothing(m) || isDirective(lines[k])) continue;
            const std::string dest = destination(lines[k]);
            if (!elsewhere.count(dest) && std::find(lost.begin(), lost.end(), dest) == lost.end()) lost.push_back(dest);
        }
        if (lost.empty()) continue;
        std::string what;
        for (size_t k = 0; k < lost.size(); ++k) what += (k ? ", " : "") + lost[k];
        warnings.push_back("The instructions under '" + name + ":' never run (a jump before them skips them and nothing "
                           "jumps to them), and nothing else in the script writes " + what + ". If they are the game's "
                           "own instructions that the hook replaced, enabling this script changes what the game does.");
    }

    // 2. [DISABLE] restores a different number of bytes than [ENABLE] overwrote.
    std::map<std::string, size_t> overwritten;
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string place;
        if (!isLabelLine(lines[i], place) || i + 1 >= lines.size()) continue;
        const std::string first = lower(lines[i + 1]);
        if (mnemonic(first) != "jmp" && mnemonic(first) != "call") continue;
        // "place: jmp newmem / nop ..." is a hook; count jmp (5) and the nops after it.
        size_t bytes = 5;
        for (size_t k = i + 2; k < lines.size(); ++k) {
            const std::string low = lower(lines[k]);
            std::string other;
            if (isLabelLine(lines[k], other)) break;
            if (mnemonic(low) != "nop") { bytes = 0; break; }
            const std::string count = trim(low.substr(3));
            if (count.empty()) ++bytes;
            else {
                size_t n = 0;
                bool ok = !count.empty();
                for (char c : count) {
                    if (!std::isxdigit(static_cast<unsigned char>(c))) { ok = false; break; }
                    n = n * 16 + static_cast<size_t>(std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : std::tolower(c) - 'a' + 10);
                }
                if (!ok || n > 64) { bytes = 0; break; }
                bytes += n;
            }
        }
        if (bytes) overwritten[place] = bytes;
    }
    for (const auto& r : disableRestores(script)) {
        auto it = overwritten.find(r.place);
        if (it == overwritten.end() || it->second == r.bytes.size()) continue;
        warnings.push_back("Disabling writes back " + std::to_string(r.bytes.size()) + " bytes at '" + r.place +
                           "', but enabling overwrites " + std::to_string(it->second) + " there: the game's code would "
                           "not come back as it was.");
    }
    return warnings;
}

namespace {
// Each "place:" of one section that is followed by db bytes.
std::vector<ScriptRestore> placedBytes(const std::vector<std::string>& lines) {
    std::vector<ScriptRestore> out;
    for (size_t i = 0; i + 1 < lines.size(); ++i) {
        std::string place;
        if (!isLabelLine(lines[i], place)) continue;
        ScriptRestore r;
        r.place = place;
        for (size_t k = i + 1; k < lines.size(); ++k) {
            const std::string low = lower(lines[k]);
            if (low.rfind("db ", 0) != 0) break;
            std::string token;
            bool ok = true;
            for (char c : low.substr(3) + " ") {
                if (c == ' ' || c == ',' || c == '\t') {
                    if (token.empty()) continue;
                    if (token.size() > 2 || !std::all_of(token.begin(), token.end(), [](char x) { return std::isxdigit(static_cast<unsigned char>(x)); })) { ok = false; break; }
                    r.bytes.push_back(static_cast<uint8_t>(std::stoi(token, nullptr, 16)));
                    token.clear();
                } else {
                    token += c;
                }
            }
            if (!ok) { r.bytes.clear(); break; }
        }
        if (!r.bytes.empty()) out.push_back(std::move(r));
    }
    return out;
}
} // namespace

std::vector<ScriptRestore> disableRestores(const std::string& script) { return placedBytes(sections(script).disable); }
std::vector<ScriptRestore> enablePatches(const std::string& script) { return placedBytes(sections(script).enable); }

} // namespace ce
