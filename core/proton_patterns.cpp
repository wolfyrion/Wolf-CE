#include "core/proton_patterns.hpp"

#include "core/ct_file.hpp"
#include "scanner/memory_scanner.hpp"

#include <cctype>
#include <filesystem>
#include <regex>
#include <sstream>

namespace ce {
namespace {

std::vector<std::string> tokens(const std::string& pattern) {
    std::vector<std::string> out;
    std::istringstream in(pattern);
    for (std::string t; in >> t;) {
        for (auto& c : t) c = (char)std::toupper((unsigned char)c);
        if (t == "?" || t == "*" || t == "**") t = "??";
        out.push_back(t);
    }
    return out;
}

bool wild(const std::vector<std::string>& t, size_t at, size_t count) {
    if (at + count > t.size()) return false;
    for (size_t i = at; i < at + count; ++i) if (t[i] != "??") return false;
    return true;
}

bool is(const std::vector<std::string>& t, size_t at, std::initializer_list<const char*> bytes) {
    if (at + bytes.size() > t.size()) return false;
    size_t i = at;
    for (const char* b : bytes) if (t[i++] != b) return false;
    return true;
}

} // namespace

ProtonPatternRewrite protonPattern(const std::string& windowsPattern) {
    const auto in = tokens(windowsPattern);
    std::vector<std::string> out;
    ProtonPatternRewrite result;
    const std::vector<std::string> four(4, "??");
    for (size_t i = 0; i < in.size();) {
        // mov rax, imm64 ; mov rax, [rax]  ->  mov rax, [disp32]
        if (is(in, i, {"48", "B8"}) && wild(in, i + 2, 8) && is(in, i + 10, {"48", "8B", "00"})) {
            out.insert(out.end(), {"48", "8B", "04", "25"});
            out.insert(out.end(), four.begin(), four.end());
            result.changes.push_back("mov rax,imm64 + mov rax,[rax] -> mov rax,[disp32] (48 8B 04 25)");
            i += 13;
            continue;
        }
        struct Short { const char* a; const char* b; std::vector<std::string> to; const char* what; };
        static const Short shorts[] = {
            {"48", "B8", {"B8"}, "mov rax,imm64 -> mov eax,imm32 (B8)"},
            {"48", "BA", {"BA"}, "mov rdx,imm64 -> mov edx,imm32 (BA)"},
            {"48", "B9", {"B9"}, "mov rcx,imm64 -> mov ecx,imm32 (B9)"},
            {"49", "B8", {"41", "B8"}, "mov r8,imm64 -> mov r8d,imm32 (41 B8)"},
        };
        // mov rax,imm64 ; movzx eax,byte [rax]  ->  mov eax,imm32 ; movzx rax,byte [rax]:
        // Mono's 32-bit form loads the flag with a 64-bit movzx (seen in
        // Blasphemous under Proton: B8 imm32 48 0F B6 00).
        if (is(in, i, {"48", "B8"}) && wild(in, i + 2, 8) && i + 12 <= in.size() && in[i + 10] == "0F" &&
            (in[i + 11] == "B6" || in[i + 11] == "B7" || in[i + 11] == "BE" || in[i + 11] == "BF")) {
            out.push_back("B8");
            out.insert(out.end(), four.begin(), four.end());
            out.push_back("48");
            result.changes.push_back("mov rax,imm64 + movzx eax -> mov eax,imm32 + movzx rax (B8 .. 48 0F ..)");
            i += 10;
            continue;
        }
        bool rewritten = false;
        for (const auto& s : shorts) {
            if (is(in, i, {s.a, s.b}) && wild(in, i + 2, 8)) {
                out.insert(out.end(), s.to.begin(), s.to.end());
                out.insert(out.end(), four.begin(), four.end());
                result.changes.push_back(s.what);
                i += 10;
                rewritten = true;
                break;
            }
        }
        if (rewritten) continue;
        // Alignment padding before a loop or jump target: the shorter code
        // aligns differently, so leave it out (66 66 90, 0F 1F 40 00, ...).
        if (!result.changes.empty() && (is(in, i, {"66", "66", "90"}) || is(in, i, {"66", "90"}))) {
            const size_t n = is(in, i, {"66", "66", "90"}) ? 3 : 2;
            result.changes.push_back("dropped alignment padding (" + std::to_string(n) + " bytes)");
            // The rest of the pattern follows the padding; stop here, the
            // part before is distinctive enough and safer than guessing.
            break;
        }
        out.push_back(in[i]);
        ++i;
    }
    if (result.changes.empty()) return result;
    std::string text;
    for (const auto& t : out) text += (text.empty() ? "" : " ") + t;
    result.pattern = text;
    return result;
}

namespace {

std::string trimmed(std::string s) {
    while (!s.empty() && std::isspace((unsigned char)s.back())) s.pop_back();
    size_t at = 0;
    while (at < s.size() && std::isspace((unsigned char)s[at])) ++at;
    return s.substr(at);
}

} // namespace

std::vector<TablePatternCheck> checkTablePatterns(ProcessHandle& proc, const CheatTable& table,
                                                  const std::function<bool(size_t, size_t)>& progress) {
    static const std::regex aob(R"((?:aobscan|aobscanmodule|aobscanregion)\s*\(\s*([A-Za-z0-9_]+)\s*,([^)\n]*)\))",
                                std::regex::icase);
    std::vector<TablePatternCheck> out;
    for (const auto& e : table.entries) {
        for (auto it = std::sregex_iterator(e.autoAsmScript.begin(), e.autoAsmScript.end(), aob); it != std::sregex_iterator(); ++it) {
            std::string args = (*it)[2].str();
            // aobscanmodule(name,module,pattern): the pattern is the last argument.
            if (auto comma = args.rfind(','); comma != std::string::npos) args = args.substr(comma + 1);
            TablePatternCheck c;
            c.description = e.description;
            c.symbol = (*it)[1].str();
            c.pattern = trimmed(args);
            out.push_back(std::move(c));
        }
    }
    auto count = [&](const std::string& pattern) -> long {
        ScanConfig cfg;
        cfg.valueType = ValueType::ByteArray;
        if (!cfg.parseAOB(pattern)) return -1;
        cfg.alignment = 1;
        MemoryScanner scanner;
        return static_cast<long>(scanner.firstScan(proc, cfg).count());
    };
    for (size_t i = 0; i < out.size(); ++i) {
        if (progress && !progress(i, out.size())) { out.resize(i); break; }
        auto& c = out[i];
        c.matches = count(c.pattern);
        if (c.matches != 0) continue;
        c.proton = protonPattern(c.pattern);
        if (!c.proton.pattern.empty()) c.protonMatches = count(c.proton.pattern);
    }
    if (progress) progress(out.size(), out.size());
    return out;
}

std::string rewriteTablePatterns(const std::string& tableText,
                                 const std::vector<std::pair<std::string, std::string>>& replacements,
                                 size_t* replaced) {
    size_t count = 0;
    std::string out;
    out.reserve(tableText.size() + 64);
    size_t start = 0;
    while (start < tableText.size()) {
        size_t end = tableText.find('\n', start);
        end = end == std::string::npos ? tableText.size() : end + 1;
        std::string line = tableText.substr(start, end - start);
        std::string lower = line;
        for (auto& ch : lower) ch = (char)std::tolower((unsigned char)ch);
        if (lower.find("aobscan") != std::string::npos) {
            for (const auto& [from, to] : replacements) {
                if (from.empty() || from == to) continue;
                for (size_t at = line.find(from); at != std::string::npos; at = line.find(from, at + to.size())) {
                    line.replace(at, from.size(), to);
                    ++count;
                }
            }
        }
        out += line;
        start = end;
    }
    if (replaced) *replaced = count;
    return out;
}

std::string protonCopyPath(const std::string& tablePath) {
    namespace fs = std::filesystem;
    const fs::path path(tablePath);
    const std::string stem = path.stem().string();
    if (stem.size() >= 9 && stem.compare(stem.size() - 9, 9, " (Proton)") == 0) return tablePath;
    return (path.parent_path() / (stem + " (Proton).CT")).string();
}

} // namespace ce
