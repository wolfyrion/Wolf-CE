#include "core/table_files.hpp"
#include <strings.h>
#include "scripting/table_check.hpp"
#include "scripting/gui_lua_globals.hpp"
#include "core/script_safety.hpp"
#include "core/autoasm.hpp"

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <set>
#include <sstream>

namespace ce {

namespace {

struct Chunk {
    int entryId = -1;
    std::string entry;
    std::string name;   // shown in syntax errors
    std::string code;
};

std::string lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// The {$lua} ... {$asm} blocks of one script section (to the end when a
// block is not closed).
void luaBlocksOf(const std::string& script, std::vector<std::string>& blocks) {
    const std::string low = lower(script);
    size_t pos = 0;
    while ((pos = low.find("{$lua}", pos)) != std::string::npos) {
        const size_t start = pos + 6;
        size_t end = low.find("{$asm}", start);
        blocks.push_back(script.substr(start, end == std::string::npos ? std::string::npos : end - start));
        if (end == std::string::npos) break;
        pos = end + 6;
    }
}

// The Lua blocks of an Auto Assembler script, section by section as CE runs
// them: the lines before [ENABLE] belong to both sections, so
// "{$lua}\nif syntaxcheck then return end\n[ENABLE]\n..." is one Lua block
// per section, not Lua with "[ENABLE]" in it.
// An Auto Assembler script split as CE runs it: the lines before [ENABLE]
// belong to both sections.
struct AaSections { std::string head, enable, disable; bool sections = false, hasDisable = false; };
AaSections splitSections(const std::string& script) {
    AaSections out;
    std::string* into = &out.head;
    size_t pos = 0;
    while (pos <= script.size()) {
        size_t nl = script.find('\n', pos);
        if (nl == std::string::npos) nl = script.size();
        const std::string line = script.substr(pos, nl - pos);
        std::string tag = lower(line);
        tag.erase(0, tag.find_first_not_of(" \t\r"));
        tag.erase(tag.find_last_not_of(" \t\r") + 1);
        if (tag == "[enable]") { into = &out.enable; out.sections = true; }
        else if (tag == "[disable]") { into = &out.disable; out.sections = out.hasDisable = true; }
        else *into += line + "\n";
        pos = nl + 1;
    }
    return out;
}

// Auto Assembler commands the table's Lua adds (registerAutoAssemblerCommand
// with a quoted name): they exist when the table runs.
std::set<std::string> registeredAaCommands(const std::string& text) {
    std::set<std::string> names;
    const std::string key = "registerAutoAssemblerCommand";
    for (size_t pos = text.find(key); pos != std::string::npos; pos = text.find(key, pos + key.size())) {
        size_t at = text.find_first_not_of(" \t(", pos + key.size());
        if (at == std::string::npos || (text[at] != '"' && text[at] != '\'')) continue;
        const size_t end = text.find(text[at], at + 1);
        if (end == std::string::npos || end - at > 64) continue;
        names.insert(text.substr(at + 1, end - at - 1));
    }
    return names;
}

std::vector<std::string> luaBlocks(const std::string& script) {
    std::vector<std::string> blocks;
    std::string head, enable, disable;
    std::string* into = &head;
    bool sections = false;
    size_t pos = 0;
    while (pos <= script.size()) {
        size_t nl = script.find('\n', pos);
        if (nl == std::string::npos) nl = script.size();
        const std::string line = script.substr(pos, nl - pos);
        std::string tag = lower(line);
        tag.erase(0, tag.find_first_not_of(" \t\r"));
        tag.erase(tag.find_last_not_of(" \t\r") + 1);
        if (tag == "[enable]") { into = &enable; sections = true; }
        else if (tag == "[disable]") { into = &disable; sections = true; }
        else *into += line + "\n";
        pos = nl + 1;
    }
    if (!sections) { luaBlocksOf(script, blocks); return blocks; }
    luaBlocksOf(head + enable, blocks);
    luaBlocksOf(head + disable, blocks);
    return blocks;
}

struct Token {
    enum Type { Name, String, Number, Op } type;
    std::string text;
    int line = 1;   // where the token starts
};

// Length of a long bracket opener "[==[" at s[i], 0 if there is none; level
// receives the number of '='.
size_t longBracket(const std::string& s, size_t i, size_t& level) {
    if (i >= s.size() || s[i] != '[') return 0;
    size_t j = i + 1;
    while (j < s.size() && s[j] == '=') ++j;
    if (j < s.size() && s[j] == '[') { level = j - i - 1; return j - i + 1; }
    return 0;
}

size_t longBracketEnd(const std::string& s, size_t from, size_t level) {
    const std::string close = "]" + std::string(level, '=') + "]";
    const size_t end = s.find(close, from);
    return end == std::string::npos ? s.size() : end + close.size();
}

// A small Lua tokenizer: comments and the contents of strings never look
// like calls, and string literals are kept (getAddress("name")).
std::vector<Token> tokenize(const std::string& s) {
    std::vector<Token> tokens;
    size_t i = 0;
    int line = 1;
    size_t counted = 0;   // s[0, counted) is in `line`
    auto lineAt = [&](size_t at) {
        for (; counted < at && counted < s.size(); ++counted) if (s[counted] == '\n') ++line;
        return line;
    };
    while (i < s.size()) {
        struct Stamp {
            std::vector<Token>& tokens; size_t before; int line;
            ~Stamp() { for (size_t k = before; k < tokens.size(); ++k) tokens[k].line = line; }
        } stamp{tokens, tokens.size(), lineAt(i)};
        const char c = s[i];
        if (std::isspace((unsigned char)c)) { ++i; continue; }
        if (c == '-' && i + 1 < s.size() && s[i + 1] == '-') {
            size_t level = 0;
            if (size_t open = longBracket(s, i + 2, level)) { i = longBracketEnd(s, i + 2 + open, level); continue; }
            const size_t nl = s.find('\n', i);
            i = nl == std::string::npos ? s.size() : nl + 1;
            continue;
        }
        size_t level = 0;
        if (size_t open = longBracket(s, i, level)) {
            const size_t contentStart = i + open;
            const size_t end = longBracketEnd(s, contentStart, level);
            const size_t contentEnd = end >= contentStart + level + 2 ? end - level - 2 : contentStart;
            tokens.push_back({Token::String, s.substr(contentStart, contentEnd - contentStart)});
            i = end;
            continue;
        }
        if (c == '"' || c == '\'') {
            std::string text;
            size_t j = i + 1;
            while (j < s.size() && s[j] != c && s[j] != '\n') {
                if (s[j] == '\\' && j + 1 < s.size()) { text += s[j + 1]; j += 2; continue; }
                text += s[j++];
            }
            tokens.push_back({Token::String, text});
            i = j < s.size() ? j + 1 : j;
            continue;
        }
        if (std::isalpha((unsigned char)c) || c == '_') {
            size_t j = i;
            while (j < s.size() && (std::isalnum((unsigned char)s[j]) || s[j] == '_')) ++j;
            tokens.push_back({Token::Name, s.substr(i, j - i)});
            i = j;
            continue;
        }
        if (std::isdigit((unsigned char)c) || (c == '.' && i + 1 < s.size() && std::isdigit((unsigned char)s[i + 1]))) {
            size_t j = i;
            while (j < s.size()) {
                const char d = s[j];
                if (std::isalnum((unsigned char)d) || d == '.') { ++j; continue; }
                if ((d == '+' || d == '-') && j > i && std::strchr("eEpP", s[j - 1])) { ++j; continue; }
                break;
            }
            tokens.push_back({Token::Number, s.substr(i, j - i)});
            i = j;
            continue;
        }
        static const char* ops[] = {"...", "..", "==", "~=", "<=", ">=", "::", "//", "<<", ">>"};
        bool matched = false;
        for (const char* op : ops) {
            const size_t n = std::strlen(op);
            if (s.compare(i, n, op) == 0) { tokens.push_back({Token::Op, op}); i += n; matched = true; break; }
        }
        if (!matched) { tokens.push_back({Token::Op, std::string(1, c)}); ++i; }
    }
    return tokens;
}

bool isKeyword(const std::string& w) {
    static const std::set<std::string> keywords = {
        "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if",
        "in", "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while"};
    return keywords.count(w) != 0;
}

bool isOp(const Token& t, const char* op) { return t.type == Token::Op && t.text == op; }

// Names the chunk defines (functions, locals, parameters, loop variables and
// assigned globals) and the global names it calls.
void analyse(const std::vector<Token>& t, std::set<std::string>& defined,
             std::vector<std::string>& calls, std::vector<std::string>& lookedUp) {
    auto addParams = [&](size_t open) {   // t[open] is "("
        for (size_t k = open + 1; k < t.size() && !isOp(t[k], ")"); ++k)
            if (t[k].type == Token::Name) defined.insert(t[k].text);
    };
    for (size_t k = 0; k < t.size(); ++k) {
        const Token& tok = t[k];
        if (tok.type != Token::Name) continue;
        const bool afterMember = k > 0 && (isOp(t[k - 1], ".") || isOp(t[k - 1], ":"));
        if (tok.text == "function") {
            size_t j = k + 1;
            if (j < t.size() && t[j].type == Token::Name) {
                defined.insert(t[j].text);
                while (j + 2 < t.size() && (isOp(t[j + 1], ".") || isOp(t[j + 1], ":")) && t[j + 2].type == Token::Name) j += 2;
                ++j;
            }
            if (j < t.size() && isOp(t[j], "(")) addParams(j);
            continue;
        }
        if (tok.text == "local" || tok.text == "for") {
            size_t j = k + 1;
            if (j < t.size() && t[j].type == Token::Name && t[j].text == "function") continue;   // handled above
            while (j < t.size() && t[j].type == Token::Name) {
                defined.insert(t[j].text);
                if (j + 1 < t.size() && isOp(t[j + 1], "<")) j += 3;   // local x <const>
                if (j + 1 < t.size() && isOp(t[j + 1], ",")) j += 2; else break;
            }
            continue;
        }
        if (isKeyword(tok.text) || afterMember) continue;
        if (k + 1 < t.size() && isOp(t[k + 1], "=")) { defined.insert(tok.text); continue; }
        if (k + 1 < t.size() && isOp(t[k + 1], ",")) {
            // a, b = ...: the names before "=" are assigned.
            size_t j = k;
            while (j + 2 < t.size() && isOp(t[j + 1], ",") && t[j + 2].type == Token::Name) j += 2;
            if (j + 1 < t.size() && isOp(t[j + 1], "="))
                for (size_t m = k; m <= j; m += 2) defined.insert(t[m].text);
            continue;
        }
        const bool call = k + 1 < t.size() &&
            (isOp(t[k + 1], "(") || isOp(t[k + 1], "{") || t[k + 1].type == Token::String);
        if (!call) continue;
        calls.push_back(tok.text);
        if (tok.text == "getAddress" && k + 2 < t.size() && isOp(t[k + 1], "(") && t[k + 2].type == Token::String)
            lookedUp.push_back(t[k + 2].text);
    }
}

// Names a script registers: registersymbol(a, b) in Auto Assembler (also
// inside Lua strings that are assembled later) and registerSymbol("a", ...).
void registeredNames(const std::string& text, std::set<std::string>& names) {
    const std::string low = lower(text);
    for (const char* command : {"registersymbol(", "globalalloc("}) {
        size_t pos = 0;
        const size_t n = std::strlen(command);
        while ((pos = low.find(command, pos)) != std::string::npos) {
            const size_t close = text.find(')', pos + n);
            if (close == std::string::npos) break;
            std::string list = text.substr(pos + n, close - pos - n);
            if (std::string(command) == "globalalloc(") list = list.substr(0, list.find(','));
            std::stringstream ss(list);
            std::string name;
            while (std::getline(ss, name, ',')) {
                name.erase(0, name.find_first_not_of(" \t\"'"));
                name.erase(name.find_last_not_of(" \t\"'\r\n") + 1);
                if (!name.empty()) names.insert(name);
            }
            pos = close;
        }
    }
    const auto tokens = tokenize(text);
    for (size_t k = 0; k + 2 < tokens.size(); ++k)
        if (tokens[k].type == Token::Name && tokens[k].text == "registerSymbol" &&
            isOp(tokens[k + 1], "(") && tokens[k + 2].type == Token::String)
            names.insert(tokens[k + 2].text);
}

// Whether getAddress(text) only names registered symbols. The text may be
// an expression ("[pGEngine]+10A8"): each name in it counts, numbers and
// module names ("game.exe") do not, and names match ignoring case, as Cheat
// Engine's symbols do (the Expedition 33 table registers pGEngine and reads
// "[pGEngine]").
bool lookupRegistered(const std::string& text, const std::set<std::string>& registered) {
    std::set<std::string> known;
    for (const auto& name : registered) known.insert(lower(name));
    if (known.count(lower(text))) return true;
    for (size_t i = 0; i < text.size();) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (!(std::isalnum(c) || c == '_' || c == '.')) { ++i; continue; }
        size_t j = i;
        while (j < text.size() && (std::isalnum(static_cast<unsigned char>(text[j])) || text[j] == '_' || text[j] == '.')) ++j;
        const std::string word = lower(text.substr(i, j - i));
        i = j;
        const bool hex = word.find_first_not_of("0123456789abcdef") == std::string::npos ||
                         (word.size() > 2 && word.rfind("0x", 0) == 0 && word.find_first_not_of("0123456789abcdef", 2) == std::string::npos);
        const bool module = word.find('.') != std::string::npos;
        if (hex || module) continue;
        if (!known.count(word)) return false;
    }
    return true;   // only numbers and modules: nothing to register
}

bool hasGlobal(lua_State* L, const std::string& name) {
    lua_getglobal(L, name.c_str());
    const bool present = !lua_isnil(L, -1);
    lua_pop(L, 1);
    return present;
}

} // namespace

std::vector<LuaScriptFinding> checkLuaScript(const std::string& text, lua_State* L) {
    std::vector<LuaScriptFinding> findings;
    // Syntax: compiled, never run. Lua's message is "chunk:LINE: message".
    if (luaL_loadbuffer(L, text.data(), text.size(), "=script") != LUA_OK) {
        std::string message = lua_tostring(L, -1) ? lua_tostring(L, -1) : "syntax error";
        int line = 0;
        if (message.rfind("script:", 0) == 0) {
            line = std::atoi(message.c_str() + 7);
            const size_t colon = message.find(':', 7);
            if (colon != std::string::npos) message = message.substr(colon + 1);
            while (!message.empty() && message.front() == ' ') message.erase(0, 1);
        }
        findings.push_back({line, "syntax", message});
    }
    lua_pop(L, 1);
    const auto tokens = tokenize(text);
    std::set<std::string> defined;
    std::vector<std::string> calls, lookedUp;
    analyse(tokens, defined, calls, lookedUp);
    std::set<std::string> reported;
    for (size_t k = 0; k + 1 < tokens.size(); ++k) {
        const Token& tok = tokens[k];
        if (tok.type != Token::Name || isKeyword(tok.text) || defined.count(tok.text)) continue;
        if (k > 0 && (isOp(tokens[k - 1], ".") || isOp(tokens[k - 1], ":"))) continue;
        const Token& next = tokens[k + 1];
        if (!isOp(next, "(") && !isOp(next, "{") && next.type != Token::String) continue;
        if (hasGlobal(L, tok.text) || !reported.insert(tok.text).second) continue;
        findings.push_back({tok.line, "missing", tok.text});
    }
    std::stable_sort(findings.begin(), findings.end(), [](const auto& a, const auto& b) { return a.line < b.line; });
    return findings;
}

TableCheckReport checkTable(const CheatTable& table, lua_State* L) {
    TableCheckReport report;
    report.records = table.entries.size();

    std::vector<Chunk> chunks;
    std::string allText = table.luaScript;
    if (!table.luaScript.empty()) chunks.push_back({-1, "Table Lua script", "table script", table.luaScript});
    // Lua modules embedded in the table (findTableFile): what they define
    // exists, and they are checked like the rest.
    for (const auto& [name, file] : ce::tableFilesFromXml(table.rawSectionsXml)) {
        if (name.size() < 4 || strcasecmp(name.c_str() + name.size() - 4, ".lua") != 0) continue;
        if (auto text = ce::decodeTableFile(file)) {
            chunks.push_back({-1, "Table file " + name, name, *text});
            allText += "\n" + *text;
        }
    }
    for (const auto& e : table.entries) {
        if (e.autoAsmScript.empty() && e.luaScript.empty()) continue;
        ++report.scriptRecords;
        allText += "\n" + e.autoAsmScript + "\n" + e.luaScript;
        int n = 0;
        for (auto& block : luaBlocks(e.autoAsmScript))
            chunks.push_back({e.id, e.description, e.description + " {$lua} #" + std::to_string(++n), block});
        if (!e.luaScript.empty())
            chunks.push_back({e.id, e.description, e.description + " (Lua script)", e.luaScript});
    }
    report.luaChunks = chunks.size();
    // Auto Assembler mistakes that change the game's code for good.
    for (const auto& e : table.entries)
        if (!e.autoAsmScript.empty())
            for (const auto& warning : scriptSafetyWarnings(e.autoAsmScript))
                report.issues.push_back({TableCheckIssue::Kind::UnsafeScript, e.id, e.description, warning});

    // Each Auto Assembler script's [ENABLE] and [DISABLE] parts through the
    // Auto Assembler's syntax check. Nothing is assembled or written, {$lua}
    // blocks are not run (the check leaves them out), and commands the
    // table's Lua registers count as known.
    const auto tableCommands = registeredAaCommands(allText);
    for (const auto& e : table.entries) {
        if (e.autoAsmScript.empty()) continue;
        const auto parts = splitSections(e.autoAsmScript);
        auto check = [&](const char* name, const char* section) {
            AutoAssembler aa;
            aa.setCheckAssembly(true);
            // check() expands {$lua} blocks to nothing when an evaluator is
            // set (this one is never called).
            aa.setLuaEvaluator([](const std::string&) -> std::expected<std::string, std::string> { return std::string(); });
            for (const auto& name : tableCommands)
                if (!AutoAssembler::hasGlobalCommand(name))
                    aa.registerCommand(name, [](const std::string&, std::vector<std::string>&, std::vector<std::string>&,
                                                std::string&) { return true; });
            const auto result = aa.checkSection(e.autoAsmScript, name);
            if (!result.success)
                report.issues.push_back({TableCheckIssue::Kind::AutoAssemblerSyntax, e.id, e.description,
                                         std::string(section) + ": " + (result.error.empty() ? "syntax error" : result.error)});
        };
        ++report.enableSections;
        check("ENABLE", "[ENABLE]");
        if (parts.hasDisable) {
            ++report.disableSections;
            check("DISABLE", "[DISABLE]");
        }
    }

    // Names defined anywhere in the table count everywhere: an "Open" script
    // defines helpers (function BB.wait ...) that other records call.
    std::set<std::string> defined;
    std::set<std::string> registered;
    registeredNames(allText, registered);
    struct Use { std::vector<std::string> calls, lookedUp; };
    std::vector<Use> uses(chunks.size());
    for (size_t i = 0; i < chunks.size(); ++i)
        analyse(tokenize(chunks[i].code), defined, uses[i].calls, uses[i].lookedUp);
    defined.insert("memrec");   // set for every {$lua} block of a record

    for (size_t i = 0; i < chunks.size(); ++i) {
        const Chunk& c = chunks[i];
        const std::string label = "=" + c.name;
        // The same local prefix the GUI adds, so line numbers match its errors.
        const std::string code = "local memrec = nil; " + c.code;
        if (luaL_loadbufferx(L, code.data(), code.size(), label.c_str(), "t") != LUA_OK) {
            report.issues.push_back({TableCheckIssue::Kind::LuaSyntax, c.entryId, c.entry,
                                     lua_tostring(L, -1) ? lua_tostring(L, -1) : "syntax error"});
        }
        lua_pop(L, 1);
        std::set<std::string> reported;
        for (const auto& name : uses[i].calls) {
            if (defined.count(name) || hasGlobal(L, name) || !reported.insert(name).second) continue;
            // A form or control function: wolfce-cli has no window, but the
            // table's Lua runs in Wolf CE's, which has it.
            if (isGuiLuaGlobal(name)) continue;
            // Lua's own file runners, which the safe engine leaves out: Wolf CE
            // has them, behind WOLFCE_LUA_ALLOW_UNSAFE. Tables often call
            // dofile only for a developer's local copy of a module and load
            // their own embedded one otherwise (Crimson Desert, Days Gone).
            const bool heldBack = name == "dofile" || name == "loadfile";
            report.issues.push_back({heldBack ? TableCheckIssue::Kind::NeedsUnsafeLua : TableCheckIssue::Kind::MissingFunction,
                                     c.entryId, c.entry, name});
        }
        for (const auto& name : uses[i].lookedUp)
            if (!lookupRegistered(name, registered) && reported.insert("@" + name).second)
                report.issues.push_back({TableCheckIssue::Kind::UnregisteredSymbol, c.entryId, c.entry, name});
    }
    return report;
}

std::string formatTableCheckReport(const TableCheckReport& report, const std::string& title) {
    std::ostringstream out;
    out << title << "\n"
        << report.records << " records, " << report.scriptRecords << " with scripts, "
        << report.luaChunks << " Lua chunks and " << report.enableSections + report.disableSections
        << " Auto Assembler sections checked.\n";
    if (report.ok()) {
        out << "\nNo problems found: every Lua chunk compiles, every function it calls exists, "
               "every symbol it looks up is registered in the table and every Auto Assembler "
               "section passes the syntax check.\n";
        return out.str();
    }
    const std::pair<TableCheckIssue::Kind, const char*> sections[] = {
        {TableCheckIssue::Kind::LuaSyntax, "Lua that does not compile"},
        {TableCheckIssue::Kind::AutoAssemblerSyntax, "Auto Assembler sections that fail the syntax check"},
        {TableCheckIssue::Kind::MissingFunction, "Functions this build does not have"},
        {TableCheckIssue::Kind::UnregisteredSymbol, "Symbols looked up with getAddress but never registered"},
        {TableCheckIssue::Kind::UnsafeScript, "Scripts that would change the game's code for good"},
        {TableCheckIssue::Kind::NeedsUnsafeLua,
         "Functions Wolf CE turns off unless started with WOLFCE_LUA_ALLOW_UNSAFE=1 (often only for a developer's own files)"},
    };
    for (const auto& [kind, heading] : sections) {
        std::map<std::string, std::vector<std::string>> byDetail;   // detail -> records
        for (const auto& issue : report.issues)
            if (issue.kind == kind) byDetail[issue.detail].push_back(issue.entry.empty() ? "(table)" : issue.entry);
        if (byDetail.empty()) continue;
        out << "\n" << heading << " (" << byDetail.size() << "):\n";
        for (const auto& [detail, records] : byDetail) {
            out << "  " << detail;
            if (kind == TableCheckIssue::Kind::UnsafeScript) {
                // The scripts it applies to, all of them.
                out << "  (";
                for (size_t i = 0; i < records.size(); ++i) out << (i ? ", " : "") << records[i];
                out << ")";
            } else if (kind == TableCheckIssue::Kind::AutoAssemblerSyntax) {
                out << "  (" << records.front() << ")";
            } else if (kind != TableCheckIssue::Kind::LuaSyntax) {
                out << "  (" << records.size() << (records.size() == 1 ? " record: " : " records: ") << records.front();
                if (records.size() > 1) out << ", ...";
                out << ")";
            }
            out << "\n";
        }
    }
    return out.str();
}

} // namespace ce
