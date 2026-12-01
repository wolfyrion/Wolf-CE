// Shared tables: the review before a table is listed, and the catalog index.
// See table_catalog.hpp.
#include "core/table_catalog.hpp"

#include "core/json.hpp"
#include "core/signing.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace ce {

namespace {

std::string lower(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool wordChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// Lua with its comments blanked (strings stay: an address in a string is
// what a network call is found by). Long brackets of any level are handled.
std::string withoutLuaComments(std::string_view code) {
    std::string out(code);
    size_t i = 0;
    const size_t n = code.size();
    auto longBracket = [&](size_t at) -> size_t {   // length of "[[" or "[==[" at `at`, 0 when none
        if (at >= n || code[at] != '[') return 0;
        size_t j = at + 1;
        while (j < n && code[j] == '=') ++j;
        return j < n && code[j] == '[' ? j - at + 1 : 0;
    };
    auto closeOf = [&](size_t from, size_t open) -> size_t {   // index after the matching "]]"
        std::string close = "]" + std::string(open - 2, '=') + "]";
        const size_t at = code.find(close, from);
        return at == std::string_view::npos ? n : at + close.size();
    };
    while (i < n) {
        const char c = code[i];
        if (c == '"' || c == '\'') {
            size_t j = i + 1;
            while (j < n && code[j] != c && code[j] != '\n') j += code[j] == '\\' && j + 1 < n ? 2 : 1;
            i = std::min(n, j + 1);
        } else if (const size_t open = longBracket(i)) {
            i = closeOf(i + open, open);
        } else if (c == '-' && i + 1 < n && code[i + 1] == '-') {
            size_t end;
            if (const size_t open = longBracket(i + 2)) end = closeOf(i + 2 + open, open);
            else { end = code.find('\n', i); if (end == std::string_view::npos) end = n; }
            for (size_t k = i; k < end; ++k) if (out[k] != '\n') out[k] = ' ';
            i = end;
        } else {
            ++i;
        }
    }
    return out;
}

// `name` as a whole word (so "os.execute" does not match "pos.executed").
bool hasWord(const std::string& code, std::string_view name) {
    for (size_t at = code.find(name); at != std::string::npos; at = code.find(name, at + 1)) {
        const bool before = at == 0 || !wordChar(code[at - 1]);
        const size_t end = at + name.size();
        const bool after = end >= code.size() || !wordChar(code[end]);
        if (before && after) return true;
    }
    return false;
}

struct Rule {
    const char* kind;
    const char* name;
    const char* what;
};

// What a cheat table has no need for. Names are matched as whole words in
// lower case, outside comments.
constexpr Rule kLuaRules[] = {
    {"shell", "shellexecute", "starts a program (shellExecute)"},
    {"shell", "os.execute", "runs a shell command (os.execute)"},
    {"shell", "io.popen", "runs a shell command (io.popen)"},
    {"shell", "createprocess", "starts a program (createProcess)"},
    {"shell", "runcommand", "runs a command (runCommand)"},
    {"shell", "os.exit", "ends the program (os.exit)"},
    {"library", "injectdll", "loads a library into the game (injectDLL)"},
    {"library", "injectlibrary", "loads a library into the game (injectLibrary)"},
    {"library", "loadplugin", "loads a plugin (loadPlugin)"},
    {"library", "package.loadlib", "loads a library into Wolf CE (package.loadlib)"},
    {"library", "executecodelocal", "runs machine code inside Wolf CE (executeCodeLocal)"},
    {"library", "executecodelocalex", "runs machine code inside Wolf CE (executeCodeLocalEx)"},
    {"file", "io.open", "opens a file (io.open)"},
    {"file", "io.output", "writes a file (io.output)"},
    {"file", "io.lines", "reads a file (io.lines)"},
    {"file", "os.remove", "deletes a file (os.remove)"},
    {"file", "os.rename", "renames a file (os.rename)"},
    {"file", "os.tmpname", "makes a temporary file (os.tmpname)"},
    {"file", "os.getenv", "reads the environment (os.getenv)"},
    {"file", "dofile", "runs a file from the disk (dofile)"},
    {"file", "loadfile", "runs a file from the disk (loadfile)"},
    {"file", "createfilestream", "opens a file (createFileStream)"},
    {"file", "savetofile", "writes a file (saveToFile)"},
    {"file", "loadfromfile", "reads a file (loadFromFile)"},
    {"file", "writeregiontofile", "writes memory to a file (writeRegionToFile)"},
    {"file", "readregionfromfile", "reads a file into memory (readRegionFromFile)"},
    {"file", "deletefile", "deletes a file (deleteFile)"},
    {"file", "writebyteslocal", "writes Wolf CE's own memory (writeBytesLocal)"},
    {"file", "writeintegerlocal", "writes Wolf CE's own memory (writeIntegerLocal)"},
    {"file", "writeqwordlocal", "writes Wolf CE's own memory (writeQwordLocal)"},
    {"file", "writepointerlocal", "writes Wolf CE's own memory (writePointerLocal)"},
    {"file", "writestringlocal", "writes Wolf CE's own memory (writeStringLocal)"},
    {"network", "getinternet", "uses the network (getInternet)"},
    {"network", "geturl", "fetches an address from the network (getURL)"},
    {"network", "posturl", "sends data to the network (postURL)"},
    {"network", "socket.http", "uses the network (socket.http)"},
    {"network", "socket.connect", "uses the network (socket.connect)"},
    {"network", "createsocket", "uses the network (createSocket)"},
    {"network", "createserversocket", "listens on the network (createServerSocket)"},
    {"network", "connecttoceserver", "connects to another computer (connectToCEServer)"},
    {"obfuscated", "decodefunction", "runs encoded code (decodeFunction)"},
    {"obfuscated", "string.dump", "turns code into bytes (string.dump)"},
};

void add(std::vector<TableReviewFinding>& out, const char* kind, const std::string& where, std::string detail) {
    for (const auto& f : out)
        if (f.kind == kind && f.where == where && f.detail == detail) return;
    out.push_back({kind, where, std::move(detail)});
}

// The longest run of characters that reads as encoded data (base64 or hex)
// inside one string literal or one line.
size_t longestEncodedRun(std::string_view code) {
    size_t best = 0, run = 0;
    for (const char c : code) {
        const bool encoded = std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/' || c == '=';
        run = encoded ? run + 1 : 0;
        best = std::max(best, run);
    }
    return best;
}

// How many "\123" or "\x41" escapes the code holds: text written that way
// is text someone did not want read.
size_t escapeCount(std::string_view code) {
    size_t count = 0;
    for (size_t i = 0; i + 1 < code.size(); ++i)
        if (code[i] == '\\' && (std::isdigit(static_cast<unsigned char>(code[i + 1])) || code[i + 1] == 'x')) ++count;
    return count;
}

bool validSha256(std::string_view text) {
    return text.size() == 64 && std::all_of(text.begin(), text.end(), [](unsigned char c) { return std::isxdigit(c); });
}

std::string getText(const json::Value& object, const char* key, size_t most) {
    auto text = object.getString(key);
    if (!text) return {};
    if (text->size() > most) text->resize(most);
    // No control characters in what a window will show.
    for (auto& c : *text)
        if (static_cast<unsigned char>(c) < 0x20) c = ' ';
    return *text;
}

bool plainName(std::string_view text, std::string_view extra) {
    return !text.empty() && std::all_of(text.begin(), text.end(), [&](unsigned char c) {
        return std::isalnum(c) || extra.find(static_cast<char>(c)) != std::string_view::npos;
    });
}

} // namespace

std::vector<TableReviewFinding> reviewLua(std::string_view code, const std::string& where) {
    std::vector<TableReviewFinding> out;
    const std::string text = lower(withoutLuaComments(code));
    for (const auto& rule : kLuaRules)
        if (hasWord(text, rule.name)) add(out, rule.kind, where, std::string("It ") + rule.what + ".");
    // require of anything but the helpers tables normally use.
    for (size_t at = text.find("require"); at != std::string::npos; at = text.find("require", at + 1)) {
        if ((at && wordChar(text[at - 1])) || (at + 7 < text.size() && wordChar(text[at + 7]))) continue;
        const size_t quote = text.find_first_of("\"'", at);
        if (quote == std::string::npos || quote - at > 12) continue;
        const size_t end = text.find(text[quote], quote + 1);
        if (end == std::string::npos) continue;
        const std::string module = text.substr(quote + 1, end - quote - 1);
        if (module.rfind("socket", 0) == 0 || module == "ssl" || module == "http" || module == "ltn12")
            add(out, "network", where, "It loads a network module (require '" + module + "').");
        else if (module == "ffi" || module == "lfs" || module == "io" || module == "os")
            add(out, "library", where, "It loads a system module (require '" + module + "').");
    }
    // An address the script names: a table has no need to phone anywhere.
    for (const char* scheme : {"http://", "https://", "ftp://"}) {
        const size_t at = text.find(scheme);
        if (at == std::string::npos) continue;
        // Named in a network call only when one is there; alone it is a link in a text.
        if (hasWord(text, "getinternet") || hasWord(text, "geturl") || hasWord(text, "shellexecute"))
            add(out, "network", where, "It names a web address together with a call that can use it.");
    }
    // Code built at run time from data.
    const bool loads = hasWord(text, "loadstring") || hasWord(text, "load");
    const size_t encoded = longestEncodedRun(code);
    if (loads && encoded >= 200)
        add(out, "obfuscated", where,
            "It runs code made from " + std::to_string(encoded) + " characters of encoded data (load or loadstring).");
    else if (encoded >= 2000)
        add(out, "obfuscated", where, "It holds " + std::to_string(encoded) + " characters of encoded data in one piece.");
    if (loads && hasWord(text, "string.char") && escapeCount(code) + static_cast<size_t>(std::count(text.begin(), text.end(), ',')) > 200)
        add(out, "obfuscated", where, "It runs code spelled out as character numbers (load with string.char).");
    if (escapeCount(code) >= 100)
        add(out, "obfuscated", where,
            "It writes " + std::to_string(escapeCount(code)) + " characters as number escapes, which hides what they say.");
    // Lua bytecode in a string: "\27Lua".
    if (code.find("\\27Lua") != std::string_view::npos || code.find("\x1bLua") != std::string_view::npos)
        add(out, "obfuscated", where, "It holds compiled Lua code, which cannot be read.");
    return out;
}

std::vector<TableReviewFinding> reviewAutoAssembler(std::string_view script, const std::string& where) {
    std::vector<TableReviewFinding> out;
    const std::string text = lower(script);
    // {$lua} ... {$asm} blocks are Lua.
    for (size_t at = text.find("{$lua}"); at != std::string::npos;) {
        size_t end = text.find("{$asm}", at);
        if (end == std::string::npos) end = text.size();
        for (auto& f : reviewLua(script.substr(at + 6, end - at - 6), where + " ({$lua} block)")) out.push_back(std::move(f));
        at = text.find("{$lua}", end);
    }
    // Line by line, comments (// to the end of the line) left out.
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(start, end - start);
        if (const size_t comment = line.find("//"); comment != std::string::npos) line.resize(comment);
        const size_t first = line.find_first_not_of(" \t\r");
        if (first != std::string::npos) {
            const std::string_view body = std::string_view(line).substr(first);
            if (body.rfind("loadlibrary", 0) == 0) add(out, "library", where, "It loads a library into the game (loadlibrary).");
            if (body.rfind("loadbinary", 0) == 0) add(out, "file", where, "It loads a file into the game (loadbinary).");
            if (body.rfind("include", 0) == 0) add(out, "file", where, "It includes another file (include).");
            if (body.rfind("{$c}", 0) == 0 || body.rfind("{$ccode", 0) == 0)
                add(out, "library", where, "It compiles C code into the game ({$c} or {$ccode}).");
        }
        start = end + 1;
    }
    return out;
}

TableReview reviewTableBytes(std::string_view bytes) {
    TableReview review;
    if (bytes.size() > kSharedTableMaxBytes)
        review.findings.push_back({"size", "the file",
                                   "It is " + std::to_string(bytes.size() >> 10) + " KiB; a shared table is at most " +
                                       std::to_string(kSharedTableMaxBytes >> 10) + " KiB."});
    if (bytes.empty()) review.findings.push_back({"format", "the file", "It is empty."});
    // Text only: a table is XML or JSON.
    size_t control = 0;
    for (const unsigned char c : bytes)
        if (c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t')) ++control;
    if (control) review.findings.push_back({"binary", "the file", "It holds " + std::to_string(control) + " bytes that are not text."});
    const size_t firstText = bytes.find_first_not_of(" \t\r\n\xEF\xBB\xBF");
    if (firstText != std::string_view::npos && bytes[firstText] != '<' && bytes[firstText] != '{')
        review.findings.push_back({"format", "the file", "It is neither a Cheat Engine table (XML) nor a Wolf CE table (JSON)."});
    // Files a table carries inside it (Cheat Engine's <Files>), and trainer forms.
    const std::string head = lower(bytes.substr(0, std::min<size_t>(bytes.size(), kSharedTableMaxBytes)));
    if (head.find("<files>") != std::string::npos || head.find("<file ") != std::string::npos)
        review.findings.push_back({"binary", "the file", "It carries files inside it (a <Files> section), which cannot be read here."});
    if (head.find("<cheatenginetrainer") != std::string::npos || head.find("encoding=\"ascii85\"") != std::string::npos)
        review.findings.push_back({"binary", "the file", "It carries encoded data (a trainer or an Ascii85 block)."});
    return review;
}

TableReview reviewSharedTable(const CheatTable& table, std::string_view bytes) {
    TableReview review = reviewTableBytes(bytes);
    TableReview scripts = reviewTableScripts(table);
    review.cheats = scripts.cheats;
    review.scripts = scripts.scripts;
    review.luaScripts = scripts.luaScripts;
    for (auto& f : scripts.findings) {
        const bool said = std::any_of(review.findings.begin(), review.findings.end(), [&](const TableReviewFinding& have) {
            return have.kind == f.kind && have.where == f.where && have.detail == f.detail;
        });
        if (!said) review.findings.push_back(std::move(f));
    }
    return review;
}

TableReview reviewTableScripts(const CheatTable& table) {
    TableReview review;
    if (!table.luaScript.empty()) {
        ++review.luaScripts;
        for (auto& f : reviewLua(table.luaScript, "the table's Lua script")) review.findings.push_back(std::move(f));
    }
    for (const auto& entry : table.entries) {
        if (!entry.isGroup) ++review.cheats;
        std::string name = entry.description.substr(0, 60);
        for (auto& c : name)
            if (static_cast<unsigned char>(c) < 0x20) c = ' ';
        const std::string where = "cheat '" + name + "'";
        if (!entry.autoAsmScript.empty()) {
            ++review.scripts;
            if (lower(entry.autoAsmScript).find("{$lua}") != std::string::npos) ++review.luaScripts;
            for (auto& f : reviewAutoAssembler(entry.autoAsmScript, where)) review.findings.push_back(std::move(f));
        }
        if (!entry.luaScript.empty()) {
            ++review.luaScripts;
            for (auto& f : reviewLua(entry.luaScript, where)) review.findings.push_back(std::move(f));
        }
    }
    if (!table.rawSectionsXml.empty() && lower(table.rawSectionsXml).find("<files") != std::string::npos) {
        const bool said = std::any_of(review.findings.begin(), review.findings.end(),
                                      [](const TableReviewFinding& f) { return f.detail.find("<Files>") != std::string::npos; });
        if (!said) review.findings.push_back({"binary", "the file", "It carries files inside it (a <Files> section), which cannot be read here."});
    }
    return review;
}

std::string formatTableReview(const TableReview& review, const std::string& title) {
    std::string out = title + "\n";
    out += "  " + std::to_string(review.cheats) + " cheat(s), " + std::to_string(review.scripts) + " Auto Assembler script(s), " +
           std::to_string(review.luaScripts) + " Lua script(s)\n";
    if (review.clean()) return out + "  clean: nothing a shared table should not do was found\n";
    out += "  held for a person to look at, " + std::to_string(review.findings.size()) + " finding(s):\n";
    for (const auto& f : review.findings) out += "  [" + f.kind + "] " + f.where + ": " + f.detail + "\n";
    return out;
}

std::string tableReviewJson(const TableReview& review) {
    using json::Value;
    Value findings = Value::array();
    for (const auto& f : review.findings)
        findings.push(Value::object().set("kind", Value::string(f.kind)).set("where", Value::string(f.where)).set("detail", Value::string(f.detail)));
    Value out = Value::object();
    out.set("clean", Value::boolean(review.clean()));
    out.set("cheats", Value::number(review.cheats));
    out.set("scripts", Value::number(review.scripts));
    out.set("lua_scripts", Value::number(review.luaScripts));
    out.set("findings", std::move(findings));
    return json::dump(out);
}

bool catalogPathAllowed(std::string_view path) {
    if (path.size() < 12 || path.size() > 200 || path.rfind("tables/", 0) != 0) return false;
    if (path.find("..") != std::string_view::npos || path.find("//") != std::string_view::npos) return false;
    if (!plainName(path, "/-_. ()'&+,")) return false;
    if (path.back() == '/' || path.find("/.") != std::string_view::npos) return false;
    const std::string end = lower(path.substr(path.size() - 4));
    return end == ".wce" || end.substr(1) == ".ct";
}

std::expected<TableCatalog, std::string> parseTableCatalog(std::string_view text) {
    if (text.size() > kTableCatalogMaxBytes) return std::unexpected("the catalog is too large");
    json::Value root;
    if (!json::parse(std::string(text), root) || !root.isObject()) return std::unexpected("the catalog is not a JSON object");
    TableCatalog catalog;
    catalog.version = static_cast<int>(root.getInt("version").value_or(0));
    if (catalog.version != 1) return std::unexpected("the catalog is of a version this build does not read");
    const json::Value* tables = root.get("tables");
    if (!tables || !tables->isArray()) return std::unexpected("the catalog has no list of tables");
    if (tables->arrayValue.size() > kTableCatalogMaxEntries) return std::unexpected("the catalog lists too many tables");
    for (const auto& item : tables->arrayValue) {
        if (!item.isObject()) return std::unexpected("a catalog entry is not an object");
        CatalogEntry entry;
        entry.file = item.getString("file").value_or("");
        if (!catalogPathAllowed(entry.file)) return std::unexpected("a catalog entry names a file outside the tables folder");
        entry.sha256 = lower(item.getString("sha256").value_or(""));
        if (!validSha256(entry.sha256)) return std::unexpected("a catalog entry has no SHA-256 of its file");
        entry.game = getText(item, "game", 120);
        if (entry.game.empty()) return std::unexpected("a catalog entry names no game");
        entry.title = getText(item, "title", 200);
        entry.author = getText(item, "author", 80);
        entry.gameVersion = getText(item, "game_version", 60);
        entry.updated = getText(item, "updated", 20);
        const int64_t size = item.getInt("size").value_or(0), cheats = item.getInt("cheats").value_or(0);
        const int64_t app = item.getInt("steam_app_id").value_or(0);
        if (size <= 0 || static_cast<uint64_t>(size) > kSharedTableMaxBytes) return std::unexpected("a catalog entry has no valid size");
        entry.size = static_cast<uint64_t>(size);
        entry.cheats = static_cast<int>(std::clamp<int64_t>(cheats, 0, 100000));
        entry.steamAppId = app > 0 ? static_cast<uint64_t>(app) : 0;
        if (const json::Value* list = item.get("processes"); list && list->isArray())
            for (const auto& name : list->arrayValue) {
                if (!name.isString() || name.stringValue.empty() || name.stringValue.size() > 100) continue;
                if (entry.processes.size() >= 16) break;
                std::string process = name.stringValue;
                for (auto& c : process)
                    if (static_cast<unsigned char>(c) < 0x20) c = ' ';
                entry.processes.push_back(std::move(process));
            }
        catalog.entries.push_back(std::move(entry));
    }
    return catalog;
}

std::string writeTableCatalog(const TableCatalog& catalog) {
    using json::Value;
    Value tables = Value::array();
    for (const auto& e : catalog.entries) {
        Value item = Value::object();
        item.set("file", Value::string(e.file));
        item.set("game", Value::string(e.game));
        item.set("title", Value::string(e.title));
        item.set("author", Value::string(e.author));
        item.set("game_version", Value::string(e.gameVersion));
        item.set("updated", Value::string(e.updated));
        item.set("sha256", Value::string(e.sha256));
        item.set("size", Value::number(e.size));
        item.set("cheats", Value::number(e.cheats));
        if (e.steamAppId) item.set("steam_app_id", Value::number(e.steamAppId));
        Value processes = Value::array();
        for (const auto& p : e.processes) processes.push(Value::string(p));
        item.set("processes", std::move(processes));
        tables.push(std::move(item));
    }
    Value root = Value::object();
    root.set("version", Value::number(1));
    root.set("tables", std::move(tables));
    return json::dump(root);
}

bool catalogEntryIsFor(const CatalogEntry& entry, const RunningGame& game) {
    if (game.steamAppId != 0 && entry.steamAppId == game.steamAppId) return true;
    for (const auto& running : game.processes) {
        // A process name as the game runs it: without its folder.
        std::string wanted = lower(running);
        if (const size_t slash = wanted.find_last_of("/\\"); slash != std::string::npos) wanted.erase(0, slash + 1);
        if (wanted.empty()) continue;
        for (const auto& p : entry.processes) {
            const std::string name = lower(p);
            if (name == wanted || name == wanted + ".exe" || name + ".exe" == wanted) return true;
        }
    }
    auto plain = [](std::string_view text) {
        std::string out;
        for (const unsigned char c : text)
            if (std::isalnum(c)) out += static_cast<char>(std::tolower(c));
        return out;
    };
    const std::string title = plain(game.title);
    return title.size() >= 3 && title == plain(entry.game);
}

std::vector<const CatalogEntry*> searchTableCatalog(const TableCatalog& catalog, std::string_view query, std::string_view process) {
    RunningGame game;
    if (!process.empty()) game.processes.emplace_back(process);
    return searchTableCatalog(catalog, query, game);
}

std::vector<const CatalogEntry*> searchTableCatalog(const TableCatalog& catalog, std::string_view query, const RunningGame& game) {
    std::vector<std::string> words;
    {
        const std::string q = lower(query);
        size_t start = 0;
        while (start < q.size()) {
            const size_t end = q.find_first_of(" \t", start);
            const std::string word = q.substr(start, end == std::string::npos ? std::string::npos : end - start);
            if (!word.empty()) words.push_back(word);
            if (end == std::string::npos) break;
            start = end + 1;
        }
    }
    std::vector<const CatalogEntry*> first, rest;
    for (const auto& e : catalog.entries) {
        const std::string text = lower(e.game + " " + e.title + " " + e.author);
        const bool matches = std::all_of(words.begin(), words.end(), [&](const std::string& w) { return text.find(w) != std::string::npos; });
        const bool running = game.known() && catalogEntryIsFor(e, game);
        if (words.empty() && game.known()) {
            if (running) first.push_back(&e);
            continue;
        }
        if (!matches) continue;
        (running ? first : rest).push_back(&e);
    }
    auto byGame = [](const CatalogEntry* a, const CatalogEntry* b) {
        const std::string x = lower(a->game), y = lower(b->game);
        return x != y ? x < y : a->updated > b->updated;
    };
    std::stable_sort(first.begin(), first.end(), byGame);
    std::stable_sort(rest.begin(), rest.end(), byGame);
    first.insert(first.end(), rest.begin(), rest.end());
    return first;
}

bool catalogRepositoryAllowed(std::string_view repository) {
    const size_t slash = repository.find('/');
    if (slash == std::string_view::npos || repository.find('/', slash + 1) != std::string_view::npos) return false;
    const auto owner = repository.substr(0, slash), name = repository.substr(slash + 1);
    return owner.size() <= 39 && name.size() <= 100 && plainName(owner, "-") && plainName(name, "-_.") && name != "." &&
           name != ".." && owner.front() != '-';
}

std::string catalogIndexUrl(const CatalogSource& source) {
    if (!catalogRepositoryAllowed(source.repository) || !plainName(source.branch, "-_.") || source.branch.find("..") != std::string::npos)
        return {};
    return "https://raw.githubusercontent.com/" + source.repository + "/" + source.branch + "/index.json";
}

std::string catalogFileUrl(const CatalogSource& source, const CatalogEntry& entry) {
    const std::string index = catalogIndexUrl(source);
    if (index.empty() || !catalogPathAllowed(entry.file)) return {};
    // Percent-encode what a path may hold beyond letters, digits and "/-_.".
    std::string path;
    for (const unsigned char c : entry.file) {
        if (std::isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.') path += static_cast<char>(c);
        else {
            static const char* digits = "0123456789ABCDEF";
            path += '%';
            path += digits[c >> 4];
            path += digits[c & 15];
        }
    }
    return index.substr(0, index.size() - std::strlen("index.json")) + path;
}

bool catalogUrlAllowed(const CatalogSource& source, std::string_view url) {
    const std::string index = catalogIndexUrl(source);
    if (index.empty()) return false;
    const std::string_view base = std::string_view(index).substr(0, index.size() - std::strlen("index.json"));
    if (url.substr(0, base.size()) != base) return false;
    const std::string_view rest = url.substr(base.size());
    if (rest == "index.json") return true;
    // A file: under tables/, nothing that leaves it (also not written as
    // %2e or %2f, which a server may read as a dot or a slash), no query
    // and no fragment.
    const std::string encoded = lower(rest);
    for (const char* escape : {"%2e", "%2f", "%5c", "%00", "%25"})
        if (encoded.find(escape) != std::string::npos) return false;
    return rest.rfind("tables/", 0) == 0 && rest.find("..") == std::string_view::npos && rest.find('?') == std::string_view::npos &&
           rest.find('#') == std::string_view::npos && rest.find('\\') == std::string_view::npos && rest.find('@') == std::string_view::npos;
}

std::expected<void, std::string> checkDownloadedTable(const CatalogEntry& entry, std::string_view bytes) {
    if (bytes.size() != entry.size)
        return std::unexpected("the download is " + std::to_string(bytes.size()) + " bytes and the catalog says " +
                               std::to_string(entry.size));
    const auto digest = sign::sha256(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    if (!digest || lower(sign::toHex(*digest)) != lower(entry.sha256))
        return std::unexpected("the download is not the file the catalog lists (its SHA-256 differs)");
    const TableReview review = reviewTableBytes(bytes);
    if (!review.clean()) return std::unexpected("the download is not a plain table: " + review.findings.front().detail);
    return {};
}

std::string catalogDownloadName(const CatalogEntry& entry) {
    const size_t slash = entry.file.find_last_of('/');
    std::string name = slash == std::string::npos ? entry.file : entry.file.substr(slash + 1);
    // What a file name may hold; the catalog path was checked, this is for an entry built by hand.
    for (auto& c : name)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || std::strchr("-_. ()'&+,", c))) c = '_';
    while (!name.empty() && name.front() == '.') name.erase(0, 1);
    return name.empty() ? "table.CT" : name;
}

CatalogEntry catalogEntryFor(const CheatTable& table, std::string_view bytes, const std::string& file) {
    CatalogEntry entry;
    entry.file = file;
    entry.game = table.gameName;
    entry.author = table.author;
    entry.gameVersion = table.gameVersion;
    entry.size = bytes.size();
    if (const auto digest = sign::sha256(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size())) entry.sha256 = lower(sign::toHex(*digest));
    for (const auto& e : table.entries)
        if (!e.isGroup) ++entry.cheats;
    // Until the game's game.json gives a title: the file's name without its ending.
    const size_t slash = file.find_last_of('/'), dot = file.find_last_of('.');
    entry.title = file.substr(slash == std::string::npos ? 0 : slash + 1,
                              dot == std::string::npos || (slash != std::string::npos && dot < slash) ? std::string::npos
                                                                                                      : dot - (slash == std::string::npos ? 0 : slash + 1));
    return entry;
}

} // namespace ce
