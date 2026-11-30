// Table update checks: see table_updates.hpp.
#include "core/table_updates.hpp"

#include "core/json.hpp"
#include "core/text_util.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

namespace ce {
namespace {

using text::endsWith;
using text::lower;
using text::trim;

std::string hostOf(const std::string& url) {
    const size_t scheme = url.find("://");
    if (scheme == std::string::npos) return {};
    const size_t start = scheme + 3;
    size_t end = url.find_first_of("/?#", start);
    std::string authority = url.substr(start, end == std::string::npos ? std::string::npos : end - start);
    if (const size_t at = authority.rfind('@'); at != std::string::npos) authority = authority.substr(at + 1);
    if (!authority.empty() && authority.front() == '[') {   // IPv6 literal
        const size_t close = authority.find(']');
        return lower(authority.substr(0, close == std::string::npos ? std::string::npos : close + 1));
    }
    if (const size_t colon = authority.find(':'); colon != std::string::npos) authority = authority.substr(0, colon);
    return lower(authority);
}

// &amp; and %20 in links and names.
std::string decodeEntities(std::string s) {
    static const std::pair<const char*, const char*> entities[] = {
        {"&amp;", "&"}, {"&quot;", "\""}, {"&#39;", "'"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&#x27;", "'"}};
    for (const auto& [from, to] : entities)
        for (size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + 1)) s.replace(at, std::strlen(from), to);
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            out += static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else {
            out += s[i];
        }
    }
    return out;
}

uint64_t fnv1a(const std::string& s) {
    uint64_t h = 1469598103934665603ull;
    for (unsigned char c : s) { h ^= c; h *= 1099511628211ull; }
    return h;
}

bool looksLikeTableFile(const std::string& body) {
    const std::string head = lower(body.substr(0, 512));
    return head.find("<cheattable") != std::string::npos;
}

} // namespace

std::vector<std::string> suggestTableSources(const std::string& tableText) {
    struct Scored { int score; size_t order; std::string url; };
    std::vector<Scored> found;
    std::set<std::string> seen;
    size_t order = 0;
    // Each http:// or https:// link, up to the first character a URL cannot hold here.
    for (size_t at = tableText.find("http"); at != std::string::npos; at = tableText.find("http", at + 4)) {
        if (tableText.compare(at, 7, "http://") != 0 && tableText.compare(at, 8, "https://") != 0) continue;
        if (at > 0 && (std::isalnum(static_cast<unsigned char>(tableText[at - 1])))) continue;
        size_t end = at;
        while (end < tableText.size() && end - at < 2000) {
            const unsigned char c = static_cast<unsigned char>(tableText[end]);
            if (c <= 0x20 || c >= 0x7f || std::strchr("\"'<>[]()", c)) break;
            ++end;
        }
        std::string url = decodeEntities(tableText.substr(at, end - at));
        while (!url.empty() && std::strchr(".,;:!", url.back())) url.pop_back();
        if (!seen.insert(url).second) continue;
        const std::string host = hostOf(url), path = lower(url);
        int score = 0;
        const bool tableSite = endsWith(host, "opencheattables.com") || endsWith(host, "opencheattables.org") ||
                               endsWith(host, "fearlessrevolution.com") || host == "forum.cheatengine.org";
        if (tableSite && (path.find("viewtopic") != std::string::npos || path.find("/t/") != std::string::npos ||
                          path.find("/thread") != std::string::npos)) score = 3;
        else if (endsWith(path, ".ct") || endsWith(path, ".cetrainer")) score = 3;
        else if (host == "github.com" || host == "raw.githubusercontent.com") score = 2;
        else if (tableSite) score = 1;
        if (score == 0) continue;   // donation pages, videos, the CE site itself
        found.push_back({score, order++, url});
    }
    std::stable_sort(found.begin(), found.end(), [](const Scored& a, const Scored& b) { return a.score > b.score; });
    std::vector<std::string> out;
    for (const auto& f : found) out.push_back(f.url);
    return out;
}

std::optional<std::string> tableSourceProblem(const std::string& url) {
    if (lower(url.substr(0, 8)) != "https://") return std::string("only https:// pages are checked");
    if (url.size() > 2000) return std::string("the link is too long");
    for (unsigned char c : url)
        if (c <= 0x20 || c == 0x7f) return std::string("the link contains spaces or control characters");
    const size_t start = 8;
    const size_t end = url.find_first_of("/?#", start);
    const std::string authority = url.substr(start, end == std::string::npos ? std::string::npos : end - start);
    if (authority.find('@') != std::string::npos) return std::string("the link contains a user name or password");
    std::string host = hostOf(url);
    while (!host.empty() && host.back() == '.') host.pop_back();   // "127.0.0.1." is 127.0.0.1
    if (host.empty()) return std::string("the link has no host");
    if (host == "localhost" || endsWith(host, ".localhost") || endsWith(host, ".local") || endsWith(host, ".lan") ||
        endsWith(host, ".internal") || host.find('.') == std::string::npos)
        return std::string("local addresses are not checked");
    // An IP address: only public ones (no loopback, private or link-local ranges).
    if (host.front() == '[') return std::string("IP addresses are not checked; use the site's name");
    // Any numeric last label: no real top-level domain is a number, and resolvers
    // read short and hex forms ("127.1", "0x7f.0.0.1") as addresses.
    const std::string last = host.substr(host.rfind('.') + 1);
    const bool hex = last.size() > 2 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') &&
                     std::all_of(last.begin() + 2, last.end(), [](char ch) { return std::isxdigit(static_cast<unsigned char>(ch)); });
    if (hex || std::all_of(last.begin(), last.end(), [](char ch) { return std::isdigit(static_cast<unsigned char>(ch)); }))
        return std::string("IP addresses are not checked; use the site's name");
    return std::nullopt;
}

std::vector<std::string> tableFilesOnPage(const std::string& url, const std::string& body) {
    std::set<std::string> files;
    if (looksLikeTableFile(body) || endsWith(lower(url), ".ct") || endsWith(lower(url), ".cetrainer")) {
        char hash[32];
        std::snprintf(hash, sizeof hash, "%016llx", static_cast<unsigned long long>(fnv1a(body)));
        files.insert(std::string("contents ") + hash);
        return {files.begin(), files.end()};
    }
    // Names: in link text (>Name.CT<), in href and download attributes, and
    // as plain text a forum shows under an attachment. Each ".ct" or
    // ".cetrainer" that ends a word is a name's end; its start is the last
    // character that cannot be in a file name.
    const std::string lowered = lower(body);
    for (const char* ext : {".cetrainer", ".ct"}) {
        const size_t extLen = std::strlen(ext);
        for (size_t at = lowered.find(ext); at != std::string::npos; at = lowered.find(ext, at + 1)) {
            const size_t end = at + extLen;
            if (end < lowered.size() && (std::isalnum(static_cast<unsigned char>(lowered[end])) || lowered[end] == '_')) continue;
            size_t start = at;
            while (start > 0 && at - start < 160) {
                const unsigned char c = static_cast<unsigned char>(body[start - 1]);
                if (c == '<' || c == '>' || c == '"' || c == '\'' || c == '/' || c == '\\' || c == '?' || c == '=' ||
                    c == '&' || c == '\n' || c == '\r' || c == '\t') break;
                --start;
            }
            std::string file = trim(decodeEntities(body.substr(start, end - start)));
            const size_t slash = file.find_last_of("/\\");
            if (slash != std::string::npos) file = trim(file.substr(slash + 1));
            // ".CT" after a space ("the .CT file") is a word, not a file name.
            if (at == 0 || std::isspace(static_cast<unsigned char>(body[at - 1]))) continue;
            if (file.size() < 4 || file.front() == '.') continue;
            // "the .CT file" in a sentence is not a file name; neither is one with
            // a long run of spaces.
            if (file.find("  ") != std::string::npos || std::count(file.begin(), file.end(), ' ') > 12) continue;
            files.insert(file);
        }
    }
    // phpBB attachments: download/file.php?id=N (the name may only be in a later tag).
    const std::string decoded = decodeEntities(lowered);
    const std::string marker = "download/file.php?id=";
    for (size_t at = decoded.find(marker); at != std::string::npos; at = decoded.find(marker, at + 1)) {
        size_t end = at + marker.size();
        while (end < decoded.size() && std::isdigit(static_cast<unsigned char>(decoded[end])) && end - at < marker.size() + 12) ++end;
        if (end > at + marker.size()) files.insert("attachment " + decoded.substr(at + marker.size(), end - at - marker.size()));
    }
    return {files.begin(), files.end()};
}

TableUpdateResult compareTableFiles(const std::vector<std::string>& before, const std::vector<std::string>& now) {
    TableUpdateResult r;
    const std::set<std::string> a(before.begin(), before.end()), b(now.begin(), now.end());
    std::set_difference(b.begin(), b.end(), a.begin(), a.end(), std::back_inserter(r.added));
    std::set_difference(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(r.removed));
    return r;
}

TableUpdateResult recordTableCheck(TableSource& source, const std::vector<std::string>& now, const std::string& when) {
    TableUpdateResult r = compareTableFiles(source.files, now);
    r.first = !source.checkedOnce;
    if (r.first) { r.added.clear(); r.removed.clear(); }   // nothing to compare with yet
    auto names = [](const std::vector<std::string>& list) {
        std::string out;
        for (size_t i = 0; i < list.size() && i < 3; ++i) out += (i ? ", " : "") + list[i];
        if (list.size() > 3) out += ", +" + std::to_string(list.size() - 3) + " more";
        return out;
    };
    if (now.empty()) source.status = "no table files found on the page";
    else if (r.first) source.status = "remembered " + std::to_string(now.size()) + " file(s); the next check shows new ones";
    else if (!r.added.empty()) source.status = "new: " + names(r.added);
    else if (!r.removed.empty()) source.status = "removed: " + names(r.removed);
    else source.status = "no change";
    // Keep the old list when the page showed nothing (a login wall, an error page).
    if (!now.empty()) source.files = now;
    source.checked = when;
    source.checkedOnce = source.checkedOnce || !now.empty();
    return r;
}

std::map<std::string, TableSource> loadTableSources(const std::string& path) {
    std::map<std::string, TableSource> out;
    std::ifstream in(path, std::ios::binary);
    if (!in) return out;
    std::stringstream text;
    text << in.rdbuf();
    if (text.str().size() > (8u << 20)) return out;
    json::Value root;
    if (!json::parse(text.str(), root) || !root.isObject()) return out;
    const json::Value* tables = root.get("tables");
    if (!tables || !tables->isObject()) return out;
    for (const auto& [name, v] : tables->objectValue) {
        if (!v.isObject()) continue;
        TableSource s;
        s.url = v.getString("url").value_or("");
        s.checked = v.getString("checked").value_or("");
        s.status = v.getString("status").value_or("");
        s.checkedOnce = v.getBool("checkedOnce").value_or(false);
        if (const json::Value* files = v.get("files"); files && files->isArray())
            for (const auto& f : files->arrayValue)
                if (f.isString() && s.files.size() < 2000) s.files.push_back(f.stringValue);
        std::sort(s.files.begin(), s.files.end());
        out[name] = std::move(s);
    }
    return out;
}

bool saveTableSources(const std::string& path, const std::map<std::string, TableSource>& sources) {
    json::Value tables = json::Value::object();
    for (const auto& [name, s] : sources) {
        json::Value files = json::Value::array();
        for (const auto& f : s.files) files.push(json::Value::string(f));
        tables.set(name, json::Value::object().set("url", json::Value::string(s.url)).set("files", files)
                             .set("checked", json::Value::string(s.checked)).set("status", json::Value::string(s.status))
                             .set("checkedOnce", json::Value::boolean(s.checkedOnce)));
    }
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << json::dump(json::Value::object().set("version", json::Value::number(1)).set("tables", tables)) << "\n";
        if (!out) return false;
    }
    return std::rename(tmp.c_str(), path.c_str()) == 0;
}

} // namespace ce
