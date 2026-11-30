#include "scripting/table_corpus.hpp"

#include "core/ct_file.hpp"
#include "core/wce_file.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

namespace ce {

namespace {
bool isTableFile(const std::filesystem::path& path) {
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return ext == ".ct" || ext == ".cetrainer" || ext == ".json" || ext == ".wce";
}

std::string jsonText(const std::string& text) {
    std::string out = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c == '\n') out += "\\n";
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += static_cast<char>(c);
    }
    return out + "\"";
}
} // namespace

size_t CorpusTable::issues(TableCheckIssue::Kind kind) const {
    return static_cast<size_t>(std::count_if(report.issues.begin(), report.issues.end(),
                                             [&](const TableCheckIssue& i) { return i.kind == kind; }));
}

size_t CorpusTable::failedSections(const char* section) const {
    const std::string prefix = std::string(section) + ":";
    return static_cast<size_t>(std::count_if(report.issues.begin(), report.issues.end(), [&](const TableCheckIssue& i) {
        return i.kind == TableCheckIssue::Kind::AutoAssemblerSyntax && i.detail.rfind(prefix, 0) == 0;
    }));
}

int CorpusTable::score() const {
    if (!loaded) return 0;
    const auto& r = report;
    const size_t checks = r.enableSections + r.disableSections + r.luaChunks;
    if (checks == 0) return 100;
    const size_t luaFailed = std::min(r.luaChunks, issues(TableCheckIssue::Kind::LuaSyntax) +
                                                       issues(TableCheckIssue::Kind::MissingFunction) +
                                                       issues(TableCheckIssue::Kind::UnregisteredSymbol));
    const size_t failed = std::min(r.enableSections, failedSections("[ENABLE]")) +
                          std::min(r.disableSections, failedSections("[DISABLE]")) + luaFailed;
    return static_cast<int>((checks - failed) * 100 / checks);
}

int CorpusReport::score() const {
    if (tables.empty()) return 0;
    long total = 0;
    for (const auto& t : tables) total += t.score();
    return static_cast<int>(total / static_cast<long>(tables.size()));
}

size_t CorpusReport::loaded() const {
    return static_cast<size_t>(std::count_if(tables.begin(), tables.end(), [](const CorpusTable& t) { return t.loaded; }));
}

size_t CorpusReport::clean() const {
    return static_cast<size_t>(std::count_if(tables.begin(), tables.end(),
                                             [](const CorpusTable& t) { return t.loaded && t.report.ok(); }));
}

std::vector<std::pair<std::string, size_t>> CorpusReport::ranked() const {
    std::vector<std::pair<std::string, size_t>> out(missingFunctions.begin(), missingFunctions.end());
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    return out;
}

CorpusReport checkTableCorpus(const std::string& folder, lua_State* L, size_t maxTables) {
    namespace fs = std::filesystem;
    CorpusReport report;
    report.folder = folder;
    std::vector<fs::path> files;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(folder, fs::directory_options::skip_permission_denied, ec), end;
         !ec && it != end && files.size() < maxTables; it.increment(ec)) {
        if (it->is_regular_file(ec) && isTableFile(it->path()) && it->file_size(ec) < (size_t(64) << 20)) files.push_back(it->path());
    }
    std::sort(files.begin(), files.end());
    for (const auto& file : files) {
        CorpusTable entry;
        entry.path = fs::relative(file, folder, ec).string();
        if (ec) entry.path = file.string();
        CheatTable table;
        std::string head;
        {
            std::ifstream in(file, std::ios::binary);
            char buffer[4096] = {};
            in.read(buffer, sizeof buffer);
            head.assign(buffer, static_cast<size_t>(in.gcount()));
        }
        std::string error;
        if (looksLikeWce(head)) {
            WceExtras extras;
            entry.loaded = loadWce(file.string(), table, extras, &error);
        } else {
            entry.loaded = table.loadAuto(file.string());
        }
        if (!entry.loaded) {
            entry.loadError = error.empty() ? "not a table this build reads (or a .CETRAINER with a password)" : error;
        } else {
            entry.report = checkTable(table, L);
            std::set<std::string> called;   // a table counts once per function
            for (const auto& issue : entry.report.issues)
                if (issue.kind == TableCheckIssue::Kind::MissingFunction) called.insert(issue.detail);
            for (const auto& name : called) ++report.missingFunctions[name];
        }
        report.tables.push_back(std::move(entry));
    }
    return report;
}

std::string formatCorpusReport(const CorpusReport& report, size_t topFunctions) {
    std::ostringstream out;
    out << "Tables in " << report.folder << ": " << report.tables.size() << "\n\n";
    for (const auto& t : report.tables) {
        if (!t.loaded) { out << "  NOT READ  " << t.path << ": " << t.loadError << "\n"; continue; }
        const auto& r = t.report;
        char score[16];
        std::snprintf(score, sizeof score, "%3d %%  ", t.score());
        out << (r.ok() ? "  OK        " : "  ISSUES    ") << score << t.path << "  (" << r.records << " records, " << r.scriptRecords
            << " scripts, " << r.luaChunks << " Lua chunks, " << r.enableSections << " [ENABLE] and "
            << r.disableSections << " [DISABLE] sections";
        if (!r.ok()) {
            out << "; [ENABLE] failing " << t.failedSections("[ENABLE]") << ", [DISABLE] failing " << t.failedSections("[DISABLE]")
                << ", missing functions " << t.issues(TableCheckIssue::Kind::MissingFunction)
                << ", Lua errors " << t.issues(TableCheckIssue::Kind::LuaSyntax)
                << ", unknown symbols " << t.issues(TableCheckIssue::Kind::UnregisteredSymbol)
                << ", unsafe calls " << t.issues(TableCheckIssue::Kind::UnsafeScript)
                << ", held back " << t.issues(TableCheckIssue::Kind::NeedsUnsafeLua);
        }
        out << ")\n";
    }
    const size_t total = report.tables.size(), loaded = report.loaded(), clean = report.clean();
    out << "\nRead " << loaded << " of " << total << "; with no issue " << clean << " of " << loaded;
    if (loaded) out << " (" << (clean * 100 / loaded) << " %)";
    out << ".\nScore: " << report.score() << " % (the mean of the tables' scores; a table's score is the share of its "
           "Auto Assembler sections and Lua chunks that pass).\n";
    const auto ranked = report.ranked();
    if (!ranked.empty()) {
        out << "\nMissing functions, by the number of tables that call them:\n";
        for (size_t i = 0; i < ranked.size() && i < topFunctions; ++i)
            out << "  " << ranked[i].second << "  " << ranked[i].first << "\n";
        if (ranked.size() > topFunctions) out << "  ... and " << ranked.size() - topFunctions << " more\n";
    }
    return out.str();
}

std::string corpusReportJson(const CorpusReport& report) {
    std::ostringstream out;
    out << "{\"folder\":" << jsonText(report.folder) << ",\"tables\":" << report.tables.size() << ",\"read\":" << report.loaded()
        << ",\"clean\":" << report.clean() << ",\"score\":" << report.score() << ",\"results\":[";
    for (size_t i = 0; i < report.tables.size(); ++i) {
        const auto& t = report.tables[i];
        out << (i ? "," : "") << "{\"path\":" << jsonText(t.path) << ",\"read\":" << (t.loaded ? "true" : "false")
            << ",\"score\":" << t.score();
        if (!t.loaded) out << ",\"error\":" << jsonText(t.loadError);
        else
            out << ",\"records\":" << t.report.records << ",\"scripts\":" << t.report.scriptRecords
                << ",\"luaChunks\":" << t.report.luaChunks
                << ",\"enableSections\":" << t.report.enableSections << ",\"disableSections\":" << t.report.disableSections
                << ",\"enableFailing\":" << t.failedSections("[ENABLE]") << ",\"disableFailing\":" << t.failedSections("[DISABLE]")
                << ",\"missingFunctions\":" << t.issues(TableCheckIssue::Kind::MissingFunction)
                << ",\"luaErrors\":" << t.issues(TableCheckIssue::Kind::LuaSyntax)
                << ",\"unknownSymbols\":" << t.issues(TableCheckIssue::Kind::UnregisteredSymbol)
                << ",\"unsafeCalls\":" << t.issues(TableCheckIssue::Kind::UnsafeScript)
                << ",\"heldBack\":" << t.issues(TableCheckIssue::Kind::NeedsUnsafeLua);
        out << "}";
    }
    out << "],\"missingFunctions\":{";
    bool first = true;
    for (const auto& [name, count] : report.ranked()) {
        out << (first ? "" : ",") << jsonText(name) << ":" << count;
        first = false;
    }
    out << "}}\n";
    return out.str();
}

} // namespace ce
