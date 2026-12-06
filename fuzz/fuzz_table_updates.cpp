// Table update checks (core/table_updates): a table's text (other people's)
// gives the pages it came from, a fetched page (the network) gives the table
// files it lists, and the sources file is read back from disk. Whatever the
// bytes, a page's files come sorted without repeats, comparing a list with
// itself finds no change, and the sources file keeps every table it holds.
#include "core/table_updates.hpp"
#include "fuzz/fuzz_util.hpp"

#include <algorithm>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string text = ce::fuzz::text(data, size);
    for (const auto& url : ce::suggestTableSources(text))
        if (url.empty()) __builtin_trap();
    (void)ce::tableSourceProblem(text);
    // The page's own address comes from its first line, the body is the rest.
    const size_t eol = std::min(text.find('\n'), size_t(512));
    const std::string url = text.substr(0, std::min(eol, text.size()));
    const std::string body = eol < text.size() ? text.substr(eol + 1) : std::string();
    const auto files = ce::tableFilesOnPage(url, body);
    if (!std::is_sorted(files.begin(), files.end()) || std::adjacent_find(files.begin(), files.end()) != files.end()) __builtin_trap();
    if (ce::compareTableFiles(files, files).changed()) __builtin_trap();
    ce::TableSource source{url, {}, "", "", false};
    const auto first = ce::recordTableCheck(source, files, "2026-12-06 06:00");
    // A page with no table files (a login wall) is not remembered as a check.
    if (!first.first || source.files != files || source.checkedOnce == files.empty()) __builtin_trap();
    if (ce::recordTableCheck(source, files, "2026-12-06 06:01").changed()) __builtin_trap();
    // The sources file: whatever it holds is read without harm, and what is
    // written reads back with the same tables.
    ce::fuzz::TempFile file(data, size);
    if (!file) return 0;
    const auto sources = ce::loadTableSources(file.path());
    const std::string out = file.path() + ".out";
    // (Text that is not UTF-8 is written as U+FFFD, so the second copy is
    // the one that must come back unchanged.)
    if (ce::saveTableSources(out, sources)) {
        const auto back = ce::loadTableSources(out);
        if (back.size() != sources.size() || !ce::saveTableSources(out, back)) __builtin_trap();
        const auto again = ce::loadTableSources(out);
        if (again.size() != back.size()) __builtin_trap();
        for (const auto& [name, each] : back) {
            auto it = again.find(name);
            if (it == again.end() || it->second.url != each.url || it->second.files != each.files) __builtin_trap();
        }
    }
    ::unlink(out.c_str());
    return 0;
}
