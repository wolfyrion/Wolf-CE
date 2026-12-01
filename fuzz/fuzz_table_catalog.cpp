// A shared tables index and a table's scripts as the review reads them
// (core/table_catalog): the index comes from the network and the scripts
// from other people. Whatever the bytes, an accepted index names only files
// under tables/ with a checksum and a size within the cap, every address
// made from it is an allowed one, and the review never runs anything.
#include "core/table_catalog.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string text = ce::fuzz::text(data, size);
    const ce::CatalogSource source;
    if (auto catalog = ce::parseTableCatalog(text)) {
        if (catalog->entries.size() > ce::kTableCatalogMaxEntries) __builtin_trap();
        for (const auto& entry : catalog->entries) {
            if (!ce::catalogPathAllowed(entry.file) || entry.sha256.size() != 64 || entry.game.empty()) __builtin_trap();
            if (entry.size == 0 || entry.size > ce::kSharedTableMaxBytes || entry.processes.size() > 16) __builtin_trap();
            const std::string url = ce::catalogFileUrl(source, entry);
            if (url.empty() || !ce::catalogUrlAllowed(source, url)) __builtin_trap();
            const std::string name = ce::catalogDownloadName(entry);
            if (name.empty() || name.find('/') != std::string::npos || name.front() == '.') __builtin_trap();
        }
        (void)ce::searchTableCatalog(*catalog, text.substr(0, 40), text.substr(0, 20));
        // What is written reads back with the same entries.
        const auto back = ce::parseTableCatalog(ce::writeTableCatalog(*catalog));
        if (!back || back->entries.size() != catalog->entries.size()) __builtin_trap();
    } else if (catalog.error().empty()) {
        __builtin_trap();   // a refusal always says why
    }
    (void)ce::catalogUrlAllowed(source, text);
    (void)ce::catalogPathAllowed(text);
    (void)ce::reviewTableBytes(text);
    for (const auto& finding : ce::reviewLua(text, "fuzz"))
        if (finding.kind.empty() || finding.detail.empty()) __builtin_trap();
    (void)ce::reviewAutoAssembler(text, "fuzz");
    return 0;
}
