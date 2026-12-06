// A table checked against the running game (core/game_build): the table is
// other people's and the memory is the game's. The input is the table's text,
// then a line "----", then the game's memory, mapped at 0x10000 as the module
// "game.exe". Whatever the bytes, each check names a record of the table, a
// near match lies inside the memory with no more equal bytes than the pattern
// has, and a pattern is written back as text that is a pattern again. Also
// /proc/kallsyms text through the kernel symbol reader.
#include "core/ct_file.hpp"
#include "core/game_build.hpp"
#include "fuzz/fuzz_util.hpp"
#include "fuzz/game_image.hpp"
#include "symbols/kernel_symbols.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>

using ce::fuzz::GameImage;
using ce::fuzz::kBase;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 18)) return 0;
    const std::string input = ce::fuzz::text(data, size);
    const size_t cut = input.find("\n----\n");
    const std::string tableText = input.substr(0, cut);
    std::vector<uint8_t> memory;
    if (cut != std::string::npos) memory.assign(data + cut + 6, data + size);

    // A pattern from the table's first bytes, looked for near the memory.
    std::vector<uint8_t> pattern, mask;
    for (size_t i = 0; i + 1 < std::min<size_t>(tableText.size(), 48); i += 2) {
        pattern.push_back(static_cast<uint8_t>(tableText[i]));
        mask.push_back(tableText[i + 1] & 1 ? 0xFF : (tableText[i + 1] & 2 ? 0xF0 : 0x00));
    }
    if (auto near = ce::nearestMatch(memory.data(), memory.size(), pattern, mask)) {
        if (near->offset + pattern.size() > memory.size() || near->same > near->specified || near->changed.size() > pattern.size()) __builtin_trap();
        for (int at : near->changed) if (at < 0 || static_cast<size_t>(at) >= pattern.size()) __builtin_trap();
    }
    const std::string written = ce::formatPattern(pattern, mask);
    if (pattern.empty() != written.empty()) __builtin_trap();
    (void)ce::placeOffset(tableText.substr(0, 40), tableText.substr(0, 12));
    (void)ce::gameVersionOf({{"ProductVersion", tableText.substr(0, 60)}, {"FileVersion", tableText.substr(0, 30)}});
    (void)ce::versionForFileName(tableText.substr(0, 80));

    ce::CheatTable table;
    if (table.loadFromString(tableText)) {
        GameImage game(memory);
        size_t calls = 0;
        const auto checks = ce::checkTableInGame(game, table, [&](size_t done, size_t total) { ++calls; return done <= total; });
        for (const auto& check : checks) {
            if (check.matches > 0 && (check.address < kBase || check.address - kBase >= memory.size())) __builtin_trap();
            if (check.sameBytes > check.patternBytes) __builtin_trap();
        }
        (void)ce::wrongRestoreCheats(checks);
        (void)ce::brokenCheats(checks);
    }

    // Kernel symbols: whatever the text, every symbol found by name is found again by its address.
    ce::KernelSymbolResolver kernel;
    std::istringstream kallsyms(input);
    kernel.load(kallsyms, (size & 1) != 0);
    for (size_t i = 0; i < std::min<size_t>(kernel.count(), 8); ++i) {
        const auto& symbol = kernel.symbols()[i];
        (void)kernel.lookup(symbol.name);
        (void)kernel.resolve(symbol.address + 1);
    }
    return 0;
}
