// Emulator cheat codes and cheat files, as downloaded or pasted: every
// console's code reader, and the readers of RetroArch's .cht, PCSX2's
// .pnach, PPSSPP's CWCheat file and Dolphin's [Gecko] and [ActionReplay] sections.
#include "core/console_cheats.hpp"
#include "fuzz/fuzz_util.hpp"

namespace {
const char* const kConsoles[] = {"SNES", "Nintendo 64", "Mega Drive", "NES", "Game Boy", "Game Boy Advance", "PlayStation",
                                 "Nintendo DS", "PSP", "PlayStation 2", "GameCube / Wii", "Dreamcast", "Sega Saturn", "Sega 32X", "Commodore 64", "Atari ST", "Amiga", "Atari 2600", "Master System", ""};

void checkCheats(const std::vector<ce::RetroArchCheat>& cheats) {
    if (cheats.empty() || cheats.size() > 4096) __builtin_trap();
    for (const auto& cheat : cheats) {
        if (cheat.code.empty()) __builtin_trap();
        for (const char* console : kConsoles)
            if (auto writes = ce::parseConsoleCheat(console, cheat.code)) {
                if (writes->empty() || writes->size() > 256) __builtin_trap();
                for (const auto& w : *writes) {
                    if (w.size != 1 && w.size != 2 && w.size != 4) __builtin_trap();
                    // A condition reads one, two or four bytes, and never comes without a write.
                    if (w.when && w.when->size != 1 && w.when->size != 2 && w.when->size != 4) __builtin_trap();
                    if (w.when) (void)w.when->text();
                }
                // The table script holds numbers and a name of ASCII letters, digits and underscores:
                // no quote, no semicolon and no byte above ASCII can come into it from the cheat's text.
                for (const unsigned char c : ce::consoleCheatScript(*writes, cheat.description))
                    if (c >= 0x80 || c == '"' || c == '\'' || c == ';' || c == '\\') __builtin_trap();
            }
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20) + 16) return 0;
    const std::string text = ce::fuzz::text(data, size);
    if (auto cheats = ce::parseRetroArchCht(text)) checkCheats(*cheats);
    std::string kind;
    if (auto cheats = ce::parseConsoleCheatFile(text, &kind)) {
        if (kind.empty()) __builtin_trap();
        checkCheats(*cheats);
    } else if (cheats.error().empty()) {
        __builtin_trap();   // a refusal always says why
    }
    for (const char* console : kConsoles)
        (void)ce::parseConsoleCheat(console, std::string_view(text).substr(0, 4096));
    return 0;
}
