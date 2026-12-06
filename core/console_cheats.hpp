#pragma once
/// Emulator cheat codes as RAM writes by console address (docs/EMULATORS.md).
///
/// Codes that write RAM turn into table records: Pro Action Replay (SNES,
/// Mega Drive), GameShark (N64, PlayStation, Game Boy), CodeBreaker (GBA,
/// decrypted; Dreamcast), Pro Action Replay (Sega Saturn), Action Replay (Nintendo DS with its offset
/// codes; GameCube and Wii, decrypted), CWCheat (PSP), raw codes and .pnach
/// lines (PlayStation 2), Gecko (GameCube and Wii), Pro Action Replay
/// (Master System, Game Gear) and plain ADDRESS:VALUE codes. Game Genie codes patch the
/// cartridge ROM, not RAM, so they are reported as such rather than guessed
/// at. RetroArch cheat files (.cht) are read for their descriptions and codes.
///
/// Cheat files come from anywhere: the parser bounds every count and size.
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

/// "Only when the value at this console address ...": what a conditional
/// GameShark code (D0-D3, E0-E3) puts before the code after it, usually a
/// button being held.
struct ConsoleCheatCondition {
    enum class Compare { Equal, NotEqual, Less, Greater };
    uint64_t address = 0;
    unsigned size = 1;      // bytes: 1 or 2
    uint64_t value = 0;
    Compare compare = Compare::Equal;
    /// Whether `current` (the value read at `address`) lets the write happen.
    bool holds(uint64_t current) const;
    /// "[0x800A1234] == 0x0020 (2 bytes)", for lists and messages.
    std::string text() const;
};

struct ConsoleCheatWrite {
    uint64_t address = 0;   // console address
    unsigned size = 1;      // bytes: 1, 2 or 4
    uint64_t value = 0;     // as the console sees it
    std::optional<ConsoleCheatCondition> when;   // written only while this holds
};

/// One code (a line of a cheat list, several codes may be joined with '+')
/// for `console` ("SNES", "Nintendo 64", "Mega Drive", "NES", "Game Boy",
/// "Game Boy Advance", "PlayStation", "PC Engine", "Nintendo DS", "PSP",
/// "PlayStation 2", "GameCube / Wii", "Dreamcast", "Sega Saturn", "Master System" (also
/// "Game Gear"), or "" for plain ADDRESS:VALUE codes). On "GameCube / Wii"
/// a code with "AR:" in front is Action Replay, else Gecko. A condition of the newer consoles' codes covers
/// the codes after it until its end code or for its number of codes. A conditional GameShark code (Nintendo 64 D0-D3,
/// PlayStation D0-D3 and E0-E3) becomes the `when` of the code that follows
/// it in the same cheat. ROM patches are refused with the reason.
std::expected<std::vector<ConsoleCheatWrite>, std::string> parseConsoleCheat(std::string_view console, std::string_view code);

struct RetroArchCheat {
    std::string description;
    std::string code;
    bool enabled = false;
};
/// A RetroArch .cht file: cheatN_desc, cheatN_code, cheatN_enable. At most
/// 4096 cheats and 1 MiB of text.
std::expected<std::vector<RetroArchCheat>, std::string> parseRetroArchCht(std::string_view text);

/// A cheat file of any of the kinds read: RetroArch's .cht, PCSX2's .pnach
/// (sections "[Name]" or "//Name" comments before the patch= lines),
/// PPSSPP's CWCheat file (_C0 Name / _C1 Name and _L lines) and the [Gecko]
/// and [ActionReplay] sections of a Dolphin game settings file ($Name
/// lines; the names under [Gecko_Enabled] and [ActionReplay_Enabled] are
/// on; Action Replay codes come with "AR:" in front). Each cheat's codes are joined with '+', ready
/// for parseConsoleCheat. `kind` gets what the file was read as. The same
/// limits: 4096 cheats, 1 MiB of text.
std::expected<std::vector<RetroArchCheat>, std::string> parseConsoleCheatFile(std::string_view text, std::string* kind = nullptr);

/// A cheat with conditions as a table script: [ENABLE] starts a timer that,
/// 20 times a second, writes each value whose condition holds
/// (readConsoleRam, writeConsoleRam); [DISABLE] stops it. `key` names the
/// timer and must be unique in the table (letters, digits, underscores;
/// anything else in it is dropped).
std::string consoleCheatScript(const std::vector<ConsoleCheatWrite>& writes, const std::string& key);

}  // namespace ce
