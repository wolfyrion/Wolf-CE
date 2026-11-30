#pragma once
/// Standalone emulators of consoles that need a BIOS or firmware (DuckStation,
/// PCSX2, RPCS3, Dolphin, Cemu, xemu, Azahar and the Switch emulators built
/// on yuzu: Eden, Citron, Sudachi): which one a process is, and where its
/// console's RAM is, by console address (core/console_ram).
///
/// Nothing runs in the emulator: the RAM comes from a pointer the emulator
/// keeps in a global it names in its symbol table (DuckStation's RAM,
/// PCSX2's EEmem and IOPmem, Cemu's memory_base, RPCS3's vm::g_base_addr)
/// or from the shared memory it maps the console's RAM from (Dolphin's
/// dolphin-emu shared memory, the yuzu family's HostMemory). Checked on each
/// emulator's own startup in a container (tools/check-bios-emulators.sh)
/// without any BIOS, firmware, keys or games.
#include "core/console_ram.hpp"
#include "platform/process_api.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce::os {

/// The emulator a process's executable name belongs to ("duckstation-qt" is
/// DuckStation), and the console it emulates; nullopt for another program.
struct BiosEmulator {
    std::string_view name;      // "DuckStation"
    std::string_view console;   // "PlayStation"
};
std::optional<BiosEmulator> biosEmulatorOf(std::string_view executable);

/// The console RAM of the BIOS emulator in `proc`. `recognized` is set when
/// the process is one; `why` says what is missing when it is but no RAM is
/// there yet (no game running, or an emulator whose RAM is only found by a
/// scan).
std::vector<ConsoleRam> findBiosEmulatorRam(ProcessHandle& proc, bool& recognized, std::string& why);

}  // namespace ce::os
