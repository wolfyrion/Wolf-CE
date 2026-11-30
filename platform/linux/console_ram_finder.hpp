#pragma once
/// Finds an emulated console's RAM in a running emulator (core/console_ram).
///
/// RetroArch: the loaded libretro core is asked itself, through the libretro
/// API every core exports (retro_get_memory_data and retro_get_memory_size for
/// RETRO_MEMORY_SYSTEM_RAM), so the region is exact for any core. That calls
/// two small functions on one of the emulator's threads, so it runs only when
/// asked (wolfce-cli console-ram, Lua getConsoleRam, Emulators > Find Console
/// RAM...), never on attach.
#include "core/console_ram.hpp"
#include "platform/process_api.hpp"

#include <expected>
#include <string>
#include <vector>

namespace ce::os {

std::expected<std::vector<ConsoleRam>, std::string> findConsoleRam(ProcessHandle& proc);

}  // namespace ce::os
