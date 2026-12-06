#include "platform/linux/console_ram_finder.hpp"

#include "platform/linux/bios_emulators.hpp"
#include "platform/linux/injector.hpp"
#include "symbols/elf_symbols.hpp"

#include <array>
#include <chrono>
#include <thread>

namespace ce::os {

namespace {
constexpr uint64_t kRetroMemorySystemRam = 2;
constexpr uint64_t kRetroMemoryVideoRam = 3;

// A call needs one of the emulator's threads running its own code; between
// frames they can all be waiting in the kernel (vsync, audio), so a call that
// found none is tried again for up to about five seconds (a busy PC stretches
// those waits).
std::expected<uint64_t, std::string> callWithRetry(ProcessHandle& proc, uintptr_t function, uint64_t argument) {
    std::array<uint64_t, 8> arguments{};
    arguments[0] = argument;
    std::expected<uint64_t, std::string> result;
    for (int attempt = 0; attempt < 100; ++attempt) {
        result = callFunction(proc, function, arguments, 0, {}, 5000);
        if (result || result.error().find("no thread") == std::string::npos) return result;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return result;
}
constexpr uint64_t kMaxConsoleRam = 1ull << 32;
}  // namespace

std::expected<std::vector<ConsoleRam>, std::string> findConsoleRam(ProcessHandle& proc) {
    std::vector<ConsoleRam> found;
    std::string why;
    SymbolResolver resolver;
    bool resolverLoaded = false;
    for (const auto& module : proc.modules()) {
        // Standalone Mupen64Plus: the core library's debugger API hands out
        // RDRAM (DebugMemGetPointer(M64P_DBG_PTR_RDRAM)).
        if (module.name.rfind("libmupen64plus.so", 0) == 0) {
            if (!resolverLoaded) { resolver.loadProcess(proc); resolverLoaded = true; }
            const uintptr_t pointer = resolver.lookup(module.name + "!DebugMemGetPointer");
            if (!pointer) { why = module.name + " does not export DebugMemGetPointer"; continue; }
            auto rdram = callWithRetry(proc, pointer, 1);
            if (!rdram) return std::unexpected("asking " + module.name + " for RDRAM: " + rdram.error());
            if (!*rdram) { why = module.name + " reports no RDRAM (is a game running?)"; continue; }
            ConsoleRam ram;
            ram.console = "Nintendo 64";
            ram.source = module.name;
            ram.region = "RDRAM";
            ram.hostBase = static_cast<uintptr_t>(*rdram);
            ram.size = 8u << 20;   // with the Expansion Pak, as Mupen64Plus emulates by default
            ram.consoleBase = 0x80000000;
            ram.swizzle = 3;
            ram.bigEndianConsole = true;
            found.push_back(std::move(ram));
            continue;
        }
        if (module.name.find("_libretro") == std::string::npos) continue;
        if (!resolverLoaded) { resolver.loadProcess(proc); resolverLoaded = true; }
        const uintptr_t data = resolver.lookup(module.name + "!retro_get_memory_data");
        const uintptr_t size = resolver.lookup(module.name + "!retro_get_memory_size");
        if (!data || !size) { why = module.name + " does not export the libretro memory functions"; continue; }
        auto bytes = callWithRetry(proc, size, kRetroMemorySystemRam);
        if (!bytes) return std::unexpected("asking " + module.name + " for its RAM size: " + bytes.error());
        auto base = callWithRetry(proc, data, kRetroMemorySystemRam);
        if (!base) return std::unexpected("asking " + module.name + " for its RAM: " + base.error());
        if (!*base || !*bytes || *bytes > kMaxConsoleRam) {
            // Yabause gives no memory through the interface at all: its RAM is
            // placed by a value (Find Console RAM... or console-ram ... place).
            if (const auto layout = libretroCoreLayout(module.name); layout && (module.name.rfind("yabause_libretro", 0) == 0 ||
                                                                                module.name.rfind("kronos_libretro", 0) == 0))
                why = module.name + " gives no RAM through the libretro interface: place the " + std::string(layout->console) +
                      "'s RAM by one value whose console and host addresses you know (Find Console RAM..., or wolfce-cli console-ram <pid> "
                      "place \"" + std::string(layout->console) + "\" <console address> <host address>)";
            else
                why = module.name + " reports no system RAM (is a game loaded?)";
            continue;
        }
        ConsoleRam ram;
        ram.source = module.name;
        ram.region = "system RAM";
        ram.hostBase = static_cast<uintptr_t>(*base);
        ram.size = *bytes;
        // mGBA: a small RAM is a Game Boy game's, or (newer cores) an Advance
        // game's; the size of the video RAM says which.
        uint64_t videoRam = 0;
        if (module.name.rfind("mgba_libretro", 0) == 0 && ram.size <= 0x8000)
            if (const auto video = callWithRetry(proc, size, kRetroMemoryVideoRam); video && *video <= kMaxConsoleRam) videoRam = *video;
        if (const auto layout = libretroCoreLayout(module.name, ram.size, videoRam)) {
            // Such a core names 32 KiB for the Advance's 256 KiB of EWRAM, which
            // is all there at the address it gives (one mapping, the IWRAM
            // after it): take the whole of it when that mapping holds it.
            if (layout->console == "Game Boy Advance" && ram.size < kGbaEwramSize && videoRam == kGbaVideoRamSize)
                if (const auto region = proc.queryRegion(ram.hostBase);
                    region && region->base <= ram.hostBase && region->base + region->size - ram.hostBase >= kGbaEwramSize)
                    ram.size = kGbaEwramSize;
            ram.console = std::string(layout->console);
            ram.consoleBase = layout->consoleBase;
            ram.swizzle = layout->swizzle;
            ram.bigEndianConsole = layout->bigEndianConsole;
        } else {
            ram.console = "unknown console";
        }
        const bool picodrive = module.name.rfind("picodrive_libretro", 0) == 0;
        found.push_back(std::move(ram));
        // PicoDrive running a 32X game: the SH-2s' SDRAM is the first member of
        // Pico32xMem (null for any other game), 16-bit words in host order. It
        // goes first, as the 32X game's own RAM; the 68K RAM stays second.
        if (picodrive)
            if (const uintptr_t symbol = resolver.lookup(module.name + "!Pico32xMem")) {
                uint64_t sdram = 0;
                if (auto got = proc.read(symbol, &sdram, sizeof sdram); got && *got == sizeof sdram && sdram) {
                    ConsoleRam sh2;
                    sh2.console = "Sega 32X";
                    sh2.source = module.name;
                    sh2.region = "SDRAM";
                    sh2.hostBase = static_cast<uintptr_t>(sdram);
                    sh2.size = 0x40000;
                    sh2.consoleBase = 0x06000000;
                    sh2.swizzle = 1;
                    sh2.bigEndianConsole = true;
                    found.insert(found.end() - 1, std::move(sh2));
                }
            }
    }
    if (found.empty()) {
        // A standalone emulator of a console that needs a BIOS (platform/linux/bios_emulators).
        bool recognized = false;
        std::string biosWhy;
        found = findBiosEmulatorRam(proc, recognized, biosWhy);
        if (recognized && found.empty()) return std::unexpected(biosWhy);
    }
    if (found.empty())
        return std::unexpected(why.empty() ? std::string("no emulator core this build can ask was found in the process") : why);
    return found;
}

}  // namespace ce::os
