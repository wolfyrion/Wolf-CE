#include "platform/linux/bios_emulators.hpp"

#include "symbols/elf_symbols.hpp"

#include <algorithm>
#include <cctype>

namespace ce::os {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string fileName(std::string_view path) {
    const size_t slash = path.find_last_of('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

struct Known {
    std::string_view prefix;   // executable name, lower case, matched at the start
    BiosEmulator emulator;
};

constexpr Known kKnown[] = {
    {"duckstation", {"DuckStation", "PlayStation"}},
    {"pcsx2", {"PCSX2", "PlayStation 2"}},
    {"rpcs3", {"RPCS3", "PlayStation 3"}},
    {"dolphin-emu", {"Dolphin", "GameCube / Wii"}},
    {"cemu", {"Cemu", "Wii U"}},
    {"xemu", {"xemu", "Xbox"}},
    {"azahar", {"Azahar", "Nintendo 3DS"}},
    {"lime3ds", {"Azahar", "Nintendo 3DS"}},
    {"citra", {"Azahar", "Nintendo 3DS"}},
    {"eden", {"Eden", "Nintendo Switch"}},
    {"citron", {"Citron", "Nintendo Switch"}},
    {"sudachi", {"Sudachi", "Nintendo Switch"}},
    {"torzu", {"Torzu", "Nintendo Switch"}},
    {"suyu", {"Suyu", "Nintendo Switch"}},
    {"yuzu", {"yuzu", "Nintendo Switch"}},
};

// The pointer kept in the global `symbol` of `module`, or 0.
uintptr_t globalPointer(ProcessHandle& proc, SymbolResolver& resolver, const std::string& module, const std::string& symbol) {
    const uintptr_t at = resolver.lookup(module + "!" + symbol);
    if (!at) return 0;
    uint64_t value = 0;
    auto got = proc.read(at, &value, sizeof value);
    return got && *got == sizeof value ? static_cast<uintptr_t>(value) : 0;
}

ConsoleRam region(std::string_view console, std::string source, std::string name, uintptr_t host, uint64_t size,
                  uint64_t consoleBase, bool bigEndian) {
    ConsoleRam ram;
    ram.console = std::string(console);
    ram.source = std::move(source);
    ram.region = std::move(name);
    ram.hostBase = host;
    ram.size = size;
    ram.consoleBase = consoleBase;
    ram.bigEndianConsole = bigEndian;
    return ram;
}

// The view of shared memory whose path contains `name` mapped from its
// start (offset 0), the largest if there are several; nullopt for none.
std::optional<MemoryRegion> sharedView(ProcessHandle& proc, std::string_view name, uint64_t minSize) {
    std::optional<MemoryRegion> best;
    for (const auto& r : proc.queryRegions()) {
        if (r.path.find(name) == std::string::npos || r.size < minSize) continue;
        if (r.fileOffset && *r.fileOffset != 0) continue;
        if ((static_cast<unsigned>(r.protection) & static_cast<unsigned>(MemProt::Read)) == 0) continue;
        if (!best || r.size > best->size) best = r;
    }
    return best;
}

}  // namespace

std::optional<BiosEmulator> biosEmulatorOf(std::string_view executable) {
    const std::string name = lower(fileName(executable));
    if (name.empty()) return std::nullopt;
    for (const auto& known : kKnown)
        if (name.rfind(known.prefix, 0) == 0) return known.emulator;
    return std::nullopt;
}

std::vector<ConsoleRam> findBiosEmulatorRam(ProcessHandle& proc, bool& recognized, std::string& why) {
    std::vector<ConsoleRam> out;
    recognized = false;
    const auto modules = proc.modules();
    if (modules.empty()) return out;
    const std::string exe = fileName(modules.front().path);
    const auto emulator = biosEmulatorOf(exe);
    if (!emulator) return out;
    recognized = true;
    const std::string source = std::string(emulator->name) + " (" + exe + ")";
    SymbolResolver resolver;
    resolver.loadProcess(proc);
    const std::string mod = modules.front().name;

    if (emulator->name == "DuckStation") {
        const uintptr_t ram = globalPointer(proc, resolver, mod, "RAM");
        const uintptr_t sizeAt = resolver.lookup(mod + "!RAM_SIZE");
        uint64_t size = 0;
        if (sizeAt) {
            uint32_t value = 0;
            if (auto got = proc.read(sizeAt, &value, sizeof value); got && *got == sizeof value) size = value;
        }
        if (!ram || (size != (2u << 20) && size != (8u << 20))) {
            why = sizeAt ? "DuckStation has no console RAM yet" : "this DuckStation build does not name its RAM (RAM, RAM_SIZE)";
            return out;
        }
        out.push_back(region(emulator->console, source, "RAM", ram, size, 0x80000000, false));
    } else if (emulator->name == "PCSX2") {
        const uintptr_t ee = globalPointer(proc, resolver, mod, "EEmem");
        const uintptr_t iop = globalPointer(proc, resolver, mod, "IOPmem");
        if (!ee) {
            why = resolver.lookup(mod + "!EEmem") ? "PCSX2 has no console RAM yet" : "this PCSX2 build does not name its RAM (EEmem)";
            return out;
        }
        out.push_back(region(emulator->console, source, "EE RAM", ee, 32u << 20, 0x00000000, false));
        if (iop) out.push_back(region(emulator->console, source, "IOP RAM", iop, 2u << 20, 0x00000000, false));
    } else if (emulator->name == "RPCS3") {
        const uintptr_t base = globalPointer(proc, resolver, mod, "vm::g_base_addr");
        if (!base) {
            why = resolver.lookup(mod + "!_ZN2vm11g_base_addrE") ? "RPCS3 has no console memory yet"
                                                                  : "this RPCS3 build does not name its memory (vm::g_base_addr)";
            return out;
        }
        // User memory: main memory from 0x00010000, the game's other
        // allocations up to 0x40000000. Pages the game has not allocated
        // cannot be read.
        out.push_back(region(emulator->console, source, "main memory", base, 0x40000000, 0x00000000, true));
    } else if (emulator->name == "Cemu") {
        const uintptr_t base = globalPointer(proc, resolver, mod, "memory_base");
        if (!base) {
            why = resolver.lookup(mod + "!memory_base") ? "Cemu has no console memory until a game runs"
                                                         : "this Cemu build does not name its memory (memory_base)";
            return out;
        }
        out.push_back(region(emulator->console, source, "MEM2", base + 0x10000000, 0x40000000, 0x10000000, true));
    } else if (emulator->name == "Dolphin") {
        // MEM1 is the start of Dolphin's shared memory (24 MiB at 0x80000000).
        const auto view = sharedView(proc, "dolphin-emu", 24u << 20);
        if (!view) { why = "Dolphin has no console memory until a game runs"; return out; }
        out.push_back(region(emulator->console, source, "MEM1", view->base, 24u << 20, 0x80000000, true));
    } else if (emulator->console == "Nintendo Switch") {
        // The yuzu family keeps the Switch's DRAM in shared memory named HostMemory.
        const auto view = sharedView(proc, "HostMemory", 1u << 30);
        if (!view) { why = std::string(emulator->name) + " has no console memory yet"; return out; }
        out.push_back(region(emulator->console, source, "DRAM", view->base, view->size, 0x80000000, false));
    } else if (emulator->name == "Azahar") {
        // FCRAM (128 MiB on the 3DS, 256 MiB on the New 3DS) is one malloc
        // block, so glibc maps it on its own: an anonymous mapping one page
        // longer than FCRAM, which starts after the 16-byte chunk header.
        for (const auto& r : proc.queryRegions()) {
            if (!r.path.empty() || (r.size != (128u << 20) + 0x1000 && r.size != (256u << 20) + 0x1000)) continue;
            if (r.protection != MemProt::ReadWrite) continue;
            out.push_back(region(emulator->console, source, "FCRAM (physical addresses)", r.base + 0x10, r.size - 0x1000,
                                 0x20000000, false));
            break;
        }
        if (out.empty()) why = "Azahar has no 3DS memory until a game runs";
    } else {
        why = std::string(emulator->name) + " (" + std::string(emulator->console) +
              "): Wolf CE recognizes it but cannot find its console RAM by itself yet; use Emulators > Console RAM scan... "
              "with a value you see in the game";
    }
    return out;
}

}  // namespace ce::os
