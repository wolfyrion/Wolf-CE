#pragma once
/// The emulated console's own code, in its own CPU: disassembly of console
/// RAM (Capstone) and assembly into it (Keystone), by console address
/// (docs/EMULATORS.md). The bytes are read and written in the console's order,
/// through the emulator's storage swizzle.
///
/// CPUs: MIPS (Nintendo 64 big-endian, PlayStation and PSP little-endian),
/// ARM and Thumb (Game Boy Advance, Nintendo DS), 68000 (Mega Drive), SH-4
/// (Dreamcast), 65816 (SNES), 6502 (NES), 65C02 (PC Engine, close to its
/// HuC6280) and 16-bit x86 (DOS). Assembly: MIPS, ARM, Thumb and x86 only;
/// the Game Boy's CPU has neither.
#include "core/console_ram.hpp"

#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

struct ConsoleInstruction {
    uint64_t address = 0;   // console address
    std::string bytes;      // in the console's order
    std::string text;       // "lui $t0, 0x8010"
};

/// The CPU name of a console's code ("MIPS (big-endian)"), or "" when this
/// build has no disassembler for it.
std::string consoleCpu(const ConsoleRam& ram, bool thumb = false);

/// Up to `count` (1 to 1000) instructions from console `address`. `thumb`
/// picks Thumb on the ARM consoles.
std::expected<std::vector<ConsoleInstruction>, std::string> disassembleConsole(
    ProcessHandle& proc, const ConsoleRam& ram, uint64_t address, size_t count, bool thumb = false);

/// Assembles `source` (instructions separated by ';' or new lines) at console
/// `address` and writes it there; the bytes written. Refused, with the reason,
/// where Keystone has no assembler for the console's CPU.
std::expected<std::string, std::string> assembleConsole(ProcessHandle& proc, const ConsoleRam& ram, uint64_t address,
                                                        std::string_view source, bool thumb = false);

}  // namespace ce
