#pragma once
/// An emulated console's RAM inside the emulator process, addressed the way
/// the console (and its cheat codes) address it.
///
/// Emulators keep console RAM in host order, which is not always the console's:
/// N64 cores store RDRAM as host-order 32-bit words (a console byte at A is at
/// host offset A ^ 3) and Mega Drive cores store work RAM as host-order 16-bit
/// words (A ^ 1). `swizzle` is that XOR; a value of the swizzle's width (or a
/// multiple, aligned) is then read in host order with no byte swap.
#include "platform/process_api.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ce {

struct ConsoleRam {
    std::string console;       // "SNES", "Nintendo 64", ...
    std::string source;        // how it was found ("snes9x libretro core")
    std::string region;        // "system RAM", "video RAM", ...
    uintptr_t hostBase = 0;    // host address of the region's first byte
    uint64_t size = 0;
    uint64_t consoleBase = 0;  // console address of the region's first byte
    unsigned swizzle = 0;      // 0, 1 (16-bit words) or 3 (32-bit words)
    bool bigEndianConsole = false;

    bool containsConsole(uint64_t address, size_t length) const {
        return length && address >= consoleBase && address - consoleBase <= size && length <= size - (address - consoleBase);
    }
    /// The host address holding a console value of `length` bytes (1, 2, 4
    /// or 8) at console `address`, read and written in host byte order. nullopt
    /// when the value is outside the region or not aligned to the swizzle.
    std::optional<uintptr_t> hostAddress(uint64_t address, size_t length) const {
        if (!containsConsole(address, length)) return std::nullopt;
        const uint64_t offset = address - consoleBase;
        if (swizzle == 0) return hostBase + offset;
        const uint64_t word = swizzle + 1;   // 2 or 4 bytes
        if (length < word) {
            // Inside one word: the bytes are reversed, so the value starts at
            // the mirrored offset of its last byte.
            if ((offset & (word - 1)) + length > word || length & (length - 1)) return std::nullopt;
            return hostBase + ((offset + length - 1) ^ swizzle);
        }
        if (offset % word || length % word) return std::nullopt;
        if (length == word) return hostBase + offset;
        return std::nullopt;   // a longer value spans words stored in the other order
    }
    /// A console value of 1, 2, 4 or 8 bytes at console `address`, as the
    /// console sees it. A value longer than the core's storage word (a 32-bit
    /// value in Mega Drive RAM) is put together from its words in the
    /// console's order. nullopt when outside, misaligned or unreadable.
    std::optional<uint64_t> readValue(ProcessHandle& proc, uint64_t address, size_t length) const;
    bool writeValue(ProcessHandle& proc, uint64_t address, size_t length, uint64_t value) const;
    /// Console addresses (aligned to `length`: 1, 2, 4 or 8) whose value, as
    /// the console sees it, equals `value` (a float or double by its bits); with `among`, only those addresses are checked (a
    /// next scan). At most `limit` results.
    std::vector<uint64_t> scan(ProcessHandle& proc, size_t length, uint64_t value,
                               const std::vector<uint64_t>* among = nullptr, size_t limit = 100000) const;
    /// Console addresses (any alignment) where `bytes` appear in the console's
    /// byte order: text, or any byte pattern. `among` and `limit` as scan().
    std::vector<uint64_t> scanBytes(ProcessHandle& proc, std::string_view bytes,
                                    const std::vector<uint64_t>* among = nullptr, size_t limit = 100000) const;
    /// `length` bytes at console `address`, in the console's order; empty when
    /// any of them is outside the region or unreadable.
    std::string readBytes(ProcessHandle& proc, uint64_t address, size_t length) const;
};

/// What a console RAM scan looks for, from a front end's type name and text:
/// "u8", "u16", "u32", "u64" (decimal or 0x hex, a negative number as its
/// two's complement), "f32", "f64" (by the float's bits, so the value must be
/// exact), "string" (the text's bytes) or "bytes" (hex pairs, "5A 12 FF").
struct ConsoleScanQuery {
    size_t length = 0;     // of a number; 0 for bytes
    uint64_t value = 0;
    std::string bytes;     // for "string" and "bytes"
};
std::expected<ConsoleScanQuery, std::string> parseConsoleScanQuery(std::string_view type, std::string_view text);
/// Runs `query` over `ram` (ConsoleRam::scan or scanBytes).
std::vector<uint64_t> scanConsoleRam(ProcessHandle& proc, const ConsoleRam& ram, const ConsoleScanQuery& query,
                                     const std::vector<uint64_t>* among = nullptr, size_t limit = 100000);

/// The canonical console address of a mirror (N64 and PlayStation 0xA0...
/// to 0x80..., Dreamcast 0x8C... to 0x0C..., PSP 0x48... to 0x08...).
uint64_t canonicalConsoleAddress(std::string_view console, uint64_t address);
/// Of several RAMs of one emulator (a 32X game's SDRAM and its Mega Drive's
/// 68K RAM), the one holding console `address` (or its mirror); the first
/// when none does. `regions` must not be empty.
const ConsoleRam& consoleRamAt(const std::vector<ConsoleRam>& regions, uint64_t address);
/// The table symbol of the RAM at `index` of a list of RAMs: CONSOLE_RAM for
/// the first, CONSOLE_RAM_2, CONSOLE_RAM_3 ... for the others.
std::string consoleRamSymbol(size_t index);
/// The size of the game's own pointers: 2 on the 8- and 16-bit consoles, else 4.
unsigned consolePointerSize(const ConsoleRam& ram);

/// A pointer path in console addresses, [[base]+o1]+o2: read the game's
/// pointer at `base`, add o1, read the pointer there, add o2. Pointers are
/// the console's own (N64 0x80..., SNES near pointers into the WRAM bank,
/// DOS segment:offset far pointers), so a path survives an emulator restart.
struct ConsolePointerPath {
    uint64_t base = 0;
    std::vector<uint64_t> offsets;
};
/// Paths of up to `depth` (1 to 4) pointers that lead to console `target`,
/// each offset at most `maxOffset`; shorter paths first, at most `limit`.
std::vector<ConsolePointerPath> consolePointerScan(ProcessHandle& proc, const ConsoleRam& ram, uint64_t target,
                                                   unsigned depth = 2, uint64_t maxOffset = 0x1000, size_t limit = 1000);
/// Where `path` leads now; nullopt when a pointer on it is not into the RAM.
std::optional<uint64_t> resolveConsolePointerPath(ProcessHandle& proc, const ConsoleRam& ram, const ConsolePointerPath& path);
std::string formatConsolePointerPath(const ConsolePointerPath& path);
std::optional<ConsolePointerPath> parseConsolePointerPath(std::string_view text);

/// What a libretro core's RETRO_MEMORY_SYSTEM_RAM (2) is, by the core's file
/// name ("snes9x_libretro.so"): the console, the console address of its first
/// byte and its layout. nullopt for a core this build does not know.
struct LibretroCoreLayout {
    std::string_view console;
    uint64_t consoleBase;
    unsigned swizzle;
    bool bigEndianConsole;
};
/// `ramSize` (the size of the core's system RAM, 0 when not known) tells the
/// consoles of a core that runs more than one apart: Genesis Plus GX and
/// PicoDrive with 8 KiB run a Master System or Game Gear game, mGBA with at
/// most 32 KiB a Game Boy game.
/// mGBA from September 2026 on reports 32 KiB for a Game Boy Advance game
/// too; `videoRamSize` (the core's RETRO_MEMORY_VIDEO_RAM, 0 when not
/// known) then tells them apart: the Advance has 96 KiB of it.
std::optional<LibretroCoreLayout> libretroCoreLayout(std::string_view moduleName, size_t ramSize = 0, size_t videoRamSize = 0);
/// The size of the Game Boy Advance's EWRAM and of its video RAM.
inline constexpr size_t kGbaEwramSize = 0x40000, kGbaVideoRamSize = 0x18000;

/// The main RAM of a console: where the console sees it, its size, and how
/// most emulators store it (the swizzle of the libretro cores above).
struct ConsoleLayout {
    std::string_view console;
    std::string_view region;
    uint64_t consoleBase;
    uint64_t size;
    unsigned swizzle;
    bool bigEndianConsole;
};
/// Every console `placeConsoleRam` knows, in menu order.
const std::vector<ConsoleLayout>& knownConsoleLayouts();

/// The console RAM of an emulator that has no interface to ask (standalone
/// snes9x, mGBA, DeSmuME, DOSBox and the rest), placed by one value whose
/// both addresses are known: `hostAddress` (found by a scan of the emulator)
/// holds console `consoleAddress` (from the emulator's own memory viewer or
/// debugger, or a cheat code). On a layout with a swizzle the console address
/// is rounded down to a storage word, as a scan of a 16- or 32-bit value finds
/// it. `swizzle` -1 takes the layout's. The RAM's first and last bytes must be
/// readable in the process; the error says why not.
std::expected<ConsoleRam, std::string> placeConsoleRam(ProcessHandle& proc, std::string_view console, uint64_t consoleAddress,
                                                       uintptr_t hostAddress, int swizzle = -1);

}  // namespace ce
