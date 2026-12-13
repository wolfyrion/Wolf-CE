#include "core/console_ram.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

namespace ce {

namespace {
// The pieces a value is stored in: the whole value when the layout allows it,
// else storage-word pieces, first piece = the console's most significant
// word on a big-endian console.
std::vector<std::pair<uint64_t, size_t>> pieces(const ConsoleRam& ram, uint64_t address, size_t length) {
    if (ram.hostAddress(address, length)) return {{address, length}};
    const size_t word = ram.swizzle + 1;
    if (!ram.swizzle || length <= word || length % word || (address - ram.consoleBase) % word) return {};
    std::vector<std::pair<uint64_t, size_t>> out;
    for (size_t at = 0; at < length; at += word) out.push_back({address + at, word});
    return out;
}
}  // namespace

std::vector<uint64_t> ConsoleRam::scan(ProcessHandle& proc, size_t length, uint64_t value,
                                       const std::vector<uint64_t>* among, size_t limit) const {
    std::vector<uint64_t> hits;
    if (length != 1 && length != 2 && length != 4 && length != 8) return hits;
    if (among) {
        for (uint64_t address : *among)
            if (hits.size() < limit && readValue(proc, address, length) == std::optional<uint64_t>(value)) hits.push_back(address);
        return hits;
    }
    // The region in 1 MiB pieces (a piece that cannot be read, such as an
    // unmapped part of a large reservation, is skipped), then each aligned
    // value as the console sees it. Pieces are word-aligned, so the swizzle
    // stays inside a piece.
    constexpr uint64_t kPiece = 1 << 20;
    std::vector<uint8_t> bytes;
    for (uint64_t start = 0; start < size && hits.size() < limit; start += kPiece) {
        const uint64_t count = std::min<uint64_t>(kPiece, size - start);
        bytes.resize(static_cast<size_t>(count));
        auto read = proc.read(hostBase + start, bytes.data(), bytes.size());
        if (!read || *read != bytes.size()) continue;
        for (uint64_t offset = 0; offset + length <= count && hits.size() < limit; offset += length) {
            uint64_t v = 0;
            for (size_t i = 0; i < length; ++i) {
                const uint8_t b = bytes[static_cast<size_t>((offset + i) ^ swizzle)];
                v = bigEndianConsole ? (v << 8) | b : v | (uint64_t(b) << (8 * i));
            }
            if (v == value) hits.push_back(consoleBase + start + offset);
        }
    }
    return hits;
}

std::string ConsoleRam::readBytes(ProcessHandle& proc, uint64_t address, size_t length) const {
    if (!length || length > (1u << 20) || !containsConsole(address, length)) return {};
    // The host bytes of the storage words that hold them, then each console
    // byte from its swizzled place.
    const uint64_t offset = address - consoleBase;
    const uint64_t first = offset & ~uint64_t(swizzle), last = (offset + length - 1) | swizzle;
    std::string host(static_cast<size_t>(last - first + 1), '\0');
    auto read = proc.read(hostBase + static_cast<uintptr_t>(first), host.data(), host.size());
    if (!read || *read != host.size()) return {};
    std::string out(length, '\0');
    for (size_t i = 0; i < length; ++i) out[i] = host[static_cast<size_t>(((offset + i) ^ swizzle) - first)];
    return out;
}

std::vector<uint64_t> ConsoleRam::scanBytes(ProcessHandle& proc, std::string_view bytes,
                                            const std::vector<uint64_t>* among, size_t limit) const {
    std::vector<uint64_t> hits;
    if (bytes.empty() || bytes.size() > 4096) return hits;
    if (among) {
        for (uint64_t address : *among)
            if (hits.size() < limit && readBytes(proc, address, bytes.size()) == bytes) hits.push_back(address);
        return hits;
    }
    // Word-aligned 1 MiB pieces read with enough of the next one for a match
    // that crosses the boundary, put in the console's order, then searched.
    constexpr uint64_t kPiece = 1 << 20;
    const uint64_t overlap = (bytes.size() + 3) & ~uint64_t(3);
    std::string host, console;
    for (uint64_t start = 0; start < size && hits.size() < limit; start += kPiece) {
        const uint64_t count = std::min<uint64_t>(kPiece + overlap, size - start);
        host.resize(static_cast<size_t>(count));
        auto read = proc.read(hostBase + start, host.data(), host.size());
        if (!read || *read != host.size()) continue;
        console.resize(host.size());
        for (size_t i = 0; i < host.size(); ++i) {
            const size_t from = i ^ swizzle;
            console[i] = from < host.size() ? host[from] : '\0';
        }
        const uint64_t end = std::min<uint64_t>(kPiece, count);
        for (size_t at = console.find(bytes); at != std::string::npos && at < end && hits.size() < limit;
             at = console.find(bytes, at + 1))
            if (at + bytes.size() <= count) hits.push_back(consoleBase + start + at);
    }
    return hits;
}

std::optional<uint64_t> ConsoleRam::readValue(ProcessHandle& proc, uint64_t address, size_t length) const {
    if (length != 1 && length != 2 && length != 4 && length != 8) return std::nullopt;
    const auto parts = pieces(*this, address, length);
    if (parts.empty()) return std::nullopt;
    uint64_t value = 0;
    for (const auto& [at, n] : parts) {
        uint64_t piece = 0;
        auto read = proc.read(*hostAddress(at, n), &piece, n);
        if (!read || *read != n) return std::nullopt;
        if (!swizzle && bigEndianConsole && n > 1) piece = __builtin_bswap64(piece) >> (64 - 8 * n);
        if (parts.size() == 1) return piece;
        // Several pieces only on big-endian layouts: most significant first.
        value = (value << (8 * n)) | piece;
    }
    return value;
}

bool ConsoleRam::writeValue(ProcessHandle& proc, uint64_t address, size_t length, uint64_t value) const {
    if (length != 1 && length != 2 && length != 4 && length != 8) return false;
    const auto parts = pieces(*this, address, length);
    if (parts.empty()) return false;
    size_t shift = 8 * length;
    for (const auto& [at, n] : parts) {
        shift -= 8 * n;
        uint64_t piece = parts.size() == 1 ? value : (value >> shift) & ((n == 8) ? ~0ull : ((1ull << (8 * n)) - 1));
        if (!swizzle && bigEndianConsole && n > 1) piece = __builtin_bswap64(piece) >> (64 - 8 * n);
        auto written = proc.write(*hostAddress(at, n), &piece, n);
        if (!written || *written != n) return false;
    }
    return true;
}

std::expected<ConsoleScanQuery, std::string> parseConsoleScanQuery(std::string_view type, std::string_view text) {
    ConsoleScanQuery query;
    const std::string value(text);
    if (type == "string") {
        if (value.empty() || value.size() > 4096) return std::unexpected("the text is 1 to 4096 bytes");
        query.bytes = value;
        return query;
    }
    if (type == "bytes") {
        std::string digits;
        for (char c : value) if (!std::isspace(static_cast<unsigned char>(c))) digits += c;
        if (digits.empty() || digits.size() % 2 || digits.size() > 8192) return std::unexpected("bytes are hex pairs, such as 5A 12 FF");
        for (size_t i = 0; i < digits.size(); i += 2) {
            char* end = nullptr;
            const std::string pair = digits.substr(i, 2);
            const unsigned long byte = std::strtoul(pair.c_str(), &end, 16);
            if (*end) return std::unexpected("bytes are hex pairs, such as 5A 12 FF");
            query.bytes += static_cast<char>(byte);
        }
        return query;
    }
    char* end = nullptr;
    if (type == "f32" || type == "f64") {
        const double number = std::strtod(value.c_str(), &end);
        if (value.empty() || *end) return std::unexpected("enter a number, such as 100 or 2.5");
        if (type == "f32") {
            const float f = static_cast<float>(number);
            uint32_t bits;
            std::memcpy(&bits, &f, 4);
            query.length = 4, query.value = bits;
        } else {
            std::memcpy(&query.value, &number, 8);
            query.length = 8;
        }
        return query;
    }
    const size_t length = type == "u8" ? 1 : type == "u16" ? 2 : type == "u32" ? 4 : type == "u64" ? 8 : 0;
    if (!length) return std::unexpected("the type is u8, u16, u32, u64, f32, f64, string or bytes");
    const bool negative = !value.empty() && value[0] == '-';
    const uint64_t number = negative ? static_cast<uint64_t>(std::strtoll(value.c_str(), &end, 0))
                                     : std::strtoull(value.c_str(), &end, 0);
    if (value.empty() || *end) return std::unexpected("enter a whole number, such as 99 or 0x63");
    query.length = length;
    query.value = length == 8 ? number : number & ((1ull << (8 * length)) - 1);
    return query;
}

std::vector<uint64_t> scanConsoleRam(ProcessHandle& proc, const ConsoleRam& ram, const ConsoleScanQuery& query,
                                     const std::vector<uint64_t>* among, size_t limit) {
    return query.length ? ram.scan(proc, query.length, query.value, among, limit)
                        : ram.scanBytes(proc, query.bytes, among, limit);
}

uint64_t canonicalConsoleAddress(std::string_view console, uint64_t address) {
    // The address an emulator's viewer, or the game's own pointer, may use for
    // the same byte: a cached or uncached mirror of the RAM.
    if (console == "Nintendo 64" || console == "PlayStation") return (address & 0x1FFFFFFF) | 0x80000000;
    // The GameCube's and the Wii's RAM also answers uncached (0xC0000000) and by
    // its physical address (from 0).
    if (console == "GameCube / Wii") return (address & 0x1FFFFFFF) | 0x80000000;
    if (console == "Dreamcast") return address & 0x1FFFFFFF;
    // The Saturn's work RAM and the 32X's SDRAM also answer cache-through, at 0x20000000 above.
    if (console == "Sega Saturn" || console == "Sega 32X") return address & 0x0FFFFFFF;
    if (console == "PSP") return address & 0x3FFFFFFF;
    // The PlayStation 2's 32 MiB also answer at 0x20000000 (uncached) and
    // 0x80000000 and 0xA0000000 (kernel); a raw code's address is the low part.
    if (console == "PlayStation 2") return address & 0x01FFFFFF;
    return address;
}

const ConsoleRam& consoleRamAt(const std::vector<ConsoleRam>& regions, uint64_t address) {
    for (const auto& ram : regions)
        if (ram.containsConsole(canonicalConsoleAddress(ram.console, address), 1)) return ram;
    return regions.front();
}

std::string consoleRamSymbol(size_t index) {
    return index == 0 ? std::string("CONSOLE_RAM") : "CONSOLE_RAM_" + std::to_string(index + 1);
}

unsigned consolePointerSize(const ConsoleRam& ram) {
    return ram.console == "NES" || ram.console == "SNES" || ram.console == "Game Boy" || ram.console == "PC Engine" ||
                   ram.console == "Commodore 64" || ram.console == "Atari 2600"
               ? 2
               : 4;
}

namespace {
// The console address a pointer value of the game names, or nullopt when it
// cannot name a byte of this RAM.
std::optional<uint64_t> pointerTarget(const ConsoleRam& ram, uint64_t value) {
    uint64_t address = value;
    if (ram.console == "SNES") address = 0x7E0000 | value;   // a near pointer into the WRAM bank
    else if (ram.console == "PC Engine") {
        if (value < 0x2000 || value >= 0x4000) return std::nullopt;   // RAM is seen at $2000-$3FFF
        address = 0x1F0000 + (value - 0x2000);
    } else if (ram.console == "DOS PC") {
        address = ((value >> 16) << 4) + (value & 0xFFFF);   // a real-mode far pointer, segment:offset
    } else {
        address = canonicalConsoleAddress(ram.console, value);
    }
    if (!ram.containsConsole(address, 1)) return std::nullopt;
    return address;
}

uint64_t pointerValue(const ConsoleRam& ram, const unsigned char* bytes, unsigned size) {
    uint64_t v = 0;
    for (unsigned i = 0; i < size; ++i) v = ram.bigEndianConsole ? (v << 8) | bytes[i] : v | (uint64_t(bytes[i]) << (8 * i));
    return v;
}
}  // namespace

std::vector<ConsolePointerPath> consolePointerScan(ProcessHandle& proc, const ConsoleRam& ram, uint64_t target,
                                                   unsigned depth, uint64_t maxOffset, size_t limit) {
    std::vector<ConsolePointerPath> paths;
    if (!depth || depth > 4 || !ram.containsConsole(target, 1) || ram.size > (64ull << 20)) return paths;
    const unsigned size = consolePointerSize(ram);
    // The RAM in the console's byte order (unreadable pieces as zeros), then
    // every aligned pointer that names a byte of it, sorted by what it names.
    std::string bytes(static_cast<size_t>(ram.size), '\0');
    constexpr uint64_t kPiece = 1 << 20;
    for (uint64_t at = 0; at < ram.size; at += kPiece) {
        const std::string piece = ram.readBytes(proc, ram.consoleBase + at, static_cast<size_t>(std::min(kPiece, ram.size - at)));
        if (!piece.empty()) bytes.replace(static_cast<size_t>(at), piece.size(), piece);
    }
    struct Pointer { uint64_t names; uint64_t at; };
    std::vector<Pointer> pointers;
    for (uint64_t at = 0; at + size <= ram.size; at += size) {
        const uint64_t value = pointerValue(ram, reinterpret_cast<const unsigned char*>(bytes.data()) + at, size);
        if (!value) continue;
        if (auto names = pointerTarget(ram, value)) pointers.push_back({*names, ram.consoleBase + at});
    }
    std::sort(pointers.begin(), pointers.end(), [](const Pointer& a, const Pointer& b) { return a.names < b.names; });
    // Backwards from the target, one level of pointers at a time: a node is a
    // pointer's place, the offset added to what it names, and its child.
    struct Node { uint64_t at; uint64_t offset; int child; };
    std::vector<Node> nodes;
    std::vector<int> frontier = {-1};   // -1: the target itself
    constexpr size_t kMaxNodes = 200000;
    for (unsigned level = 0; level < depth && !frontier.empty() && paths.size() < limit; ++level) {
        std::vector<int> next;
        for (int child : frontier) {
            const uint64_t want = child < 0 ? target : nodes[static_cast<size_t>(child)].at;
            const uint64_t low = want > maxOffset ? want - maxOffset : 0;
            auto it = std::lower_bound(pointers.begin(), pointers.end(), low,
                                       [](const Pointer& p, uint64_t v) { return p.names < v; });
            for (; it != pointers.end() && it->names <= want && nodes.size() < kMaxNodes; ++it) {
                nodes.push_back({it->at, want - it->names, child});
                const int id = static_cast<int>(nodes.size() - 1);
                next.push_back(id);
                if (paths.size() < limit) {
                    ConsolePointerPath path;
                    path.base = it->at;
                    for (int n = id; n >= 0; n = nodes[static_cast<size_t>(n)].child)
                        path.offsets.push_back(nodes[static_cast<size_t>(n)].offset);
                    paths.push_back(std::move(path));
                }
            }
        }
        frontier = std::move(next);
    }
    return paths;
}

std::optional<uint64_t> resolveConsolePointerPath(ProcessHandle& proc, const ConsoleRam& ram, const ConsolePointerPath& path) {
    const unsigned size = consolePointerSize(ram);
    uint64_t address = path.base;
    for (uint64_t offset : path.offsets) {
        const std::string bytes = ram.readBytes(proc, address, size);
        if (bytes.size() != size) return std::nullopt;
        const auto names = pointerTarget(ram, pointerValue(ram, reinterpret_cast<const unsigned char*>(bytes.data()), size));
        if (!names) return std::nullopt;
        address = *names + offset;
        if (!ram.containsConsole(address, 1)) return std::nullopt;
    }
    return address;
}

std::string formatConsolePointerPath(const ConsolePointerPath& path) {
    char text[32];
    std::snprintf(text, sizeof text, "0x%llX", (unsigned long long)path.base);
    std::string out = std::string(path.offsets.size(), '[') + text;
    for (uint64_t offset : path.offsets) {
        std::snprintf(text, sizeof text, "]+0x%llX", (unsigned long long)offset);
        out += text;
    }
    return out;
}

std::optional<ConsolePointerPath> parseConsolePointerPath(std::string_view text) {
    // [[0x80123450]+0x10]+0x4: n opening brackets, the base, then n "]+offset".
    ConsolePointerPath path;
    size_t i = 0, open = 0;
    while (i < text.size() && text[i] == '[') ++open, ++i;
    if (!open || open > 8) return std::nullopt;
    auto number = [&](uint64_t& out) {
        const size_t start = i;
        if (text.substr(i, 2) == "0x" || text.substr(i, 2) == "0X") i += 2;
        const size_t digits = i;
        while (i < text.size() && std::isxdigit(static_cast<unsigned char>(text[i]))) ++i;
        if (i == digits || i - digits > 16) return false;
        out = std::strtoull(std::string(text.substr(digits, i - digits)).c_str(), nullptr, 16);
        return i > start;
    };
    if (!number(path.base)) return std::nullopt;
    for (size_t level = 0; level < open; ++level) {
        if (i >= text.size() || text[i] != ']') return std::nullopt;
        ++i;
        uint64_t offset = 0;
        if (i < text.size() && text[i] == '+') { ++i; if (!number(offset)) return std::nullopt; }
        path.offsets.push_back(offset);
    }
    if (i != text.size()) return std::nullopt;
    return path;
}

const std::vector<ConsoleLayout>& knownConsoleLayouts() {
    static const std::vector<ConsoleLayout> layouts = {
        {"NES", "RAM", 0x0000, 0x800, 0, false},
        {"SNES", "WRAM", 0x7E0000, 0x20000, 0, false},
        {"Nintendo 64", "RDRAM", 0x80000000, 8u << 20, 3, true},
        {"Game Boy", "WRAM", 0xC000, 0x2000, 0, false},
        {"Game Boy Advance", "EWRAM", 0x02000000, 0x40000, 0, false},
        {"Nintendo DS", "main RAM", 0x02000000, 4u << 20, 0, false},
        {"Mega Drive", "68K RAM", 0xFF0000, 0x10000, 1, true},
        {"PC Engine", "RAM", 0x1F0000, 0x2000, 0, false},
        {"PlayStation", "main RAM", 0x80000000, 2u << 20, 0, false},
        {"PSP", "RAM", 0x08000000, 32u << 20, 0, false},
        {"PlayStation 2", "main RAM", 0x00000000, 32u << 20, 0, false},
        {"Dreamcast", "system RAM", 0x0C000000, 16u << 20, 0, false},
        {"Sega Saturn", "high work RAM", 0x06000000, 1u << 20, 1, true},
        {"Sega 32X", "SDRAM", 0x06000000, 0x40000, 1, true},
        {"DOS PC", "conventional and upper memory", 0x0, 1u << 20, 0, false},
        {"Master System", "RAM (also Game Gear)", 0xC000, 0x2000, 0, false},
        {"Neo Geo Pocket", "RAM", 0x4000, 0x3000, 0, false},
        {"WonderSwan", "RAM", 0x0000, 0x10000, 0, false},
        {"Virtual Boy", "WRAM", 0x05000000, 0x10000, 0, false},
        {"ColecoVision", "RAM", 0x6000, 0x400, 0, false},
        {"Atari 2600", "RAM", 0x80, 0x80, 0, false},
        {"Atari Lynx", "RAM", 0x0000, 0x10000, 0, false},
        {"Commodore 64", "RAM", 0x0000, 0x10000, 0, false},
        // Hatari keeps ST RAM in the console's byte order; the first MiB (an ST of 1 MiB).
        {"Atari ST", "ST RAM", 0x000000, 1u << 20, 0, true},
        // UAE (FS-UAE, WinUAE) keeps chip RAM in the Amiga's byte order too; an A500's 512 KiB.
        {"Amiga", "chip RAM", 0x000000, 512u << 10, 0, true},
    };
    return layouts;
}

std::expected<ConsoleRam, std::string> placeConsoleRam(ProcessHandle& proc, std::string_view console, uint64_t consoleAddress,
                                                       uintptr_t hostAddress, int swizzle) {
    const ConsoleLayout* layout = nullptr;
    for (const auto& known : knownConsoleLayouts())
        if (known.console == console) layout = &known;
    if (!layout) return std::unexpected("unknown console \"" + std::string(console) + "\"");
    if (swizzle != -1 && swizzle != 0 && swizzle != 1 && swizzle != 3) return std::unexpected("the swizzle is 0, 1 or 3");
    consoleAddress = canonicalConsoleAddress(console, consoleAddress);
    ConsoleRam ram;
    ram.console = std::string(layout->console);
    ram.region = std::string(layout->region);
    ram.source = "placed by a known address";
    ram.size = layout->size;
    ram.consoleBase = layout->consoleBase;
    ram.swizzle = swizzle == -1 ? layout->swizzle : static_cast<unsigned>(swizzle);
    ram.bigEndianConsole = layout->bigEndianConsole;
    if (!ram.containsConsole(consoleAddress, 1)) {
        char text[160];
        std::snprintf(text, sizeof text, "0x%llx is outside the %s %s (0x%llx-0x%llx)", (unsigned long long)consoleAddress,
                      ram.console.c_str(), ram.region.c_str(), (unsigned long long)ram.consoleBase,
                      (unsigned long long)(ram.consoleBase + ram.size - 1));
        return std::unexpected(text);
    }
    const uint64_t offset = (consoleAddress - ram.consoleBase) & ~uint64_t(ram.swizzle);
    if (hostAddress < offset) return std::unexpected("the host address is below the console RAM's start");
    ram.hostBase = hostAddress - static_cast<uintptr_t>(offset);
    uint8_t probe = 0;
    for (const uintptr_t at : {ram.hostBase, ram.hostBase + static_cast<uintptr_t>(ram.size - 1)}) {
        auto read = proc.read(at, &probe, 1);
        if (!read || *read != 1)
            return std::unexpected("the emulator has no readable memory where the console RAM would " +
                                   std::string(at == ram.hostBase ? "start" : "end") +
                                   ": check both addresses and the console");
    }
    return ram;
}

std::optional<LibretroCoreLayout> libretroCoreLayout(std::string_view moduleName, size_t ramSize, size_t videoRamSize) {
    const auto slash = moduleName.find_last_of('/');
    if (slash != std::string_view::npos) moduleName.remove_prefix(slash + 1);
    const auto end = moduleName.find("_libretro");
    if (end == std::string_view::npos) return std::nullopt;
    const std::string_view core = moduleName.substr(0, end);
    // RETRO_MEMORY_SYSTEM_RAM of each core: where the console sees it and how
    // the core stores it. Cheat codes and tables use these console addresses.
    static const struct { std::string_view core; LibretroCoreLayout layout; } known[] = {
        {"snes9x", {"SNES", 0x7E0000, 0, false}},
        {"snes9x2010", {"SNES", 0x7E0000, 0, false}},
        {"bsnes", {"SNES", 0x7E0000, 0, false}},
        {"bsnes_hd_beta", {"SNES", 0x7E0000, 0, false}},
        {"bsnes_mercury_accuracy", {"SNES", 0x7E0000, 0, false}},
        {"bsnes_mercury_balanced", {"SNES", 0x7E0000, 0, false}},
        {"bsnes_mercury_performance", {"SNES", 0x7E0000, 0, false}},
        {"mesen-s", {"SNES", 0x7E0000, 0, false}},
        {"mupen64plus_next", {"Nintendo 64", 0x80000000, 3, true}},
        // Dolphin as a core: MEM1 as the console keeps it, big-endian bytes.
        {"dolphin", {"GameCube / Wii", 0x80000000, 0, true}},
        {"parallel_n64", {"Nintendo 64", 0x80000000, 3, true}},
        {"genesis_plus_gx", {"Mega Drive", 0xFF0000, 1, true}},
        {"genesis_plus_gx_wide", {"Mega Drive", 0xFF0000, 1, true}},
        {"picodrive", {"Mega Drive", 0xFF0000, 1, true}},
        {"mgba", {"Game Boy Advance", 0x02000000, 0, false}},
        {"vba_next", {"Game Boy Advance", 0x02000000, 0, false}},
        {"gpsp", {"Game Boy Advance", 0x02000000, 0, false}},
        {"gambatte", {"Game Boy", 0xC000, 0, false}},
        {"sameboy", {"Game Boy", 0xC000, 0, false}},
        {"melonds", {"Nintendo DS", 0x02000000, 0, false}},
        {"desmume", {"Nintendo DS", 0x02000000, 0, false}},
        {"ppsspp", {"PSP", 0x08000000, 0, false}},
        // Play! runs a PlayStation 2 program without a BIOS and gives its main
        // RAM from console address 0 (checked in the emulator container).
        {"play", {"PlayStation 2", 0x00000000, 0, false}},
        {"mednafen_psx", {"PlayStation", 0x80000000, 0, false}},
        {"mednafen_psx_hw", {"PlayStation", 0x80000000, 0, false}},
        {"swanstation", {"PlayStation", 0x80000000, 0, false}},
        {"pcsx_rearmed", {"PlayStation", 0x80000000, 0, false}},
        {"flycast", {"Dreamcast", 0x0C000000, 0, false}},
        // Yabause and Kronos give the Saturn's high work RAM, stored as the
        // Mega Drive cores store theirs: big-endian words, bytes swapped in each.
        {"yabause", {"Sega Saturn", 0x06000000, 1, true}},
        {"kronos", {"Sega Saturn", 0x06000000, 1, true}},
        {"nestopia", {"NES", 0x0000, 0, false}},
        {"fceumm", {"NES", 0x0000, 0, false}},
        {"mesen", {"NES", 0x0000, 0, false}},
        {"mednafen_pce_fast", {"PC Engine", 0x1F0000, 0, false}},
        // More cores of the consoles above.
        {"snes9x2002", {"SNES", 0x7E0000, 0, false}},
        {"snes9x2005", {"SNES", 0x7E0000, 0, false}},
        {"snes9x2005_plus", {"SNES", 0x7E0000, 0, false}},
        {"mednafen_snes", {"SNES", 0x7E0000, 0, false}},
        {"mednafen_supafaust", {"SNES", 0x7E0000, 0, false}},
        {"quicknes", {"NES", 0x0000, 0, false}},
        {"vbam", {"Game Boy Advance", 0x02000000, 0, false}},
        {"mednafen_gba", {"Game Boy Advance", 0x02000000, 0, false}},
        {"meteor", {"Game Boy Advance", 0x02000000, 0, false}},
        {"gearboy", {"Game Boy", 0xC000, 0, false}},
        {"tgbdual", {"Game Boy", 0xC000, 0, false}},
        {"melondsds", {"Nintendo DS", 0x02000000, 0, false}},
        {"desmume2015", {"Nintendo DS", 0x02000000, 0, false}},
        {"noods", {"Nintendo DS", 0x02000000, 0, false}},
        {"blastem", {"Mega Drive", 0xFF0000, 1, true}},
        {"mednafen_pce", {"PC Engine", 0x1F0000, 0, false}},
        {"mednafen_supergrafx", {"PC Engine", 0x1F0000, 0, false}},
        {"geargrafx", {"PC Engine", 0x1F0000, 0, false}},
        // Consoles with one byte-wide RAM, so nothing depends on how a core orders its words.
        {"smsplus", {"Master System", 0xC000, 0, false}},
        {"gearsystem", {"Master System", 0xC000, 0, false}},
        {"mednafen_ngp", {"Neo Geo Pocket", 0x4000, 0, false}},
        {"race", {"Neo Geo Pocket", 0x4000, 0, false}},
        {"mednafen_wswan", {"WonderSwan", 0x0000, 0, false}},
        {"mednafen_vb", {"Virtual Boy", 0x05000000, 0, false}},
        {"gearcoleco", {"ColecoVision", 0x6000, 0, false}},
        {"stella", {"Atari 2600", 0x80, 0, false}},
        {"stella2014", {"Atari 2600", 0x80, 0, false}},
        {"handy", {"Atari Lynx", 0x0000, 0, false}},
        {"mednafen_lynx", {"Atari Lynx", 0x0000, 0, false}},
    };
    // A core that runs more than one console says which by the size of its RAM.
    const bool sega = core == "genesis_plus_gx" || core == "genesis_plus_gx_wide" || core == "picodrive";
    if (sega && ramSize == 0x2000) return LibretroCoreLayout{"Master System", 0xC000, 0, false};
    if (core == "mgba" && ramSize != 0 && ramSize <= 0x8000 && videoRamSize != kGbaVideoRamSize)
        return LibretroCoreLayout{"Game Boy", 0xC000, 0, false};
    for (const auto& entry : known)
        if (entry.core == core) return entry.layout;
    return std::nullopt;
}

}  // namespace ce
