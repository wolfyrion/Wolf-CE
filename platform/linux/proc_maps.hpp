#pragma once
/// One line of /proc/<pid>/maps:
///   start-end perms offset dev inode [path]
/// The first five fields are separated by runs of blanks; the path is the
/// rest of the line, kept as it is (the kernel pads before it, never after,
/// so a trailing space belongs to the file name).

#include <vector>
#include <utility>
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>

namespace ce::os {

struct ProcMapsLine {
    uint64_t start = 0;
    uint64_t end = 0;
    std::string_view perms;    // "rwxp"
    uint64_t offset = 0;       // 0 when the field is missing or not hex
    std::string_view device;   // "fd:01"
    uint64_t inode = 0;
    std::string_view path;     // empty for an anonymous mapping
};

/// nullopt when the address range does not parse or ends before it starts.
/// The views point into `line`.
inline std::optional<ProcMapsLine> parseProcMapsLine(std::string_view line) {
    auto blank = [](char c) { return c == ' ' || c == '\t'; };
    size_t pos = 0;
    auto skipBlanks = [&] { while (pos < line.size() && blank(line[pos])) ++pos; };
    auto field = [&] {
        skipBlanks();
        const size_t begin = pos;
        while (pos < line.size() && !blank(line[pos])) ++pos;
        return line.substr(begin, pos - begin);
    };
    auto number = [](std::string_view text, uint64_t& value, int base) {
        const char* last = text.data() + text.size();
        auto [stop, error] = std::from_chars(text.data(), last, value, base);
        return !text.empty() && error == std::errc{} && stop == last;
    };
    const std::string_view range = field();
    ProcMapsLine out;
    out.perms = field();
    const std::string_view offset = field();
    out.device = field();
    const std::string_view inode = field();
    skipBlanks();
    out.path = line.substr(pos);
    const size_t dash = range.find('-');
    if (dash == std::string_view::npos || !number(range.substr(0, dash), out.start, 16) ||
        !number(range.substr(dash + 1), out.end, 16) || out.end < out.start)
        return std::nullopt;
    if (!number(offset, out.offset, 16)) out.offset = 0;
    if (!number(inode, out.inode, 10)) out.inode = 0;
    return out;
}


/// A device file's mapping (a GPU's /dev/dri/renderD128, /dev/nvidia*), as the
/// scanner's isDeviceMapping: /dev/zero (shared anonymous memory) and /dev/shm
/// files are ordinary memory.
inline bool deviceMappingPath(std::string_view path) {
    return path.starts_with("/dev/") && !path.starts_with("/dev/zero") && !path.starts_with("/dev/shm/");
}

/// Whether [address, address + size) starts and ends inside mappings of
/// `mapped` (sorted [begin, end) ranges). A read outside them is in memory
/// mapped after the list was taken, which may be a new device mapping.
inline bool coveredByMappings(const std::vector<std::pair<uintptr_t, uintptr_t>>& mapped, uintptr_t address, size_t size) {
    auto inside = [&](uintptr_t at) {
        auto it = std::upper_bound(mapped.begin(), mapped.end(), at,
                                   [](uintptr_t value, const std::pair<uintptr_t, uintptr_t>& range) { return value < range.second; });
        return it != mapped.end() && it->first <= at;
    };
    if (!size) return inside(address);
    const uintptr_t last = address + (size - 1) < address ? UINTPTR_MAX : address + (size - 1);
    return inside(address) && inside(last);
}

/// How many of `size` bytes from `address` lie before the first of `devices`
/// (sorted [begin, end) ranges): 0 when `address` is in one.
inline size_t lengthBeforeDevice(const std::vector<std::pair<uintptr_t, uintptr_t>>& devices, uintptr_t address, size_t size) {
    auto it = std::upper_bound(devices.begin(), devices.end(), address,
                               [](uintptr_t value, const std::pair<uintptr_t, uintptr_t>& range) { return value < range.second; });
    if (it == devices.end()) return size;
    if (it->first <= address) return 0;
    return it->first - address < size ? static_cast<size_t>(it->first - address) : size;
}

} // namespace ce::os
