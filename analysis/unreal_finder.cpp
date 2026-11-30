#include "analysis/unreal_finder.hpp"
#include "scanner/memory_scanner.hpp"   // isDeviceMapping
#include "platform/process_api.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <map>
#include <string>
#include <cstdio>
#include <cstring>

namespace ce {

namespace {

constexpr size_t kChunk = size_t(1) << 20;

struct Span { uintptr_t begin, end; };

// Readable memory, sorted, to reject a candidate pointer without a read.
class Readable {
public:
    explicit Readable(const std::vector<MemoryRegion>& regions) {
        for (const auto& region : regions)
            // Not GPU memory: a pointer into it is never a name or an object,
            // and reading it makes the driver fault buffers in, which can
            // crash a D3D12 game under Proton (Clair Obscur: Expedition 33).
            if (region.state == MemState::Committed && (region.protection & MemProt::Read) && region.size &&
                !isDeviceMapping(region))
                spans_.push_back({region.base, region.base + region.size});
        std::sort(spans_.begin(), spans_.end(), [](const Span& a, const Span& b) { return a.begin < b.begin; });
    }
    bool contains(uintptr_t address, size_t size) const {
        auto it = std::upper_bound(spans_.begin(), spans_.end(), address,
                                   [](uintptr_t value, const Span& span) { return value < span.begin; });
        if (it == spans_.begin()) return false;
        --it;
        return address >= it->begin && address + size <= it->end && address + size >= address;
    }
private:
    std::vector<Span> spans_;
};

// The writable, committed parts of `ranges` (or every writable region).
std::vector<Span> searchSpans(const std::vector<MemoryRegion>& regions, const UnrealFindOptions& options) {
    std::vector<Span> out;
    for (const auto& region : regions) {
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) ||
            !(region.protection & MemProt::Write) || !region.size || isDeviceMapping(region)) continue;
        const uintptr_t begin = region.base, end = region.base + region.size;
        if (options.ranges.empty()) { out.push_back({begin, end}); continue; }
        for (const auto& [rangeBegin, rangeEnd] : options.ranges) {
            const uintptr_t b = std::max(begin, rangeBegin), e = std::min(end, rangeEnd);
            if (b < e) out.push_back({b, e});
        }
    }
    return out;
}

bool matches(ProcessHandle& process, uintptr_t address, const char* text, size_t size) {
    char buffer[32] = {};
    auto read = process.read(address, buffer, size);
    return read && *read == size && std::memcmp(buffer, text, size) == 0;
}

// FNamePool's first block starts "None", "ByteProperty" (narrow, stride 2).
// A header holds the length above poolLengthShift and the wide flag in bit 0;
// the bits between are a hash of the lowercase name (UE 4.23+ and 5), so
// only the length, the flag and the text are compared.
bool namePoolBlock(ProcessHandle& process, uintptr_t block, const UnrealLayout& layout) {
    uint8_t first[2 + 4 + 2 + 12] = {};
    auto read = process.read(block, first, sizeof(first));
    if (!read || *read != sizeof(first)) return false;
    auto entry = [&](size_t at, size_t length, const char* text) {
        uint16_t header;
        std::memcpy(&header, first + at, 2);
        return (header & 1) == 0 && ((header >> layout.poolLengthShift) & 0x3FF) == length &&
               std::memcmp(first + at + 2, text, length) == 0;
    };
    return entry(0, 4, "None") && entry(6, 12, "ByteProperty");
}

// Scans `spans` for 8-byte-aligned slots for which `check` holds; the slot's
// address and the qword in it are passed. Stops at the first hit.
template <class Check>
std::optional<uintptr_t> scan(ProcessHandle& process, const std::vector<Span>& spans, size_t& budget, Check check,
                              const std::atomic<bool>* cancel = nullptr) {
    std::vector<uint8_t> buffer(kChunk);
    for (const auto& span : spans) {
        for (uintptr_t at = (span.begin + 7) & ~uintptr_t(7); at + 8 <= span.end && budget; ) {
            if (cancel && cancel->load(std::memory_order_relaxed)) return std::nullopt;
            const size_t size = std::min<size_t>({kChunk, span.end - at, budget});
            auto read = process.read(at, buffer.data(), size);
            if (!read || *read < 8) { at += size; budget -= std::min(budget, size); continue; }
            for (size_t offset = 0; offset + 8 <= *read; offset += 8) {
                uint64_t value;
                std::memcpy(&value, buffer.data() + offset, 8);
                if (value && check(at + offset, static_cast<uintptr_t>(value))) return at + offset;
            }
            at += *read;
            budget -= std::min(budget, *read);
        }
    }
    return std::nullopt;
}

} // namespace

std::optional<UnrealGlobals> findUnrealGlobals(ProcessHandle& process, const UnrealFindOptions& options) {
    if (!process.is64bit()) return std::nullopt;   // UE 4.23+ and 5 ship 64-bit only; the layouts here are 64-bit
    const auto regions = process.queryRegions();
    const Readable readable(regions);
    const auto spans = searchSpans(regions, options);
    size_t budget = options.maxBytes;
    UnrealGlobals found;

    // GNames. A slot holding Blocks[0] is at pool + poolBlocks; one holding
    // chunk 0 of a TNameEntryArray is the array itself. Another global can
    // point at the same block, so a few candidates are kept and GObjects
    // decides between them.
    const UnrealLayout pool = UnrealLayout::namePool(), array = UnrealLayout::nameArray();
    std::vector<std::pair<uintptr_t, UnrealLayout>> names;
    // Whether `chunk` is chunk 0 of a TNameEntryArray: its first two entries
    // are None and ByteProperty. FNameEntry is { int32 Index; FNameEntry*
    // HashNext; text } in most builds, but { HashNext; int32 Index; text }
    // packed in some 4.2x ones (Remnant: From the Ashes): the layout that
    // reads gives where the text and the index are.
    auto nameChunk = [&](uintptr_t chunk) -> std::optional<UnrealLayout> {
        if ((chunk & 7) || !readable.contains(chunk, 16)) return std::nullopt;
        uint64_t entries[2] = {};
        auto read = process.read(chunk, entries, sizeof(entries));
        if (!read || *read != sizeof(entries) || !entries[0] || !entries[1]) return std::nullopt;
        // Days Gone (a modified 4.11) keeps two more bytes before the text.
        for (const auto& [index, text] : {std::pair<uint32_t, uint32_t>{0, 0x10}, {8, 0xC}, {0, 0x12}}) {
            if (readable.contains(entries[0], text + 5) && readable.contains(entries[1], text + 13) &&
                matches(process, entries[0] + text, "None", 5) && matches(process, entries[1] + text, "ByteProperty", 13)) {
                UnrealLayout layout = array;
                layout.arrayEntryIndex = index;
                layout.arrayEntryText = text;
                return layout;
            }
        }
        return std::nullopt;
    };
    auto known = [&](uintptr_t address) {
        return std::any_of(names.begin(), names.end(), [&](const auto& n) { return n.first == address; });
    };
    scan(process, spans, budget, [&](uintptr_t slot, uintptr_t value) {
        if ((value & 1) == 0 && slot >= pool.poolBlocks && readable.contains(value, 20) &&
            namePoolBlock(process, value, pool)) {
            uint32_t current[2] = {};   // CurrentBlock, CurrentByteCursor
            auto read = process.read(slot - pool.poolBlocks + 8, current, sizeof(current));
            if (read && *read == sizeof(current) && current[0] < pool.poolMaxBlocks)
                names.push_back({slot - pool.poolBlocks, pool});
        } else if ((value & 7) == 0 && readable.contains(value, 16)) {
            if (auto layout = nameChunk(value)) {
                if (!known(slot)) names.push_back({slot, *layout});
            } else {
                // UE 4.22 and older keep only a pointer to the array in the
                // game module (FName::GetNames allocates it on first use), so
                // the module holds a slot pointing at the array, whose first
                // slot points at chunk 0. Without this the array is found only
                // by searching all writable memory, which is slow and large.
                uint64_t chunk = 0;
                auto read = process.read(value, &chunk, sizeof(chunk));
                if (read && *read == sizeof(chunk) && chunk && !known(value))
                    if (auto layout = nameChunk(static_cast<uintptr_t>(chunk))) names.push_back({value, *layout});
            }
        }
        return names.size() >= 8;
    }, options.cancel);
    if (options.cancel && options.cancel->load()) return std::nullopt;

    // GObjects: the slot holding the chunk table is at objects + objectsChunks.
    // A name array comes with a chunked object array (4.20 to 4.22) or with
    // the flat one of older engines: both are tried.
    std::vector<std::pair<uintptr_t, UnrealLayout>> candidates;
    for (const auto& [namesAddress, layout] : names) {
        candidates.push_back({namesAddress, layout});
        if (layout.names == UnrealNameTable::NameArray) {
            UnrealLayout flat = layout;
            flat.objectsFlat = true;
            flat.objectsCount = 0x1C;   // Objects at 0x10, MaxElements at 0x18, NumElements at 0x1C
            candidates.push_back({namesAddress, flat});
            flat.objectItemSize = 0x10;  // 4.11: UObject*, flags and cluster in one int32, SerialNumber
            candidates.push_back({namesAddress, flat});
        }
    }
    for (const auto& [namesAddress, layout] : candidates) {
        size_t objectBudget = options.maxBytes;
        auto objects = scan(process, spans, objectBudget, [&](uintptr_t slot, uintptr_t value) {
            if ((value & 7) || slot < layout.objectsChunks || !readable.contains(value, 8)) return false;
            const uintptr_t candidate = slot - layout.objectsChunks;
            int32_t counts[2] = {};   // MaxElements, NumElements
            auto read = process.read(candidate + layout.objectsCount - 4, counts, sizeof(counts));
            if (!read || *read != sizeof(counts) || counts[1] < 1 || counts[0] < counts[1] || counts[1] > (1 << 26))
                return false;
            UnrealReader reader(process, namesAddress, candidate, layout);
            auto first = reader.objectAt(0);
            if (!first || !*first) return false;
            auto object = reader.object(*first);
            if (!object || object->path != "/Script/CoreUObject" || object->className != "Package") return false;
            // The item size is right when the next slot is an object too (a
            // wrong one lands in the middle of an item).
            if (layout.objectsFlat && counts[1] > 1) {
                auto second = reader.objectAt(1);
                if (!second || !*second || !reader.object(*second)) return false;
            }
            found = {namesAddress, candidate, layout, counts[1]};
            return true;
        }, options.cancel);
        if (options.cancel && options.cancel->load()) return std::nullopt;
        if (objects) {
            refineUnrealLayout(process, found);   // 4.22 to 4.24 differ from both presets
            return found;
        }
    }
    return std::nullopt;
}

std::optional<std::pair<int, int>> parseUnrealVersion(const std::string& branch) {
    // The release number after the last '-' that is followed by "<digit>.<digit>".
    for (size_t at = branch.find('-'); at != std::string::npos; at = branch.find('-', at + 1)) {
        int major = 0, minor = 0, used = 0;
        if (std::sscanf(branch.c_str() + at + 1, "%d.%d%n", &major, &minor, &used) == 2 && used > 2 &&
            (major == 4 || major == 5) && minor >= 0 && minor < 100)
            return std::make_pair(major, minor);
    }
    return std::nullopt;
}

std::optional<std::string> refineUnrealLayout(ProcessHandle& process, UnrealGlobals& globals,
                                              const std::optional<std::string>& version) {
    UnrealReader reader(process, globals.names, globals.objects, globals.layout);
    auto first = [&](const char* fullName) -> uintptr_t {
        auto found = reader.findObjects(fullName, 1);
        return found.empty() ? 0 : found.front().address;
    };
    auto pointerAt = [&](uintptr_t address) -> uintptr_t {
        uintptr_t value = 0;
        auto read = process.read(address, &value, sizeof(value));
        return read && *read == sizeof(value) ? value : 0;
    };
    UnrealLayout layout = globals.layout;
    bool decided = false;
    const uintptr_t structClass = first("Class /Script/CoreUObject.Struct");
    const uintptr_t fieldClass = first("Class /Script/CoreUObject.Field");
    if (structClass && fieldClass) {
        for (uint32_t super : {0x40u, 0x30u}) {
            if (pointerAt(structClass + super) != fieldClass) continue;
            layout.setStructBase(super);
            decided = true;
            break;
        }
    }
    // FField properties: Actor's ChildProperties is an FField whose class is
    // a ...Property and whose name reads. Before 4.25 that slot holds
    // PropertiesSize and MinAlignment, two small int32s. Its Owner is Actor
    // itself: Actor | 1 there means the slim, tagged FFieldVariant.
    const uintptr_t actor = layout.names == UnrealNameTable::NamePool ? first("Class /Script/Engine.Actor") : 0;
    auto fieldProperties = [&](const UnrealLayout& base) -> std::optional<UnrealLayout> {
        UnrealLayout candidate = base;
        const uintptr_t field = actor ? pointerAt(actor + candidate.structChildProperties) : 0;
        if (!field) return std::nullopt;
        candidate.setSlimFieldOwner(pointerAt(field + 0x10) == (actor | 1));
        UnrealReader probe(process, globals.names, globals.objects, candidate);
        const uintptr_t cls = pointerAt(field + candidate.fieldClass);
        auto clsName = cls ? probe.nameAt(cls) : std::nullopt;
        auto fieldName = probe.nameAt(field + candidate.fieldName);
        if (!clsName || !fieldName || clsName->size() <= 8 || clsName->compare(clsName->size() - 8, 8, "Property") != 0)
            return std::nullopt;
        candidate.childProperties = true;
        return candidate;
    };
    if (decided) {
        layout.childProperties = false;
        if (layout.names == UnrealNameTable::NamePool) {
            if (actor) {
                if (auto found = fieldProperties(layout)) layout = *found;
            } else {
                layout.childProperties = layout.structSuper == 0x40;   // no Actor: assume the newer engine
            }
        }
    } else if (auto parsed = version ? parseUnrealVersion(*version) : std::nullopt) {
        const UnrealLayout known = UnrealLayout::forVersion(parsed->first, parsed->second);
        layout.childProperties = known.childProperties;
        layout.setStructBase(known.structSuper);
        if (layout.childProperties)
            if (auto found = fieldProperties(layout)) layout = *found;
        decided = true;
    } else if (layout.childProperties) {
        // Neither Class Struct nor a branch string: Actor's first property
        // still tells the FField layout.
        if (auto found = fieldProperties(layout)) { layout = *found; decided = true; }
    }
    if (!decided) return std::nullopt;
    // UProperty: the oldest engines here (4.11, Days Gone) keep 12 more bytes
    // before Offset_Internal, and 8 more before what follows UProperty.
    // FVector's X, Y and Z are floats at 0, 4 and 8 in every engine: the
    // place where those numbers read is Offset_Internal.
    if (!layout.childProperties) {
        if (const uintptr_t vector = first("ScriptStruct /Script/CoreUObject.Vector")) {
            for (uint32_t offset : {0x44u, 0x50u}) {
                uint32_t seen = 0;
                uintptr_t child = pointerAt(vector + layout.structChildren);
                for (int i = 0; i < 3 && child; ++i, child = pointerAt(child + layout.uFieldNext)) {
                    int32_t value = -1;
                    auto read = process.read(child + offset, &value, sizeof(value));
                    if (read && *read == sizeof(value) && (value == 0 || value == 4 || value == 8)) seen |= 1u << (value / 4);
                }
                if (seen != 7) continue;
                const uint32_t more = offset - 0x44 == 0 ? 0 : 8;
                layout.uPropertyOffset = offset;
                layout.uBoolProperty = layout.uPropertyTarget = layout.uPropertyInner = 0x70 + more;
                break;
            }
        }
    }
    globals.layout = layout;
    std::string era = layout.childProperties && layout.slimFieldOwner ? "UE 5 UStruct, FProperty (tagged FField owner)"
                    : layout.childProperties ? "UE 4.25+ / 5 UStruct, FProperty"
                    : layout.structSuper == 0x40 ? "UE 4.22 to 4.24 UStruct, UProperty"
                                                 : "UE 4.21 or older UStruct, UProperty";
    globals.layoutEra = era;
    return era;
}

std::vector<std::pair<uintptr_t, uintptr_t>> unrealModuleRanges(ProcessHandle& proc, const char* module) {
    const pid_t pid = proc.pid();
    auto regions = proc.queryRegions();
    std::sort(regions.begin(), regions.end(), [](const MemoryRegion& a, const MemoryRegion& b) { return a.base < b.base; });
    auto endsWith = [](const std::string& text, const std::string& tail) {
        return text.size() >= tail.size() && text.compare(text.size() - tail.size(), tail.size(), tail) == 0;
    };
    std::string path;
    if (module) {
        for (const auto& region : regions)
            if (!region.path.empty() && (endsWith(region.path, std::string("/") + module) || region.path == module)) { path = region.path; break; }
    } else {
        std::error_code ec;
        path = std::filesystem::read_symlink("/proc/" + std::to_string(pid) + "/exe", ec).string();
        const std::string base = std::filesystem::path(path).filename().string();
        if (ec || base.rfind("wine", 0) == 0 || base.rfind("proton", 0) == 0) {
            std::map<std::string, size_t> exeSizes;
            for (const auto& region : regions) {
                std::string lower = region.path;
                std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                if (endsWith(lower, ".exe")) exeSizes[region.path] += region.size;
            }
            size_t best = 0;
            path.clear();
            for (const auto& [exe, size] : exeSizes) {
                std::string lower = exe;
                std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
                const size_t score = size + (endsWith(lower, "-shipping.exe") ? (size_t(1) << 40) : 0);
                if (score > best) { best = score; path = exe; }
            }
        }
    }
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    if (path.empty()) return ranges;
    for (size_t i = 0; i < regions.size(); ++i) {
        if (regions[i].path != path) continue;
        uintptr_t end = regions[i].base + regions[i].size;
        // The anonymous mappings that follow without a gap, up to 512 MiB.
        for (size_t j = i + 1; j < regions.size() && regions[j].path.empty() && regions[j].base == end &&
                               end - regions[i].base < (size_t(512) << 20); ++j)
            end = regions[j].base + regions[j].size;
        ranges.push_back({regions[i].base, end});
    }
    return ranges;
}

std::optional<UnrealGlobals> findUnrealGlobalsInGame(ProcessHandle& process, const char* module, bool searchAllMemory) {
    UnrealFindOptions options;
    options.ranges = unrealModuleRanges(process, module);
    // No game module: an empty range list would mean all writable memory.
    if (options.ranges.empty() && !searchAllMemory) return std::nullopt;
    if (auto found = findUnrealGlobals(process, options)) return found;
    if (options.ranges.empty() || !searchAllMemory) return std::nullopt;
    options.ranges.clear();
    return findUnrealGlobals(process, options);
}

std::optional<std::string> unrealEngineVersion(ProcessHandle& process,
                                               const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                               size_t maxBytes) {
    static const char16_t kStart[] = u"++UE";
    const size_t startBytes = 4 * sizeof(char16_t);
    std::vector<Span> spans;
    for (const auto& region : process.queryRegions()) {
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) || !region.size ||
            isDeviceMapping(region)) continue;
        const uintptr_t begin = region.base, end = region.base + region.size;
        if (ranges.empty()) {
            if (region.type == MemType::Image) spans.push_back({begin, end});
            continue;
        }
        for (const auto& [rangeBegin, rangeEnd] : ranges) {
            const uintptr_t b = std::max(begin, rangeBegin), e = std::min(end, rangeEnd);
            if (b < e) spans.push_back({b, e});
        }
    }
    std::vector<uint8_t> buffer(kChunk + 256);
    size_t budget = maxBytes;
    for (const auto& span : spans) {
        for (uintptr_t at = span.begin & ~uintptr_t(1); at < span.end && budget; ) {
            // Each chunk overlaps the next by 128 bytes so a string across the
            // boundary is still read whole.
            const size_t size = std::min<size_t>(kChunk + 128, span.end - at);
            auto read = process.read(at, buffer.data(), size);
            if (!read || *read < startBytes) break;
            for (size_t offset = 0; offset + startBytes <= *read; offset += 2) {
                if (std::memcmp(buffer.data() + offset, kStart, startBytes) != 0) continue;
                std::string text;
                for (size_t c = offset; c + 2 <= *read && text.size() < 64; c += 2) {
                    char16_t ch;
                    std::memcpy(&ch, buffer.data() + c, 2);
                    if (ch == 0) break;
                    if (ch < 0x20 || ch > 0x7E) { text.clear(); break; }
                    text.push_back(static_cast<char>(ch));
                }
                // "++UE4+Release-4.27", "++UE5+Release-5.3": a + after the engine name.
                if (text.size() >= 8 && text.find('+', 4) != std::string::npos) return text;
            }
            const size_t step = *read > 128 ? *read - 128 : *read;
            at += step;
            budget -= std::min(budget, step);
        }
    }
    return std::nullopt;
}

} // namespace ce
