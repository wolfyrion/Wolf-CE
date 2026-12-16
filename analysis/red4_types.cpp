#include "analysis/red4_types.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <unordered_map>

namespace ce {

namespace {
constexpr size_t kChunk = size_t(4) << 20;
// As in findRttiObjects: a game heap can pass 4 GiB, a reservation is larger.
constexpr uint64_t kMaxRegion = uint64_t(16) << 30, kMaxTotal = uint64_t(32) << 30;
constexpr size_t kMaxPlacesPerName = 256, kMaxProperties = 4096, kRecordBytes = 0x40;
constexpr size_t kWindowBefore = 0x40, kWindowAfter = 0x140;

bool searchable(const MemoryRegion& region) {
    return region.state == MemState::Committed && (region.protection & MemProt::Read) && (region.protection & MemProt::Write) &&
           region.size && region.size <= kMaxRegion;
}

bool plausiblePointer(uint64_t value) { return value >= 0x10000 && value < (uint64_t(1) << 47) && value % 4 == 0; }

/// Every aligned 8-byte word of the game's writable memory that equals one
/// of `wanted`, by value. One pass for all of them.
std::unordered_map<uint64_t, std::vector<uintptr_t>> findWords(ProcessHandle& process, const std::vector<uint64_t>& wanted, size_t perValue) {
    std::unordered_map<uint64_t, std::vector<uintptr_t>> found;
    if (wanted.empty()) return found;
    std::vector<uint64_t> sorted = wanted;
    std::sort(sorted.begin(), sorted.end());
    // Most words are not wanted: a 64 KiB table of the low 16 bits says so quickly.
    std::vector<bool> low(65536, false);
    for (uint64_t value : sorted) low[value & 0xFFFF] = true;
    std::vector<uint8_t> buffer(kChunk);
    uint64_t searched = 0;
    for (const auto& region : process.queryRegions()) {
        if (searched >= kMaxTotal) break;
        if (!searchable(region)) continue;
        searched += region.size;
        for (uintptr_t at = region.base; at < region.base + region.size; at += kChunk) {
            const size_t want = static_cast<size_t>(std::min<uintptr_t>(kChunk, region.base + region.size - at));
            const auto read = process.read(at, buffer.data(), want);
            if (!read || *read < 8) continue;
            for (size_t offset = (8 - at % 8) % 8; offset + 8 <= *read; offset += 8) {
                uint64_t value;
                std::memcpy(&value, buffer.data() + offset, 8);
                if (!low[value & 0xFFFF] || !std::binary_search(sorted.begin(), sorted.end(), value)) continue;
                auto& places = found[value];
                if (places.size() < perValue) places.push_back(at + offset);
            }
        }
    }
    return found;
}

bool readBytes(ProcessHandle& process, uintptr_t address, void* out, size_t size) {
    const auto read = process.read(address, out, size);
    return read && *read == size;
}

/// The slot of `record` (kRecordBytes long) that holds one of `names`, or -1.
int nameSlotOf(const std::array<uint8_t, kRecordBytes>& record, const std::unordered_map<uint64_t, const RedscriptField*>& names) {
    for (size_t slot = 0; slot + 8 <= kRecordBytes; slot += 8) {
        uint64_t value;
        std::memcpy(&value, record.data() + slot, 8);
        if (names.count(value)) return static_cast<int>(slot);
    }
    return -1;
}

struct Accepted {
    uintptr_t nameAddress = 0, properties = 0;
    uint32_t nameSlot = 0, offsetSlot = 0;
    size_t named = 0;
    bool sized = false;     // the list's length came from the count beside its pointer
    std::vector<std::pair<uintptr_t, std::array<uint8_t, kRecordBytes>>> records;
    std::vector<uint64_t> words;   // the words around the class's name: one is the pointer to its base class
};

/// A class record candidate: the hash of the class's name sits at
/// `nameAddress`. Look around it for a list of pointers to records that
/// carry the class's field names.
Accepted examine(ProcessHandle& process, uintptr_t nameAddress, const std::unordered_map<uint64_t, const RedscriptField*>& names) {
    Accepted best;
    if (nameAddress < kWindowBefore) return best;
    std::array<uint8_t, kWindowBefore + kWindowAfter> window{};
    if (!readBytes(process, nameAddress - kWindowBefore, window.data(), window.size())) return best;
    for (size_t slot = 0; slot + 16 <= window.size(); slot += 8) {
        uint64_t list;
        std::memcpy(&list, window.data() + slot, 8);
        if (!plausiblePointer(list) || list % 8) continue;
        // A quick look at the first entries: one of them must name a field.
        std::array<uint64_t, 8> head{};
        if (!readBytes(process, static_cast<uintptr_t>(list), head.data(), sizeof(head))) continue;
        bool promising = false;
        for (size_t i = 0; i < 4 && !promising; ++i) {
            std::array<uint8_t, kRecordBytes> record{};
            promising = plausiblePointer(head[i]) && readBytes(process, static_cast<uintptr_t>(head[i]), record.data(), record.size()) &&
                        nameSlotOf(record, names) >= 0;
        }
        if (!promising) continue;
        // The list's length: the count the engine keeps after the pointer
        // (capacity, then size) when it is sensible, else until an entry
        // that is not a record.
        uint32_t counts[2] = {0, 0};
        std::memcpy(counts, window.data() + slot + 8, 8);
        size_t most = std::min<size_t>(kMaxProperties, names.size() * 4 + 64);
        const bool sized = counts[1] >= 1 && counts[1] <= kMaxProperties && counts[1] <= counts[0];
        if (sized) most = counts[1];
        Accepted now;
        now.sized = sized;
        now.nameAddress = nameAddress;
        now.properties = static_cast<uintptr_t>(list);
        std::map<int, size_t> slots;
        std::vector<uint64_t> entries(most);
        if (!readBytes(process, now.properties, entries.data(), most * 8)) {
            // Shorter than expected: take what the first page gives.
            most = std::min<size_t>(most, 8);
            entries.assign(head.begin(), head.begin() + static_cast<long>(most));
        }
        for (size_t i = 0; i < most; ++i) {
            std::array<uint8_t, kRecordBytes> record{};
            if (!plausiblePointer(entries[i]) || !readBytes(process, static_cast<uintptr_t>(entries[i]), record.data(), record.size())) break;
            const int at = nameSlotOf(record, names);
            if (at >= 0) { ++slots[at]; ++now.named; }
            now.records.emplace_back(static_cast<uintptr_t>(entries[i]), record);
        }
        if (now.named <= best.named) continue;
        size_t votes = 0;
        for (const auto& [at, count] : slots) if (count > votes) { votes = count; now.nameSlot = static_cast<uint32_t>(at); }
        best = std::move(now);
    }
    if (!best.named) return best;
    best.words.resize(window.size() / 8);
    std::memcpy(best.words.data(), window.data(), best.words.size() * 8);
    // Where a record keeps the offset: the engine's layout puts it 0x18
    // after the name. It is accepted when the offsets there look like
    // offsets (small, mostly different); else the slot whose numbers do.
    auto quality = [&](uint32_t slot) -> size_t {
        if (slot + 4 > kRecordBytes || (slot >= best.nameSlot && slot < best.nameSlot + 8)) return 0;
        std::vector<uint32_t> values;
        for (const auto& [address, record] : best.records) {
            uint32_t value;
            std::memcpy(&value, record.data() + slot, 4);
            if (value >= 0x100000) return 0;
            values.push_back(value);
        }
        std::sort(values.begin(), values.end());
        return static_cast<size_t>(std::unique(values.begin(), values.end()) - values.begin());
    };
    const uint32_t expected = best.nameSlot + 0x18;
    const size_t needed = std::max<size_t>(1, best.records.size() * 6 / 10);
    best.offsetSlot = expected;
    if (quality(expected) < needed) {
        size_t top = 0;
        for (uint32_t slot = 0; slot + 4 <= kRecordBytes; slot += 4)
            if (const size_t q = quality(slot); q > top) { top = q; best.offsetSlot = slot; }
        if (top < needed) best.named = 0;   // no slot holds offsets: not property records after all
    }
    return best;
}
/// The words of the window around a class's name.
std::vector<uint64_t> wordsAround(ProcessHandle& process, uintptr_t nameAddress) {
    std::vector<uint64_t> words((kWindowBefore + kWindowAfter) / 8, 0);
    if (nameAddress < kWindowBefore || !readBytes(process, nameAddress - kWindowBefore, words.data(), words.size() * 8)) words.clear();
    return words;
}

/// Among `words` (the words around a class's name), the pointer to a record
/// that holds `hash` within its first 0x48 bytes: where that name sits, or 0.
uintptr_t namePointedTo(ProcessHandle& process, const std::vector<uint64_t>& words, uint64_t hash) {
    for (uint64_t word : words) {
        if (!plausiblePointer(word) || word % 8) continue;
        std::array<uint64_t, 9> record{};
        if (!readBytes(process, static_cast<uintptr_t>(word), record.data(), sizeof(record))) continue;
        for (size_t i = 0; i < record.size(); ++i)
            if (record[i] == hash) return static_cast<uintptr_t>(word) + i * 8;
    }
    return 0;
}
} // namespace

uint64_t red4NameHash(std::string_view name) {
    uint64_t hash = 0xCBF29CE484222325ull;
    for (unsigned char c : name) { hash ^= c; hash *= 0x100000001B3ull; }
    return hash;
}

std::expected<Red4ClassLayout, std::string> readRed4ClassLayout(ProcessHandle& process, const RedscriptBundle& bundle,
                                                                const std::string& className, bool inherited) {
    const RedscriptClass* cls = findRedscriptClass(bundle, className);
    if (!cls) return std::unexpected("no class named " + className + " in the script file");
    std::vector<const RedscriptClass*> chain = redscriptClassChain(bundle, *cls);
    if (!inherited || chain.empty()) chain.assign(1, cls);
    if (chain.size() > 32) chain.resize(32);
    if (cls->fields.empty()) return std::unexpected(cls->name + " declares no fields of its own, so its record cannot be told from other uses of its name");
    const uint64_t classHash = red4NameHash(cls->name);
    const auto places = findWords(process, {classHash}, kMaxPlacesPerName);

    Red4ClassLayout layout;
    layout.name = cls->name;
    // The words around the name of the class last reached in the chain: one
    // of them is the pointer to its base class's record.
    std::vector<uint64_t> derivedWords;
    for (const RedscriptClass* part : chain) {
        std::unordered_map<uint64_t, const RedscriptField*> names;
        for (const auto& field : part->fields) {
            names.emplace(red4NameHash(field.name), &field);
            // The running game names a script field without its "m_": the
            // script file's m_quickSlotsManager is "quickSlotsManager" in the
            // class record (Cyberpunk 2077 2.x, read on 30 November 2026).
            if (field.name.size() > 2 && field.name.compare(0, 2, "m_") == 0) names.emplace(red4NameHash(std::string_view(field.name).substr(2)), &field);
        }
        // One field in a list could be chance: two are needed, and for a
        // class with a single field a list exactly as long as the count
        // beside it says.
        auto accepted = [&](const Accepted& now) {
            return part->fields.size() == 1 ? now.sized && now.named == 1 : now.named >= 2;
        };
        Accepted best;
        if (part == cls) {
            if (const auto at = places.find(classHash); at != places.end())
                for (uintptr_t address : at->second) {
                    Accepted now = examine(process, address, names);
                    if (accepted(now) && now.named > best.named) best = std::move(now);
                }
            if (!best.named)
                return std::unexpected(places.count(classHash)
                    ? "the name of " + cls->name + " is in the game's memory, but no list of its fields beside it: this version of the game keeps them another way"
                    : "the name of " + cls->name + " was not found in the game's memory: is the game past its start screen?");
        } else {
            // A base class's record is the one the class before it points
            // to: other places with its name are not looked at.
            const uintptr_t nameAddress = namePointedTo(process, derivedWords, red4NameHash(part->name));
            if (!nameAddress) {
                // The chain is broken here: nothing leads to the classes above.
                for (auto rest = std::find(chain.begin(), chain.end(), part); rest != chain.end(); ++rest)
                    if (!(*rest)->fields.empty()) layout.basesNotFound.push_back((*rest)->name);
                break;
            }
            derivedWords = wordsAround(process, nameAddress);
            if (part->fields.empty()) continue;
            Accepted now = examine(process, nameAddress, names);
            if (!accepted(now)) { layout.basesNotFound.push_back(part->name); continue; }
            best = std::move(now);
        }
        if (part == cls) derivedWords = best.words;
        if (part == cls) {
            layout.nameAddress = best.nameAddress;
            layout.properties = best.properties;
            layout.propertyCount = best.records.size();
            layout.namedByScripts = best.named;
            layout.nameSlot = best.nameSlot;
            layout.offsetSlot = best.offsetSlot;
            // The engine's layout puts the name 0x18 into the class record.
            layout.classAddress = best.nameAddress >= 0x18 ? best.nameAddress - 0x18 : 0;
        }
        for (const auto& [address, record] : best.records) {
            uint64_t hash;
            uint32_t offset;
            std::memcpy(&hash, record.data() + best.nameSlot, 8);
            std::memcpy(&offset, record.data() + best.offsetSlot, 4);
            Red4Field field;
            field.owner = part->name;
            field.offset = offset;
            field.record = address;
            if (const auto known = names.find(hash); known != names.end()) {
                field.name = known->second->name;
                field.type = known->second->type;
            } else {
                char text[24];
                std::snprintf(text, sizeof(text), "#%016llX", static_cast<unsigned long long>(hash));
                field.name = text;
            }
            layout.fields.push_back(std::move(field));
        }
    }
    std::stable_sort(layout.fields.begin(), layout.fields.end(), [](const Red4Field& a, const Red4Field& b) { return a.offset < b.offset; });
    return layout;
}

std::vector<uintptr_t> findRed4ClassReferences(ProcessHandle& process, uintptr_t classAddress, size_t limit) {
    if (!classAddress || !limit) return {};
    auto found = findWords(process, {static_cast<uint64_t>(classAddress)}, limit);
    const auto at = found.find(static_cast<uint64_t>(classAddress));
    return at == found.end() ? std::vector<uintptr_t>{} : std::move(at->second);
}

Red4Objects findRed4Objects(ProcessHandle& process, uintptr_t classAddress,
                            const std::vector<std::pair<uintptr_t, uintptr_t>>& programRanges, size_t limit) {
    Red4Objects found;
    if (!classAddress || programRanges.empty() || !limit) return found;
    // A class with many fields has hundreds of property records that name it:
    // every place is looked at, up to a bound.
    const auto places = findRed4ClassReferences(process, classAddress, 65536);
    found.places = places.size();
    auto inProgram = [&](uint64_t value) {
        for (const auto& [start, end] : programRanges) if (value >= start && value < end) return true;
        return false;
    };
    // A class record begins with a pointer into the program too, and the
    // records of derived classes hold this class's address: what begins
    // with the same word as the class record itself is a record, not an object.
    uint64_t recordStart = 0;
    (void)readBytes(process, classAddress, &recordStart, 8);
    // A thread's stack is not an object: a frame that keeps the class's
    // address next to a return address into the program looks like one.
    std::vector<std::pair<uintptr_t, uintptr_t>> stacks;
    for (const auto& region : process.queryRegions())
        if (region.path.rfind("[stack", 0) == 0) stacks.emplace_back(region.base, region.base + region.size);
    auto onStack = [&](uintptr_t at) {
        for (const auto& [start, end] : stacks) if (at >= start && at < end) return true;
        return false;
    };
    std::vector<Red4Object> others;
    for (const uintptr_t place : places) {
        if (place < found.classSlot || (place & 7) || inProgram(place) || onStack(place)) continue;
        const uintptr_t start = place - found.classSlot;
        uint64_t words[8] = {};   // +0x00 .. +0x38
        if (!readBytes(process, start, words, sizeof(words))) continue;
        if (!inProgram(words[0]) || words[0] == recordStart) continue;
        Red4Object object;
        object.address = start;
        object.live = words[1] == start;
        // A holder is memory of the game's, not of its program and not the object itself.
        if (words[7] > 0x10000 && !inProgram(words[7]) && words[7] != start && !(words[7] & 7)) object.holder = static_cast<uintptr_t>(words[7]);
        (object.live ? found.objects : others).push_back(object);
    }
    found.objects.insert(found.objects.end(), others.begin(), others.end());
    if (found.objects.size() > limit) found.objects.resize(limit);
    return found;
}

uintptr_t red4FieldAddress(const Red4Object& object, uint32_t offset) { return object.holder ? object.holder + offset : 0; }

} // namespace ce
