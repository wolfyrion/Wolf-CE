#include "analysis/il2cpp_instances.hpp"
#include "analysis/il2cpp_object.hpp"

#include "scanner/memory_scanner.hpp"
#include "scanner/writable_walk.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <exception>
#include <unordered_map>
#include <unordered_set>

namespace ce {

namespace {
constexpr size_t kMaxNamePlaces = 32;      // copies of the name text checked
constexpr size_t kClassStructBytes = 0x130;   // sizeof(Il2CppClass) on x64: it points at itself inside it
// Il2CppClass.parent: 0x58 in Unity 2018 to 6 (x64); nearby for others.
constexpr size_t kParentOffsets[] = {0x58, 0x50, 0x60, 0x48, 0x68};

// Whether `slot` is the parent field of a runtime class (a subclass's record
// pointing at its base), not an object.
bool isParentFieldOfClass(ProcessHandle& proc, uintptr_t slot) {
    if (proc.pointerWidth() == 4) return false;
    for (size_t offset : kParentOffsets)
        if (slot >= offset && readIl2CppClass(proc, slot - offset)) return true;
    return false;
}

// Every address of `value` (pointer-aligned) in memory chosen by `config`.
std::vector<uintptr_t> scanPointer(ProcessHandle& proc, uint64_t value, size_t width, ScanConfig config, size_t limit) {
    config.valueType = width == 4 ? ValueType::Int32 : ValueType::Int64;
    config.compareType = ScanCompare::Exact;
    config.intValue = static_cast<int64_t>(value);
    config.alignment = width;
    config.byteOrder = ByteOrder::Little;   // IL2CPP runs on x86 and ARM, both little-endian
    std::vector<uintptr_t> out;
    try {
        MemoryScanner scanner;
        auto result = scanner.firstScan(proc, config);
        for (size_t i = 0; i < result.count() && out.size() < limit; ++i) out.push_back(result.address(i));
    } catch (const std::exception&) {}   // a target the scanner cannot read: nothing found
    return out;
}

std::vector<uintptr_t> placesOfName(ProcessHandle& proc, const std::string& text) {
    // "\0Name\0": the text as a whole string (not the end of "LocalName").
    ScanConfig config;
    config.valueType = ValueType::ByteArray;
    std::string pattern = "00";
    char hex[4];
    for (unsigned char c : text) { std::snprintf(hex, sizeof hex, " %02X", c); pattern += hex; }
    pattern += " 00";
    if (!config.parseAOB(pattern)) return {};
    config.alignment = 1;
    config.byteOrder = ByteOrder::Little;
    std::vector<uintptr_t> out;
    try {
        MemoryScanner scanner;
        auto result = scanner.firstScan(proc, config);
        for (size_t i = 0; i < result.count() && out.size() < kMaxNamePlaces; ++i) out.push_back(result.address(i) + 1);
    } catch (const std::exception&) {}
    return out;
}

bool nameAt(ProcessHandle& proc, uintptr_t at, const std::string& expected) {
    std::string text(expected.size() + 1, '\1');
    auto read = proc.read(at, text.data(), text.size());
    return read && *read == text.size() && text.compare(0, expected.size(), expected) == 0 && text.back() == 0;
}
} // namespace

std::vector<uintptr_t> findIl2CppRuntimeClasses(ProcessHandle& proc, const std::string& namespaceName,
                                                const std::string& name, size_t limit) {
    std::vector<uintptr_t> classes;
    if (name.empty()) return classes;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    ScanConfig writable;
    writable.writableMatch = ProtMatch::Yes;
    for (uintptr_t place : placesOfName(proc, name)) {
        for (uintptr_t slot : scanPointer(proc, place, width, writable, 64)) {
            if (slot < 2 * width) continue;
            const uintptr_t klass = slot - 2 * width;   // Il2CppClass.name is its third pointer
            if (std::find(classes.begin(), classes.end(), klass) != classes.end()) continue;
            uint64_t ns = 0;
            auto read = proc.read(slot + width, &ns, width);
            if (!read || *read != width || !ns || !nameAt(proc, static_cast<uintptr_t>(ns), namespaceName)) continue;
            classes.push_back(klass);
            if (classes.size() >= limit) return classes;
        }
    }
    return classes;
}

namespace {
// The slots of the GC heap (private writable memory, not a module's data,
// not a thread's stack, not executable) that hold `header`, kept when
// `isObject` agrees, at most `limit`. With `skipMalloc`, also not the C
// heap ([heap]), where a runtime keeps its own tables.
template <class IsObject>
std::vector<uintptr_t> heapSlotsHolding(ProcessHandle& proc, uintptr_t header, size_t limit, bool skipMalloc, IsObject isObject) {
    std::vector<uintptr_t> objects;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    ScanConfig heap;
    heap.writableMatch = ProtMatch::Yes;
    heap.scanImage = false;
    heap.scanMapped = false;
    std::vector<MemoryRegion> regions = proc.queryRegions();
    std::sort(regions.begin(), regions.end(), [](const MemoryRegion& a, const MemoryRegion& b) { return a.base < b.base; });
    auto skipped = [&](uintptr_t at) {
        auto it = std::upper_bound(regions.begin(), regions.end(), at, [](uintptr_t a, const MemoryRegion& r) { return a < r.base; });
        if (it == regions.begin()) return false;
        --it;
        if (at >= it->base + it->size) return false;
        // A local copy on a stack, or a value in code memory (Wolf CE's own
        // agent block keeps the results of its calls there).
        return it->path.rfind("[stack", 0) == 0 || (it->protection & MemProt::Exec) || (skipMalloc && it->path == "[heap]");
    };
    for (uintptr_t slot : scanPointer(proc, header, width, heap, limit * 4 + 64)) {
        if (skipped(slot) || !isObject(slot)) continue;
        objects.push_back(slot);
        if (objects.size() >= limit) break;
    }
    return objects;
}
} // namespace

void keepReferencedObjects(ProcessHandle& proc, std::vector<uintptr_t>& objects, size_t maxBytes) {
    if (objects.empty()) return;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    // Sorted candidates and their counts; most words fall outside [lo, hi]
    // and need no lookup.
    std::vector<uint64_t> sorted(objects.begin(), objects.end());
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    std::vector<size_t> counts(sorted.size(), 0);
    const uint64_t lo = sorted.front(), hi = sorted.back();
    // Every writable data region (its existing pages), up to maxBytes in
    // all, read by several threads at once (a Unity heap is often several GiB).
    std::vector<std::vector<size_t>> perWorker(writableWalkWorkers(), std::vector<size_t>());
    std::atomic<size_t> scanned{0};
    walkWritableMemory(proc, size_t(4) << 20, 0, [&](size_t worker, uintptr_t at, const uint8_t* bytes, size_t size) {
        if (scanned.fetch_add(size) >= maxBytes) return false;
        auto& mine = perWorker[worker];
        if (mine.empty()) mine.assign(sorted.size(), 0);
        const size_t words = size / width;
        for (size_t i = 0; i < words; ++i) {
            uint64_t value = 0;
            std::memcpy(&value, bytes + i * width, width);
            if (value < lo || value > hi) continue;
            auto it = std::lower_bound(sorted.begin(), sorted.end(), value);
            if (it == sorted.end() || *it != value) continue;
            const uintptr_t from = at + i * width;
            if (from >= value && from - value < 0x100) continue;   // the object's own fields
            // A GC block header (Boehm's hblkhdr: the block's start, then
            // a word of small fields): it holds the block whether or not
            // anything still uses the object in it.
            if ((value & 0xfff) == 0 && i + 1 < words) {
                uint64_t following = 0;
                std::memcpy(&following, bytes + (i + 1) * width, width);
                if (following < (uint64_t(1) << 32)) continue;
            }
            ++mine[static_cast<size_t>(it - sorted.begin())];
        }
        return true;
    });
    for (const auto& mine : perWorker)
        for (size_t i = 0; i < mine.size(); ++i) counts[i] += mine[i];
    std::vector<std::pair<size_t, uintptr_t>> ranked;
    for (size_t i = 0; i < sorted.size(); ++i)
        if (counts[i]) ranked.emplace_back(counts[i], static_cast<uintptr_t>(sorted[i]));
    std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    objects.clear();
    for (const auto& [n, object] : ranked) objects.push_back(object);
}

std::vector<uintptr_t> findMonoInstances(ProcessHandle& proc, uintptr_t vtable, uintptr_t klass, size_t limit) {
    if (!vtable || !klass) return {};
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    uint64_t owner = 0;   // MonoVTable starts with its class
    auto read = proc.read(vtable, &owner, width);
    if (!read || *read != width || owner != klass) return {};
    // Mono's own tables (a class's vtable list, the domain's) also hold the
    // vtable; they are malloc'd, and SGen's heap never is.
    // Every candidate, not a number scaled from `limit`: the dead copies come
    // first in memory as often as not (Hollow Knight: 210 slots, 8 in use,
    // none of them among the first 84 that a limit of 5 used to keep).
    auto objects = heapSlotsHolding(proc, vtable, std::max<size_t>(limit * 4 + 64, 16384), true,
                                    [&](uintptr_t slot) { return slot < vtable || slot >= vtable + 0x40; });
    // Dead objects the collector has not reused yet still start with the
    // vtable (Hollow Knight's Boehm heap held 207 PlayerData, one of them in
    // use): keep those something points at, most referenced first.
    keepReferencedObjects(proc, objects);
    if (objects.size() > limit) objects.resize(limit);
    return objects;
}

void dropOverlappingObjects(std::vector<uintptr_t>& objects, size_t minSize) {
    std::sort(objects.begin(), objects.end());
    objects.erase(std::unique(objects.begin(), objects.end()), objects.end());
    if (minSize < 2 || objects.size() < 2) return;
    std::vector<uintptr_t> kept;
    for (size_t i = 0; i < objects.size(); ++i) {
        const bool prevClose = i > 0 && objects[i] - objects[i - 1] < minSize;
        const bool nextClose = i + 1 < objects.size() && objects[i + 1] - objects[i] < minSize;
        if (!prevClose && !nextClose) kept.push_back(objects[i]);
    }
    objects.swap(kept);
}

bool il2cppReferencesLookLive(ProcessHandle& proc, uintptr_t object, const std::vector<size_t>& references) {
    if (references.empty()) return true;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    size_t set = 0, live = 0;
    for (size_t offset : references) {
        uint64_t value = 0;
        auto read = proc.read(object + offset, &value, width);
        if (!read || *read != width) return false;
        if (!value) continue;
        ++set;
        if (readIl2CppObjectClass(proc, static_cast<uintptr_t>(value))) ++live;
    }
    if (!set) return references.size() < 4;
    return live * 5 >= set * 4;
}

std::vector<uintptr_t> findIl2CppInstances(ProcessHandle& proc, uintptr_t klass, size_t limit, size_t minSize,
                                           const std::vector<size_t>& references) {
    std::vector<uintptr_t> objects;
    if (!klass) return objects;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    ScanConfig heap;   // the GC heap: private writable memory, no module's data
    heap.writableMatch = ProtMatch::Yes;
    heap.scanImage = false;
    heap.scanMapped = false;
    std::vector<MemoryRegion> regions = proc.queryRegions();
    std::sort(regions.begin(), regions.end(), [](const MemoryRegion& a, const MemoryRegion& b) { return a.base < b.base; });
    auto onStack = [&](uintptr_t at) {   // a local copy of the class pointer, not an object
        auto it = std::upper_bound(regions.begin(), regions.end(), at, [](uintptr_t a, const MemoryRegion& r) { return a < r.base; });
        if (it == regions.begin()) return false;
        --it;
        return at < it->base + it->size && it->path.rfind("[stack", 0) == 0;
    };
    // With a size to check, read past the runtime's own records (many per class)
    // before keeping `limit`.
    const size_t scanCap = minSize || !references.empty() ? limit * 16 + 1024 : limit * 4 + 64;
    for (uintptr_t slot : scanPointer(proc, klass, width, heap, scanCap)) {
        if (slot >= klass && slot < klass + kClassStructBytes) continue;   // the class pointing at itself
        if (onStack(slot)) continue;
        auto read = readIl2CppObjectClass(proc, slot);
        if (!read || read->klass != klass || isParentFieldOfClass(proc, slot)) continue;
        objects.push_back(slot);
        if (!minSize && references.empty() && objects.size() >= limit) break;
    }
    dropOverlappingObjects(objects, minSize);
    if (!references.empty())
        objects.erase(std::remove_if(objects.begin(), objects.end(),
                                     [&](uintptr_t o) { return !il2cppReferencesLookLive(proc, o, references); }),
                      objects.end());
    if (objects.size() > limit) objects.resize(limit);
    return objects;
}

std::vector<uintptr_t> findIl2CppInstancesOf(ProcessHandle& proc, const std::string& fullName, size_t limit, size_t minSize,
                                             const std::vector<size_t>& references) {
    const size_t dot = fullName.rfind('.');
    const std::string ns = dot == std::string::npos ? "" : fullName.substr(0, dot);
    const std::string name = dot == std::string::npos ? fullName : fullName.substr(dot + 1);
    std::vector<uintptr_t> objects;
    for (uintptr_t klass : findIl2CppRuntimeClasses(proc, ns, name)) {
        for (uintptr_t object : findIl2CppInstances(proc, klass, limit - objects.size(), minSize, references)) objects.push_back(object);
        if (objects.size() >= limit) break;
    }
    std::sort(objects.begin(), objects.end());
    return objects;
}

namespace {
// Every pointer-aligned slot in the heap (private writable memory, not a
// module's, not a stack, not code) holding one of `values`: one pass, read in
// 1 MiB pieces. At most `limit` slots.
std::vector<uintptr_t> heapSlotsHoldingAny(ProcessHandle& proc, const std::unordered_set<uint64_t>& values, size_t limit) {
    std::vector<uintptr_t> out;
    if (values.empty()) return out;
    const size_t width = proc.pointerWidth() == 4 ? 4 : 8;
    std::vector<uint8_t> buffer(size_t(1) << 20);
    for (const auto& region : proc.queryRegions()) {
        if (region.state != MemState::Committed || region.type != MemType::Private) continue;
        if (!(region.protection & MemProt::Write) || (region.protection & MemProt::Exec)) continue;
        if (region.path.rfind("[stack", 0) == 0) continue;
        for (uintptr_t at = region.base; at < region.base + region.size; at += buffer.size()) {
            const size_t want = std::min<size_t>(buffer.size(), region.base + region.size - at);
            auto read = proc.read(at, buffer.data(), want);
            if (!read || *read < width) continue;
            for (size_t i = 0; i + width <= *read; i += width) {
                uint64_t v = 0;
                std::memcpy(&v, buffer.data() + i, width);
                if (v && values.count(v)) {
                    out.push_back(at + i);
                    if (out.size() >= limit) return out;
                }
            }
        }
    }
    return out;
}

} // namespace

std::vector<Il2CppLiveInstance> findIl2CppInstancesWithSubclasses(ProcessHandle& proc, const std::string& fullName,
                                                                  const std::vector<std::string>& derived, size_t limit,
                                                                  size_t minSize, const std::vector<size_t>& references,
                                                                  bool ownObjects) {
    std::vector<Il2CppLiveInstance> out;
    if (!limit || proc.pointerWidth() == 4) return out;   // the parent offsets below are x64's
    const size_t dot = fullName.rfind('.');
    const std::string ns = dot == std::string::npos ? "" : fullName.substr(0, dot);
    const std::string name = dot == std::string::npos ? fullName : fullName.substr(dot + 1);
    std::unordered_map<uintptr_t, std::string> classes;   // runtime class -> "Ns.Class"
    for (uintptr_t k : findIl2CppRuntimeClasses(proc, ns, name)) classes[k] = fullName;
    if (classes.empty()) return out;
    std::unordered_set<uintptr_t> own;   // the class itself, not a subclass
    for (const auto& [k, n] : classes) own.insert(k);
    const std::unordered_set<std::string> wanted(derived.begin(), derived.end());
    std::unordered_set<uint64_t> frontier;
    for (const auto& [k, n] : classes) frontier.insert(k);
    std::vector<uintptr_t> slots;
    constexpr size_t kSlotCap = 400000;
    for (int level = 0; level < 6 && !frontier.empty(); ++level) {
        const auto found = heapSlotsHoldingAny(proc, frontier, kSlotCap);
        slots.insert(slots.end(), found.begin(), found.end());
        frontier.clear();
        if (wanted.empty()) break;
        for (uintptr_t slot : found)
            for (size_t offset : kParentOffsets) {
                if (slot < offset) continue;
                const uintptr_t sub = slot - offset;
                if (classes.count(sub)) continue;
                auto subClass = readIl2CppClass(proc, sub);
                if (!subClass || !wanted.count(subClass->fullName())) continue;
                classes[sub] = subClass->fullName();
                frontier.insert(sub);
                break;
            }
    }
    // The objects: a slot whose object reads back as one of the classes, not
    // inside a class itself.
    std::vector<uintptr_t> objects;
    std::unordered_map<uintptr_t, uintptr_t> classOf;
    std::sort(slots.begin(), slots.end());
    slots.erase(std::unique(slots.begin(), slots.end()), slots.end());
    for (uintptr_t slot : slots) {
        bool insideClass = false;
        for (const auto& [k, n] : classes) if (slot >= k && slot < k + kClassStructBytes) { insideClass = true; break; }
        if (insideClass) continue;
        auto read = readIl2CppObjectClass(proc, slot);
        if (!read || !classes.count(read->klass) || isParentFieldOfClass(proc, slot)) continue;
        if (!ownObjects && own.count(read->klass)) continue;
        objects.push_back(slot);
        classOf[slot] = read->klass;
    }
    dropOverlappingObjects(objects, minSize);
    for (uintptr_t object : objects) {
        if (!references.empty() && !il2cppReferencesLookLive(proc, object, references)) continue;
        const uintptr_t k = classOf[object];
        out.push_back({object, k, classes[k]});
        if (out.size() >= limit) break;
    }
    return out;
}

} // namespace ce
