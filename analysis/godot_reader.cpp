#include "analysis/godot_reader.hpp"

#include <atomic>

#include "scanner/memory_scanner.hpp"   // isDeviceMapping
#include "platform/process_api.hpp"

#include <functional>
#include <unordered_map>
#include <algorithm>
#include <cstring>
#include <map>
#include <tuple>
#include <set>
#include <unordered_set>

namespace ce {

namespace {

constexpr int kValidatorBits = 39;
constexpr uint64_t kValidatorMask = (uint64_t(1) << kValidatorBits) - 1;
constexpr int kSlotBits = 24;
constexpr size_t kSlotSize = 16;
constexpr size_t kProbeSlots = 64;            // slots read to judge a candidate array
constexpr size_t kMaxIdOffset = 0x200;        // where an Object's ObjectID may be
constexpr size_t kEmptyRunEnd = 4096;         // consecutive empty slots that end the walk
constexpr size_t kVariantSize = 24;           // Variant: type, padding, 16 bytes of data (single-precision builds)
constexpr uint32_t kVariantTypes = 39;        // Variant::VARIANT_MAX in Godot 4

bool plausiblePointer(uint64_t value) { return value >= 0x10000 && value < (uint64_t(1) << 47) && value % 8 == 0; }

std::optional<uint64_t> readU64(ProcessHandle& process, uintptr_t address) {
    uint64_t value = 0;
    auto r = process.read(address, &value, sizeof value);
    if (!r || *r != sizeof value) return std::nullopt;
    return value;
}

bool readExact(ProcessHandle& process, uintptr_t address, void* out, size_t size) {
    auto r = process.read(address, out, size);
    return r && *r == size;
}

std::string lastComponent(const std::string& name) {
    const size_t colon = name.rfind("::");
    return colon == std::string::npos ? name : name.substr(colon + 2);
}

void appendUtf8(std::string& out, uint32_t c) {
    if (c < 0x80) out += char(c);
    else if (c < 0x800) { out += char(0xC0 | (c >> 6)); out += char(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) { out += char(0xE0 | (c >> 12)); out += char(0x80 | ((c >> 6) & 0x3F)); out += char(0x80 | (c & 0x3F)); }
    else { out += char(0xF0 | (c >> 18)); out += char(0x80 | ((c >> 12) & 0x3F)); out += char(0x80 | ((c >> 6) & 0x3F)); out += char(0x80 | (c & 0x3F)); }
}

/// A Godot String (CowData<char32_t> data pointer) as UTF-8.
std::optional<std::string> readGodotString(ProcessHandle& process, uintptr_t data, size_t maxChars = 256) {
    if (!data) return std::string();
    if (!plausiblePointer(data & ~uint64_t(7)) ) return std::nullopt;
    std::vector<uint32_t> chars(maxChars);
    auto r = process.read(data, chars.data(), chars.size() * 4);
    if (!r || *r < 4) return std::nullopt;
    std::string out;
    for (size_t i = 0; i < *r / 4; ++i) {
        const uint32_t c = chars[i];
        if (c == 0) return out;
        if (c > 0x10FFFF || c < 0x20) return std::nullopt;
        appendUtf8(out, c);
    }
    return std::nullopt;   // no terminator within maxChars
}

/// The element count of a CowData whose data starts at `data`: a 64-bit
/// size before it since Godot 4.3, a 32-bit one (after a 32-bit refcount)
/// before that.
// Godot 4.5 and later put the capacity between the reference count and the
// size, and align the data to 16: the size is 16 bytes before the data. Which
// layout the game has is learned from a string whose length is known (a
// StringName, godotStringName), so it holds for the Godot game read last.
std::atomic<int> g_cowSizeBefore{8};

std::optional<uint64_t> cowSize(ProcessHandle& process, uintptr_t data) {
    if (g_cowSizeBefore.load(std::memory_order_relaxed) == 16) return readU64(process, data - 16);
    auto word = readU64(process, data - 8);
    if (!word) return std::nullopt;
    return *word < (uint64_t(1) << 32) ? *word : (*word >> 32);
}

bool printableName(const std::string& text) {
    if (text.empty() || text.size() > 128) return false;
    for (unsigned char c : text)
        if (c < 0x20 || c == 0x7F) return false;
    return true;
}

/// How many of the first slots of the array at `slots` hold an object that
/// carries its own slot's ID, voting for the offset of that ID.
size_t agreeingSlots(ProcessHandle& process, uintptr_t slots, size_t& idOffset) {
    uint8_t raw[kProbeSlots * kSlotSize];
    if (!readExact(process, slots, raw, sizeof raw)) return 0;
    std::map<size_t, size_t> votes;
    uint8_t body[kMaxIdOffset + 8];
    for (size_t i = 0; i < kProbeSlots; ++i) {
        uint64_t word, object;
        std::memcpy(&word, raw + i * kSlotSize, 8);
        std::memcpy(&object, raw + i * kSlotSize + 8, 8);
        const uint64_t validator = word & kValidatorMask;
        if (!validator || !plausiblePointer(object)) continue;
        const uint64_t id = (validator << kSlotBits) | i | (word & (uint64_t(1) << 63));
        if (!readExact(process, object, body, sizeof body)) continue;
        for (size_t offset = 8; offset <= kMaxIdOffset; offset += 8) {
            uint64_t value;
            std::memcpy(&value, body + offset, 8);
            if (value == id) { ++votes[offset]; break; }
        }
    }
    size_t best = 0;
    for (const auto& [offset, count] : votes)
        if (count > best) { best = count; idOffset = offset; }
    return best;
}

/// Godot 3: how many elements of the first buckets of the HashMap at
/// `table` map a key to an object that stores that key, voting for the
/// offset of the ID. Element: hash (4 bytes, padded), next, key, Object*.
size_t agreeingElements(ProcessHandle& process, uintptr_t table, size_t buckets, size_t& idOffset) {
    std::vector<uint64_t> heads(std::min<size_t>(buckets, kProbeSlots * 4));
    if (!readExact(process, table, heads.data(), heads.size() * 8)) return 0;
    std::map<size_t, size_t> votes;
    uint8_t body[kMaxIdOffset + 8];
    for (uint64_t element : heads) {
        if (!element) continue;
        if (!plausiblePointer(element)) return 0;
        uint64_t fields[4];
        if (!readExact(process, element, fields, sizeof fields)) return 0;
        const uint64_t key = fields[2], object = fields[3];
        if (!key || !plausiblePointer(object) || !readExact(process, object, body, sizeof body)) continue;
        for (size_t offset = 8; offset <= kMaxIdOffset; offset += 8) {
            uint64_t value;
            std::memcpy(&value, body + offset, 8);
            if (value == key) { ++votes[offset]; break; }
        }
    }
    size_t best = 0;
    for (const auto& [offset, count] : votes)
        if (count > best) { best = count; idOffset = offset; }
    return best;
}

}  // namespace

const char* godotVariantTypeName(uint32_t type, int major) {
    if (major == 3) {
        static const char* const names3[] = {
            "Nil", "bool", "int", "float", "String", "Vector2", "Rect2", "Vector3", "Transform2D", "Plane",
            "Quat", "AABB", "Basis", "Transform", "Color", "NodePath", "RID", "Object", "Dictionary", "Array",
            "PoolByteArray", "PoolIntArray", "PoolRealArray", "PoolStringArray", "PoolVector2Array",
            "PoolVector3Array", "PoolColorArray"};
        return type < sizeof names3 / sizeof names3[0] ? names3[type] : "?";
    }
    static const char* const names[] = {
        "Nil", "bool", "int", "float", "String", "Vector2", "Vector2i", "Rect2", "Rect2i", "Vector3",
        "Vector3i", "Transform2D", "Vector4", "Vector4i", "Plane", "Quaternion", "AABB", "Basis", "Transform3D",
        "Projection", "Color", "StringName", "NodePath", "RID", "Object", "Callable", "Signal", "Dictionary",
        "Array", "PackedByteArray", "PackedInt32Array", "PackedInt64Array", "PackedFloat32Array",
        "PackedFloat64Array", "PackedStringArray", "PackedVector2Array", "PackedVector3Array",
        "PackedColorArray", "PackedVector4Array"};
    return type < sizeof names / sizeof names[0] ? names[type] : "?";
}

std::optional<GodotObjectDb> findGodotObjectDb(ProcessHandle& process, const GodotFindOptions& options) {
    std::vector<std::pair<uintptr_t, uintptr_t>> spans;
    for (const auto& region : process.queryRegions()) {
        if (region.state != MemState::Committed || !(region.protection & MemProt::Read) ||
            !(region.protection & MemProt::Write) || !region.size || isDeviceMapping(region))
            continue;   // GPU memory: never ObjectDB, and reading it can crash the game
        const uintptr_t begin = region.base, end = region.base + region.size;
        if (options.ranges.empty()) { spans.push_back({begin, end}); continue; }
        for (const auto& [rangeBegin, rangeEnd] : options.ranges) {
            const uintptr_t b = std::max(begin, rangeBegin), e = std::min(end, rangeEnd);
            if (b < e) spans.push_back({b, e});
        }
    }
    std::unordered_set<uint64_t> tried, triedTables;
    std::optional<GodotObjectDb> best;
    size_t bestVotes = 2;   // at least 3 slots must agree
    size_t budget = options.maxBytes;
    std::vector<uint64_t> words(1 << 16);
    for (const auto& [begin, end] : spans) {
        for (uintptr_t at = begin & ~uintptr_t(7); at < end && budget; ) {
            const size_t size = std::min<size_t>(words.size() * 8, end - at);
            auto r = process.read(at, words.data(), size);
            if (!r || *r < 8) break;
            budget -= std::min(budget, *r);
            for (size_t i = 0; i < *r / 8; ++i) {
                const uint64_t value = words[i];
                // Godot 3: a HashMap here (bucket array, then power and count).
                if (i + 1 < *r / 8 && plausiblePointer(value)) {
                    const uint64_t meta = words[i + 1];
                    const unsigned power = unsigned(meta & 0xFF);
                    const uint64_t count = meta >> 32;
                    if (power >= 3 && power <= 24 && count >= 3 && count <= (uint64_t(1) << 24) &&
                        (meta & 0xFFFFFF00) == 0 && triedTables.insert(value).second) {
                        size_t idOffset = 0;
                        const size_t votes = agreeingElements(process, value, size_t(1) << power, idOffset);
                        if (votes > bestVotes) {
                            bestVotes = votes;
                            best = GodotObjectDb{3, at + i * 8, uintptr_t(value), idOffset};
                        }
                    }
                }
                if (!plausiblePointer(value) || value % kSlotSize != 0 || !tried.insert(value).second) continue;
                size_t idOffset = 0;
                const size_t votes = agreeingSlots(process, value, idOffset);
                if (votes > bestVotes) {
                    bestVotes = votes;
                    best = GodotObjectDb{4, at + i * 8, uintptr_t(value), idOffset};
                }
            }
            at += *r & ~size_t(7);
        }
    }
    return best;
}

namespace {

void nameObject(GodotObject& o, RttiReader& rtti) {
    if (auto cls = rtti.classOf(o.address)) {
        o.className = lastComponent(cls->name);
        for (const auto& b : cls->bases) o.bases.push_back(lastComponent(b));
    }
    o.isNode = o.className == "Node" || std::find(o.bases.begin(), o.bases.end(), "Node") != o.bases.end();
}

/// Godot 3: every element of the HashMap, in ObjectID order.
std::vector<GodotObject> godot3Objects(ProcessHandle& process, const GodotObjectDb& db, RttiReader& rtti, size_t limit) {
    std::vector<GodotObject> out;
    uint64_t meta = 0;
    auto table = readU64(process, db.slotsPointer);
    if (!table || !readExact(process, db.slotsPointer + 8, &meta, 8)) return out;
    const unsigned power = unsigned(meta & 0xFF);
    if (power < 1 || power > 24) return out;
    const size_t buckets = size_t(1) << power;
    std::vector<uint64_t> heads(buckets);
    if (!readExact(process, *table, heads.data(), heads.size() * 8)) return out;
    std::unordered_set<uint64_t> seen;
    for (uint64_t element : heads) {
        for (size_t chain = 0; element && chain < 4096 && out.size() < limit; ++chain) {
            if (!plausiblePointer(element) || !seen.insert(element).second) break;
            uint64_t fields[4];
            if (!readExact(process, element, fields, sizeof fields)) break;
            const uint64_t key = fields[2], object = fields[3];
            auto stored = plausiblePointer(object) ? readU64(process, object + db.idOffset) : std::nullopt;
            if (stored && *stored == key) {
                GodotObject o;
                o.slot = uint32_t(key);
                o.id = key;
                o.address = object;
                nameObject(o, rtti);
                out.push_back(std::move(o));
            }
            element = fields[1];
        }
    }
    std::sort(out.begin(), out.end(), [](const GodotObject& a, const GodotObject& b) { return a.id < b.id; });
    return out;
}

}  // namespace

std::vector<GodotObject> godotObjects(ProcessHandle& process, const GodotObjectDb& db, RttiReader& rtti, size_t limit) {
    if (db.major == 3) return godot3Objects(process, db, rtti, limit);
    std::vector<GodotObject> out;
    std::vector<uint8_t> chunk(kSlotSize * 1024);
    size_t empty = 0;
    for (uint32_t base = 0; base < (uint32_t(1) << kSlotBits) && empty < kEmptyRunEnd && out.size() < limit; base += 1024) {
        auto r = process.read(db.slotArray + uintptr_t(base) * kSlotSize, chunk.data(), chunk.size());
        if (!r || *r < kSlotSize) break;
        for (size_t i = 0; i < *r / kSlotSize && empty < kEmptyRunEnd && out.size() < limit; ++i) {
            uint64_t word, object;
            std::memcpy(&word, chunk.data() + i * kSlotSize, 8);
            std::memcpy(&object, chunk.data() + i * kSlotSize + 8, 8);
            const uint64_t validator = word & kValidatorMask;
            const uint32_t slot = base + uint32_t(i);
            if (!validator || !plausiblePointer(object)) { ++empty; continue; }
            const uint64_t id = (validator << kSlotBits) | slot | (word & (uint64_t(1) << 63));
            auto stored = readU64(process, object + db.idOffset);
            if (!stored || *stored != id) { ++empty; continue; }
            empty = 0;
            GodotObject o;
            o.slot = slot;
            o.id = id;
            o.address = object;
            nameObject(o, rtti);
            out.push_back(std::move(o));
        }
        if (*r < chunk.size()) break;
    }
    return out;
}

std::optional<std::string> godotStringName(ProcessHandle& process, uintptr_t data) {
    // StringName::_Data: refcount, static_count (4 bytes each), const char*
    // cname, String name; from Godot 4.5 there is no cname and the String
    // (UTF-32 text in a CowData, its size before it) comes second. A C string
    // read as UTF-32 is not valid text, so trying the String first tells the
    // two apart.
    if (!plausiblePointer(data)) return std::nullopt;
    uint64_t fields[3];
    if (!readExact(process, data, fields, sizeof fields)) return std::nullopt;
    if (fields[1] && plausiblePointer(fields[1]) && (fields[1] & 3) == 0) {
        if (auto s = readGodotString(process, fields[1], 128); s && !s->empty() && printableName(*s)) {
            // Its size counts the terminator: tells where this Godot keeps the size.
            size_t chars = 0;
            for (char c : *s) chars += (c & 0xC0) != 0x80;
            auto before16 = readU64(process, fields[1] - 16), before8 = readU64(process, fields[1] - 8);
            if (before16 && *before16 == chars + 1) { g_cowSizeBefore = 16; return s; }
            if (before8 && *before8 == chars + 1) { g_cowSizeBefore = 8; return s; }
        }
    }
    if (fields[1] && plausiblePointer(fields[1] & ~uint64_t(7))) {
        char text[129] = {};
        auto r = process.read(fields[1], text, 128);
        if (r && *r) {
            text[std::min<size_t>(*r, 128)] = 0;
            if (std::memchr(text, 0, std::min<size_t>(*r, 128))) {
                std::string s(text);
                if (printableName(s)) return s;
            }
        }
        return std::nullopt;
    }
    if (!fields[2]) return std::nullopt;
    auto s = readGodotString(process, fields[2], 128);
    if (s && printableName(*s)) return s;
    return std::nullopt;
}

namespace {

/// The script variable names of a GDScript, by index, walking the HashMap
/// whose head element is at `head`. Element: next, prev, key (StringName),
/// value (MemberInfo, int index first).
std::optional<std::map<int, std::string>> memberNames(ProcessHandle& process, uintptr_t head) {
    std::map<int, std::string> names;
    uintptr_t element = head;
    std::set<uintptr_t> seen;
    while (element && names.size() < 1024) {
        if (!plausiblePointer(element) || !seen.insert(element).second) return std::nullopt;
        uint64_t fields[4];
        if (!readExact(process, element, fields, sizeof fields)) return std::nullopt;
        auto name = godotStringName(process, fields[2]);
        const int32_t index = int32_t(uint32_t(fields[3]));
        if (!name || index < 0 || index >= 1024 || names.count(index)) return std::nullopt;
        names[index] = *name;
        element = fields[0];
    }
    if (names.empty()) return std::nullopt;
    // A permutation of 0..n-1.
    if (names.rbegin()->first != int(names.size()) - 1) return std::nullopt;
    return names;
}

/// Godot 3: the same from a Map (red-black tree) whose root sentinel is
/// `root` and nil sentinel `nil`. Element: color, right, left, parent, next,
/// prev, key (StringName), value (MemberInfo, int index first).
std::optional<std::map<int, std::string>> memberNamesInMap(ProcessHandle& process, uintptr_t root, uintptr_t nil) {
    if (!plausiblePointer(root) || !plausiblePointer(nil) || root == nil) return std::nullopt;
    auto e = readU64(process, root + 16);   // the tree is root->left
    if (!e || *e == nil) return std::nullopt;
    for (int depth = 0; depth < 64; ++depth) {   // the leftmost element is the first
        auto left = readU64(process, *e + 16);
        if (!left || !plausiblePointer(*e)) return std::nullopt;
        if (*left == nil) break;
        *e = *left;
    }
    std::map<int, std::string> names;
    std::set<uintptr_t> seen;
    for (uint64_t element = *e; element && element != nil && names.size() < 1024; ) {
        if (!plausiblePointer(element) || !seen.insert(element).second) return std::nullopt;
        uint64_t fields[8];
        if (!readExact(process, element, fields, sizeof fields)) return std::nullopt;
        auto name = godotStringName(process, fields[6]);
        const int32_t index = int32_t(uint32_t(fields[7]));
        if (!name || index < 0 || index >= 1024 || names.count(index)) return std::nullopt;
        names[index] = *name;
        element = fields[4];
    }
    if (names.empty() || names.rbegin()->first != int(names.size()) - 1) return std::nullopt;
    return names;
}

bool plausibleVariants(ProcessHandle& process, uintptr_t data, uint64_t count) {
    for (uint64_t i = 0; i < count; ++i) {
        uint32_t type;
        if (!readExact(process, data + i * kVariantSize, &type, 4) || type >= kVariantTypes) return false;
    }
    return true;
}

}  // namespace

GodotLayout learnGodotLayout(ProcessHandle& process, const std::vector<GodotObject>& objects, int major) {
    GodotLayout layout;
    layout.major = major;

    // Node name: the offset whose StringName gives the most different names
    // across nodes (other StringName fields repeat the same few values).
    {
        std::map<size_t, std::set<std::string>> names;
        size_t nodes = 0;
        std::vector<uint64_t> body(0x400 / 8);
        for (const auto& o : objects) {
            if (!o.isNode || nodes >= 512) continue;
            if (!readExact(process, o.address, body.data(), body.size() * 8)) continue;
            ++nodes;
            for (size_t i = 1; i < body.size(); ++i)
                // One-letter "names" are what a stray pointer to text gives
                // (Godot 4.7 keeps a node's name at +0x1e8 and other fields
                // look like names of one byte); real node names vote.
                if (auto name = godotStringName(process, body[i]);
                    name && std::count_if(name->begin(), name->end(), [](char c) { return (c & 0xC0) != 0x80; }) >= 2)
                    names[i * 8].insert(*name);
        }
        size_t best = 0;
        for (const auto& [offset, set] : names)
            if (set.size() > best) { best = set.size(); layout.nodeName = offset; }
        if (nodes > 1 && best < 2) layout.nodeName = 0;
    }

    // Script instance: an Object field pointing at a structure that points
    // back at the Object (GDScriptInstance::owner).
    std::set<uintptr_t> scripts;
    for (const auto& o : objects)
        if (o.className == "GDScript") scripts.insert(o.address);
    std::map<size_t, size_t> votes;
    std::vector<std::pair<uintptr_t, uintptr_t>> instances;   // (object, instance)
    for (const auto& o : objects) {
        if (o.className == "GDScript" || instances.size() >= 256) continue;
        std::vector<uint64_t> body(0x200 / 8);
        if (!readExact(process, o.address, body.data(), body.size() * 8)) continue;
        for (size_t i = 1; i < body.size(); ++i) {
            if (!plausiblePointer(body[i]) || body[i] == o.address) continue;
            uint64_t head[8];
            if (!readExact(process, body[i], head, sizeof head)) continue;
            bool owner = false, script = false;
            for (size_t k = 1; k < 8; ++k) {
                owner = owner || head[k] == o.address;
                script = script || scripts.count(head[k]);
            }
            if (owner && script) { ++votes[i * 8]; instances.push_back({o.address, body[i]}); }
        }
    }
    for (const auto& [offset, count] : votes)
        if (!layout.scriptInstance || count > votes[layout.scriptInstance]) layout.scriptInstance = offset;
    if (!layout.scriptInstance) return layout;

    // The instance's script, the script's member names, and the instance's
    // member Variants: each instance where all three agree votes for its
    // offsets, by its number of members, so a script of one or two
    // variables that agrees by chance does not decide (Godot 4.8's first
    // instances are small helper scripts).
    struct Offsets {
        size_t script = 0, names = 0, members = 0;
        bool inMap = false, local = false;
        bool operator<(const Offsets& o) const {
            return std::tie(script, names, members, inMap, local) <
                   std::tie(o.script, o.names, o.members, o.inMap, o.local);
        }
    };
    std::map<Offsets, size_t> layoutVotes;
    size_t voters = 0;
    for (const auto& [object, instance] : instances) {
        if (voters >= 64) break;
        auto pointer = readU64(process, object + layout.scriptInstance);
        if (!pointer || *pointer != instance) continue;
        std::vector<uint64_t> body(0x100 / 8);
        if (!readExact(process, instance, body.data(), body.size() * 8)) continue;
        std::optional<Offsets> found;
        size_t weight = 0;
        for (size_t s = 1; s < 8 && !found; ++s) {
            if (!scripts.count(body[s])) continue;
            std::vector<uint64_t> script(0x1000 / 8);
            if (!readExact(process, body[s], script.data(), script.size() * 8)) continue;
            for (size_t m = 1; m < script.size() && !found; ++m) {
                if (!plausiblePointer(script[m])) continue;
                bool inMap = false;
                auto names = memberNames(process, script[m]);
                if (!names && m + 1 < script.size()) {
                    names = memberNamesInMap(process, script[m], script[m + 1]);
                    inMap = bool(names);
                }
                if (!names) continue;
                for (size_t v = s + 1; v < body.size(); ++v) {
                    if (!plausiblePointer(body[v])) continue;
                    // Godot 4.8 keeps the members in a LocalVector: a u32
                    // count and a u32 capacity, then the data pointer.
                    // Earlier versions use a Vector, its size before the data.
                    const uint64_t local = body[v - 1];
                    const bool isLocal = uint32_t(local) == names->size() && (local >> 32) >= names->size() &&
                                         (local >> 32) < (uint64_t(1) << 20);
                    auto count = isLocal ? std::optional<uint64_t>(uint32_t(local)) : cowSize(process, body[v]);
                    if (!count || *count != names->size() || !plausibleVariants(process, body[v], *count)) continue;
                    found = Offsets{s * 8, m * 8, v * 8, inMap, isLocal};
                    weight = names->size();
                    break;
                }
            }
        }
        if (found) { layoutVotes[*found] += weight; ++voters; }
    }
    size_t best = 0;
    for (const auto& [offsets, weight] : layoutVotes)
        if (weight > best) {
            best = weight;
            layout.instanceScript = offsets.script;
            layout.scriptMembers = offsets.names;
            layout.instanceMembers = offsets.members;
            layout.membersInMap = offsets.inMap;
            layout.membersLocal = offsets.local;
        }
    return layout;
}

std::optional<std::string> godotNodeName(ProcessHandle& process, const GodotLayout& layout, uintptr_t object) {
    if (!layout.nodeName) return std::nullopt;
    auto data = readU64(process, object + layout.nodeName);
    if (!data) return std::nullopt;
    return godotStringName(process, *data);
}

namespace {

constexpr size_t kMaxElements = 256;   // of an Array or Dictionary shown
constexpr int kMaxDepth = 3;           // Arrays in Arrays

/// The Variant data pointer of an Array: ArrayPrivate holds a refcount,
/// then a Vector<Variant> (an empty write proxy in some versions, then the
/// CowData pointer). The first field that is a plausible Variant vector.
std::optional<std::pair<uintptr_t, uint64_t>> arrayData(ProcessHandle& process, uintptr_t priv) {
    if (!plausiblePointer(priv)) return std::nullopt;
    uint64_t fields[4];
    if (!readExact(process, priv, fields, sizeof fields)) return std::nullopt;
    bool empty = true;
    for (size_t i = 1; i < 4; ++i) {
        if (!plausiblePointer(fields[i])) continue;
        empty = false;
        auto count = cowSize(process, fields[i]);
        if (count && *count <= (uint64_t(1) << 24) &&
            plausibleVariants(process, fields[i], std::min<uint64_t>(*count, kMaxElements)))
            return std::pair<uintptr_t, uint64_t>{uintptr_t(fields[i]), *count};
    }
    // No data pointer at all: an empty Array (CowData is null until the
    // first element).
    if (empty) return std::pair<uintptr_t, uint64_t>{0, 0};
    return std::nullopt;
}

}  // namespace

GodotMember readGodotVariant(ProcessHandle& process, uintptr_t variant, int major, int depth) {
    GodotMember m;
    m.address = variant + 8;
    uint8_t raw[kVariantSize];
    if (!readExact(process, variant, raw, sizeof raw)) return m;
    std::memcpy(&m.type, raw, 4);
    m.typeName = godotVariantTypeName(m.type, major);
    int64_t i64;
    double f64;
    float f32[4];
    uint64_t p;
    std::memcpy(&i64, raw + 8, 8);
    std::memcpy(&f64, raw + 8, 8);
    std::memcpy(f32, raw + 8, 16);
    std::memcpy(&p, raw + 8, 8);
    char text[160];
    if (m.type == 1) m.value = raw[8] ? "true" : "false";
    else if (m.type == 2) m.value = std::to_string(i64);
    else if (m.type == 3) { snprintf(text, sizeof text, "%g", f64); m.value = text; }
    else if (m.type == 4) {
        auto s = readGodotString(process, p);
        m.value = s ? "\"" + *s + "\"" : "";
    } else if (m.type == 5) { snprintf(text, sizeof text, "(%g, %g)", f32[0], f32[1]); m.value = text; }
    else if (m.typeName == "Vector3") { snprintf(text, sizeof text, "(%g, %g, %g)", f32[0], f32[1], f32[2]); m.value = text; }
    else if (m.typeName == "Color") { snprintf(text, sizeof text, "(%g, %g, %g, %g)", f32[0], f32[1], f32[2], f32[3]); m.value = text; }
    else if (m.typeName == "Array" && depth < kMaxDepth) {
        // An Array holds a pointer to its ArrayPrivate.
        auto items = arrayData(process, uintptr_t(p));
        if (items) {
            const uint64_t shown = std::min<uint64_t>(items->second, kMaxElements);
            for (uint64_t i = 0; i < shown; ++i) {
                GodotMember e = readGodotVariant(process, items->first + i * kVariantSize, major, depth + 1);
                e.name = "[" + std::to_string(i) + "]";
                e.index = int(i);
                m.elements.push_back(std::move(e));
            }
            m.value = "size " + std::to_string(items->second);
        }
    } else if (m.typeName == "Dictionary" && major == 4 && depth < kMaxDepth && plausiblePointer(p)) {
        // DictionaryPrivate: a refcount, then (after a read-only Variant* in
        // some versions) HashMap<Variant, Variant>: its head element, whose
        // fields are next, prev, the key Variant, the value Variant.
        uint64_t fields[12];
        if (readExact(process, uintptr_t(p), fields, sizeof fields)) {
            for (size_t i = 1; i < 12 && m.elements.empty(); ++i) {
                if (!plausiblePointer(fields[i])) continue;
                std::vector<GodotMember> items;
                std::set<uint64_t> seen;
                uint64_t element = fields[i];
                bool ok = true;
                while (element && items.size() < kMaxElements) {
                    uint32_t keyType = 0, valueType = 0;
                    uint64_t next = 0;
                    if (!plausiblePointer(element) || !seen.insert(element).second ||
                        !readExact(process, element, &next, 8) || !readExact(process, element + 16, &keyType, 4) ||
                        !readExact(process, element + 16 + kVariantSize, &valueType, 4) || keyType == 0 ||
                        keyType >= kVariantTypes || valueType >= kVariantTypes) { ok = false; break; }
                    GodotMember key = readGodotVariant(process, element + 16, major, kMaxDepth);
                    GodotMember value = readGodotVariant(process, element + 16 + kVariantSize, major, depth + 1);
                    if (key.value.empty()) { ok = false; break; }
                    value.name = "[" + key.value + "]";
                    value.index = int(items.size());
                    items.push_back(std::move(value));
                    element = next;
                }
                // The size field follows the HashMap's pointers; at least the
                // elements must be readable keys.
                if (ok && !items.empty()) m.elements = std::move(items);
            }
            if (!m.elements.empty()) m.value = "size " + std::to_string(m.elements.size());
        }
    } else if (m.typeName == "Dictionary" && major == 3 && depth < kMaxDepth && plausiblePointer(p)) {
        // Godot 3: DictionaryPrivate holds an OrderedHashMap, a HashMap of
        // keys to list elements and then a List in insertion order: its
        // _Data (first, last, size). Element: a pointer to the key Variant,
        // the value Variant, then next.
        uint64_t fields[8];
        if (readExact(process, uintptr_t(p), fields, sizeof fields)) {
            for (size_t i = 1; i < 8 && m.elements.empty(); ++i) {
                if (!plausiblePointer(fields[i])) continue;
                uint64_t list[3];
                if (!readExact(process, fields[i], list, sizeof list) || !plausiblePointer(list[0]) ||
                    !plausiblePointer(list[1]) || int64_t(uint32_t(list[2])) <= 0)
                    continue;
                std::vector<GodotMember> items;
                std::set<uint64_t> seen;
                bool ok = true;
                for (uint64_t element = list[0]; element && items.size() < kMaxElements; ) {
                    uint64_t head[5];
                    uint32_t valueType = 0;
                    if (!plausiblePointer(element) || !seen.insert(element).second ||
                        !readExact(process, element, head, sizeof head) || !plausiblePointer(head[0]) ||
                        !readExact(process, element + 8, &valueType, 4) || valueType >= kVariantTypes) { ok = false; break; }
                    GodotMember key = readGodotVariant(process, uintptr_t(head[0]), major, kMaxDepth);
                    if (key.value.empty() || key.type == 0) { ok = false; break; }
                    GodotMember value = readGodotVariant(process, element + 8, major, depth + 1);
                    value.name = "[" + key.value + "]";
                    value.index = int(items.size());
                    items.push_back(std::move(value));
                    element = head[4];   // after the 24-byte value
                }
                if (ok && items.size() == uint32_t(list[2])) m.elements = std::move(items);
            }
            if (!m.elements.empty()) m.value = "size " + std::to_string(m.elements.size());
        }
    }
    return m;
}

std::vector<GodotMember> godotScriptMembers(ProcessHandle& process, const GodotLayout& layout, uintptr_t object) {
    std::vector<GodotMember> out;
    if (!layout.scriptInstance || !layout.instanceMembers) return out;
    auto instance = readU64(process, object + layout.scriptInstance);
    if (!instance || !plausiblePointer(*instance)) return out;
    auto script = readU64(process, *instance + layout.instanceScript);
    auto data = readU64(process, *instance + layout.instanceMembers);
    if (!script || !data || !plausiblePointer(*script) || !plausiblePointer(*data)) return out;
    auto head = readU64(process, *script + layout.scriptMembers);
    std::optional<std::map<int, std::string>> names;
    if (head && layout.membersInMap) {
        if (auto nil = readU64(process, *script + layout.scriptMembers + 8)) names = memberNamesInMap(process, *head, *nil);
    } else if (head) {
        names = memberNames(process, *head);
    }
    std::optional<uint64_t> count;
    if (layout.membersLocal) {
        if (auto word = readU64(process, *instance + layout.instanceMembers - 8)) count = uint32_t(*word);
    } else {
        count = cowSize(process, *data);
    }
    if (!names || !count || *count != names->size()) return out;
    for (const auto& [index, name] : *names) {
        GodotMember m = readGodotVariant(process, *data + uintptr_t(index) * kVariantSize, layout.major);
        m.name = name;
        m.index = index;
        out.push_back(std::move(m));
    }
    return out;
}

void nameGodotObjectMembers(ProcessHandle& process, const GodotLayout& layout, const std::vector<GodotObject>& objects,
                            std::vector<GodotMember>& members) {
    std::unordered_map<uintptr_t, const GodotObject*> byAddress;
    for (const auto& o : objects) byAddress.emplace(o.address, &o);
    std::function<void(GodotMember&)> name = [&](GodotMember& m) {
        for (auto& e : m.elements) name(e);
        if (m.typeName != "Object" || !m.elements.empty()) return;
        uint64_t words[2] = {0, 0};
        auto r = process.read(m.address, words, sizeof words);
        if (!r || *r != sizeof words) return;
        for (uint64_t w : words) {
            auto it = w ? byAddress.find(static_cast<uintptr_t>(w)) : byAddress.end();
            if (it == byAddress.end()) continue;
            const GodotObject& target = *it->second;
            m.object = target.address;
            m.value = target.className.empty() ? std::string("Object") : target.className;
            if (target.isNode)
                if (auto node = godotNodeName(process, layout, target.address)) m.value += " \"" + *node + "\"";
            return;
        }
    };
    for (auto& m : members) name(m);
}

}  // namespace ce
