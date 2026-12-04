#include "analysis/unreal_reader.hpp"
#include "platform/process_api.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace ce {

namespace { constexpr size_t kNameCacheEntries = 1 << 20; }


namespace {

constexpr size_t kMaxNameChars = 1024;   // FNameEntry's own limit is NAME_SIZE, 1024
constexpr int kMaxOuterDepth = 64;       // a cycle or a corrupt chain stops here
constexpr int32_t kMaxObjects = 1 << 26; // 67M slots: anything larger is not a real count

bool printable(const std::string& text) {
    if (text.empty()) return false;
    for (unsigned char c : text)
        if (c < 0x20 || c == 0x7f) return false;
    return true;
}

// UTF-16 to UTF-8, with unpaired surrogates as U+FFFD.
std::string utf8(const std::vector<char16_t>& wide) {
    std::string out;
    for (size_t i = 0; i < wide.size(); ++i) {
        uint32_t c = wide[i];
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < wide.size() && wide[i + 1] >= 0xDC00 && wide[i + 1] <= 0xDFFF)
            c = 0x10000 + ((c - 0xD800) << 10) + (wide[++i] - 0xDC00);
        else if (c >= 0xD800 && c <= 0xDFFF)
            c = 0xFFFD;
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | (c >> 6)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            out += static_cast<char>(0xE0 | (c >> 12)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (c >> 18)); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

} // namespace

UnrealReader::UnrealReader(ProcessHandle& process, uintptr_t names, uintptr_t objects, UnrealLayout layout)
    : process_(process), names_(names), objects_(objects), layout_(layout) {}

std::optional<uintptr_t> UnrealReader::readPointer(uintptr_t address) const {
    uint64_t value = 0;
    const size_t width = process_.is64bit() ? 8 : 4;
    auto read = process_.read(address, &value, width);
    if (!read || *read != width) return std::nullopt;
    return static_cast<uintptr_t>(value);
}

std::optional<int32_t> UnrealReader::readInt32(uintptr_t address) const {
    int32_t value = 0;
    auto read = process_.read(address, &value, sizeof(value));
    if (!read || *read != sizeof(value)) return std::nullopt;
    return value;
}

std::optional<std::string> UnrealReader::poolName(uint32_t index) const {
    const uint32_t block = index >> 16;
    const uint64_t offset = uint64_t(index & 0xFFFF) * layout_.poolStride;
    if (block >= layout_.poolMaxBlocks) return std::nullopt;
    const size_t width = process_.is64bit() ? 8 : 4;
    auto base = readPointer(names_ + layout_.poolBlocks + uint64_t(block) * width);
    if (!base || !*base) return std::nullopt;
    const uintptr_t entry = *base + offset;
    uint16_t header = 0;
    auto read = process_.read(entry, &header, sizeof(header));
    if (!read || *read != sizeof(header)) return std::nullopt;
    const bool wide = header & 1;
    const size_t length = header >> layout_.poolLengthShift;
    if (length == 0 || length > kMaxNameChars) return std::nullopt;
    const uintptr_t text = entry + layout_.poolHeaderBytes;
    if (wide) {
        std::vector<char16_t> chars(length);
        read = process_.read(text, chars.data(), length * sizeof(char16_t));
        if (!read || *read != length * sizeof(char16_t)) return std::nullopt;
        return utf8(chars);
    }
    std::string chars(length, '\0');
    read = process_.read(text, chars.data(), length);
    if (!read || *read != length) return std::nullopt;
    return chars;
}

std::optional<std::string> UnrealReader::arrayName(uint32_t index) const {
    if (!layout_.arrayChunkEntries) return std::nullopt;
    const uint32_t chunk = index / layout_.arrayChunkEntries, slot = index % layout_.arrayChunkEntries;
    if (chunk >= layout_.arrayMaxChunks) return std::nullopt;
    const size_t width = process_.is64bit() ? 8 : 4;
    auto chunkBase = readPointer(names_ + uint64_t(chunk) * width);
    if (!chunkBase || !*chunkBase) return std::nullopt;
    auto entry = readPointer(*chunkBase + uint64_t(slot) * width);
    if (!entry || !*entry) return std::nullopt;
    auto flags = readInt32(*entry + layout_.arrayEntryIndex);
    if (!flags) return std::nullopt;
    const uintptr_t text = *entry + layout_.arrayEntryText;
    // The text ends at a NUL; read it in small pieces so a short mapping still works.
    if (*flags & 1) {
        std::vector<char16_t> chars;
        for (size_t i = 0; i < kMaxNameChars; ++i) {
            char16_t c = 0;
            auto read = process_.read(text + i * 2, &c, sizeof(c));
            if (!read || *read != sizeof(c)) return std::nullopt;
            if (!c) return chars.empty() ? std::nullopt : std::optional<std::string>(utf8(chars));
            chars.push_back(c);
        }
        return std::nullopt;
    }
    std::string chars;
    char piece[64];
    while (chars.size() < kMaxNameChars) {
        auto read = process_.read(text + chars.size(), piece, sizeof(piece));
        if (!read || *read == 0) return std::nullopt;
        const size_t got = *read;
        const void* end = std::memchr(piece, 0, got);
        if (end) {
            chars.append(piece, static_cast<const char*>(end) - piece);
            return chars.empty() ? std::nullopt : std::optional<std::string>(chars);
        }
        chars.append(piece, got);
    }
    return std::nullopt;
}

std::optional<std::string> UnrealReader::name(uint32_t comparisonIndex, uint32_t number) const {
    std::optional<std::string> text;
    if (auto cached = nameCache_.find(comparisonIndex); cached != nameCache_.end()) {
        text = cached->second;
    } else {
        text = layout_.names == UnrealNameTable::NamePool ? poolName(comparisonIndex) : arrayName(comparisonIndex);
        if (text && !printable(*text)) text.reset();
        if (nameCache_.size() < kNameCacheEntries) nameCache_.emplace(comparisonIndex, text);
    }
    if (!text) return std::nullopt;
    if (number > 0) *text += "_" + std::to_string(number - 1);
    return text;
}

std::optional<std::string> UnrealReader::nameAt(uintptr_t address) const {
    int32_t fname[2] = {};   // ComparisonIndex, Number: one read
    auto read = process_.read(address, fname, sizeof(fname));
    if (!read || *read != sizeof(fname) || fname[0] < 0 || fname[1] < 0) return std::nullopt;
    return name(static_cast<uint32_t>(fname[0]), static_cast<uint32_t>(fname[1]));
}

std::optional<int32_t> UnrealReader::objectCount() const {
    auto count = readInt32(objects_ + layout_.objectsCount);
    if (!count || *count < 0 || *count > kMaxObjects) return std::nullopt;
    return count;
}

std::optional<uintptr_t> UnrealReader::objectAt(int32_t index) const {
    auto count = objectCount();
    if (!count || index < 0 || index >= *count || !layout_.objectsChunkElements) return std::nullopt;
    const uint32_t chunk = static_cast<uint32_t>(index) / layout_.objectsChunkElements;
    const uint32_t slot = static_cast<uint32_t>(index) % layout_.objectsChunkElements;
    const size_t width = process_.is64bit() ? 8 : 4;
    auto chunks = readPointer(objects_ + layout_.objectsChunks);
    if (!chunks || !*chunks) return std::nullopt;
    if (layout_.objectsFlat) return readPointer(*chunks + uint64_t(index) * layout_.objectItemSize);
    auto chunkBase = readPointer(*chunks + uint64_t(chunk) * width);
    if (!chunkBase || !*chunkBase) return std::nullopt;
    return readPointer(*chunkBase + uint64_t(slot) * layout_.objectItemSize);
}

std::optional<UnrealObject> UnrealReader::object(uintptr_t address) const {
    if (!address) return std::nullopt;
    UnrealObject out;
    out.address = address;
    auto own = nameAt(address + layout_.objectName);
    auto cls = readPointer(address + layout_.objectClass);
    auto outer = readPointer(address + layout_.objectOuter);
    if (!own || !cls || !outer) return std::nullopt;
    out.name = *own;
    out.classAddress = *cls;
    out.outerAddress = *outer;
    if (*cls)
        if (auto className = nameAt(*cls + layout_.objectName)) out.className = *className;
    // The outers, innermost first, until the package (no outer); a cycle or a
    // chain deeper than any real one is not a full name.
    std::vector<std::string> parts{out.name};
    std::unordered_set<uintptr_t> seen{address};
    uintptr_t next = *outer;
    for (int depth = 0; next; ++depth) {
        if (depth == kMaxOuterDepth || !seen.insert(next).second) return std::nullopt;
        auto part = nameAt(next + layout_.objectName);
        auto parent = readPointer(next + layout_.objectOuter);
        if (!part || !parent) return std::nullopt;
        parts.push_back(*part);
        next = *parent;
    }
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (!out.path.empty()) out.path += '.';
        out.path += *it;
    }
    return out;
}

// The address of every object in GObjects, in index order, to `visit`
// (which returns false to stop), at most `maxScanned` slots. The item array
// is read in blocks, not one read per object.
template <class Visit>
static void visitObjectAddresses(const UnrealReader& reader, ProcessHandle& process, uintptr_t objects,
                                 const UnrealLayout& layout, int32_t maxScanned, Visit visit) {
    auto count = reader.objectCount();
    if (!count) return;
    const int32_t last = std::min(*count, std::max<int32_t>(0, maxScanned));
    const size_t width = process.is64bit() ? 8 : 4;
    auto readPointer = [&](uintptr_t address) -> std::optional<uintptr_t> {
        uint64_t value = 0;
        auto read = process.read(address, &value, width);
        if (!read || *read != width) return std::nullopt;
        return static_cast<uintptr_t>(value);
    };
    auto chunks = readPointer(objects + layout.objectsChunks);
    if (!chunks || !*chunks || !layout.objectsChunkElements || layout.objectItemSize < width) return;
    constexpr uint32_t kBlock = 4096;   // items per read
    std::vector<uint8_t> block(size_t(kBlock) * layout.objectItemSize);
    for (int32_t first = 0; first < last; ) {
        // Before Unreal 4.20 the items are one flat array (objectsFlat), as
        // objectAt reads them; later they sit in chunks.
        const uint32_t chunk = layout.objectsFlat ? 0 : static_cast<uint32_t>(first) / layout.objectsChunkElements;
        const uint32_t slot = layout.objectsFlat ? static_cast<uint32_t>(first) : static_cast<uint32_t>(first) % layout.objectsChunkElements;
        const uint32_t inChunk = layout.objectsFlat ? static_cast<uint32_t>(last - first)
                                                    : std::min<uint32_t>(layout.objectsChunkElements - slot, static_cast<uint32_t>(last - first));
        const uint32_t n = std::min(inChunk, kBlock);
        auto chunkBase = layout.objectsFlat ? chunks : readPointer(*chunks + uint64_t(chunk) * width);
        if (chunkBase && *chunkBase) {
            const size_t bytes = size_t(n) * layout.objectItemSize;
            auto read = process.read(*chunkBase + uint64_t(slot) * layout.objectItemSize, block.data(), bytes);
            const size_t got = read ? *read : 0;
            for (uint32_t i = 0; i < n; ++i) {
                const size_t at = size_t(i) * layout.objectItemSize;
                if (at + width > got) break;
                uint64_t address = 0;
                std::memcpy(&address, block.data() + at, width);
                if (address && !visit(static_cast<uintptr_t>(address))) return;
            }
        }
        first += static_cast<int32_t>(n);
    }
}

// Every object in GObjects, decoded, in index order, to `visit` (which
// returns false to stop), at most `maxScanned` slots.
template <class Visit>
static void visitObjects(const UnrealReader& reader, ProcessHandle& process, uintptr_t objects, const UnrealLayout& layout,
                         int32_t maxScanned, Visit visit) {
    visitObjectAddresses(reader, process, objects, layout, maxScanned, [&](uintptr_t address) {
        auto item = reader.object(address);
        return !item || visit(std::move(*item));
    });
}

std::vector<UnrealObject> UnrealReader::findObjects(const std::string& wanted, size_t limit, int32_t maxScanned) const {
    std::vector<UnrealObject> found;
    if (!limit) return found;
    // An object's path ends with its own name, so only objects named like the
    // wanted path's last part (or the whole of it) are decoded.
    std::string last = wanted;
    if (const size_t space = last.rfind(' '); space != std::string::npos) last = last.substr(space + 1);   // "Class /Script/..."
    if (const size_t dot = last.rfind('.'); dot != std::string::npos) last = last.substr(dot + 1);
    else if (const size_t slash = last.rfind('/'); slash != std::string::npos) last = last.substr(slash + 1);
    visitObjectAddresses(*this, process_, objects_, layout_, maxScanned, [&](uintptr_t address) {
        auto own = nameAt(address + layout_.objectName);
        if (!own || (*own != last && *own != wanted)) return true;
        auto item = object(address);
        if (item && (item->name == wanted || item->path == wanted || item->fullName() == wanted)) found.push_back(std::move(*item));
        return found.size() < limit;
    });
    return found;
}

std::vector<UnrealObject> UnrealReader::searchClasses(const std::string& text, size_t limit, int32_t maxScanned,
                                                      size_t* total) const {
    std::vector<UnrealObject> found;
    if (total) *total = 0;
    if (text.empty() || !limit) return found;
    auto lower = [](std::string value) {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        return value;
    };
    const std::string wanted = lower(text);
    // The object's own name and its class's name first (cached names); only
    // classes and structs whose name matches are decoded.
    visitObjectAddresses(*this, process_, objects_, layout_, maxScanned, [&](uintptr_t address) {
        auto own = nameAt(address + layout_.objectName);
        if (!own || lower(*own).find(wanted) == std::string::npos) return true;
        auto cls = readPointer(address + layout_.objectClass);
        auto className = cls && *cls ? nameAt(*cls + layout_.objectName) : std::nullopt;
        if (!className) return true;
        const bool isClass = *className == "ScriptStruct" ||
                             (className->size() >= 5 && className->compare(className->size() - 5, 5, "Class") == 0);
        if (!isClass) return true;
        if (auto item = object(address)) found.push_back(std::move(*item));
        return found.size() < 20000;   // every match up to a cap, so the newest can come first
    });
    std::reverse(found.begin(), found.end());
    if (total) *total = found.size();
    if (found.size() > limit) found.resize(limit);
    return found;
}

std::vector<UnrealPlayer> UnrealReader::players(size_t limit, int32_t maxScanned) const {
    std::vector<UnrealPlayer> out;
    if (!limit) return out;
    uintptr_t controllerClass = 0;
    for (const auto& o : findObjects("/Script/Engine.PlayerController", 8, maxScanned))
        if (o.className == "Class") { controllerClass = o.address; break; }
    if (!controllerClass) return out;
    std::unordered_map<uintptr_t, std::optional<int32_t>> pawnOffset;   // per controller class
    for (const auto& controller : instances(controllerClass, 16, maxScanned)) {
        auto known = pawnOffset.find(controller.classAddress);
        if (known == pawnOffset.end()) {
            std::optional<int32_t> acknowledged, pawn;
            for (const auto& property : properties(controller.classAddress)) {
                if (property.type != "ObjectProperty") continue;
                if (property.name == "AcknowledgedPawn") acknowledged = property.offset;
                else if (property.name == "Pawn") pawn = property.offset;
            }
            known = pawnOffset.emplace(controller.classAddress, acknowledged ? acknowledged : pawn).first;
        }
        if (!known->second) continue;
        auto pawnAddress = readPointer(controller.address + static_cast<uintptr_t>(*known->second));
        if (!pawnAddress || !*pawnAddress) continue;
        auto pawn = object(*pawnAddress);
        if (!pawn || pawn->path.find("Default__") != std::string::npos) continue;
        out.push_back({controller, *pawn});
        if (out.size() >= limit) break;
    }
    return out;
}

std::vector<UnrealObject> UnrealReader::instances(uintptr_t classAddress, size_t limit, int32_t maxScanned) const {
    std::vector<UnrealObject> found;
    if (!classAddress || !limit) return found;
    // Whether a class derives from the wanted one, cached per class.
    std::unordered_map<uintptr_t, bool> derives;
    auto isA = [&](uintptr_t cls) {
        std::vector<uintptr_t> chain;
        bool result = false;
        for (uintptr_t current = cls; current && chain.size() < kMaxOuterDepth; ) {
            if (auto known = derives.find(current); known != derives.end()) { result = known->second; break; }
            if (current == classAddress) { result = true; break; }
            chain.push_back(current);
            auto super = readPointer(current + layout_.structSuper);
            if (!super || std::find(chain.begin(), chain.end(), *super) != chain.end()) break;
            current = *super;
        }
        for (uintptr_t c : chain) derives[c] = result;
        return result;
    };
    // The class pointer first (one read); only objects of a matching class are decoded.
    visitObjectAddresses(*this, process_, objects_, layout_, maxScanned, [&](uintptr_t address) {
        auto cls = readPointer(address + layout_.objectClass);
        if (!cls || !*cls || !isA(*cls)) return true;
        auto item = object(address);
        if (item && item->path.find("Default__") == std::string::npos) found.push_back(std::move(*item));
        return found.size() < limit;
    });
    return found;
}

// The class an object, class, interface or soft property holds, or the
// struct of a struct property: a pointer right after the property, to an
// object whose own class is a ...Class or ScriptStruct.
void UnrealReader::propertyTarget(uintptr_t address, UnrealProperty& property) const {
    static const char* const kinds[] = {"ObjectProperty", "WeakObjectProperty", "LazyObjectProperty", "SoftObjectProperty",
                                        "ClassProperty", "SoftClassProperty", "InterfaceProperty", "StructProperty",
                                        "ByteProperty", "EnumProperty"};
    if (std::none_of(std::begin(kinds), std::end(kinds), [&](const char* kind) { return property.type == kind; })) return;
    auto pointer = readPointer(address);
    if (!pointer || !*pointer) return;
    auto target = object(*pointer);
    if (!target) return;
    const std::string& kind = target->className;
    const bool isEnum = kind == "Enum" || kind == "UserDefinedEnum";
    if (property.type == "ByteProperty" || property.type == "EnumProperty") {
        if (!isEnum) return;   // a plain byte has no enum here
    } else if (!(kind == "ScriptStruct" || kind == "UserDefinedStruct" ||
                 (kind.size() >= 5 && kind.compare(kind.size() - 5, 5, "Class") == 0))) {
        return;
    }
    property.target = target->name;
    property.targetAddress = *pointer;
}

namespace {
// "FloatProperty" -> "float", as UHT writes these types in C++.
std::string simpleType(const std::string& type) {
    static const std::pair<const char*, const char*> names[] = {
        {"FloatProperty", "float"},   {"DoubleProperty", "double"}, {"IntProperty", "int32"},
        {"Int8Property", "int8"},     {"Int16Property", "int16"},   {"Int64Property", "int64"},
        {"UInt16Property", "uint16"}, {"UInt32Property", "uint32"}, {"UInt64Property", "uint64"},
        {"ByteProperty", "uint8"},    {"BoolProperty", "bool"},     {"NameProperty", "FName"},
        {"StrProperty", "FString"},   {"TextProperty", "FText"},
    };
    for (const auto& [from, to] : names)
        if (type == from) return to;
    const std::string tail = "Property";
    if (type.size() > tail.size() && type.compare(type.size() - tail.size(), tail.size(), tail) == 0)
        return type.substr(0, type.size() - tail.size());
    return type;
}
} // namespace

std::string UnrealProperty::displayType() const {
    if (!inner.empty()) return inner;
    if (!target.empty()) {
        if (type == "ObjectProperty" || type == "InterfaceProperty") return target + "*";
        if (type == "WeakObjectProperty") return "TWeakObjectPtr<" + target + ">";
        if (type == "LazyObjectProperty") return "TLazyObjectPtr<" + target + ">";
        if (type == "SoftObjectProperty") return "TSoftObjectPtr<" + target + ">";
        if (type == "ClassProperty") return "TSubclassOf<" + target + ">";
        if (type == "SoftClassProperty") return "TSoftClassPtr<" + target + ">";
        return target;   // a struct or an enum
    }
    return simpleType(type);
}

std::string UnrealReader::elementType(uintptr_t address, bool legacy) const {
    UnrealProperty element;
    if (legacy) {
        auto item = object(address);
        if (!item) return "?";
        element.type = item->className;
        if (element.type != "BoolProperty") propertyTarget(address + layout_.uPropertyTarget, element);
    } else {
        auto fieldClass = readPointer(address + layout_.fieldClass);
        if (!fieldClass || !*fieldClass) return "?";
        element.type = nameAt(*fieldClass).value_or("?");
        if (element.type != "BoolProperty") propertyTarget(address + layout_.propertyTarget, element);
    }
    propertyInner(address + (legacy ? layout_.uPropertyInner : layout_.propertyInner), legacy, element);   // TArray<TArray<...>>
    return element.displayType();
}

// The element types of TArray, TSet and TMap: pointers to their inner
// properties right after the property itself.
void UnrealReader::propertyInner(uintptr_t address, bool legacy, UnrealProperty& property) const {
    const bool array = property.type == "ArrayProperty", set = property.type == "SetProperty",
               map = property.type == "MapProperty";
    if (!array && !set && !map) return;
    auto first = readPointer(address);
    if (!first || !*first) return;
    static thread_local int depth = 0;   // nested containers, and a guard against a pointer loop
    if (depth >= 3) return;
    ++depth;
    std::string key = elementType(*first, legacy);
    std::string value;
    if (map) {
        auto second = readPointer(address + sizeof(uintptr_t));
        value = second && *second ? elementType(*second, legacy) : "?";
    }
    --depth;
    if (key == "?") return;
    if (array) property.inner = "TArray<" + key + ">";
    else if (set) property.inner = "TSet<" + key + ">";
    else if (value != "?") property.inner = "TMap<" + key + ", " + value + ">";
}

// A bool property's bit: FieldSize, ByteOffset, ByteMask, FieldMask. A
// bitfield has one bit in ByteMask and FieldMask; a native bool has 0xFF
// and no bit. Anything else (another engine layout) leaves the bit unknown.
void UnrealReader::boolBit(uintptr_t address, UnrealProperty& property) const {
    uint8_t bytes[4] = {};
    auto read = process_.read(address, bytes, sizeof(bytes));
    if (!read || *read != sizeof(bytes)) return;
    const uint8_t fieldSize = bytes[0], byteOffset = bytes[1], byteMask = bytes[2], fieldMask = bytes[3];
    if (fieldSize != property.elementSize || byteOffset >= fieldSize) return;
    if (fieldMask == 0xFF) return;   // a whole bool
    if (byteMask == 0 || (byteMask & (byteMask - 1)) || fieldMask != byteMask) return;
    property.offset += byteOffset;
    property.bit = __builtin_ctz(byteMask);
}

std::vector<UnrealProperty> UnrealReader::properties(uintptr_t address, bool inherited, size_t maxProperties) const {
    std::vector<UnrealProperty> out;
    std::unordered_set<uintptr_t> structs, fields;
    auto endsWith = [](const std::string& text, const char* tail) {
        const size_t n = std::strlen(tail);
        return text.size() > n && text.compare(text.size() - n, n, tail) == 0;
    };
    for (uintptr_t current = address; current && out.size() < maxProperties; ) {
        if (structs.size() == kMaxOuterDepth || !structs.insert(current).second) break;   // a SuperStruct cycle
        const std::string owner = nameAt(current + layout_.objectName).value_or("");
        const size_t before = out.size();
        // UE 4.25+ and 5: FProperty in ChildProperties.
        auto field = layout_.childProperties ? readPointer(current + layout_.structChildProperties)
                                             : std::optional<uintptr_t>{};
        while (field && *field && out.size() < maxProperties) {
            if (!fields.insert(*field).second) break;                                     // a Next cycle
            UnrealProperty property;
            auto name = nameAt(*field + layout_.fieldName);
            auto fieldClass = readPointer(*field + layout_.fieldClass);
            auto offset = readInt32(*field + layout_.propertyOffset);
            auto size = readInt32(*field + layout_.propertyElementSize);
            auto dim = readInt32(*field + layout_.propertyArrayDim);
            if (!name || !fieldClass || !offset || !size || !dim || *offset < 0 || *size < 0 || *dim < 1) break;
            property.name = *name;
            if (*fieldClass) property.type = nameAt(*fieldClass).value_or("");   // FFieldClass starts with its FName
            property.owner = owner;
            property.offset = *offset;
            property.elementSize = *size;
            property.arrayDim = *dim;
            if (property.type == "BoolProperty") boolBit(*field + layout_.boolProperty, property);
            else propertyTarget(*field + layout_.propertyTarget, property);
            propertyInner(*field + layout_.propertyInner, false, property);
            out.push_back(std::move(property));
            field = readPointer(*field + layout_.fieldNext);
        }
        // Before 4.25: UProperty objects in Children, between the functions.
        if (out.size() == before) {
            auto child = readPointer(current + layout_.structChildren);
            for (int count = 0; child && *child && out.size() < maxProperties && count < 65536; ++count) {
                if (!fields.insert(*child).second) break;
                auto item = object(*child);
                if (!item) break;
                if (endsWith(item->className, "Property")) {
                    auto offset = readInt32(*child + layout_.uPropertyOffset);
                    auto size = readInt32(*child + layout_.uPropertyElementSize);
                    auto dim = readInt32(*child + layout_.uPropertyArrayDim);
                    if (!offset || !size || !dim || *offset < 0 || *size < 0 || *dim < 1) break;
                    UnrealProperty property{item->name, item->className, owner, *offset, *size, *dim};
                    if (property.type == "BoolProperty") boolBit(*child + layout_.uBoolProperty, property);
                    else propertyTarget(*child + layout_.uPropertyTarget, property);
                    propertyInner(*child + layout_.uPropertyInner, true, property);
                    out.push_back(std::move(property));
                }
                child = readPointer(*child + layout_.uFieldNext);
            }
        }
        if (!inherited) break;
        auto super = readPointer(current + layout_.structSuper);
        if (!super) break;
        current = *super;
    }
    return out;
}

} // namespace ce
