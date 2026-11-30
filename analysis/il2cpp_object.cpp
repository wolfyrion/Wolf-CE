// Live IL2CPP objects: see il2cpp_object.hpp.
#include "analysis/il2cpp_object.hpp"

#include "platform/process_api.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ce {
namespace {

// Il2CppTypeEnum values the fields use.
enum : uint8_t {
    kBoolean = 0x02, kChar = 0x03, kI1 = 0x04, kU1 = 0x05, kI2 = 0x06, kU2 = 0x07, kI4 = 0x08, kU4 = 0x09,
    kI8 = 0x0a, kU8 = 0x0b, kR4 = 0x0c, kR8 = 0x0d, kString = 0x0e, kPtr = 0x0f, kValueType = 0x11,
    kClass = 0x12, kVar = 0x13, kArray = 0x14, kGenericInst = 0x15, kI = 0x18, kU = 0x19, kObject = 0x1c,
    kSzArray = 0x1d, kMVar = 0x1e,
};

template <typename T>
std::optional<T> readValue(ProcessHandle& proc, uintptr_t address) {
    T v{};
    auto r = proc.read(address, &v, sizeof v);
    if (!r || *r != sizeof v) return std::nullopt;
    return v;
}

std::optional<uintptr_t> readPointer(ProcessHandle& proc, uintptr_t address, size_t width) {
    if (width == 4) {
        auto v = readValue<uint32_t>(proc, address);
        return v ? std::optional<uintptr_t>(*v) : std::nullopt;
    }
    auto v = readValue<uint64_t>(proc, address);
    return v ? std::optional<uintptr_t>(static_cast<uintptr_t>(*v)) : std::nullopt;
}

// A class or namespace name as the runtime keeps it: short, printable and
// made of the characters C# and the IL2CPP compiler put in names.
std::optional<std::string> readName(ProcessHandle& proc, uintptr_t address, bool allowEmpty) {
    if (!address) return allowEmpty ? std::optional<std::string>("") : std::nullopt;
    char buffer[256];
    auto r = proc.read(address, buffer, sizeof buffer);
    if (!r || *r == 0) return std::nullopt;
    const size_t got = *r;
    std::string name;
    for (size_t i = 0; i < got; ++i) {
        const unsigned char c = static_cast<unsigned char>(buffer[i]);
        if (c == 0) {
            if (name.empty() && !allowEmpty) return std::nullopt;
            return name;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        std::strchr("_`<>.+$=-|,[] ", c) != nullptr || c >= 0x80;
        if (!ok) return std::nullopt;
        name += static_cast<char>(c);
    }
    return std::nullopt;   // no end within 255 bytes: not a name
}

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

std::string hexAddress(uintptr_t a) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(a));
    return b;
}

std::string number(double v) {
    char b[64];
    std::snprintf(b, sizeof b, "%.6g", v);
    return b;
}

bool isReference(uint8_t t) {
    return t == kClass || t == kObject || t == kSzArray || t == kArray || t == kGenericInst || t == kVar ||
           t == kMVar || t == kString;
}

// Unity's small vector structs, shown by their components.
std::optional<std::string> unityVector(ProcessHandle& proc, uintptr_t at, const std::string& type) {
    int count = 0;
    if (type == "UnityEngine.Vector2") count = 2;
    else if (type == "UnityEngine.Vector3") count = 3;
    else if (type == "UnityEngine.Vector4" || type == "UnityEngine.Quaternion" || type == "UnityEngine.Color" ||
             type == "UnityEngine.Rect") count = 4;
    if (!count) return std::nullopt;
    float v[4] = {};
    auto r = proc.read(at, v, sizeof(float) * count);
    if (!r || *r != sizeof(float) * count) return std::nullopt;
    std::string out = "(";
    for (int i = 0; i < count; ++i) out += (i ? ", " : "") + number(v[i]);
    return out + ")";
}

void fillValue(ProcessHandle& proc, uintptr_t object, size_t width, size_t maxChars, Il2CppLiveField& f) {
    const uintptr_t at = object + static_cast<uintptr_t>(f.offset);
    auto unreadable = [&] { f.value = "(unreadable)"; };
    switch (f.typeEnum) {
    case kBoolean: { auto v = readValue<uint8_t>(proc, at); if (!v) return unreadable(); f.value = *v ? "true" : "false"; return; }
    case kChar: {
        auto v = readValue<uint16_t>(proc, at);
        if (!v) return unreadable();
        f.value = "'";
        appendUtf8(f.value, *v);
        f.value += "'";
        return;
    }
    case kI1: { auto v = readValue<int8_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kU1: { auto v = readValue<uint8_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kI2: { auto v = readValue<int16_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kU2: { auto v = readValue<uint16_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kI4: { auto v = readValue<int32_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kU4: { auto v = readValue<uint32_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kI8: { auto v = readValue<int64_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kU8: { auto v = readValue<uint64_t>(proc, at); if (!v) return unreadable(); f.value = std::to_string(*v); return; }
    case kR4: { auto v = readValue<float>(proc, at); if (!v) return unreadable(); f.value = number(*v); return; }
    case kR8: { auto v = readValue<double>(proc, at); if (!v) return unreadable(); f.value = number(*v); return; }
    case kPtr: case kI: case kU: {
        auto v = readPointer(proc, at, width);
        if (!v) return unreadable();
        f.value = hexAddress(*v);
        return;
    }
    case kValueType: {
        if (auto v = unityVector(proc, at, f.typeName)) { f.value = *v; return; }
        // Enums are value types too; their underlying value is almost always an int.
        auto v = readValue<int32_t>(proc, at);
        if (!v) return unreadable();
        f.value = std::to_string(*v) + " (" + (f.typeName.empty() ? std::string("struct") : f.typeName) + ")";
        return;
    }
    default: break;
    }
    if (!isReference(f.typeEnum)) {
        f.value = "(type " + std::to_string(f.typeEnum) + ")";
        return;
    }
    auto target = readPointer(proc, at, width);
    if (!target) return unreadable();
    if (!*target) { f.value = "null"; return; }
    f.reference = *target;
    if (f.typeEnum == kString || f.typeName == "System.String") {
        if (auto s = readIl2CppString(proc, *target, maxChars)) {
            f.value = "\"" + *s + "\"";
            f.referenceClass = "System.String";
            return;
        }
    }
    auto cls = readIl2CppObjectClass(proc, *target);
    f.value = hexAddress(*target);
    if (!cls) return;
    f.referenceClass = cls->fullName();
    if (f.typeEnum == kSzArray) {
        // Il2CppArray: klass, monitor, bounds, max_length.
        if (auto length = readPointer(proc, *target + 3 * width, width))
            f.value += " (" + f.referenceClass + ", length " + std::to_string(*length) + ")";
        return;
    }
    f.value += " (" + f.referenceClass + ")";
}

} // namespace

std::optional<Il2CppLiveClass> readIl2CppClass(ProcessHandle& proc, uintptr_t klass) {
    const size_t width = proc.pointerWidth(klass) == 4 ? 4 : 8;
    if (!klass || klass % width) return std::nullopt;
    // Il2CppClass: image, gc_desc, name, namespaze.
    auto image = readPointer(proc, klass, width);
    auto namePtr = readPointer(proc, klass + 2 * width, width);
    auto nsPtr = readPointer(proc, klass + 3 * width, width);
    if (!image || !*image || !namePtr || !nsPtr) return std::nullopt;
    auto name = readName(proc, *namePtr, false);
    auto ns = readName(proc, *nsPtr, true);
    if (!name || !ns) return std::nullopt;
    return Il2CppLiveClass{klass, *ns, *name};
}

std::optional<Il2CppLiveClass> readIl2CppObjectClass(ProcessHandle& proc, uintptr_t object) {
    if (!object) return std::nullopt;
    const size_t width = proc.pointerWidth(object) == 4 ? 4 : 8;
    if (object % width) return std::nullopt;
    auto klass = readPointer(proc, object, width);
    if (!klass || !*klass) return std::nullopt;
    return readIl2CppClass(proc, *klass);
}

std::optional<std::string> readIl2CppString(ProcessHandle& proc, uintptr_t str, size_t maxChars) {
    auto cls = readIl2CppObjectClass(proc, str);
    if (!cls || cls->fullName() != "System.String") return std::nullopt;
    const size_t width = proc.pointerWidth(str) == 4 ? 4 : 8;
    // Il2CppString: klass, monitor, int32 length, UTF-16 chars.
    auto length = readValue<int32_t>(proc, str + 2 * width);
    if (!length || *length < 0 || *length > (1 << 24)) return std::nullopt;
    const size_t shown = std::min<size_t>(static_cast<size_t>(*length), maxChars);
    std::vector<uint16_t> units(shown);
    if (shown) {
        auto r = proc.read(str + 2 * width + 4, units.data(), shown * 2);
        if (!r || *r != shown * 2) return std::nullopt;
    }
    std::string out;
    for (size_t i = 0; i < units.size(); ++i) {
        uint32_t cp = units[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < units.size() && units[i + 1] >= 0xDC00 && units[i + 1] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (units[i + 1] - 0xDC00);
            ++i;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }
        if (cp == '"' || cp == '\\') out += '\\';
        if (cp == '\n') { out += "\\n"; continue; }
        appendUtf8(out, cp);
    }
    if (static_cast<size_t>(*length) > shown) out += "...";
    return out;
}

std::expected<Il2CppLiveObject, std::string> viewIl2CppObject(ProcessHandle& proc, const Il2CppBinaryLayout& layout,
                                                              uintptr_t object, size_t maxStringChars) {
    auto cls = readIl2CppObjectClass(proc, object);
    if (!cls) return std::unexpected("no IL2CPP object at " + hexAddress(object) +
                                     ": the memory there does not start with a class pointer");
    Il2CppLiveObject view;
    view.address = object;
    view.cls = *cls;
    const size_t width = proc.pointerWidth(object) == 4 ? 4 : 8;
    auto fields = il2cppObjectFieldLayout(layout, cls->fullName());
    if (fields.empty()) {
        // A nested class is named "Outer+Inner" in the files but only "Inner" at run time.
        for (const auto& c : layout.classes)
            if (c.name == cls->name && c.namespaceName == cls->namespaceName) { view.inLayout = true; break; }
        if (!view.inLayout)
            for (const auto& c : layout.classes)
                if (c.name == cls->name) { fields = il2cppObjectFieldLayout(layout, c.fullName()); view.inLayout = true; break; }
    } else {
        view.inLayout = true;
    }
    for (const auto& f : fields) {
        Il2CppLiveField live;
        live.name = f.name;
        live.typeName = f.typeName;
        live.declaringType = f.declaringType;
        live.offset = f.offset;
        live.typeEnum = f.typeEnum;
        fillValue(proc, object, width, maxStringChars, live);
        view.fields.push_back(std::move(live));
    }
    return view;
}

} // namespace ce
