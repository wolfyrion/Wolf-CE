#pragma once
/// Live IL2CPP objects: which class an object in a running Unity IL2CPP game
/// belongs to, and its fields with their current values.
///
/// Every managed object starts with a pointer to its runtime class
/// (Il2CppObject.klass), and the runtime class keeps pointers to its name and
/// namespace right after its image and GC descriptor (Il2CppClass.name and
/// .namespaze, the third and fourth pointers). Reading those gives the class
/// without asking the user; the field layout (offsets and types, base classes
/// included) then comes from the game's files (analysis/il2cpp_binary).
/// Only memory is read; nothing runs in the game.

#include "analysis/il2cpp_binary.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace ce {

class ProcessHandle;

struct Il2CppLiveClass {
    uintptr_t klass = 0;           // the runtime Il2CppClass*
    std::string namespaceName, name;
    std::string fullName() const { return namespaceName.empty() ? name : namespaceName + "." + name; }
};

struct Il2CppLiveField {
    std::string name, typeName, declaringType;
    int32_t offset = 0;
    uint8_t typeEnum = 0;
    std::string value;             // as shown: 42, 1.5, "text", null, 0x... (Ns.Class)
    uintptr_t reference = 0;       // the object a reference field points to, or 0
    std::string referenceClass;    // its class, when it is a readable object
};

struct Il2CppLiveObject {
    uintptr_t address = 0;
    Il2CppLiveClass cls;
    bool inLayout = false;         // the class was found in the game's files
    std::vector<Il2CppLiveField> fields;
};

/// The class of the object at `object`, or nothing when the memory there does
/// not look like a managed object (no readable class with a printable name).
std::optional<Il2CppLiveClass> readIl2CppObjectClass(ProcessHandle& proc, uintptr_t object);

/// The runtime class at `klass` (an Il2CppClass*), or nothing when it does not
/// look like one (no image, no printable name).
std::optional<Il2CppLiveClass> readIl2CppClass(ProcessHandle& proc, uintptr_t klass);

/// The object at `object` with every instance field of its class and base
/// classes, read now. `maxStringChars` caps how much of a string field is shown.
std::expected<Il2CppLiveObject, std::string> viewIl2CppObject(ProcessHandle& proc, const Il2CppBinaryLayout& layout,
                                                              uintptr_t object, size_t maxStringChars = 120);

/// A System.String object's text (UTF-8), or nothing when `str` is not one.
std::optional<std::string> readIl2CppString(ProcessHandle& proc, uintptr_t str, size_t maxChars = 120);

} // namespace ce
