#pragma once
/// Live objects of an IL2CPP class, found in the running game without
/// running anything in it.
///
/// The runtime's Il2CppClass keeps pointers to its name and namespace (the
/// third and fourth pointers, analysis/il2cpp_object.hpp), and those point at
/// the class's name in the game's metadata strings. So the class is found by
/// its name: every place the text "Name" stands as a whole string, then every
/// pointer-aligned slot of writable memory that holds such a place, checked
/// for the namespace in the next pointer. Every object then starts with a
/// pointer to its class, so the objects are the slots of the GC heap (private
/// writable memory, not a module or a thread's stack) that hold the class,
/// checked by reading the class back. A copy of the class pointer elsewhere in
/// the heap is indistinguishable from an object, so the result can hold a few
/// extra addresses; the browser lists them all for the user to pick.
#include "analysis/il2cpp_object.hpp"
#include "platform/process_api.hpp"

#include <cstdint>
#include <string>
#include <algorithm>
#include <utility>
#include <vector>

namespace ce {

/// The runtime Il2CppClass* of `namespaceName`.`name` (usually one; generic
/// instances can add more), at most `limit`.
std::vector<uintptr_t> findIl2CppRuntimeClasses(ProcessHandle& proc, const std::string& namespaceName,
                                                const std::string& name, size_t limit = 8);

/// Objects whose class is `klass`, at most `limit`, in address order.
/// `minSize` is the least an object of the class can take (its last field's
/// offset + 1, or 0 when unknown): two candidates closer together than that
/// cannot both be objects, and are runtime records that also point at the
/// class (a method's record does, every 0x58 bytes in a row).
/// `references` are the offsets of the class's reference fields (strings,
/// classes, arrays): of those that are not null, at least four in five must
/// point at an object with a readable class, or the candidate is a runtime
/// record that happens to point at the class; a class with four or more of
/// them that are all null is not taken either.
std::vector<uintptr_t> findIl2CppInstances(ProcessHandle& proc, uintptr_t klass, size_t limit = 64, size_t minSize = 0,
                                           const std::vector<size_t>& references = {});

/// The offsets of a class's reference fields (string, class, object and
/// array types) from its instance fields (anything with offset, typeEnum,
/// isStatic and isConst), and the least size an object can have.
template <class Fields>
std::pair<size_t, std::vector<size_t>> il2cppObjectShape(const Fields& fields) {
    size_t minSize = 0;
    std::vector<size_t> references;
    for (const auto& field : fields) {
        if (field.isStatic || field.isConst || field.offset < 0) continue;
        minSize = std::max<size_t>(minSize, static_cast<size_t>(field.offset) + 1);
        const auto t = field.typeEnum;
        if (t == 0x0e || t == 0x12 || t == 0x14 || t == 0x1c || t == 0x1d) references.push_back(static_cast<size_t>(field.offset));
    }
    return {minSize, references};
}

/// That reference check alone, for one candidate.
bool il2cppReferencesLookLive(ProcessHandle& proc, uintptr_t object, const std::vector<size_t>& references);

/// Drops the addresses that have another one less than `minSize` away
/// (sorted on return).
void dropOverlappingObjects(std::vector<uintptr_t>& objects, size_t minSize);

/// Objects of a Mono class: each starts with the class's vtable in its
/// domain (MonoObject.vtable, whose first field is the class), and
/// something else in memory points at it (dead objects the collector has not
/// reused keep their vtable). At most `limit`, the most referenced first.
std::vector<uintptr_t> findMonoInstances(ProcessHandle& proc, uintptr_t vtable, uintptr_t klass, size_t limit = 64);

/// Keeps the objects that a word of writable memory outside them points at
/// (not counting a GC block header that only marks where an object starts),
/// sorted by how many do, most first. Reads up to `maxBytes`.
void keepReferencedObjects(ProcessHandle& proc, std::vector<uintptr_t>& objects, size_t maxBytes = size_t(8) << 30);

/// An object and its class: the runtime Il2CppClass* and its "Ns.Class" name.
struct Il2CppLiveInstance {
    uintptr_t address = 0;
    uintptr_t klass = 0;
    std::string className;
};

/// The objects of "Ns.Class" and of the classes derived from it, named in
/// `derived` (their "Ns.Class" names, from the game's metadata), at most
/// `limit`, in address order. A subclass's runtime class is found by the
/// pointer to its parent inside it, and taken only when its name and
/// namespace are one of `derived`. One pass over memory per level of
/// inheritance, not one per class. `minSize` and `references` are the base
/// class's (a subclass has at least its fields). `ownObjects` false (an
/// abstract or static class, Il2CppClassLayout::canHaveObjects) keeps only
/// the subclasses' objects: what reads as the class itself is not an object.
std::vector<Il2CppLiveInstance> findIl2CppInstancesWithSubclasses(ProcessHandle& proc, const std::string& fullName,
                                                                  const std::vector<std::string>& derived, size_t limit = 64,
                                                                  size_t minSize = 0, const std::vector<size_t>& references = {},
                                                                  bool ownObjects = true);

/// Both: the objects of "Ns.Class" (or "Class"), at most `limit`.
std::vector<uintptr_t> findIl2CppInstancesOf(ProcessHandle& proc, const std::string& fullName, size_t limit = 64,
                                             size_t minSize = 0, const std::vector<size_t>& references = {});

} // namespace ce
