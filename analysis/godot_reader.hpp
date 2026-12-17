#pragma once
/// Reading a Godot 4 game's objects: what exists, which class each one is,
/// node names, and the variables of GDScript scripts with their addresses.
///
/// Godot keeps every Object in ObjectDB, a global array of 16-byte slots:
///   word 0: validator (bits 0 to 38), next free slot (39 to 62),
///           ref-counted flag (bit 63)
///   word 1: the Object*
/// An object's ObjectID is (validator << 24) | slot, with bit 63 set when it
/// is ref-counted, and every Object stores its own ID. That is the shape the
/// finder looks for: a pointer in the game's data whose array holds objects
/// that carry their own slot's ID. No code signatures, so it does not depend
/// on the Godot version or compiler.
///
/// Class names come from C++ RTTI, which Godot's release builds keep. The
/// remaining offsets (node name, script instance, script variables) are
/// learned from the objects themselves, because they move between Godot
/// versions and builds.
///
/// Godot 3 keeps ObjectDB as a hash map of ObjectID to Object* instead
/// (HashMap: a bucket array, its size as a power of two, the element count;
/// elements chained by next), and its scripts name their variables in a Map
/// (a red-black tree) rather than a HashMap. Both are read.
///
/// Only memory is read.

#include "analysis/rtti.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

class ProcessHandle;

struct GodotObjectDb {
    int major = 4;                // 4: the slot array; 3: the hash map
    uintptr_t slotsPointer = 0;   // the global that points at the slot array (Godot 3: the hash map)
    uintptr_t slotArray = 0;      // the slot array (Godot 3: the bucket array)
    size_t idOffset = 0;          // where an Object stores its ObjectID
};

struct GodotObject {
    uint32_t slot = 0;
    uint64_t id = 0;              // ObjectID, as get_instance_id() returns it
    uintptr_t address = 0;
    std::string className;        // "CharacterBody3D", from RTTI; empty when unknown
    std::vector<std::string> bases;
    bool isNode = false;          // Node or a class derived from it
};

/// Offsets learned from a running game; 0 means not found.
struct GodotLayout {
    size_t nodeName = 0;          // Node: StringName name
    size_t scriptInstance = 0;    // Object: ScriptInstance*
    size_t instanceScript = 0;    // GDScriptInstance: Ref<GDScript>
    size_t instanceMembers = 0;   // GDScriptInstance: Vector<Variant> members (its data pointer)
    size_t scriptMembers = 0;     // GDScript: member_indices, a HashMap's head element (Godot 4) or a Map's root (Godot 3)
    bool membersInMap = false;    // Godot 3: member_indices is a Map, its nil element right after the root
    bool membersLocal = false;    // Godot 4.8: members is a LocalVector, its u32 count and capacity right before the data pointer
    int major = 4;                // the Godot major version, for the Variant type names
};

struct GodotMember {
    std::string name;             // "health"
    int index = 0;
    uint32_t type = 0;            // Variant::Type: 1 bool, 2 int, 3 float, 4 String, ...
    std::string typeName;         // "int"
    uintptr_t address = 0;        // the value inside the Variant (8 bytes after its type)
    std::string value;            // the value as text, for the types read here ("size 3" for an Array)
    std::vector<GodotMember> elements;   // an Array's items ("[0]", ...) or a Dictionary's values ("[\"str\"]", ...)
    uintptr_t object = 0;         // an Object value: the object it holds (nameGodotObjectMembers)
};

struct GodotFindOptions {
    /// Address ranges [begin, end) to search for the ObjectDB pointer: the
    /// game's image and the anonymous memory after it (unrealModuleRanges
    /// gives those). Empty: every writable region.
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    size_t maxBytes = size_t(256) << 20;
};

std::optional<GodotObjectDb> findGodotObjectDb(ProcessHandle& process, const GodotFindOptions& options = {});

/// Every live object in ObjectDB, in slot order, up to `limit`.
std::vector<GodotObject> godotObjects(ProcessHandle& process, const GodotObjectDb& db, RttiReader& rtti,
                                      size_t limit = size_t(1) << 20);

/// Learns the offsets in GodotLayout from `objects` (from godotObjects).
GodotLayout learnGodotLayout(ProcessHandle& process, const std::vector<GodotObject>& objects, int major = 4);

/// The text of a StringName (its _Data pointer): the static C string, or the
/// UTF-32 String, as UTF-8.
std::optional<std::string> godotStringName(ProcessHandle& process, uintptr_t data);

std::optional<std::string> godotNodeName(ProcessHandle& process, const GodotLayout& layout, uintptr_t object);

/// The variables of the GDScript attached to `object`, in declaration order.
/// Empty when it has no GDScript or the layout lacks the offsets.
std::vector<GodotMember> godotScriptMembers(ProcessHandle& process, const GodotLayout& layout, uintptr_t object);

/// For each Object value in `members` (and their elements) that holds one of
/// `objects`: its address in `object` and its class (and node name) as the
/// value, "Sprite2D \"Badge\"". Godot 4 keeps the ObjectID then the Object*,
/// Godot 3 the Object* first, so either word may match.
void nameGodotObjectMembers(ProcessHandle& process, const GodotLayout& layout, const std::vector<GodotObject>& objects,
                            std::vector<GodotMember>& members);

/// The Variant at `variant` (its type word): type, value, the address of
/// its data, and for an Array or a Dictionary (Godot 4) its elements, up to
/// 256 and three levels deep.
GodotMember readGodotVariant(ProcessHandle& process, uintptr_t variant, int major = 4, int depth = 0);

/// "int", "float", "Vector3", ... for a Variant::Type of Godot 4 or 3.
const char* godotVariantTypeName(uint32_t type, int major = 4);

}  // namespace ce
