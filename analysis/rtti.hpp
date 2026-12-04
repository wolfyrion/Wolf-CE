#pragma once
/// C++ class names from run-time type information: what the object at an
/// address is, for games without an engine reflection system (Dark Souls,
/// Elden Ring, Monster Hunter, Skyrim and most other C++ games).
///
/// An object with virtual functions starts with a pointer to its vtable,
/// and the compiler puts a pointer to the class's type information right
/// before the vtable:
///
/// - MSVC (Windows games, under Wine and Proton too): vtable[-1] is a
///   RTTICompleteObjectLocator. On x64 it holds image-relative offsets
///   (signature 1) to the TypeDescriptor, whose decorated name is
///   ".?AVPlayerIns@CS@@", and to the ClassHierarchyDescriptor, which lists
///   the base classes. On x86 (signature 0) they are plain pointers.
/// - Itanium (GCC and Clang, native Linux games): vtable[-1] is a
///   std::type_info, whose second word points to the mangled name
///   "N2CS9PlayerInsE".
///
/// Only memory is read. Every pointer is checked against the target's
/// readable memory, so an address that is not an object gives nothing
/// rather than a made-up name.

#include "platform/process_api.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace ce {

enum class RttiAbi { Msvc, Itanium };

struct RttiClass {
    std::string name;                 // "CS::PlayerIns"
    std::string decorated;            // ".?AVPlayerIns@CS@@" or "N2CS9PlayerInsE", as the compiler wrote it
    RttiAbi abi = RttiAbi::Msvc;
    uintptr_t vtable = 0;
    int32_t offset = 0;               // MSVC: where this vtable sits in the complete object (0 for the main one)
    std::vector<std::string> bases;   // the base classes, nearest first ("CS::ChrIns", ...)
};

/// "PlayerIns@CS@@" (after ".?AV" or ".?AU") -> "CS::PlayerIns". Templates
/// ("?$vector@H@std@@") and other forms it cannot read are returned as they
/// are, so a name is never lost.
std::string demangleMsvcTypeName(const std::string& decorated);
/// "N2CS9PlayerInsE" -> "CS::PlayerIns", with the C++ runtime's demangler.
std::optional<std::string> demangleItaniumTypeName(const std::string& mangled);

class RttiReader {
public:
    explicit RttiReader(ProcessHandle& process);

    /// The class of the object at `address` (its first word is a vtable).
    std::optional<RttiClass> classOf(uintptr_t address);
    /// The class whose vtable is `vtable`.
    std::optional<RttiClass> classOfVtable(uintptr_t vtable);

    /// x86 targets: pointers are 4 bytes and MSVC locators hold addresses.
    void setPointerSize(size_t size) { pointerSize_ = size == 4 ? 4 : 8; vtables_.clear(); }

private:
    bool readable(uintptr_t address, size_t size) const;
    std::optional<uintptr_t> readPointer(uintptr_t address) const;
    std::optional<uint32_t> readU32(uintptr_t address) const;
    std::optional<std::string> readCString(uintptr_t address, size_t maxLength = 512) const;
    std::optional<RttiClass> msvc(uintptr_t vtable, uintptr_t locator) const;
    std::optional<RttiClass> itanium(uintptr_t vtable, uintptr_t typeInfo) const;
    /// The name a std::type_info at `typeInfo` holds.
    std::optional<std::string> itaniumName(uintptr_t typeInfo) const;
    /// Base classes of an Itanium class: __si_class_type_info has one, and
    /// __vmi_class_type_info a list; both are named by their own type_info.
    void itaniumBases(uintptr_t typeInfo, std::vector<std::string>& bases, int depth) const;

    ProcessHandle& process_;
    std::vector<std::pair<uintptr_t, uintptr_t>> readable_;   // sorted [begin, end)
    size_t pointerSize_ = 8;
    std::unordered_map<uintptr_t, std::optional<RttiClass>> vtables_;   // classOfVtable cache
};

/// Every class with RTTI whose vtable lies in `ranges` (a game's program:
/// unrealModuleRanges gives them), by name. This is how a game without a
/// reflection system is read by name: FromSoftware's engine, REDengine,
/// Creation Engine, Decima, id Tech and Source are plain C++ with RTTI.
/// The image is read once and searched locally for words that can be
/// vtable[-1]; each hit is then checked by RttiReader, so a name is never
/// made up. Secondary vtables (offset != 0) are left out. At most `limit`
/// classes, and at most 1 GiB of image is read.
std::vector<RttiClass> listRttiClasses(ProcessHandle& process,
                                       const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                       size_t limit = 500000);

/// The addresses of the live objects whose first word is one of `vtables`:
/// writable private memory is searched in pointer-sized steps. GPU and file
/// mappings are skipped, and so is a single region of more than 4 GiB (a
/// reservation, not a heap); 32 GiB are searched at most. At most `limit`
/// addresses.
std::vector<uintptr_t> findRttiObjects(ProcessHandle& process, const std::vector<uintptr_t>& vtables,
                                       size_t limit = 1000);

/// Where the program itself keeps a pointer to an object: "game.exe+3D5DF38
/// holds the address of this PlayerIns". Unlike the object's address, that
/// place is the same after the game restarts, so it is what a table needs.
struct RttiStaticPointer {
    uintptr_t address = 0;   // the place in the program's data
    uintptr_t object = 0;    // what it points to: one of the objects asked for
    std::string module;      // the module's name ("eldenring.exe"), empty when not known
    uintptr_t offset = 0;    // address - the module's base
};
/// The pointer-sized places in `ranges` (the program's own memory:
/// unrealModuleRanges) that hold the address of one of `objects`, at most
/// `limit`. Only a pointer to the object's start counts.
std::vector<RttiStaticPointer> findStaticPointersTo(ProcessHandle& process,
                                                    const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                                    const std::vector<uintptr_t>& objects, size_t limit = 200);

/// A path from the program to an object that no place in the program points
/// to directly: the program points to a holder (often another engine
/// object), and the holder keeps the object's address `offset` bytes in.
/// As a table address: "[game.exe+base.offset]+offset".
struct RttiPointerPath {
    RttiStaticPointer base;     // the program's place; base.object is the holder
    uintptr_t object = 0;       // the object it leads to: one of those asked for
    uint32_t offset = 0;        // where in the holder the object's address sits
    std::string holderClass;    // the holder's class, when it has RTTI
};
/// One-step paths to `objects`: the places in writable memory that hold one
/// of their addresses (at most 256), each read as a field up to `maxOffset`
/// bytes into a holder, and the holders a place in `ranges` points to. The
/// smallest offsets first, at most `limit` paths, one per holder place.
std::vector<RttiPointerPath> findOneStepPathsTo(ProcessHandle& process,
                                                const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges,
                                                const std::vector<uintptr_t>& objects, size_t limit = 8,
                                                uint32_t maxOffset = 0x800);
/// A path as a table address: "[game.exe+3D5DF38]+1A8" (the place's address
/// when its module is not known).
std::string rttiPathText(const RttiPointerPath& path);

/// The classes of a Windows program read from its file on disk (.exe or
/// .dll), without the game running: the file's sections are laid out as the
/// loader would at the preferred image base and searched like a running
/// program. `error` says why nothing could be read (not a PE file, larger
/// than 1 GiB). A protected program whose data is packed gives no classes.
std::vector<RttiClass> listRttiClassesInPE(const std::string& path, std::string* error = nullptr, size_t limit = 500000);
/// A number found inside an object of a class, or inside an object it
/// points to: where a value the player sees (health 100) sits.
struct RttiValueHit {
    uintptr_t object = 0;      // the object searched (one of those asked for)
    uint32_t offset = 0;       // where in it: the value, or the pointer to the other object
    uintptr_t inner = 0;       // 0, or the object `object+offset` points to, which holds the value
    uint32_t innerOffset = 0;  // where in `inner`
    std::string innerClass;    // the class of `inner` ("ActorValueOwner"), when it has one
    std::string type;          // the name of the encoding that matched ("float", "i32")
    uintptr_t address() const { return inner ? inner + innerOffset : object + offset; }
};
/// Search the first `objectBytes` of each object for any of `encodings`
/// (a name and the value's bytes: {"float", 00 00 C8 42}), at offsets that
/// are multiples of the encoding's size; and, one step further, the first
/// `innerBytes` of every object a pointer in it leads to (only objects
/// with a class name of their own, so a pointer into text or code is not
/// followed). An address is reported once, by the first way that leads to
/// it, so put the objects the game points to first. At most `limit` hits,
/// in the order of the objects.
/// `objects` with those a static pointer leads to first, the others after
/// them, each group in its order.
std::vector<uintptr_t> objectsWithStaticPointersFirst(const std::vector<uintptr_t>& objects, const std::vector<RttiStaticPointer>& statics);
/// `roundedFloat`: also match every 4-byte float from its first number up
/// to, but not including, its second (a game shows 99.6 as 100: {99.5,
/// 100.5}); such hits have the type "float".
std::vector<RttiValueHit> findValueInObjects(ProcessHandle& process, const std::vector<uintptr_t>& objects,
                                             const std::vector<std::pair<std::string, std::vector<uint8_t>>>& encodings,
                                             size_t objectBytes = 0x2000, size_t innerBytes = 0x800, size_t limit = 200,
                                             std::optional<std::pair<double, double>> roundedFloat = std::nullopt);
/// What to look for when the player types `number`: its bytes as a 32-bit
/// integer and as a float, and, for a whole number, the floats a game would
/// show as that number (from half below to just under half above). With
/// `type` ("i32", "float", "double", "i64", "i16", "byte") only that
/// encoding, exactly. Empty encodings and no range: not a number.
struct RttiValueQuery {
    std::vector<std::pair<std::string, std::vector<uint8_t>>> encodings;
    std::optional<std::pair<double, double>> roundedFloat;
};
RttiValueQuery rttiValueQuery(const std::string& number, const std::string& type = {});

/// The live objects of a class as a person wants them listed.
struct RttiObjectSet {
    std::vector<uintptr_t> objects;            // the ones the program points to first
    std::vector<std::string> classNames;       // beside each object: its class when that is not the class asked for, else empty
    std::vector<RttiStaticPointer> statics;    // where the program points to them
    bool fromDerived = false;                  // the class has none of its own: these belong to classes built on it
    std::vector<RttiPointerPath> paths;        // when no static pointer reaches any object: one-step paths to them
};
/// The objects of `cls`, those the program points to first. A class may
/// have none of its own while a class built on it has the one that matters
/// (Horizon Zero Dawn's Player has none; PlayerGame : Player is the
/// player): then the objects of the classes in `all` that name `cls` among
/// their bases are given, each with its class. At most `limit` objects.
RttiObjectSet rttiObjectsOfClass(ProcessHandle& process, const std::vector<RttiClass>& all, const RttiClass& cls,
                                 const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges, size_t limit = 50);

/// The number a value changed by, as text: ("100", "80") gives "-20",
/// ("12.5", "14") gives "1.5". Nothing when either is not a number or they
/// are equal. A game may keep what it shows as a base and a change beside
/// it (Skyrim's health is 100 and a damage of -20): when no place followed
/// from the old number to the new one, the change itself is worth a search.
std::optional<std::string> rttiValueChange(const std::string& before, const std::string& now);

/// The classes of a Linux program or library read from its ELF file
/// (x86-64 or i386), without the game running: the loadable segments are
/// laid out at a made-up base, the relocations of the dynamic section are
/// applied (pointers inside the file, and the C++ runtime's three type_info
/// classes, which get stand-ins so base classes can be named), and the
/// image is searched like a running program. The vtable addresses are for
/// that made-up base: the file's own address plus 0x10000000.
std::vector<RttiClass> listRttiClassesInELFBytes(std::span<const uint8_t> file, std::string* error = nullptr, size_t limit = 500000);
/// A Windows program (PE) or a Linux one (ELF), by the file's first bytes.
std::vector<RttiClass> listRttiClassesInFile(const std::string& path, std::string* error = nullptr, size_t limit = 500000);
/// The same from the file's bytes already read (tests and fuzzing use this).
std::vector<RttiClass> listRttiClassesInPEBytes(std::span<const uint8_t> file, std::string* error = nullptr, size_t limit = 500000);

} // namespace ce
