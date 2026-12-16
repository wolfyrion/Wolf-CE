#pragma once
/// id Tech 8 (DOOM: The Dark Ages): the program carries the engine's type
/// information as tables in its data: for each class its name, its base
/// class's name, its size and a list of its variables, each with its type,
/// its name, its offset and size in an object, and often a comment. They are
/// all in the program's file, so the layout of `idPlayer` is read without the
/// game running.
///
/// A class record (0x58 bytes): name at +0, base class name at +8 (or 0),
/// 0xFFFFFFFF at +0x10, the size at +0x18 and the variables at +0x28. A
/// variable (0x58 bytes, the list ends with an entry without a name): type
/// name at +0, its pointer or array part ("*", "[2]") at +8, name at +0x10,
/// offset at +0x18, size at +0x1C (0xFFFFFFFF for a bit field, whose
/// place is not given), comment at +0x30.
///
/// The Great Circle (id Tech 7's successor) has no such tables in its
/// program, only the C++ class names.
///
/// The file is untrusted input: every address is checked against the image,
/// names are capped and must be printable, and the counts are capped.

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace ce {

struct IdTechField {
    std::string name;      // "playerHealth"
    std::string type;      // "idPlayerHealth", "idRepulsorComponent*", "float[3]"
    uint32_t offset = 0;
    uint32_t size = 0;
    std::string comment;   // the engine's own, when it has one
    /// A bit field: the engine reads and sets it through functions, and its
    /// place is not in the tables (offset and size are then 0).
    bool bitField = false;
};

struct IdTechClass {
    std::string name;      // "idPlayer"
    std::string base;      // "idActorPlayer"; empty for a root class
    uint64_t record = 0;   // at the program's preferred base
    uint32_t size = 0;
    std::vector<IdTechField> fields;   // its own
};

struct IdTechTypes {
    std::vector<IdTechClass> classes;
};

IdTechTypes readIdTechTypesInPE(const std::string& path, std::string* error = nullptr);
IdTechTypes readIdTechTypesInPEBytes(std::span<const uint8_t> file, std::string* error = nullptr);

const IdTechClass* findIdTechClass(const IdTechTypes& types, const std::string& name);

/// The fields of `name` with those of its base classes, bases first. The
/// offsets are already the object's (a base class sits at offset 0).
std::vector<IdTechField> idTechAllFields(const IdTechTypes& types, const std::string& name);

} // namespace ce
