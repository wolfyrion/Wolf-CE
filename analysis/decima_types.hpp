#pragma once
/// Decima (Horizon Zero Dawn and other Guerrilla games): the engine keeps a
/// type record for each of its classes in the program's data, with the
/// class's name, its size, its base classes and its fields, each with a name,
/// a type and its offset in the object. The records are in the program's
/// file; only the pointers from a class record to its tables are filled in
/// when the game starts, by small functions that copy each table's address
/// from another place in the data. Reading those functions as well gives the
/// whole layout from the file, without the game running.
///
/// A class record (64-bit): the type id (0xFFFFFFFF in the file) at +0, its
/// kind at +4 (4 for a class), the numbers of bases, fields and functions at
/// +5, +6 and +7, the size at +0x10, the name's address at +0x38, and the
/// tables of bases (+0x58, 0x10 bytes each: type, offset) and fields (+0x60,
/// 0x38 bytes each: type, 16-bit offset, then the name's address at +0x10).
/// Other kinds: 0 a plain value, 3 and 5 an enum (their names at +0x10), 1 a
/// pointer and 2 a container (the type pointed to at +8, a record named
/// "cptr", "Ref" or "Array" at +0x10).
///
/// The file is untrusted input: every address is checked against the image,
/// names are capped and must be printable, and the numbers of classes and
/// fields are capped.

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace ce {

struct DecimaField {
    std::string name;          // "Health"
    std::string type;          // "float", "Array<Ref<InventoryItem>>"
    uint32_t offset = 0;       // in the object
};

struct DecimaBase {
    std::string name;          // "Player"
    uint32_t offset = 0;       // of the base part in the object
};

struct DecimaClass {
    std::string name;          // "PlayerGame"
    uint64_t record = 0;       // address of its type record at the program's preferred base
    uint32_t size = 0;         // of an object
    uint32_t functions = 0;    // script functions it declares
    std::vector<DecimaBase> bases;
    std::vector<DecimaField> fields;   // its own, not the inherited ones
};

struct DecimaTypes {
    std::vector<DecimaClass> classes;   // in the order of the program's data
    size_t enums = 0;
    size_t withTables = 0;              // classes whose tables were found
};

/// Reads the type records of a 64-bit Windows program. `error` says why
/// nothing was found (not a PE file, not 64-bit, no Decima records).
DecimaTypes readDecimaTypesInPE(const std::string& path, std::string* error = nullptr);
DecimaTypes readDecimaTypesInPEBytes(std::span<const uint8_t> file, std::string* error = nullptr);

/// The class named `name` (exact), or nullptr.
const DecimaClass* findDecimaClass(const DecimaTypes& types, const std::string& name);

/// The fields of `name` with those of its bases, each base's at its offset
/// added, bases first. Stops at a depth of 32 and at a class seen twice.
std::vector<DecimaField> decimaAllFields(const DecimaTypes& types, const std::string& name);

} // namespace ce
