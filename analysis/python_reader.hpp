#pragma once
/// Reading a running CPython 3 interpreter's modules and their variables:
/// the first step towards Ren'Py, whose game variables live in the "store"
/// module. Python's ints and strings are shared and immutable, so only a
/// float is written, in place (writePythonFloat).
///
/// No symbols are needed. The type objects (type, dict, str, int, float,
/// bool, module) are found by their shape: PyType_Type is the object whose
/// type is itself and whose tp_name (24 bytes in) is "type"; the others are
/// objects of that type with those names. Modules are the objects whose type
/// is the module type; each one's md_dict (16 bytes in) is read.
///
/// The layouts that differ between Python versions are learned from the
/// data itself: dict keys before 3.11 (dk_size, an index array, 24-byte
/// entries) or from 3.11 (log2 sizes, a kind, 16-byte entries for string
/// keys); compact strings with their text 48 bytes in (before 3.12) or 40;
/// ints with ob_size (before 3.12) or lv_tag. Python 2.7 (Ren'Py 7) is told
/// by its "unicode" type: its str is bytes, its int a C long, and its dict
/// an open table of (hash, key, value) entries. Checked against this
/// machine's Python; Ren'Py 8 ships Python 3.9.

#include <cstdint>
#include <expected>
#include <string_view>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ce {

class ProcessHandle;

struct PythonRuntime {
    uintptr_t typeType = 0, dictType = 0, strType = 0, intType = 0, floatType = 0, boolType = 0, moduleType = 0;
    uintptr_t longType = 0, unicodeType = 0;   // Python 2 only: its big ints and its text strings
    size_t strData = 40;     // an ASCII string's text: 40 from 3.12, 48 before
    bool longTag = true;     // ints use lv_tag (3.12 and later)
    bool python2 = false;    // Ren'Py 7: str is bytes (text 36 bytes in), int holds a C long, the old dict
};

struct PythonFindOptions {
    /// Address ranges [begin, end) to search for the type objects (the
    /// interpreter's data). Empty: every readable, writable region.
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    size_t maxBytes = size_t(512) << 20;
};

struct PythonModule {
    std::string name;        // "store", "renpy.config", "sys"
    uintptr_t address = 0;   // the module object
    uintptr_t dict = 0;      // its __dict__
};

struct PythonVariable {
    std::string name;        // the key
    uintptr_t object = 0;    // the value's object
    std::string type;        // "int", "float", "str", "bool", "NoneType", or the type's name
    std::string value;       // the value as text, for int, float, str and bool
    uintptr_t valueAddress = 0;   // a float's double (object + 16); 0 for the others
};

std::optional<PythonRuntime> findPythonRuntime(ProcessHandle& process, const PythonFindOptions& options = {});

/// The modules in the process's memory, by name, up to `limit`. The scan
/// covers the same ranges as findPythonRuntime's options, or the writable
/// memory when they are empty.
std::vector<PythonModule> pythonModules(ProcessHandle& process, const PythonRuntime& runtime,
                                        const PythonFindOptions& options = {}, size_t limit = 4096);

/// The entries of a dict with string keys (a module's __dict__), in
/// insertion order, up to `limit`. Empty when `dict` does not read as one.
std::vector<PythonVariable> pythonDictVariables(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t dict,
                                                size_t limit = 65536);

/// A str object's text as UTF-8; nothing when it does not read as a str.
std::optional<std::string> pythonString(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t object);

/// An int object's value when it fits in 64 bits.
std::optional<int64_t> pythonInt(ProcessHandle& process, const PythonRuntime& runtime, uintptr_t object);

/// A type object's tp_name.
std::optional<std::string> pythonTypeName(ProcessHandle& process, uintptr_t type);

/// Writes a number into a float object's double in place (`object` is the
/// variable's PythonVariable::object). Only a float: ints, strings and bools
/// are shared, immutable objects that other variables use too. The game sees
/// the change until it assigns the variable a new value (a new object).
std::expected<void, std::string> writePythonFloat(ProcessHandle& process, const PythonRuntime& runtime,
                                                  uintptr_t object, std::string_view text);

}  // namespace ce
