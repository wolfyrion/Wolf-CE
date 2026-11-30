// DWARF debug information (line tables, function names, structure layouts)
// read through libdw from a module on disk: a game's own file is untrusted.
#include "symbols/dwarf_symbols.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::fuzz::TempFile file(data, size);
    if (!file) return 0;
    ce::DwarfInfo dwarf;
    if (!dwarf.load(file.path(), 0x400000)) return 0;
    (void)dwarf.lookup(0x401000);
    (void)dwarf.functionName(0x401000);
    size_t looked = 0;
    for (const auto& name : dwarf.structNames()) {
        (void)dwarf.structByName(name);
        if (++looked == 16) break;
    }
    return 0;
}
