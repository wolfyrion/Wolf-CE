// ELF symbol tables, relocations and version data from a module on disk.
#include "symbols/elf_symbols.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::fuzz::TempFile file(data, size);
    if (!file) return 0;
    ce::SymbolResolver resolver;
    resolver.loadModule(file.path(), "fuzzed", 0x400000);
    (void)resolver.lookup("main");
    (void)resolver.resolve(0x401000);
    return 0;
}
