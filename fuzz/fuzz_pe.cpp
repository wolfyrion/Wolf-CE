// A Windows game's executable or DLL (analysis/pe_exports): read from the
// game's folder or from its memory, so untrusted. Headers, exports, imports,
// base relocations, the version resource and Unreal's build name in it
// or in the program's text.
#include "analysis/pe_exports.hpp"
#include "fuzz/fuzz_util.hpp"

#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    (void)ce::parsePEHeaderInfo(std::span<const uint8_t>(data, size));
    ce::fuzz::TempFile file(data, size);
    if (!file) return 0;
    volatile size_t total = 0;
    for (const auto& e : ce::parsePEExports(file.path())) total = total + e.name.size();
    for (const auto& i : ce::parsePEImports(file.path())) total = total + i.dll.size() + i.name.size();
    total = total + ce::parsePERelocations(file.path(), 4096).size();
    const auto version = ce::parsePEVersionStrings(file.path());
    for (const auto& [key, value] : version) total = total + key.size() + value.size();
    total = total + ce::unrealVersionOf(version).size();
    total = total + ce::unrealVersionOfProgram(ce::parsePEVersionInfo(file.path())).size();
    total = total + ce::unrealVersionInProgramText(file.path()).size();
    (void)ce::peExportRva(file.path(), "GetProcAddress");
    return 0;
}
