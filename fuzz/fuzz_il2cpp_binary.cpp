// A Unity game's GameAssembly (analysis/il2cpp_binary), read with its
// global-metadata.dat: both come from the game's folder, so untrusted. The
// input is a 4-byte little-endian metadata length, the metadata, then the
// binary (ELF or PE); field offsets and one class's methods are resolved.
#include "analysis/il2cpp_binary.hpp"
#include "fuzz/fuzz_util.hpp"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    uint32_t metadataSize = 0;
    std::memcpy(&metadataSize, data, 4);
    if (metadataSize > size - 4) return 0;
    auto md = ce::parseIl2CppMetadata(data + 4, metadataSize);
    if (!md || !md->tablesDecoded) return 0;
    ce::fuzz::TempFile binary(data + 4 + metadataSize, size - 4 - metadataSize);
    if (!binary) return 0;
    auto layout = ce::resolveIl2CppLayout(*md, binary.path());
    volatile size_t total = layout.classes.size();
    if (layout.ok && !md->types.empty()) {
        const std::string name = md->types.front().fullName();
        total = total + ce::il2cppObjectFieldLayout(layout, name).size();
        total = total + ce::resolveIl2CppMethods(*md, binary.path(), name).size();
    }
    return 0;
}
