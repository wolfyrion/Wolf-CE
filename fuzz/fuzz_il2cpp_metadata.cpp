// A Unity game's global-metadata.dat (analysis/il2cpp_metadata): read from the
// game's folder, so untrusted. The string pools and, for a known version,
// the type, field, method and image tables; every name is read back.
#include "analysis/il2cpp_metadata.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    (void)ce::isIl2CppMetadata(data, size);
    auto md = ce::parseIl2CppMetadata(data, size);
    if (!md) return 0;
    volatile size_t total = 0;
    for (const auto& s : md->strings) total = total + s.size();
    for (const auto& s : md->stringLiterals) total = total + s.size();
    for (const auto& type : md->types) {
        total = total + type.fullName().size() + type.fields.size() + type.methods.size();
        for (const auto& field : type.fields) total = total + field.name.size();
        for (const auto& method : type.methods) total = total + method.name.size();
    }
    for (const auto& image : md->images) total = total + image.name.size();
    return 0;
}
