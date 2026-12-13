// A .NET game's assembly (analysis/dotnet_metadata): Assembly-CSharp.dll of a
// Unity Mono game, or a MonoGame or FNA game's program, read from the game's
// folder, so untrusted. The PE header, the metadata streams, every table's
// rows and each field's type signature; every name is read back.
#include "analysis/dotnet_metadata.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string error;
    auto assembly = ce::parseDotnetAssembly(data, size, &error);
    if (!assembly) return 0;
    volatile size_t total = assembly->name.size() + assembly->version.size() + assembly->runtimeVersion.size();
    for (const auto& type : assembly->types) {
        total = total + type.fullName.size() + type.base.size() + type.ns.size();
        for (const auto& field : type.fields) total = total + field.name.size() + field.type.size();
    }
    return 0;
}
