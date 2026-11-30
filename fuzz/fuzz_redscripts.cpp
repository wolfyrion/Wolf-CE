// REDengine 4 script bundles (analysis/redscripts): final.redscripts as a
// game or a mod ships it. Whatever the bytes, the reader ends, and what it
// returns holds printable names within its caps.
#include "analysis/redscripts.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    auto bundle = ce::parseRedscripts({data, size});
    if (!bundle) {
        if (bundle.error().empty()) __builtin_trap();   // a refusal always says why
        return 0;
    }
    if (bundle->classes.empty()) __builtin_trap();
    for (const auto& cls : bundle->classes) {
        if (cls.name.empty() || cls.fields.size() > 20000 || cls.functions.size() > 20000) __builtin_trap();
        for (const unsigned char c : cls.name) if (c < 0x20 || c >= 0x7f) __builtin_trap();
        for (const auto& field : cls.fields)
            for (const unsigned char c : field.name + field.type) if (c < 0x20 || c >= 0x7f) __builtin_trap();
        if (ce::redscriptClassChain(*bundle, cls).size() > 64) __builtin_trap();
        (void)ce::findRedscriptClass(*bundle, cls.name);
    }
    return 0;
}
