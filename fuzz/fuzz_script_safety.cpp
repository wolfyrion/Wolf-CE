// Auto Assembler scripts of a table someone sends, as the safety review and
// the before/after byte views read them: the warnings, the bytes [DISABLE]
// puts back and the bytes [ENABLE] writes.
#include "core/script_safety.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (256u << 10)) return 0;
    const std::string script = ce::fuzz::text(data, size);
    (void)ce::scriptSafetyWarnings(script);
    (void)ce::disableRestores(script);
    (void)ce::enablePatches(script);
    return 0;
}
