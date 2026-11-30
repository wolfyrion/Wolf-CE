// IPS and BPS patches (core/rom_patch) come from the internet: untrusted.
// The input's first byte picks how much of the rest is the source ROM; the
// remainder is the patch. A result never exceeds the size cap.
#include "core/rom_patch.hpp"

#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > (1u << 20)) return 0;
    const size_t split = 1 + (data[0] * (size - 1)) / 256;
    const std::vector<uint8_t> source(data + 1, data + split), patch(data + split, data + size);
    for (bool ignore : {false, true}) {
        auto result = ce::applyRomPatch(source, patch, ignore);
        if (result && result->data.size() > ce::kMaxPatchedSize) __builtin_trap();
    }
    (void)ce::romPatchFormat(patch);
    return 0;
}
