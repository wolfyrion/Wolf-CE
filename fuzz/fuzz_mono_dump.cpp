// The Mono agent's answer (analysis/mono_dissector): the IMG, CLS and FLD
// lines the helper in a Mono game writes, read back by Wolf CE.
#include "analysis/mono_dissector.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    auto dump = ce::parseMonoDump(ce::fuzz::text(data, size));
    (void)dump.classCount();
    (void)dump.findClass("Player");
    (void)dump.findClass("Game.Player");
    return 0;
}
