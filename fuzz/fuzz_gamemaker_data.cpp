// A GameMaker data.win (core/gamemaker_data): its chunks, GEN8, the pointer
// lists of OBJT, ROOM and SCPT, VARI and FUNC, every name through STRG.
#include "core/gamemaker_data.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    auto parsed = ce::parseGameMakerData(ce::fuzz::text(data, size));
    if (!parsed) return 0;
    (void)ce::gameMakerGlobals(*parsed);
    (void)ce::gameMakerInstanceVariables(*parsed);
    return 0;
}
