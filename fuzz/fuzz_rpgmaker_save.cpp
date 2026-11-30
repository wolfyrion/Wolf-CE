// RPG Maker MV and MZ saves (core/rpgmaker_save): the input as a save file
// (LZString Base64, zlib, or zlib as a UTF-8 binary string), its summary, a
// change by path and the save written again; and the input as LZString text.
#include "core/rpgmaker_save.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string bytes = ce::fuzz::text(data, size);
    (void)ce::lzStringDecompressFromBase64(bytes, size_t(1) << 22);
    auto save = ce::parseRpgMakerSave(bytes);
    if (!save) return 0;
    (void)ce::summarizeRpgMakerSave(*save);
    (void)ce::rpgMakerValue(*save, "party._gold");
    (void)ce::setRpgMakerValue(*save, "variables._data.12", "5");
    (void)ce::parseRpgMakerSave(ce::writeRpgMakerSave(*save));
    return 0;
}
