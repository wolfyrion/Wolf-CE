// RPG Maker XP, VX and VX Ace archives (core/rgss_archive): the input as
// Game.rgssad or Game.rgss3a, its index, a file found by name and every
// file taken out.
#include "core/rgss_archive.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string bytes = ce::fuzz::text(data, size);
    auto archive = ce::parseRgssArchive(bytes);
    if (!archive) return 0;
    (void)archive->find("Data/System.rvdata2");
    for (const auto& e : archive->entries) (void)ce::rgssExtract(e, bytes);
    return 0;
}
