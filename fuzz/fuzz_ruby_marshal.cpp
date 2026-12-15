// Ruby Marshal data (core/ruby_marshal) as RPG Maker XP, VX and VX Ace
// saves and data files are written: read, every value shown by path, a
// change by path, and the data written again. Ruby itself writes every
// number and symbol one way, which the writer follows, so data that Ruby
// wrote comes back byte for byte (test_rpgmaker_ruby_saves, and the 301
// data files of a VX Ace game); here what was written once must come back
// the same when read and written again.
#include "core/rpgmaker_save.hpp"
#include "core/ruby_marshal.hpp"
#include "fuzz/fuzz_util.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string bytes = ce::fuzz::text(data, size);
    if (auto ruby = ce::parseRubyMarshal(bytes)) {
        const std::string once = ce::writeRubyMarshal(*ruby);
        auto again = ce::parseRubyMarshal(once);
        if (!again || ce::writeRubyMarshal(*again) != once) abort();
        for (size_t i = 0; i < ruby->roots.size(); ++i) (void)ce::rubyToJson(*ruby, int(i), ruby->roots[i], 6);
    }
    auto save = ce::parseRpgMakerSave(bytes);
    if (!save || !save->ruby) return 0;
    (void)ce::summarizeRpgMakerSave(*save);
    (void)ce::setRpgMakerValue(*save, "party._gold", "5");
    (void)ce::setRpgMakerValue(*save, "variables._data.12", "5");
    (void)ce::setRpgMakerValue(*save, "0.1._name", "\"x\"");
    if (!ce::parseRpgMakerSave(ce::writeRpgMakerSave(*save))) abort();
    return 0;
}
