// Files embedded in a cheat table (findTableFile): Ascii85 text decoded and
// possibly inflated.
#include "core/table_files.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::EmbeddedTableFile file{"fuzzed.bin", "Ascii85", ce::fuzz::text(data, size)};
    (void)ce::decodeTableFile(file, size_t(1) << 20);
    file.encoding.clear();
    (void)ce::decodeTableFile(file, size_t(1) << 20);
    return 0;
}
