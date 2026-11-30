// Password-protected .CETRAINER files: the older obfuscated CETRAINER1 and
// the sealed CETRAINER2 (core/table_crypto.hpp), and the format sniffing
// that picks the reader. A CETRAINER2 key costs a fixed scrypt run (about a
// tenth of a second, its parameters are not read from the file), so each
// input derives one key: the sealed body cannot be forged past its tag
// anyway, and the parsing around it and CETRAINER1 are what is fuzzed here.
#include "core/ct_file.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::fuzz::TempFile file(data, size);
    if (!file) return 0;
    (void)ce::detectTableFormat(file.path());
    ce::CheatTable table;
    (void)table.loadProtected(file.path(), "password");
    ce::CheatTable plain;
    (void)plain.loadAuto(file.path());
    return 0;
}
