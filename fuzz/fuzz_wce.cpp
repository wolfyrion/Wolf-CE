// Wolf CE's own table format, and what a .wce trainer does with it.
#include "core/trainer.hpp"
#include "core/trainer_export.hpp"
#include "core/wce_file.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::CheatTable table;
    ce::WceExtras extras;
    std::string error;
    if (!ce::readWce(ce::fuzz::text(data, size), table, extras, &error)) return 0;
    (void)ce::checkWceSignature(table, extras);
    (void)ce::planTrainerCheats(table);
    return 0;
}
