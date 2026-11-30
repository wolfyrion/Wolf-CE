// Program trainers: the runner's data and footer, and Check a Trainer...
// reading a whole program file (the footer's sizes are attacker controlled).
#include "core/trainer_data.hpp"
#include "core/trainer_pack.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    {
        ce::TrainerData trainer;
        std::string error;
        (void)ce::readTrainerData(ce::fuzz::text(data, size), trainer, error);
    }
    if (size >= ce::kTrainerFooterSize) {
        ce::TrainerFooter footer;
        (void)ce::decodeFooter(data + size - ce::kTrainerFooterSize, footer);
    }
    ce::fuzz::TempFile file(data, size);
    if (file) (void)ce::trainerCheckReport(ce::checkTrainerProgram(file.path(), ""));
    return 0;
}
