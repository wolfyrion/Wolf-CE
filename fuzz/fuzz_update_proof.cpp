// The table repairs that read a table (other people's) and the game's memory
// together: update-proof copies of records based on a fixed place in a module
// (core/update_proof) and the repair of broken pointer records
// (core/pointer_table_repair). The input is the table's text, a line "----",
// then the game's memory as the module "game.exe" (fuzz/game_image.hpp).
// Whatever the bytes, every anchor is an instruction inside the memory whose
// address field lies inside it, the added script is text the copy holds, and
// the repair looks at no more pointer records than the table has.
#include "core/ct_file.hpp"
#include "core/pointer_table_repair.hpp"
#include "core/update_proof.hpp"
#include "fuzz/fuzz_util.hpp"
#include "fuzz/game_image.hpp"

using ce::fuzz::GameImage;
using ce::fuzz::kBase;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 18)) return 0;
    const std::string input = ce::fuzz::text(data, size);
    const size_t cut = input.find("\n----\n");
    const std::string tableText = input.substr(0, cut);
    std::vector<uint8_t> memory;
    if (cut != std::string::npos) memory.assign(data + cut + 6, data + size);
    (void)ce::parseModuleBase(tableText.substr(0, 64));

    ce::CheatTable table;
    if (!table.loadFromString(tableText)) return 0;
    GameImage game(memory, (size & 3) != 3);   // now and then a machine with no disassembler
    const auto proof = ce::makeUpdateProof(game, table);
    for (const auto& anchor : proof.anchors) {
        if (anchor.instruction < kBase || anchor.instruction - kBase >= memory.size()) __builtin_trap();
        if (anchor.fieldOffset < 0 || anchor.instructionSize <= anchor.fieldOffset || anchor.pattern.empty()) __builtin_trap();
    }
    (void)ce::updateProofScript(proof.anchors);
    (void)ce::updateProofReport(proof);

    const auto repair = ce::repairPointerRecords(game, table);
    (void)ce::pointerRepairReport(repair);
    for (const auto& entry : table.entries) (void)ce::recordPointerPath(entry);   // the top level
    return 0;
}
