// Address expressions as typed in the GUI and written in tables:
// "[[game+0x10]+8]", "libc.so.6+0x100", "#100", and the same text read as a
// pointer record's path.
#include "core/expression.hpp"
#include "core/update_proof.hpp"
#include "scanner/pointer_repair.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 4096) return 0;
    ce::ExpressionParser parser(nullptr, nullptr);
    const std::string text = ce::fuzz::text(data, size);
    (void)parser.parse(text);
    (void)ce::parseModuleBase(text);   // a record's base, as Make Update-Proof reads it
    // A record's address read back as a pointer path (Repair Pointer Path...),
    // which must print back to a path that parses the same.
    if (auto path = ce::pointerPathFromExpression(text)) {
        auto again = ce::pointerPathFromExpression(path->toString());
        if (!again || again->module != path->module || again->baseOffset != path->baseOffset || again->offsets != path->offsets)
            __builtin_trap();
    }
    return 0;
}
