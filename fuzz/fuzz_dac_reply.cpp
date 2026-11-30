// The .NET helper's replies (analysis/coreclr_dac.cpp): wolfce-dotnet-helper
// runs the game's own libmscordaccore.so, so what it sends is untrusted.
// Each line is a READ request (an address and a size, capped), an OK with
// JSON, an ERR, or refused; the JSON of an OK must parse and write again.
#include "analysis/coreclr_dac.hpp"
#include "core/json.hpp"
#include "fuzz/fuzz_util.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string input = ce::fuzz::text(data, size);
    size_t at = 0;
    while (at <= input.size()) {
        size_t end = input.find('\n', at);
        if (end == std::string::npos) end = input.size();
        const auto line = ce::parseDacHelperLine(std::string_view(input).substr(at, end - at));
        if (line.kind == ce::DacHelperLine::Kind::Read && line.size > ce::kDacHelperMaxRead) std::abort();
        if (line.kind == ce::DacHelperLine::Kind::Ok) {
            ce::json::Value value;
            if (ce::json::parse(line.text, value)) {
                ce::json::Value again;
                if (!ce::json::parse(ce::json::dump(value), again)) std::abort();
            }
        }
        at = end + 1;
    }
    return 0;
}
