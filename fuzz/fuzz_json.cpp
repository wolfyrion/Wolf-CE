// JSON: the parser behind .wce tables, trainer data and the agent tools.
// What it writes must parse again, and writing settles after one round: the
// first write may replace invalid UTF-8 kept from the input with \ufffd.
#include "core/json.hpp"
#include "fuzz/fuzz_util.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ce::json::Value value;
    if (!ce::json::parse(ce::fuzz::text(data, size), value)) return 0;
    const std::string once = ce::json::dump(value);
    ce::json::Value again;
    if (!ce::json::parse(once, again)) std::abort();
    const std::string twice = ce::json::dump(again);
    ce::json::Value third;
    if (!ce::json::parse(twice, third) || ce::json::dump(third) != twice) std::abort();
    return 0;
}
