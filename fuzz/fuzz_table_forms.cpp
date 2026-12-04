// Forms stored in a cheat table: the <Forms> list, and a Lazarus binary form
// stream ("TPF0") turned into form text.
#include "core/table_forms.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string bytes = ce::fuzz::text(data, size);
    (void)ce::formStreamToText(bytes, nullptr, size_t(1) << 20);
    (void)ce::formStreamToText("TPF0" + bytes, nullptr, size_t(1) << 20);
    for (const auto& form : ce::tableFormsFromXml(bytes)) (void)ce::tableFormText(form);
    return 0;
}
