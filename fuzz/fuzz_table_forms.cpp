// Forms stored in a cheat table: the <Forms> list, a Lazarus binary form
// stream ("TPF0") turned into form text, and the way back: form text to a
// stream (which must read as text again), merged over a stored design and
// written into the list.
#include "core/table_forms.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string bytes = ce::fuzz::text(data, size);
    (void)ce::formStreamToText(bytes, nullptr, size_t(1) << 20);
    const auto text = ce::formStreamToText("TPF0" + bytes, nullptr, size_t(1) << 20);
    for (const auto& form : ce::tableFormsFromXml(bytes)) (void)ce::tableFormText(form);
    // The input as form text: a stream made from it reads back.
    if (const auto stream = ce::formTextToStream(bytes, nullptr, size_t(1) << 20))
        if (!ce::formStreamToText(*stream, nullptr, size_t(8) << 20)) __builtin_trap();
    // Text the reader wrote parses again, and merges with the input.
    if (text) {
        if (!ce::formTextToStream(*text, nullptr, size_t(8) << 20)) __builtin_trap();
        (void)ce::mergeFormDesign(*text, bytes);
        (void)ce::mergeFormDesign(bytes, *text);
        (void)ce::withTableForm(bytes.substr(0, 256), "UDF1", "TCEForm", *text);
    }
    return 0;
}
