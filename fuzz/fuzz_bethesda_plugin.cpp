// Creation Engine plugins and strings files (core/bethesda_plugin): a
// .esm, .esp or .esl, or a .strings file, as a game or a mod ships it.
// Whatever the bytes, the readers end, within their caps.
#include "core/bethesda_plugin.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    std::string error;
    auto plugin = ce::parseBethesdaPlugin({data, size}, {}, &error);
    if (!plugin && error.empty()) __builtin_trap();   // a refusal always says why
    if (plugin) {
        if (plugin->forms.size() > plugin->records || plugin->masters.size() > 255) __builtin_trap();
        for (const auto& form : plugin->forms) {
            if (form.type.size() != 4 || form.editorId.size() > 513 || form.name.size() > 513) __builtin_trap();
            (void)ce::bethesdaConsoleFormId(*plugin, form.formId, 3);
        }
    }
    for (bool lengths : {false, true}) {
        const auto strings = ce::parseBethesdaStrings({data, size}, lengths);
        if (strings.size() > size / 8 + 1) __builtin_trap();
    }
    return 0;
}
