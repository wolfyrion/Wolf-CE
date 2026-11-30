// A JVM's GC.class_histogram answer and the Java helper's answers
// (platform/linux/jvm_attach): rows, fields, objects, names and types.
#include "platform/linux/jvm_attach.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string text = ce::fuzz::text(data, size);
    for (const auto& row : ce::os::parseJavaClassHistogram(text)) (void)row;
    (void)ce::os::javaSourceClassName(text.substr(0, 256));
    (void)ce::os::javaTypeName(text.substr(0, 256));
    for (const auto& field : ce::os::parseJavaAgentFields(text)) (void)ce::os::javaTypeName(field.signature);
    std::vector<ce::os::JavaFieldValue> statics;
    (void)ce::os::parseJavaAgentObjects(text, &statics);
    (void)ce::os::javaCommandAllowed(text.substr(0, 256));
    return 0;
}
