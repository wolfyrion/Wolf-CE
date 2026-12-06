// The AI Assistant reading a model's reply from the network, for both kinds
// of provider: text, tool calls with odd arguments, and the conversation it
// keeps for the next request. The assistant is stopped as soon as it shows a
// tool call, so no tool runs on this machine.
#include "core/agent_chat.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // The first byte picks the provider. Every request lists the whole tool
    // set (slow under the sanitizers), so each input makes few of them.
    if (size < 1 || size > (1u << 20)) return 0;
    const std::string body = ce::fuzz::text(data + 1, size - 1);
    static ce::AgentSession session;
    {
        ce::ChatProvider provider;
        provider.kind = data[0] & 1 ? ce::ChatProviderKind::OpenAiCompatible : ce::ChatProviderKind::Anthropic;
        provider.model = "model";
        int round = 0;
        ce::AgentChat chat(session, provider, "key", [&](const ce::ChatHttpRequest&) {
            ce::ChatHttpResponse response;
            response.status = round++ == 0 ? 200 : 500;   // a second round reads an error body
            response.body = body;
            return response;
        });
        chat.setMaxRounds(3);
        chat.setApprover([](const std::string&, const ce::json::Value&) { return false; });
        chat.setEventSink([&](const ce::ChatEvent& event) {
            if (event.type == ce::ChatEvent::Type::ToolCall) {
                (void)ce::AgentChat::needsApproval(event.tool, event.arguments);
                chat.cancel();
            }
        });
        chat.send("hello");
        chat.clearCancel();
        round = 0;
        chat.send("again");
    }
    return 0;
}
