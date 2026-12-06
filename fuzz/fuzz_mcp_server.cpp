// MCP requests from a client over stdio (`wolfce-cli mcp`): single requests,
// batches, notifications and broken JSON-RPC. Tool calls are left out: they
// would attach to processes of this machine.
#include "core/json.hpp"
#include "core/mcp_server.hpp"
#include "fuzz/fuzz_util.hpp"

namespace {
bool callsATool(const ce::json::Value& message) {
    if (message.isArray()) {
        for (const auto& item : message.arrayValue)
            if (callsATool(item)) return true;
        return false;
    }
    if (!message.isObject()) return false;
    const auto method = message.getString("method");
    return method && *method == "tools/call";
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (256u << 10)) return 0;
    const std::string line = ce::fuzz::text(data, size);
    ce::json::Value message;
    if (ce::json::parse(line, message) && callsATool(message)) return 0;
    static ce::AgentSession session;
    (void)ce::handleMcpMessage(line, session, "0.0.0");
    return 0;
}
