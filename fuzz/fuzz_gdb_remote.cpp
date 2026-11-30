// The GDB remote protocol client (debug/gdb_remote) against a stub that
// answers with the input: packets, acknowledgements, run-length and escaped
// data, qSupported, target description XML, register and memory replies. The
// input's first byte gives the length of an instruction that wolfce-cli gdb
// asm would assemble for the guest (AArch64) and write through the client;
// the same text is also assembled as x86-64.
#include "arch/assembler.hpp"
#include "debug/gdb_remote.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <string>

namespace {

int g_listener = -1;
uint16_t g_port = 0;

bool listen() {
    g_listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof address;
    if (g_listener < 0 || ::bind(g_listener, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0 ||
        ::listen(g_listener, 4) != 0 || ::getsockname(g_listener, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        return false;
    g_port = ntohs(address.sin_port);
    return true;
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    // A line Keystone never finishes costs this much, not two seconds.
    ::setenv("WOLFCE_ASM_DEADLINE_MS", "100", 0);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > (1u << 20)) return 0;
    if (g_listener < 0 && !listen()) return 0;
    const size_t asmLength = std::min<size_t>(data[0] & 0x3f, size - 1);
    const std::string instruction(reinterpret_cast<const char*>(data) + 1, asmLength);
    const uint8_t* reply = data + 1 + asmLength;
    const size_t replySize = size - 1 - asmLength;

    ce::GdbRemoteClient client;
    client.setTimeout(std::chrono::milliseconds(20));
    std::string error;
    if (!client.connectTcp("127.0.0.1", g_port, error)) return 0;
    const int stub = ::accept4(g_listener, nullptr, nullptr, SOCK_CLOEXEC);
    if (stub < 0) return 0;
    // The whole reply stream at once, then end of file: every read the client
    // makes after it sees the end, so nothing waits on a timeout for long.
    size_t sent = 0;
    while (sent < replySize) {
        const ssize_t n = ::send(stub, reply + sent, replySize - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
    ::shutdown(stub, SHUT_WR);

    (void)client.negotiate();
    if (auto target = client.describeTarget()) {
        (void)client.readRegisters();
        for (const auto& reg : target->registers) {
            (void)client.readRegister(reg);
            break;
        }
    }
    (void)client.readMemory(0x40200000, 64);
    std::vector<uint8_t> code{0x1f, 0x20, 0x03, 0xd5};
    if (!instruction.empty()) {
        try {
            ce::Assembler assembler(ce::AsmArch::ARM64);
            if (auto assembled = assembler.assemble(instruction, 0x40200000); assembled && !assembled->empty())
                code = std::move(*assembled);
            // The same text as an x86-64 line (Auto Assembler scripts), where
            // Keystone runs in this process: it must return.
            ce::Assembler x86(ce::AsmArch::X86_64);
            (void)x86.assemble(instruction, 0x140001000);
        } catch (const std::exception&) {}
    }
    (void)client.writeMemory(0x40200000, code);
    client.close();
    ::close(stub);
    return 0;
}
