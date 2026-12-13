#include "core/console_disasm.hpp"

#include <capstone/capstone.h>
#include <keystone/keystone.h>

#include <cstdio>
#include <memory>

namespace ce {

namespace {
struct CapstoneCpu {
    cs_arch arch;
    cs_mode mode;
    const char* name;
};

std::optional<CapstoneCpu> capstoneCpu(const ConsoleRam& ram, bool thumb) {
    const std::string& c = ram.console;
    if (c == "Nintendo 64") return CapstoneCpu{CS_ARCH_MIPS, cs_mode(CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN), "MIPS (big-endian)"};
    if (c == "PlayStation" || c == "PSP") return CapstoneCpu{CS_ARCH_MIPS, cs_mode(CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN), "MIPS"};
    // The Emotion Engine is a 64-bit MIPS: its 64-bit instructions (daddu and others) are everywhere in games.
    if (c == "PlayStation 2") return CapstoneCpu{CS_ARCH_MIPS, cs_mode(CS_MODE_MIPS64 | CS_MODE_LITTLE_ENDIAN), "MIPS (64-bit)"};
    if (c == "Game Boy Advance" || c == "Nintendo DS")
        return thumb ? CapstoneCpu{CS_ARCH_ARM, cs_mode(CS_MODE_THUMB), "Thumb"} : CapstoneCpu{CS_ARCH_ARM, cs_mode(CS_MODE_ARM), "ARM"};
    if (c == "DOS PC") return CapstoneCpu{CS_ARCH_X86, cs_mode(CS_MODE_16), "x86 (16-bit)"};
    if (c == "Mega Drive" || c == "Atari ST" || c == "Amiga") return CapstoneCpu{CS_ARCH_M68K, cs_mode(CS_MODE_M68K_000 | CS_MODE_BIG_ENDIAN), "68000"};
#if CS_API_MAJOR >= 5
    if (c == "Dreamcast") return CapstoneCpu{CS_ARCH_SH, cs_mode(CS_MODE_SH4 | CS_MODE_LITTLE_ENDIAN), "SH-4"};
    if (c == "Sega Saturn" || c == "Sega 32X") return CapstoneCpu{CS_ARCH_SH, cs_mode(CS_MODE_SH2 | CS_MODE_BIG_ENDIAN), "SH-2 (big-endian)"};
    if (c == "SNES") return CapstoneCpu{CS_ARCH_MOS65XX, cs_mode(CS_MODE_MOS65XX_65816), "65816 (8-bit A and index)"};
    if (c == "PC Engine") return CapstoneCpu{CS_ARCH_MOS65XX, cs_mode(CS_MODE_MOS65XX_65C02), "65C02 (HuC6280)"};
    if (c == "NES") return CapstoneCpu{CS_ARCH_MOS65XX, cs_mode(CS_MODE_MOS65XX_6502), "6502"};
    if (c == "Commodore 64") return CapstoneCpu{CS_ARCH_MOS65XX, cs_mode(CS_MODE_MOS65XX_6502), "6510"};
#endif
    return std::nullopt;
}

struct KeystoneCpu {
    ks_arch arch;
    unsigned mode;
};

std::optional<KeystoneCpu> keystoneCpu(const ConsoleRam& ram, bool thumb) {
    const std::string& c = ram.console;
    // Keystone has no 64-bit big-endian MIPS mode: the N64's 32-bit instructions.
    if (c == "Nintendo 64") return KeystoneCpu{KS_ARCH_MIPS, KS_MODE_MIPS32 | KS_MODE_BIG_ENDIAN};
    if (c == "PlayStation" || c == "PSP") return KeystoneCpu{KS_ARCH_MIPS, KS_MODE_MIPS32 | KS_MODE_LITTLE_ENDIAN};
    if (c == "PlayStation 2") return KeystoneCpu{KS_ARCH_MIPS, KS_MODE_MIPS64 | KS_MODE_LITTLE_ENDIAN};
    if (c == "Game Boy Advance" || c == "Nintendo DS") return KeystoneCpu{KS_ARCH_ARM, thumb ? KS_MODE_THUMB : KS_MODE_ARM};
    if (c == "DOS PC") return KeystoneCpu{KS_ARCH_X86, KS_MODE_16};
    return std::nullopt;
}
}  // namespace

std::string consoleCpu(const ConsoleRam& ram, bool thumb) {
    const auto cpu = capstoneCpu(ram, thumb);
    return cpu ? cpu->name : "";
}

std::expected<std::vector<ConsoleInstruction>, std::string> disassembleConsole(
    ProcessHandle& proc, const ConsoleRam& ram, uint64_t address, size_t count, bool thumb) {
    const auto cpu = capstoneCpu(ram, thumb);
    if (!cpu) return std::unexpected("no disassembler for the " + ram.console + "'s CPU in this build");
    if (!count || count > 1000) return std::unexpected("1 to 1000 instructions");
    if (!ram.containsConsole(address, 1)) return std::unexpected("the address is outside the console RAM");
    // Enough bytes for the longest instructions (x86: 15), cut at the RAM's end.
    const uint64_t available = ram.consoleBase + ram.size - address;
    const std::string code = ram.readBytes(proc, address, static_cast<size_t>(std::min<uint64_t>(available, count * 16)));
    if (code.empty()) return std::unexpected("the console RAM there cannot be read");
    csh handle = 0;
    if (cs_open(cpu->arch, cpu->mode, &handle) != CS_ERR_OK)
        return std::unexpected(std::string("Capstone has no ") + cpu->name + " support");
    std::unique_ptr<csh, void (*)(csh*)> closer(&handle, [](csh* h) { cs_close(h); });
    cs_insn* insn = nullptr;
    const size_t got = cs_disasm(handle, reinterpret_cast<const uint8_t*>(code.data()), code.size(), address, count, &insn);
    std::vector<ConsoleInstruction> out;
    for (size_t i = 0; i < got; ++i) {
        ConsoleInstruction ins;
        ins.address = insn[i].address;
        ins.bytes.assign(reinterpret_cast<const char*>(insn[i].bytes), insn[i].size);
        ins.text = insn[i].mnemonic;
        if (insn[i].op_str[0]) ins.text += std::string(" ") + insn[i].op_str;
        out.push_back(std::move(ins));
    }
    if (insn) cs_free(insn, got);
    if (out.empty()) return std::unexpected("no valid " + std::string(cpu->name) + " instruction at that address");
    return out;
}

std::expected<std::string, std::string> assembleConsole(ProcessHandle& proc, const ConsoleRam& ram, uint64_t address,
                                                        std::string_view source, bool thumb) {
    const auto cpu = keystoneCpu(ram, thumb);
    if (!cpu) {
        const std::string name = consoleCpu(ram, thumb);
        return std::unexpected("no assembler for the " + ram.console + "'s CPU" + (name.empty() ? "" : " (" + name + ")") +
                               "; write the bytes instead");
    }
    if (source.empty() || source.size() > 65536) return std::unexpected("nothing to assemble");
    if (!ram.containsConsole(address, 1)) return std::unexpected("the address is outside the console RAM");
    ks_engine* ks = nullptr;
    if (ks_open(cpu->arch, static_cast<int>(cpu->mode), &ks) != KS_ERR_OK) return std::unexpected("Keystone cannot open that CPU");
    std::unique_ptr<ks_engine, ks_err (*)(ks_engine*)> closer(ks, ks_close);
    unsigned char* encoding = nullptr;
    size_t size = 0, statements = 0;
    const std::string text(source);
    if (ks_asm(ks, text.c_str(), address, &encoding, &size, &statements) != 0 || !size) {
        const std::string why = ks_strerror(ks_errno(ks));
        if (encoding) ks_free(encoding);
        return std::unexpected("cannot assemble: " + why);
    }
    std::string bytes(reinterpret_cast<const char*>(encoding), size);
    ks_free(encoding);
    if (!ram.containsConsole(address, bytes.size())) return std::unexpected("the code would run past the console RAM");
    // Byte by byte through the swizzle, so the console sees them in order.
    for (size_t i = 0; i < bytes.size(); ++i) {
        const auto host = ram.hostAddress(address + i, 1);
        if (!host) return std::unexpected("writing the code failed");
        auto written = proc.write(*host, &bytes[i], 1);
        if (!written || *written != 1) return std::unexpected("writing the code failed");
    }
    return bytes;
}

}  // namespace ce
