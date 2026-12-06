// Game memory for the harnesses that check a table against a game: the
// input's bytes mapped at 0x10000 as the code of the module "game.exe".
#pragma once
#include "platform/process_api.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace ce::fuzz {
constexpr uintptr_t kBase = 0x10000;

class GameImage final : public ce::ProcessHandle {
public:
    // `x86`: an x86-64 Linux program; else a machine Wolf CE knows nothing of.
    explicit GameImage(std::vector<uint8_t> data, bool x86 = true) : data_(std::move(data)), x86_(x86) {}
    pid_t pid() const override { return 1; }
    bool is64bit() const override { return true; }
    ce::TargetDescription targetDescription() override {
        ce::TargetDescription description = ce::ProcessHandle::targetDescription();
        if (x86_) {
            description.host = ce::TargetMachine{ce::CpuArchitecture::X86_64, ce::ByteOrder::Little, ce::TargetAbi::LinuxX86_64,
                                                 ce::InstructionMode::X86_64, 8, ce::ByteOrder::Little};
            description.program = description.host;
        }
        return description;
    }
    ce::Result<size_t> read(uintptr_t address, void* buffer, size_t size) override {
        if (address < kBase || address - kBase >= data_.size()) return std::unexpected(std::make_error_code(std::errc::bad_address));
        const size_t n = std::min(size, data_.size() - (address - kBase));
        std::memcpy(buffer, data_.data() + (address - kBase), n);
        return n;
    }
    ce::Result<size_t> write(uintptr_t, const void*, size_t) override { return std::unexpected(std::make_error_code(std::errc::permission_denied)); }
    std::vector<ce::MemoryRegion> queryRegions() override {
        if (data_.empty()) return {};
        ce::MemoryRegion region;
        region.base = kBase;
        region.size = data_.size();
        region.protection = ce::MemProt::All;   // code and data alike
        region.type = ce::MemType::Image;
        region.state = ce::MemState::Committed;
        region.path = "/games/game.exe";
        return {region};
    }
    std::optional<ce::MemoryRegion> queryRegion(uintptr_t address) override {
        auto regions = queryRegions();
        if (!regions.empty() && address >= kBase && address - kBase < data_.size()) return regions.front();
        return std::nullopt;
    }
    ce::Result<uintptr_t> allocate(size_t, ce::MemProt, uintptr_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> free(uintptr_t, size_t) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    ce::Result<void> protect(uintptr_t, size_t, ce::MemProt) override { return std::unexpected(std::make_error_code(std::errc::not_supported)); }
    std::vector<ce::ModuleInfo> modules() override {
        if (data_.empty()) return {};
        ce::ModuleInfo module;
        module.name = "game.exe";
        module.path = "/games/game.exe";
        module.base = kBase;
        module.size = data_.size();
        return {module};
    }
    std::vector<ce::ThreadInfo> threads() override { return {}; }

private:
    std::vector<uint8_t> data_;
    bool x86_;
};
} // namespace ce::fuzz
