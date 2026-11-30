#pragma once
/// A file opened as if it were a process (CE's openFileAsProcess): its bytes
/// are memory at a start address, so scans, reads and writes work on a save
/// file as on a game. Changes stay in memory until save().

#include "platform/process_api.hpp"

#include <string>
#include <vector>

namespace ce {

class FileProcessHandle final : public ProcessHandle {
public:
    using ProcessHandle::read;
    using ProcessHandle::write;

    /// The file's bytes at `start` (at most `maxSize`); an error for a file
    /// that cannot be read, is empty or too large.
    static std::expected<std::unique_ptr<FileProcessHandle>, std::string> open(const std::string& path, bool is64bit = true,
                                                                               uintptr_t start = 0,
                                                                               size_t maxSize = size_t(1) << 30);

    const std::string& path() const { return path_; }
    uintptr_t start() const { return start_; }
    size_t size() const { return data_.size(); }
    /// Writes the bytes, as changed, to `path` (empty: the file opened).
    std::expected<void, std::string> save(const std::string& path = {}) const;

    pid_t pid() const override { return 0; }
    bool is64bit() const override { return is64_; }
    TargetDescription targetDescription() override;
    Result<size_t> read(uintptr_t address, void* buffer, size_t size) override;
    Result<size_t> write(uintptr_t address, const void* buffer, size_t size) override;
    bool supportsConcurrentReads() const override { return true; }
    std::vector<MemoryRegion> queryRegions() override;
    std::optional<MemoryRegion> queryRegion(uintptr_t address) override;
    Result<uintptr_t> allocate(size_t, MemProt, uintptr_t) override;
    Result<void> free(uintptr_t, size_t) override;
    Result<void> protect(uintptr_t, size_t, MemProt) override;
    std::vector<ModuleInfo> modules() override { return {}; }
    std::vector<ThreadInfo> threads() override { return {}; }

private:
    FileProcessHandle() = default;
    std::string path_;
    std::vector<uint8_t> data_;
    uintptr_t start_ = 0;
    bool is64_ = true;
};

} // namespace ce
