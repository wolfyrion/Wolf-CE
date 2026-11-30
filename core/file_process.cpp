// A file opened as a process: see file_process.hpp.
#include "core/file_process.hpp"

#include <cstring>
#include <fstream>
#include <system_error>

namespace ce {

namespace {
template <class T> Result<T> error(std::errc code) { return std::unexpected(std::make_error_code(code)); }
}

std::expected<std::unique_ptr<FileProcessHandle>, std::string> FileProcessHandle::open(const std::string& path, bool is64bit,
                                                                                       uintptr_t start, size_t maxSize) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return std::unexpected("cannot open " + path);
    const std::streamoff size = in.tellg();
    if (size <= 0) return std::unexpected(path + " is empty");
    if (static_cast<uint64_t>(size) > maxSize) return std::unexpected(path + " is too large to open as a process");
    if (start > UINTPTR_MAX - static_cast<uintptr_t>(size)) return std::unexpected("the start address leaves no room for the file");
    std::unique_ptr<FileProcessHandle> handle(new FileProcessHandle());
    handle->data_.resize(static_cast<size_t>(size));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(handle->data_.data()), size)) return std::unexpected("cannot read " + path);
    handle->path_ = path;
    handle->start_ = start;
    handle->is64_ = is64bit;
    return handle;
}

std::expected<void, std::string> FileProcessHandle::save(const std::string& path) const {
    const std::string& to = path.empty() ? path_ : path;
    std::ofstream out(to, std::ios::binary | std::ios::trunc);
    if (!out || !out.write(reinterpret_cast<const char*>(data_.data()), static_cast<std::streamsize>(data_.size())))
        return std::unexpected("cannot write " + to);
    return {};
}

TargetDescription FileProcessHandle::targetDescription() {
    TargetDescription d;
    d.host.architecture = is64_ ? CpuArchitecture::X86_64 : CpuArchitecture::X86_32;
    d.host.byteOrder = ByteOrder::Little;
    d.host.instructionByteOrder = ByteOrder::Little;
    d.host.pointerWidth = is64_ ? 8 : 4;
    d.program = d.host;
    return d;
}

Result<size_t> FileProcessHandle::read(uintptr_t address, void* buffer, size_t size) {
    if (address < start_ || address - start_ >= data_.size()) return error<size_t>(std::errc::bad_address);
    const size_t at = address - start_;
    const size_t n = std::min(size, data_.size() - at);
    std::memcpy(buffer, data_.data() + at, n);
    return n;
}

Result<size_t> FileProcessHandle::write(uintptr_t address, const void* buffer, size_t size) {
    if (address < start_ || address - start_ >= data_.size()) return error<size_t>(std::errc::bad_address);
    const size_t at = address - start_;
    const size_t n = std::min(size, data_.size() - at);   // the file keeps its size
    std::memcpy(data_.data() + at, buffer, n);
    return n;
}

std::vector<MemoryRegion> FileProcessHandle::queryRegions() {
    MemoryRegion r;
    r.base = start_;
    r.size = data_.size();
    r.protection = MemProt::ReadWrite;
    r.type = MemType::Private;   // scanned like a game's own memory
    r.state = MemState::Committed;
    r.path = path_;
    r.fileOffset = 0;
    return {r};
}

std::optional<MemoryRegion> FileProcessHandle::queryRegion(uintptr_t address) {
    if (address < start_ || address - start_ >= data_.size()) return std::nullopt;
    return queryRegions().front();
}

Result<uintptr_t> FileProcessHandle::allocate(size_t, MemProt, uintptr_t) { return error<uintptr_t>(std::errc::operation_not_supported); }
Result<void> FileProcessHandle::free(uintptr_t, size_t) { return std::unexpected(std::make_error_code(std::errc::operation_not_supported)); }
Result<void> FileProcessHandle::protect(uintptr_t, size_t, MemProt) {
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
}

} // namespace ce
