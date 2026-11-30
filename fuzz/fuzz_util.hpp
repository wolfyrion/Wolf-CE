#pragma once
/// Shared helpers for the libFuzzer harnesses (see fuzz/README.md).

#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace ce::fuzz {

/// A private file holding the input, for readers that take a path. Removed
/// when it goes out of scope.
class TempFile {
public:
    TempFile(const uint8_t* data, size_t size) {
        char name[] = "/tmp/wolfce-fuzz-XXXXXX";
        const int fd = mkstemp(name);
        if (fd < 0) return;
        size_t done = 0;
        while (done < size) {
            const ssize_t n = ::write(fd, data + done, size - done);
            if (n <= 0) break;
            done += static_cast<size_t>(n);
        }
        ::close(fd);
        path_ = name;
    }
    ~TempFile() { if (!path_.empty()) ::unlink(path_.c_str()); }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    const std::string& path() const { return path_; }
    explicit operator bool() const { return !path_.empty(); }

private:
    std::string path_;
};

inline std::string text(const uint8_t* data, size_t size) {
    return std::string(reinterpret_cast<const char*>(data), size);
}

} // namespace ce::fuzz
