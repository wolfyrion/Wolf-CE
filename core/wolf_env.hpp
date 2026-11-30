#pragma once
/// Settings from the environment: Wolf CE's WOLFCE_* name, or the older
/// CE_* / CECORE_* name it had before (still read, so scripts keep working).

#include <cstdlib>

namespace ce {

inline const char* wolfEnv(const char* name, const char* oldName) {
    if (const char* v = std::getenv(name)) return v;
    return std::getenv(oldName);
}

} // namespace ce
