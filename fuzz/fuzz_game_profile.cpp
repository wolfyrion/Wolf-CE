// Game profiles (core/game_profile) are files people share: untrusted. The
// input is parsed as one; a profile that loads is written and read back,
// merged and matched.
#include "core/game_profile.hpp"

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > ce::kMaxProfileBytes + 16) return 0;
    const std::string text(reinterpret_cast<const char*>(data), size);
    auto profile = ce::parseGameProfile(text);
    if (!profile) return 0;
    // Text that is not UTF-8 is cleaned (and escaped) the first time it is
    // written; from then on writing and reading must keep the file as it is.
    auto once = ce::parseGameProfile(ce::writeGameProfile(*profile));
    if (!once || once->looks.size() != profile->looks.size()) __builtin_trap();
    const std::string written = ce::writeGameProfile(*once);
    auto again = ce::parseGameProfile(written);
    if (!again || ce::writeGameProfile(*again) != written) __builtin_trap();
    ce::mergeProfileLooks(*again, profile->looks);
    (void)ce::profileHints(*again);
    (void)ce::antiCheatWarning(*again);
    std::vector<ce::GameProfile> list{*again};
    for (const auto& exe : profile->executables) (void)ce::matchGameProfile(list, exe);
    (void)ce::profileIdOf(profile->name);
    return 0;
}
