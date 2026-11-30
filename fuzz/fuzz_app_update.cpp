// A release's description as GitHub's API sends it, and a checksum file
// (core/app_update): both come from the network. Whatever the bytes, what
// is accepted names a version, only files with plain names and allowed
// addresses, and sizes within the cap.
#include "core/app_update.hpp"
#include "fuzz/fuzz_util.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (size_t(1) << 20)) return 0;
    const std::string text = ce::fuzz::text(data, size);
    if (auto release = ce::parseReleaseInfo(text)) {
        if (release->version.empty() || release->tag.empty() || release->assets.size() > ce::kMaxReleaseAssets) __builtin_trap();
        if (release->notes.size() > ce::kMaxReleaseNotes) __builtin_trap();
        if (!release->page.empty() && !ce::updateUrlAllowed(release->page)) __builtin_trap();
        for (const auto& asset : release->assets) {
            if (asset.name.empty() || asset.name.find('/') != std::string::npos || asset.name.front() == '.') __builtin_trap();
            if (asset.size == 0 || asset.size > ce::kMaxUpdateBytes) __builtin_trap();
            if (asset.url.empty() && asset.apiUrl.empty()) __builtin_trap();
            if (!asset.url.empty() && !ce::updateUrlAllowed(asset.url)) __builtin_trap();
            if (!asset.apiUrl.empty() && !ce::updateUrlAllowed(asset.apiUrl)) __builtin_trap();
        }
        for (const ce::InstallKind kind : {ce::InstallKind::AppImage, ce::InstallKind::Portable, ce::InstallKind::Deb, ce::InstallKind::ArchPackage,
                                           ce::InstallKind::Local})
            if (const auto files = ce::updateFilesFor(*release, kind))
                if (files->checksum.name != files->package.name + ".sha256") __builtin_trap();
        (void)ce::compareVersions(release->version, "2.2.0");
    } else if (release.error().empty()) {
        __builtin_trap();   // a refusal always says why
    }
    (void)ce::parseSha256File(text);
    // Signed releases: the readers of the signature and of the checksum's
    // file name take anything; a key of zeros signs nothing.
    (void)ce::parseSignatureFile(text);
    (void)ce::parseReleaseKey(text);
    if (ce::checksumNames(text, "x") && !ce::parseSha256File(text)) {
        // a line that names a file starts with 64 characters, not always hex: fine, the digest reader refuses it
    }
    if (ce::checksumSigned(ce::ReleaseKey{}, text, text)) __builtin_trap();
    // A token never goes where a download may not: allowed for the token implies allowed at all.
    if (ce::updateTokenAllowed(text) && !ce::updateUrlAllowed(text)) __builtin_trap();
    (void)ce::compareVersions(text, text);
    return 0;
}
