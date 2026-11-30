#pragma once
/// Vulkan explicit-layer injection helpers for launching games with the CE overlay layer enabled.

#include <string>
#include <utility>
#include <vector>

namespace ce {

struct VulkanOverlayEnvironment {
    std::string layerName;
    std::string manifestPath;
    std::vector<std::pair<std::string, std::string>> variables;
};

std::string defaultVulkanOverlayLayerName();
/// `libraryArch` "32" or "64" marks the library's bitness (manifest format
/// 1.2.1): a loader then skips a manifest whose library it cannot load, so a
/// 32-bit and a 64-bit layer can share one name. Empty leaves it out.
std::string makeVulkanOverlayManifest(
    const std::string& layerLibraryPath,
    const std::string& layerName = defaultVulkanOverlayLayerName(),
    const std::string& libraryArch = {});
bool writeVulkanOverlayManifest(
    const std::string& manifestPath,
    const std::string& layerLibraryPath,
    std::string& error,
    const std::string& layerName = defaultVulkanOverlayLayerName(),
    const std::string& libraryArch = {});
VulkanOverlayEnvironment buildVulkanOverlayEnvironment(
    const std::string& manifestDirectory,
    const std::string& layerLibraryPath,
    const std::string& existingInstanceLayers = {},
    const std::string& layerName = defaultVulkanOverlayLayerName());

} // namespace ce
