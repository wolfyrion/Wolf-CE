#pragma once
/// The text Wolf CE shows in games through its Vulkan overlay layer
/// (platform/vulkan_overlay_layer.cpp): a title line, the cheats that are on
/// and the last thing that happened. Wolf CE writes it to a file the layer
/// reads; the layer ignores the file once it is 30 seconds old, so Wolf CE
/// writes it again every few seconds while the overlay is on.

#include <string>
#include <utility>
#include <vector>

namespace ce {

/// $WOLFCE_OVERLAY_FILE, else $XDG_RUNTIME_DIR/wolfce-overlay.txt; empty
/// when neither is set.
std::string overlayTextPath();

/// A cheat with a hotkey: one line "[F1] God Mode", marked '+' when it is on
/// and '-' when it is off (the overlays draw the two in different colours).
struct OverlayHotkey { std::string key, name; bool on = false; };

/// "Wolf CE: <title>", then "On: <cheat>" for up to `maxCheats` cheats
/// ("+N more" after them), then the message. ASCII only: other characters
/// become '?' in the layer's font anyway.
/// `values`: pinned values shown as "name: value" after the cheats (at most 6).
/// `hotkeys`: the cheats with a hotkey (at most 12), as "+[F1] God Mode" when
/// on and "-[F1] God Mode" when off, so they can be switched from the game.
std::string composeOverlayText(const std::string& title, const std::vector<std::string>& activeCheats,
                               const std::string& message, size_t maxCheats = 8,
                               const std::vector<std::pair<std::string, std::string>>& values = {},
                               const std::vector<OverlayHotkey>& hotkeys = {});

/// Write the file whole (a temporary file renamed over it), so the layer
/// never reads half of it. An empty text removes the file.
bool writeOverlayText(const std::string& path, const std::string& text);

} // namespace ce
