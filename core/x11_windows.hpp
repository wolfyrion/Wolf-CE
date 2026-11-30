#pragma once
/// Top-level windows of the X display (also the X11 windows of Wayland
/// sessions, where Wine and Proton games are), for CE's findWindow,
/// getWindowCaption, getWindowClassName, getWindowProcessID,
/// getForegroundWindow and getWindowlist. libxcb is loaded when first
/// needed, so Wolf CE needs no X libraries to build or start; without a
/// display everything answers "none". Native Wayland windows are not seen.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ce {

struct X11Window {
    uint32_t id = 0;
    std::string caption;     // _NET_WM_NAME, else WM_NAME
    std::string className;   // WM_CLASS: the class (second string), else the instance
    uint32_t pid = 0;        // _NET_WM_PID, 0 when the program does not set it
};

/// The window manager's list of top-level windows (_NET_CLIENT_LIST), in
/// its order; empty without a display or a window manager.
std::vector<X11Window> x11Windows(const char* display = nullptr);
/// One window's caption, class and process; nothing when it does not exist.
std::optional<X11Window> x11Window(uint32_t id, const char* display = nullptr);
/// The active window (_NET_ACTIVE_WINDOW), 0 when none.
uint32_t x11ActiveWindow(const char* display = nullptr);
/// CE's FindWindow: the first top-level window whose class and caption
/// match (an empty one matches any; case ignored); 0 when none.
uint32_t x11FindWindow(const std::string& className, const std::string& caption, const char* display = nullptr);

/// The colour of the screen at x, y as 0x00BBGGRR (Windows' COLORREF, as
/// CE's getPixel), nothing without a display or outside the screen.
std::optional<uint32_t> x11Pixel(int x, int y, const char* display = nullptr);

} // namespace ce
