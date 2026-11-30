#pragma once
/// Simulated keyboard and mouse input on the X display through the XTEST
/// extension (libX11 and libXtst, loaded when first needed), for CE's
/// keyDown, keyUp, doKeyPress, setMousePos and mouse_event. Wine and Proton
/// games are X11 windows, also in a Wayland session; there the compositor
/// may ask once before letting a program send input, or refuse it.
/// Without a display or XTEST every call answers false.

#include <cstdint>
#include <optional>
#include <string>

namespace ce {

/// The X keysym of a Windows virtual-key code (CE's VK_ constants), 0 when
/// there is none. Letters and digits are their ASCII codes, as on Windows.
uint32_t keysymOfVirtualKey(int vk);

/// Presses (`down`) or releases the key of virtual-key code `vk`.
bool x11Key(int vk, bool down, const char* display = nullptr);
/// Moves the pointer to screen position x, y.
bool x11MovePointer(int x, int y, const char* display = nullptr);
/// What one Windows mouse_event call does, in X terms: moves (relative, or
/// absolute in 0..65535 screen units), button presses and releases, wheel.
bool x11MouseEvent(uint32_t flags, int x, int y, int data, const char* display = nullptr);

} // namespace ce
