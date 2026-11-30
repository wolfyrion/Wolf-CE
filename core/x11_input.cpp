// Simulated input through XTEST, with libX11 and libXtst loaded at run time:
// see x11_input.hpp. Xlib's default error handler ends the whole program, so
// each call installs a quiet one for its own requests and puts the previous
// one back (the GUI's own X calls run on the same thread, never meanwhile).
#include "core/x11_input.hpp"

#include <dlfcn.h>

#include <cstdlib>
#include <mutex>
#include <type_traits>

namespace ce {
namespace {

struct XDisplay;
struct XErrorEvent;
using ErrorHandler = int (*)(XDisplay*, XErrorEvent*);

struct Xlib {
    XDisplay* (*openDisplay)(const char*) = nullptr;
    int (*closeDisplay)(XDisplay*) = nullptr;
    unsigned char (*keysymToKeycode)(XDisplay*, unsigned long) = nullptr;
    ErrorHandler (*setErrorHandler)(ErrorHandler) = nullptr;
    int (*sync)(XDisplay*, int) = nullptr;
    int (*defaultScreen)(XDisplay*) = nullptr;
    int (*displayWidth)(XDisplay*, int) = nullptr;
    int (*displayHeight)(XDisplay*, int) = nullptr;
    int (*queryExtension)(XDisplay*, int*, int*, int*, int*) = nullptr;
    int (*fakeKey)(XDisplay*, unsigned, int, unsigned long) = nullptr;
    int (*fakeButton)(XDisplay*, unsigned, int, unsigned long) = nullptr;
    int (*fakeMotion)(XDisplay*, int, int, int, unsigned long) = nullptr;
    int (*fakeRelativeMotion)(XDisplay*, int, int, unsigned long) = nullptr;
    bool ok = false;
};

const Xlib& xlib() {
    static Xlib x;
    static std::once_flag once;
    std::call_once(once, [] {
        void* core = dlopen("libX11.so.6", RTLD_NOW | RTLD_LOCAL);
        void* test = core ? dlopen("libXtst.so.6", RTLD_NOW | RTLD_LOCAL) : nullptr;
        if (!core || !test) return;
        auto get = [](void* lib, auto& fn, const char* name) {
            fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(lib, name));
            return fn != nullptr;
        };
        x.ok = get(core, x.openDisplay, "XOpenDisplay") && get(core, x.closeDisplay, "XCloseDisplay") &&
               get(core, x.keysymToKeycode, "XKeysymToKeycode") && get(core, x.setErrorHandler, "XSetErrorHandler") &&
               get(core, x.sync, "XSync") && get(core, x.defaultScreen, "XDefaultScreen") &&
               get(core, x.displayWidth, "XDisplayWidth") && get(core, x.displayHeight, "XDisplayHeight") &&
               get(test, x.queryExtension, "XTestQueryExtension") && get(test, x.fakeKey, "XTestFakeKeyEvent") &&
               get(test, x.fakeButton, "XTestFakeButtonEvent") && get(test, x.fakeMotion, "XTestFakeMotionEvent") &&
               get(test, x.fakeRelativeMotion, "XTestFakeRelativeMotionEvent");
    });
    return x;
}

thread_local bool g_failed = false;
int quietErrorHandler(XDisplay*, XErrorEvent*) { g_failed = true; return 0; }

// One display connection for one call, with XTEST present.
class Session {
public:
    explicit Session(const char* name) {
        const Xlib& x = xlib();
        if (!x.ok || (!name && !std::getenv("DISPLAY"))) return;
        previous_ = x.setErrorHandler(quietErrorHandler);
        installed_ = true;
        g_failed = false;
        d_ = x.openDisplay(name);
        int event = 0, error = 0, major = 0, minor = 0;
        if (d_ && !x.queryExtension(d_, &event, &error, &major, &minor)) { x.closeDisplay(d_); d_ = nullptr; }
    }
    ~Session() {
        const Xlib& x = xlib();
        if (d_) x.closeDisplay(d_);
        if (installed_) x.setErrorHandler(previous_);
    }
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    XDisplay* display() const { return d_; }
    // Sends what was queued; false when the server refused any of it.
    bool finish() {
        xlib().sync(d_, 0);
        return !g_failed;
    }

private:
    XDisplay* d_ = nullptr;
    ErrorHandler previous_ = nullptr;
    bool installed_ = false;
};

// Mouse buttons by Windows virtual-key code (VK_LBUTTON...), X button numbers.
int mouseButtonOfVirtualKey(int vk) {
    switch (vk) {
    case 0x01: return 1;   // left
    case 0x02: return 3;   // right
    case 0x04: return 2;   // middle
    case 0x05: return 8;   // X1 (back)
    case 0x06: return 9;   // X2 (forward)
    default: return 0;
    }
}

} // namespace

uint32_t keysymOfVirtualKey(int vk) {
    if (vk >= 'A' && vk <= 'Z') return static_cast<uint32_t>(vk - 'A' + 'a');
    if (vk >= '0' && vk <= '9') return static_cast<uint32_t>(vk);
    if (vk >= 0x60 && vk <= 0x69) return 0xffb0u + static_cast<uint32_t>(vk - 0x60);   // numeric keypad 0-9
    if (vk >= 0x70 && vk <= 0x87) return 0xffbeu + static_cast<uint32_t>(vk - 0x70);   // F1-F24
    switch (vk) {
    case 0x08: return 0xff08;   // Backspace
    case 0x09: return 0xff09;   // Tab
    case 0x0D: return 0xff0d;   // Return
    case 0x10: return 0xffe1;   // Shift
    case 0x11: return 0xffe3;   // Control
    case 0x12: return 0xffe9;   // Alt
    case 0x13: return 0xff13;   // Pause
    case 0x14: return 0xffe5;   // Caps Lock
    case 0x1B: return 0xff1b;   // Escape
    case 0x20: return 0x0020;   // Space
    case 0x21: return 0xff55;   // Page Up
    case 0x22: return 0xff56;   // Page Down
    case 0x23: return 0xff57;   // End
    case 0x24: return 0xff50;   // Home
    case 0x25: return 0xff51;   // Left
    case 0x26: return 0xff52;   // Up
    case 0x27: return 0xff53;   // Right
    case 0x28: return 0xff54;   // Down
    case 0x2C: return 0xff61;   // Print Screen
    case 0x2D: return 0xff63;   // Insert
    case 0x2E: return 0xffff;   // Delete
    case 0x5B: return 0xffeb;   // left Windows key (Super)
    case 0x5C: return 0xffec;   // right Windows key
    case 0x5D: return 0xff67;   // Menu
    case 0x6A: return 0xffaa;   // keypad *
    case 0x6B: return 0xffab;   // keypad +
    case 0x6C: return 0xffac;   // keypad separator
    case 0x6D: return 0xffad;   // keypad -
    case 0x6E: return 0xffae;   // keypad .
    case 0x6F: return 0xffaf;   // keypad /
    case 0x90: return 0xff7f;   // Num Lock
    case 0x91: return 0xff14;   // Scroll Lock
    case 0xA0: return 0xffe1;   // left Shift
    case 0xA1: return 0xffe2;   // right Shift
    case 0xA2: return 0xffe3;   // left Control
    case 0xA3: return 0xffe4;   // right Control
    case 0xA4: return 0xffe9;   // left Alt
    case 0xA5: return 0xffea;   // right Alt
    case 0xBA: return ';';
    case 0xBB: return '=';
    case 0xBC: return ',';
    case 0xBD: return '-';
    case 0xBE: return '.';
    case 0xBF: return '/';
    case 0xC0: return '`';
    case 0xDB: return '[';
    case 0xDC: return '\\';
    case 0xDD: return ']';
    case 0xDE: return '\'';
    default: return 0;
    }
}

bool x11Key(int vk, bool down, const char* display) {
    Session s(display);
    if (!s.display()) return false;
    const Xlib& x = xlib();
    if (const int button = mouseButtonOfVirtualKey(vk)) {
        x.fakeButton(s.display(), static_cast<unsigned>(button), down, 0);
        return s.finish();
    }
    const uint32_t keysym = keysymOfVirtualKey(vk);
    const unsigned char keycode = keysym ? x.keysymToKeycode(s.display(), keysym) : 0;
    if (!keycode) return false;
    x.fakeKey(s.display(), keycode, down, 0);
    return s.finish();
}

bool x11MovePointer(int px, int py, const char* display) {
    Session s(display);
    if (!s.display()) return false;
    xlib().fakeMotion(s.display(), -1, px, py, 0);
    return s.finish();
}

bool x11MouseEvent(uint32_t flags, int px, int py, int data, const char* display) {
    constexpr uint32_t kMove = 0x1, kLeftDown = 0x2, kLeftUp = 0x4, kRightDown = 0x8, kRightUp = 0x10, kMiddleDown = 0x20,
                       kMiddleUp = 0x40, kXDown = 0x80, kXUp = 0x100, kWheel = 0x800, kHWheel = 0x1000, kAbsolute = 0x8000;
    Session s(display);
    if (!s.display()) return false;
    const Xlib& x = xlib();
    XDisplay* d = s.display();
    if (flags & kMove) {
        if (flags & kAbsolute) {
            // Windows: 0..65535 across the screen.
            const int screen = x.defaultScreen(d);
            const long w = x.displayWidth(d, screen), h = x.displayHeight(d, screen);
            x.fakeMotion(d, -1, static_cast<int>(px * (w - 1) / 65535), static_cast<int>(py * (h - 1) / 65535), 0);
        } else {
            x.fakeRelativeMotion(d, px, py, 0);
        }
    }
    auto button = [&](uint32_t downFlag, uint32_t upFlag, unsigned number) {
        if (flags & downFlag) x.fakeButton(d, number, 1, 0);
        if (flags & upFlag) x.fakeButton(d, number, 0, 0);
    };
    button(kLeftDown, kLeftUp, 1);
    button(kRightDown, kRightUp, 3);
    button(kMiddleDown, kMiddleUp, 2);
    if (flags & (kXDown | kXUp)) button(kXDown, kXUp, data == 2 ? 9 : 8);
    // The wheel: 120 per notch; X sends one press and release per notch.
    auto wheel = [&](unsigned positive, unsigned negative) {
        const int notches = std::abs(data) / 120 > 0 ? std::abs(data) / 120 : (data ? 1 : 0);
        for (int i = 0; i < notches && i < 100; ++i) {
            const unsigned b = data > 0 ? positive : negative;
            x.fakeButton(d, b, 1, 0);
            x.fakeButton(d, b, 0, 0);
        }
    };
    if (flags & kWheel) wheel(4, 5);    // away from the user: up
    if (flags & kHWheel) wheel(7, 6);   // to the right
    return s.finish();
}

} // namespace ce
