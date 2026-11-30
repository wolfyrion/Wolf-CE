// Top-level X11 windows through libxcb, loaded at run time: see x11_windows.hpp.
// The few protocol types used are declared here (they are the X11 wire
// format, fixed since 1987), so no X headers are needed to build.
#include "core/x11_windows.hpp"

#include <dlfcn.h>
#include <strings.h>

#include <cstdlib>
#include <cstring>
#include <mutex>
#include <type_traits>

namespace ce {
namespace {

using Atom = uint32_t;
struct Connection;
struct Cookie { unsigned int sequence; };
struct GenericError { uint8_t responseType, errorCode; uint16_t sequence; uint32_t resourceId; uint16_t minor; uint8_t major, pad0;
                      uint32_t pad[5]; uint32_t fullSequence; };
struct InternAtomReply { uint8_t responseType, pad0; uint16_t sequence; uint32_t length; Atom atom; };
struct GetPropertyReply { uint8_t responseType, format; uint16_t sequence; uint32_t length; Atom type; uint32_t bytesAfter;
                          uint32_t valueLen; uint8_t pad0[12]; };
struct ImageReply { uint8_t responseType, depth; uint16_t sequence; uint32_t length; uint32_t visual; uint8_t pad0[20]; };
struct Screen { uint32_t root; };   // the first field of xcb_screen_t
struct ScreenIterator { Screen* data; int rem; int index; };
struct Setup;

constexpr Atom kAtomCardinal = 6, kAtomString = 31, kAtomWindow = 33, kAtomAny = 0;
constexpr Atom kAtomWmName = 39, kAtomWmClass = 67;

struct Xcb {
    Connection* (*connect)(const char*, int*) = nullptr;
    int (*hasError)(Connection*) = nullptr;
    void (*disconnect)(Connection*) = nullptr;
    const Setup* (*getSetup)(Connection*) = nullptr;
    ScreenIterator (*rootsIterator)(const Setup*) = nullptr;
    void (*screenNext)(ScreenIterator*) = nullptr;
    Cookie (*internAtom)(Connection*, uint8_t, uint16_t, const char*) = nullptr;
    InternAtomReply* (*internAtomReply)(Connection*, Cookie, GenericError**) = nullptr;
    Cookie (*getProperty)(Connection*, uint8_t, uint32_t, Atom, Atom, uint32_t, uint32_t) = nullptr;
    GetPropertyReply* (*getPropertyReply)(Connection*, Cookie, GenericError**) = nullptr;
    void* (*propertyValue)(const GetPropertyReply*) = nullptr;
    Cookie (*getImage)(Connection*, uint8_t, uint32_t, int16_t, int16_t, uint16_t, uint16_t, uint32_t) = nullptr;
    struct ImageReply* (*getImageReply)(Connection*, Cookie, GenericError**) = nullptr;
    uint8_t* (*imageData)(const struct ImageReply*) = nullptr;
    int (*imageDataLength)(const struct ImageReply*) = nullptr;
    int (*propertyValueLength)(const GetPropertyReply*) = nullptr;
    bool ok = false;
};

const Xcb& xcb() {
    static Xcb x;
    static std::once_flag once;
    std::call_once(once, [] {
        void* lib = dlopen("libxcb.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!lib) return;
        auto get = [&](auto& fn, const char* name) { fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(lib, name)); return fn != nullptr; };
        x.ok = get(x.connect, "xcb_connect") && get(x.hasError, "xcb_connection_has_error") &&
               get(x.disconnect, "xcb_disconnect") && get(x.getSetup, "xcb_get_setup") &&
               get(x.rootsIterator, "xcb_setup_roots_iterator") && get(x.screenNext, "xcb_screen_next") && get(x.internAtom, "xcb_intern_atom") &&
               get(x.internAtomReply, "xcb_intern_atom_reply") && get(x.getProperty, "xcb_get_property") &&
               get(x.getPropertyReply, "xcb_get_property_reply") && get(x.propertyValue, "xcb_get_property_value") &&
               get(x.getImage, "xcb_get_image") && get(x.getImageReply, "xcb_get_image_reply") &&
               get(x.imageData, "xcb_get_image_data") && get(x.imageDataLength, "xcb_get_image_data_length") &&
               get(x.propertyValueLength, "xcb_get_property_value_length");
    });
    return x;
}

// One connection for one question; closed when done.
class Display {
public:
    explicit Display(const char* name) {
        const Xcb& x = xcb();
        if (!x.ok) return;
        if (!name && !std::getenv("DISPLAY")) return;   // no X server to ask
        int screen = 0;
        c_ = x.connect(name, &screen);
        if (!c_ || x.hasError(c_)) { close(); return; }
        ScreenIterator it = x.rootsIterator(x.getSetup(c_));
        for (int i = 0; i < screen && it.rem > 1; ++i) x.screenNext(&it);
        root_ = it.data ? it.data->root : 0;
        if (!root_) close();
    }
    ~Display() { close(); }
    Display(const Display&) = delete;
    Display& operator=(const Display&) = delete;
    explicit operator bool() const { return c_ != nullptr; }
    uint32_t root() const { return root_; }

    // One pixel of the root window (the screen), in the server's format: a
    // 24 or 32 bit TrueColor ZPixmap is B, G, R, unused in memory.
    std::optional<uint32_t> pixel(int px, int py) {
        if (px < 0 || py < 0 || px > 32767 || py > 32767) return std::nullopt;
        const Xcb& x = xcb();
        GenericError* error = nullptr;
        ImageReply* reply = x.getImageReply(c_, x.getImage(c_, 2 /*ZPixmap*/, root_, static_cast<int16_t>(px),
                                                            static_cast<int16_t>(py), 1, 1, 0xffffffffu), &error);
        std::optional<uint32_t> out;
        if (!error && reply && (reply->depth == 24 || reply->depth == 32) && x.imageDataLength(reply) >= 4) {
            const uint8_t* d = x.imageData(reply);
            out = static_cast<uint32_t>(d[2]) | static_cast<uint32_t>(d[1]) << 8 | static_cast<uint32_t>(d[0]) << 16;
        }
        std::free(error);
        std::free(reply);
        return out;
    }

    Atom atom(const char* name) {
        const Xcb& x = xcb();
        GenericError* error = nullptr;
        InternAtomReply* reply = x.internAtomReply(c_, x.internAtom(c_, 0, static_cast<uint16_t>(std::strlen(name)), name), &error);
        std::free(error);
        const Atom a = reply ? reply->atom : 0;
        std::free(reply);
        return a;
    }

    // A property's bytes (up to 64 KiB), with its format (8, 16 or 32); nothing
    // when the window or property does not exist.
    std::optional<std::string> property(uint32_t window, Atom property, Atom type, int* format = nullptr) {
        const Xcb& x = xcb();
        GenericError* error = nullptr;
        GetPropertyReply* reply = x.getPropertyReply(c_, x.getProperty(c_, 0, window, property, type, 0, 16384), &error);
        if (error) { std::free(error); std::free(reply); return std::nullopt; }
        if (!reply) return std::nullopt;
        std::optional<std::string> out;
        if (reply->type != 0) {
            // xcb_get_property_value_length counts bytes (value_len items of format / 8 each).
            const int length = x.propertyValueLength(reply);
            const auto* data = static_cast<const char*>(x.propertyValue(reply));
            if (length >= 0 && data) out = std::string(data, static_cast<size_t>(length));
            if (format) *format = reply->format;
        }
        std::free(reply);
        return out;
    }

    std::vector<uint32_t> windows(uint32_t window, Atom property) {
        std::vector<uint32_t> out;
        int format = 0;
        auto bytes = this->property(window, property, kAtomWindow, &format);
        if (!bytes || format != 32) return out;
        out.resize(bytes->size() / 4);
        if (!out.empty()) std::memcpy(out.data(), bytes->data(), out.size() * 4);
        return out;
    }

    std::optional<X11Window> describe(uint32_t id) {
        if (!exists(id)) return std::nullopt;
        X11Window w;
        w.id = id;
        auto name = property(id, atom("_NET_WM_NAME"), atom("UTF8_STRING"));
        w.caption = name && !name->empty() ? *name : property(id, kAtomWmName, kAtomAny).value_or("");
        if (auto cls = property(id, kAtomWmClass, kAtomString)) {
            // "instance\0Class\0"
            const std::string instance = cls->c_str();
            const std::string klass = cls->size() > instance.size() + 1 ? std::string(cls->c_str() + instance.size() + 1) : "";
            w.className = klass.empty() ? instance : klass;
        }
        int format = 0;
        if (auto pid = property(id, atom("_NET_WM_PID"), kAtomCardinal, &format); pid && format == 32 && pid->size() >= 4)
            std::memcpy(&w.pid, pid->data(), 4);
        return w;
    }

    // Whether a window exists: a property request for it fails only when not.
    bool exists(uint32_t id) {
        const Xcb& x = xcb();
        GenericError* error = nullptr;
        GetPropertyReply* reply = x.getPropertyReply(c_, x.getProperty(c_, 0, id, kAtomWmName, kAtomAny, 0, 0), &error);
        const bool there = !error && reply;
        std::free(error);
        std::free(reply);
        return there;
    }

private:
    void close() {
        if (c_) xcb().disconnect(c_);
        c_ = nullptr;
    }
    Connection* c_ = nullptr;
    uint32_t root_ = 0;
};

} // namespace

std::vector<X11Window> x11Windows(const char* display) {
    std::vector<X11Window> out;
    Display d(display);
    if (!d) return out;
    for (uint32_t id : d.windows(d.root(), d.atom("_NET_CLIENT_LIST")))
        if (auto w = d.describe(id)) out.push_back(std::move(*w));
    return out;
}

std::optional<X11Window> x11Window(uint32_t id, const char* display) {
    Display d(display);
    if (!d || !id) return std::nullopt;
    return d.describe(id);
}

uint32_t x11ActiveWindow(const char* display) {
    Display d(display);
    if (!d) return 0;
    auto active = d.windows(d.root(), d.atom("_NET_ACTIVE_WINDOW"));
    return active.empty() ? 0 : active[0];
}

std::optional<uint32_t> x11Pixel(int px, int py, const char* display) {
    Display d(display);
    if (!d) return std::nullopt;
    return d.pixel(px, py);
}

uint32_t x11FindWindow(const std::string& className, const std::string& caption, const char* display) {
    for (const auto& w : x11Windows(display))
        if ((className.empty() || strcasecmp(w.className.c_str(), className.c_str()) == 0) &&
            (caption.empty() || strcasecmp(w.caption.c_str(), caption.c_str()) == 0))
            return w.id;
    return 0;
}

} // namespace ce
