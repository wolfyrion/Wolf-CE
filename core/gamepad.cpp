// Game controllers from evdev: see gamepad.hpp.
#include "core/gamepad.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <map>
#include <mutex>
#include <fcntl.h>
#include <linux/input.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace ce {
namespace {

constexpr const char* kNames[] = {"A", "B", "X", "Y", "LB", "RB", "LT", "RT", "Back", "Start", "Guide",
                                  "LStick", "RStick", "Up", "Down", "Left", "Right"};
static_assert(sizeof kNames / sizeof kNames[0] == static_cast<size_t>(PadButton::Count));

std::optional<PadButton> buttonOfKey(int code) {
    switch (code) {
    case BTN_SOUTH: return PadButton::A;
    case BTN_EAST: return PadButton::B;
    case BTN_NORTH: return PadButton::X;   // BTN_X: the button labelled X
    case BTN_WEST: return PadButton::Y;    // BTN_Y
    case BTN_TL: return PadButton::LB;
    case BTN_TR: return PadButton::RB;
    case BTN_TL2: return PadButton::LT;
    case BTN_TR2: return PadButton::RT;
    case BTN_SELECT: return PadButton::Back;
    case BTN_START: return PadButton::Start;
    case BTN_MODE: return PadButton::Guide;
    case BTN_THUMBL: return PadButton::LStick;
    case BTN_THUMBR: return PadButton::RStick;
    case BTN_DPAD_UP: return PadButton::Up;
    case BTN_DPAD_DOWN: return PadButton::Down;
    case BTN_DPAD_LEFT: return PadButton::Left;
    case BTN_DPAD_RIGHT: return PadButton::Right;
    default: return std::nullopt;
    }
}

bool testBit(const unsigned long* bits, int bit) {
    constexpr int per = sizeof(unsigned long) * 8;
    return (bits[bit / per] >> (bit % per)) & 1UL;
}

bool isGamepadFd(int fd) {
    constexpr int per = sizeof(unsigned long) * 8;
    unsigned long keys[(KEY_MAX + per) / per] = {};
    if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof keys), keys) < 0) return false;
    return testBit(keys, BTN_SOUTH) || testBit(keys, BTN_JOYSTICK) || testBit(keys, BTN_TRIGGER);
}

std::string deviceName(int fd) {
    char name[256] = {};
    if (ioctl(fd, EVIOCGNAME(sizeof name - 1), name) < 0) return "controller";
    return name;
}

int triggerMax(int fd, int axis) {
    input_absinfo info{};
    if (ioctl(fd, EVIOCGABS(axis), &info) < 0 || info.maximum <= 0) return 255;
    return info.maximum;
}

} // namespace

const char* padButtonName(PadButton b) {
    const auto i = static_cast<size_t>(b);
    return i < static_cast<size_t>(PadButton::Count) ? kNames[i] : "?";
}

std::optional<PadButton> padButtonFromName(const std::string& name) {
    for (size_t i = 0; i < static_cast<size_t>(PadButton::Count); ++i)
        if (strcasecmp(name.c_str(), kNames[i]) == 0) return static_cast<PadButton>(i);
    if (strcasecmp(name.c_str(), "Select") == 0 || strcasecmp(name.c_str(), "View") == 0) return PadButton::Back;
    if (strcasecmp(name.c_str(), "Menu") == 0) return PadButton::Start;
    return std::nullopt;
}

void GamepadState::reset() { std::fill(std::begin(held_), std::end(held_), false); }

std::vector<PadEvent> GamepadState::set(PadButton b, bool down) {
    bool& h = held_[static_cast<int>(b)];
    if (h == down) return {};
    PadEvent ev;
    ev.button = b;
    ev.pressed = down;
    if (down) {
        // The buttons already held come first, in a fixed order, then this one.
        for (size_t i = 0; i < static_cast<size_t>(PadButton::Count); ++i)
            if (held_[i]) ev.combo += std::string(kNames[i]) + "+";
        ev.combo += padButtonName(b);
    }
    h = down;
    return {ev};
}

std::vector<PadEvent> GamepadState::feed(const input_event& ev) {
    if (ev.type == EV_KEY) {
        if (ev.value == 2) return {};   // autorepeat
        if (auto b = buttonOfKey(ev.code)) return set(*b, ev.value != 0);
        return {};
    }
    if (ev.type != EV_ABS) return {};
    std::vector<PadEvent> out;
    auto add = [&](std::vector<PadEvent> part) { out.insert(out.end(), part.begin(), part.end()); };
    switch (ev.code) {
    case ABS_HAT0X:
        add(set(PadButton::Left, ev.value < 0));
        add(set(PadButton::Right, ev.value > 0));
        break;
    case ABS_HAT0Y:
        add(set(PadButton::Up, ev.value < 0));
        add(set(PadButton::Down, ev.value > 0));
        break;
    case ABS_Z: add(set(PadButton::LT, ev.value * 2 > ltMax_)); break;
    case ABS_RZ: add(set(PadButton::RT, ev.value * 2 > rtMax_)); break;
    default: break;
    }
    return out;
}

namespace {
constexpr const char* kSlots[] = {"A", "B", "X", "Y", "Up", "Right", "Down", "Left", "LB", "RB"};
}

int gamepadCheatSlot(const std::string& combo) {
    for (int i = 0; i < 10; ++i)
        if (combo == std::string("Back+") + kSlots[i]) return i;
    return -1;
}

bool gamepadAllOffCombo(const std::string& combo) { return combo == "Back+Start"; }
bool gamepadOverlayCombo(const std::string& combo) { return combo == "Back+RStick"; }

std::string gamepadCheatCombo(int slot) {
    return slot >= 0 && slot < 10 ? std::string("Back+") + kSlots[slot] : std::string();
}

std::vector<GamepadDevice> findGamepads(const std::string& root) {
    std::vector<GamepadDevice> out;
    DIR* dir = opendir(root.c_str());
    if (!dir) return out;
    while (dirent* e = readdir(dir)) {
        if (std::strncmp(e->d_name, "event", 5) != 0) continue;
        const std::string path = root + "/" + e->d_name;
        const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        if (isGamepadFd(fd)) out.push_back({path, deviceName(fd)});
        ::close(fd);
    }
    closedir(dir);
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.path < b.path; });
    return out;
}

GamepadReader::~GamepadReader() { close(); }

void GamepadReader::close() {
    for (auto& o : open_)
        if (o.fd >= 0) ::close(o.fd);
    open_.clear();
}

std::vector<GamepadDevice> GamepadReader::rescan() {
    const auto found = findGamepads(root_);
    // Close the ones that went away.
    std::erase_if(open_, [&](Open& o) {
        const bool gone = std::none_of(found.begin(), found.end(), [&](const auto& d) { return d.path == o.device.path; });
        if (gone && o.fd >= 0) ::close(o.fd);
        return gone;
    });
    for (const auto& d : found) {
        if (std::any_of(open_.begin(), open_.end(), [&](const Open& o) { return o.device.path == d.path; })) continue;
        const int fd = ::open(d.path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        Open o;
        o.device = d;
        o.fd = fd;
        o.state.setTriggerMax(triggerMax(fd, ABS_Z), triggerMax(fd, ABS_RZ));
        open_.push_back(std::move(o));
    }
    std::vector<GamepadDevice> out;
    for (const auto& o : open_) out.push_back(o.device);
    return out;
}

std::vector<int> GamepadReader::fds() const {
    std::vector<int> out;
    for (const auto& o : open_) out.push_back(o.fd);
    return out;
}

std::vector<PadEvent> GamepadReader::read(int fd) {
    std::vector<PadEvent> out;
    for (auto it = open_.begin(); it != open_.end();) {
        if (fd >= 0 && it->fd != fd) { ++it; continue; }
        bool gone = false;
        for (;;) {
            input_event events[64];
            const ssize_t n = ::read(it->fd, events, sizeof events);
            if (n < 0) {
                if (errno == EINTR) continue;
                gone = errno != EAGAIN && errno != EWOULDBLOCK;   // ENODEV: unplugged
                break;
            }
            if (n == 0) { gone = true; break; }
            for (ssize_t i = 0; i < n / static_cast<ssize_t>(sizeof(input_event)); ++i) {
                if (events[i].type == EV_SYN && events[i].code == SYN_DROPPED) { it->state.reset(); continue; }
                auto evs = it->state.feed(events[i]);
                out.insert(out.end(), evs.begin(), evs.end());
            }
            if (n < static_cast<ssize_t>(sizeof events)) break;
        }
        if (gone) {
            ::close(it->fd);
            it = open_.erase(it);
        } else {
            ++it;
        }
    }
    return out;
}

} // namespace ce

namespace ce {

namespace {
int scaleAxis(const AxisReading& a, int low, int high) {
    if (!a.present || a.maximum <= a.minimum) return 0;
    const long long span = static_cast<long long>(a.maximum) - a.minimum;
    const long long at = std::clamp<long long>(static_cast<long long>(a.value) - a.minimum, 0, span);
    return static_cast<int>(low + at * (static_cast<long long>(high) - low) / span);
}
} // namespace

ControllerSnapshot controllerSnapshot(const std::vector<bool>& keys, const std::vector<AxisReading>& axes) {
    ControllerSnapshot snap;
    auto key = [&](int code) { return code >= 0 && static_cast<size_t>(code) < keys.size() && keys[static_cast<size_t>(code)]; };
    auto axis = [&](int code) { return static_cast<size_t>(code) < axes.size() ? axes[static_cast<size_t>(code)] : AxisReading{}; };
    for (int code = 0; code < static_cast<int>(keys.size()); ++code)
        if (keys[static_cast<size_t>(code)])
            if (auto b = buttonOfKey(code)) snap.held[static_cast<int>(*b)] = true;
    // A D-pad that reports a hat axis.
    const AxisReading hatX = axis(ABS_HAT0X), hatY = axis(ABS_HAT0Y);
    if (hatX.present) {
        if (hatX.value < 0) snap.held[static_cast<int>(PadButton::Left)] = true;
        if (hatX.value > 0) snap.held[static_cast<int>(PadButton::Right)] = true;
    }
    if (hatY.present) {
        if (hatY.value < 0) snap.held[static_cast<int>(PadButton::Up)] = true;
        if (hatY.value > 0) snap.held[static_cast<int>(PadButton::Down)] = true;
    }
    // Triggers: an analog axis (Z/RZ, or brake/gas on some pads), else the button.
    auto trigger = [&](int analog, int alternative, int button) {
        AxisReading a = axis(analog);
        if (!a.present) a = axis(alternative);
        if (a.present) return scaleAxis(a, 0, 255);
        return key(button) ? 255 : 0;
    };
    snap.leftTrigger = trigger(ABS_Z, ABS_BRAKE, BTN_TL2);
    snap.rightTrigger = trigger(ABS_RZ, ABS_GAS, BTN_TR2);
    if (snap.leftTrigger * 2 > 255) snap.held[static_cast<int>(PadButton::LT)] = true;
    if (snap.rightTrigger * 2 > 255) snap.held[static_cast<int>(PadButton::RT)] = true;
    snap.thumbLeftX = scaleAxis(axis(ABS_X), -32768, 32767);
    snap.thumbRightX = scaleAxis(axis(ABS_RX), -32768, 32767);
    // evdev: down is the maximum; XInput: up is positive.
    if (axis(ABS_Y).present) snap.thumbLeftY = -1 - scaleAxis(axis(ABS_Y), -32768, 32767);
    if (axis(ABS_RY).present) snap.thumbRightY = -1 - scaleAxis(axis(ABS_RY), -32768, 32767);
    return snap;
}

std::optional<ControllerSnapshot> readController(int index, const std::string& root) {
    const auto pads = findGamepads(root);
    if (index < 0 || static_cast<size_t>(index) >= pads.size()) return std::nullopt;
    const int fd = ::open(pads[static_cast<size_t>(index)].path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return std::nullopt;
    constexpr int per = sizeof(unsigned long) * 8;
    unsigned long bits[(KEY_MAX + per) / per] = {};
    std::vector<bool> keys(KEY_MAX + 1);
    if (ioctl(fd, EVIOCGKEY(sizeof bits), bits) >= 0)
        for (int code = 0; code <= KEY_MAX; ++code) keys[static_cast<size_t>(code)] = testBit(bits, code);
    unsigned long absBits[(ABS_MAX + per) / per] = {};
    std::vector<AxisReading> axes(ABS_CNT);
    if (ioctl(fd, EVIOCGBIT(EV_ABS, sizeof absBits), absBits) >= 0)
        for (int code = 0; code <= ABS_MAX; ++code) {
            if (!testBit(absBits, code)) continue;
            input_absinfo info{};
            if (ioctl(fd, EVIOCGABS(code), &info) < 0) continue;
            axes[static_cast<size_t>(code)] = {true, info.value, info.minimum, info.maximum};
        }
    ::close(fd);
    return controllerSnapshot(keys, axes);
}

namespace {
// An effect lasts as long as the descriptor that uploaded it: kept open per device.
struct Rumble { int fd = -1; int effect = -1; };
std::mutex& rumbleMutex() { static std::mutex m; return m; }
std::map<std::string, Rumble>& rumbles() { static std::map<std::string, Rumble> r; return r; }
} // namespace

bool setControllerRumble(int index, uint16_t strong, uint16_t weak, const std::string& root) {
    const auto pads = findGamepads(root);
    if (index < 0 || static_cast<size_t>(index) >= pads.size()) return false;
    const std::string& path = pads[static_cast<size_t>(index)].path;
    std::lock_guard lock(rumbleMutex());
    Rumble& r = rumbles()[path];
    if (r.fd < 0) {
        r.fd = ::open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (r.fd < 0) { rumbles().erase(path); return false; }
        constexpr int per = sizeof(unsigned long) * 8;
        unsigned long ff[(FF_MAX + per) / per] = {};
        if (ioctl(r.fd, EVIOCGBIT(EV_FF, sizeof ff), ff) < 0 || !testBit(ff, FF_RUMBLE)) {
            ::close(r.fd);
            rumbles().erase(path);
            return false;
        }
    }
    auto play = [&](int value) {
        input_event ev{};
        ev.type = EV_FF;
        ev.code = static_cast<uint16_t>(r.effect);
        ev.value = value;
        return ::write(r.fd, &ev, sizeof ev) == static_cast<ssize_t>(sizeof ev);
    };
    if (!strong && !weak) return r.effect < 0 || play(0);
    ff_effect effect{};
    effect.type = FF_RUMBLE;
    effect.id = static_cast<int16_t>(r.effect);   // -1: a new effect
    effect.u.rumble.strong_magnitude = strong;
    effect.u.rumble.weak_magnitude = weak;
    // The longest an effect can last (about 65 s): a script that never
    // stops it does not leave the controller buzzing; setting it renews it.
    effect.replay.length = 0xFFFF;
    if (ioctl(r.fd, EVIOCSFF, &effect) < 0) return false;
    r.effect = effect.id;
    return play(1);
}

} // namespace ce
