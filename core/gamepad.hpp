#pragma once
/// Game controllers read from Linux evdev (/dev/input/event*), with no
/// library: which devices are controllers, their buttons as they are pressed
/// and released, and button combinations ("Back+A") for Wolf CE's gamepad
/// control. Reading needs read access to the device; desktops give the
/// logged-in user that for controllers (udev's uaccess). Nothing is grabbed,
/// so the game still sees every press.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct input_event;

namespace ce {

enum class PadButton : uint8_t {
    A, B, X, Y, LB, RB, LT, RT, Back, Start, Guide, LStick, RStick, Up, Down, Left, Right, Count
};

/// "A", "Back", "Up", ...
const char* padButtonName(PadButton b);
std::optional<PadButton> padButtonFromName(const std::string& name);

struct GamepadDevice {
    std::string path;   // /dev/input/eventN
    std::string name;   // as the driver names it
};

/// The controllers among /dev/input/event* that this user can read: devices
/// with gamepad buttons (BTN_SOUTH) or joystick buttons. `root` is for tests.
std::vector<GamepadDevice> findGamepads(const std::string& root = "/dev/input");

/// What one press or release did.
struct PadEvent {
    PadButton button = PadButton::A;
    bool pressed = false;
    std::string combo;   // on a press: the buttons held before it, then it ("Back+A")
};

/// One controller's buttons, fed with its input events. The D-pad counts as
/// buttons whether it reports keys or a hat axis, and the triggers count as
/// pressed past half of their range.
class GamepadState {
public:
    /// Axis ranges for triggers (from EVIOCGABS); defaults cover 0..255 and 0..1023 pads.
    void setTriggerMax(int lt, int rt) { ltMax_ = lt; rtMax_ = rt; }
    std::vector<PadEvent> feed(const input_event& ev);
    bool held(PadButton b) const { return held_[static_cast<int>(b)]; }
    void reset();
private:
    std::vector<PadEvent> set(PadButton b, bool down);
    bool held_[static_cast<int>(PadButton::Count)] = {};
    int ltMax_ = 255, rtMax_ = 255;
};

/// Wolf CE's cheat combinations: Back (Select, View) held, then A, B, X, Y,
/// Up, Right, Down, Left, LB or RB toggles cheat 1 to 10; Back+Start turns
/// every cheat off. Returns 0..9, or -1 for any other combination.
int gamepadCheatSlot(const std::string& combo);
bool gamepadAllOffCombo(const std::string& combo);
/// Back with the right stick pressed in (R3): shows or hides the in-game
/// overlay, for a Steam Deck in Game Mode where no keyboard is at hand.
bool gamepadOverlayCombo(const std::string& combo);
/// That combination as the overlay names it.
inline constexpr const char* kGamepadOverlayLabel = "Back+R3";
/// The combination for cheat slot 0..9 ("Back+A"), for labels.
std::string gamepadCheatCombo(int slot);

/// Reads every connected controller without blocking; picks up controllers
/// plugged in later when rescan() is called.
class GamepadReader {
public:
    explicit GamepadReader(std::string root = "/dev/input") : root_(std::move(root)) {}
    ~GamepadReader();
    GamepadReader(const GamepadReader&) = delete;
    GamepadReader& operator=(const GamepadReader&) = delete;
    /// Open controllers not open yet, close ones that went away. Returns the open ones.
    std::vector<GamepadDevice> rescan();
    /// The file descriptors to watch for input (for a poll or Qt socket notifier).
    std::vector<int> fds() const;
    /// Every press and release waiting on `fd` (or on all, for -1).
    std::vector<PadEvent> read(int fd = -1);
    void close();
private:
    struct Open { GamepadDevice device; int fd = -1; GamepadState state; };
    std::string root_;
    std::vector<Open> open_;
};

/// One controller's state at a moment, as CE's getXBox360ControllerState
/// gives it: buttons, triggers 0..255, thumbsticks -32768..32767 with up
/// positive (evdev reports down as positive; this turns it around).
struct ControllerSnapshot {
    bool held[static_cast<int>(PadButton::Count)] = {};
    int leftTrigger = 0, rightTrigger = 0;
    int thumbLeftX = 0, thumbLeftY = 0, thumbRightX = 0, thumbRightY = 0;
    bool operator==(const ControllerSnapshot&) const = default;
};

/// An axis as EVIOCGABS reports it; `present` false when the device has none.
struct AxisReading {
    bool present = false;
    int value = 0, minimum = 0, maximum = 0;
};

/// The snapshot from the pressed keys (EVIOCGKEY bits, KEY_MAX + 1 of them)
/// and the axes, indexed by their ABS_ code (ABS_CNT of them). Pure, for tests.
ControllerSnapshot controllerSnapshot(const std::vector<bool>& keys, const std::vector<AxisReading>& axes);

/// The state of controller `index` (0 first, in findGamepads order), or
/// nothing when there is no such controller this user can read.
std::optional<ControllerSnapshot> readController(int index, const std::string& root = "/dev/input");

/// Runs the rumble motors of controller `index`: strong (left) and weak
/// (right), 0..65535, until set again (at most about 65 s); 0 and 0 stop them. False when the
/// controller cannot rumble or this user may not write to it.
bool setControllerRumble(int index, uint16_t strong, uint16_t weak, const std::string& root = "/dev/input");

} // namespace ce
