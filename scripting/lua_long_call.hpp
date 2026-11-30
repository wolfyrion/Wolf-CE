#pragma once
// Long-running work called from Lua on the GUI thread (an AOBScan over a
// large game, for example) would block the window long enough for the
// desktop to offer "Force Quit". runPumped() runs such work on a worker
// thread while the calling thread keeps calling a pump the GUI installs
// (it repaints and handles window events, but not user input). Without a
// pump, or on any other thread, the work simply runs inline. Qt-free.
#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <thread>
#include <type_traits>
#include <utility>

namespace ce {

namespace long_call_detail {
inline std::function<void()>& pump() { static std::function<void()> p; return p; }
inline std::thread::id& pumpThread() { static std::thread::id t; return t; }
inline std::atomic<int>& depth() { static std::atomic<int> d{0}; return d; }
inline std::function<void(bool)>& busy() { static std::function<void(bool)> b; return b; }
}

/// Optional: told true when the first long call starts waiting and false when
/// the last one returns, so the GUI can show it is busy (cursor, status bar).
inline void setLongCallBusyHandler(std::function<void(bool)> handler) {
    long_call_detail::busy() = std::move(handler);
}

/// Install the pump for the calling thread (the GUI thread); an empty
/// function removes it.
inline void setLongCallPump(std::function<void()> pump) {
    long_call_detail::pump() = std::move(pump);
    long_call_detail::pumpThread() = std::this_thread::get_id();
}

/// True while runPumped() is waiting on its worker. The GUI uses it to hold
/// back Lua callbacks (timers) and closing the window until the call returns.
inline bool longCallActive() { return long_call_detail::depth().load() > 0; }

/// Run `work` and return its result; exceptions propagate to the caller.
template <class F>
auto runPumped(F&& work) -> std::invoke_result_t<F&> {
    auto& pump = long_call_detail::pump();
    if (!pump || std::this_thread::get_id() != long_call_detail::pumpThread())
        return work();
    auto task = std::async(std::launch::async, [&work]() { return work(); });
    if (++long_call_detail::depth() == 1 && long_call_detail::busy()) long_call_detail::busy()(true);
    struct Leave {
        ~Leave() {
            if (--long_call_detail::depth() == 0 && long_call_detail::busy()) long_call_detail::busy()(false);
        }
    } leave;
    while (task.wait_for(std::chrono::milliseconds(15)) != std::future_status::ready)
        pump();
    return task.get();
}

} // namespace ce
