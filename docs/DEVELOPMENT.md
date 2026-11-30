# Development notes

Notes for people who change Wolf CE's code. How to build, test and send a
change is in [CONTRIBUTING.md](../CONTRIBUTING.md); running the CI on your
own PC is in [LOCAL_CI.md](LOCAL_CI.md).

## Before pushing: `tools/ci-check.sh`

Run `tools/ci-check.sh --config` (seconds) before every push, and
`tools/ci-check.sh` (full build + tests) before anything non-trivial. It mirrors
both CI jobs, crucially the `sanitizers` job, which installs **no Qt**, so the GUI
is skipped and nothing pulls in transitive targets. A dev machine always has Qt,
so a missing `find_package()` (or any GUI-masked dependency gap) builds fine
locally but reddens CI. The script reproduces that with
`-DCMAKE_DISABLE_FIND_PACKAGE_Qt6=ON`. If the no-Qt configure is green, CI will be.


## ThreadSanitizer (`-DCECORE_TSAN=ON`): what a full run meets (2026-11-25)

A whole `cecore_test` run under ThreadSanitizer does not finish yet, for
three reasons that are not data races in Wolf CE:

- **Lua's longjmp.** Lua raises errors and yields coroutines with
  `longjmp`, so TSan's own record of the stack and of held locks goes stale
  (its reports show frames of tests that ended long before). Its
  lock-order detector then reports one cycle 78 times at
  `luaThreadSleep`, between `stateHooksMutex` (`lua_compat_more.cpp`) and a
  mutex on the test's stack. Neither is held across a Lua call in the code.
  The detector's per-thread table then overflows (`n_all_locks_ < 128`
  CHECK) and the run hangs in the Lua debugger test.
- **Fork after threads.** Several tests fork a process that already has
  threads, and the child starts threads of its own: TSan kills such
  children ("starting new threads after multi-threaded fork"). The test
  waiting for them then hangs (seen in "Lua Stream + StringList" with
  `detect_deadlocks=0`).
- **Speed.** Under TSan the suite takes well over an hour.

So the CI `tsan` job runs a focused program instead, `cecore_tsan_test`
(`test/tsan_focus_test.cpp`): the memory scanner and the pointer scanner on
several threads, the code finder's monitor thread, Break and Trace and the
native call service, against a child forked before any thread starts. It
passes with TSan's lock-order checks on. Anything added there that runs
Lua needs `TSAN_OPTIONS=detect_deadlocks=0`.
