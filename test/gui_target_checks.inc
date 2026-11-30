// `gui_lifecycle_smoke --target PID VALUE WRITER`: drive the real main window
// and debugger window against any live process a gate launched (sandboxed,
// static, foreign libc, ...). VALUE is a 4-byte field holding 24681357 and
// WRITER a function that increments it. The debugger stage prints
// GUI_TARGET_ARMED and waits for the gate to make the program call WRITER.
#include "platform/linux/linux_process.hpp"
#include "gui/codefinder.hpp"
#include "gui/pointerscan_dialog.hpp"
#include <QTableWidget>
#include <QTableView>
#include <QSpinBox>
#include "gui/tracerwindow.hpp"
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>

namespace gui_target_test {
static int failures = 0;
static void check(bool ok, const char* name) {
    std::printf("GUI_TARGET_CHECK %s: %s\n", ok ? "OK" : "FAILED", name);
    failures += !ok;
}
static bool run(pid_t pid, uintptr_t value, uintptr_t writer, const char* library = nullptr) {
    ce::gui::MainWindow main;
    main.attachToPid(pid, "target");
    auto* type = main.findChild<QComboBox*>("scanValueType");
    auto* scanValue = main.findChild<QLineEdit*>("scanValue");
    auto* first = main.findChild<QPushButton*>("primaryButton");
    auto* next = main.findChild<QPushButton*>("nextScanButton");
    auto* results = main.findChild<ce::gui::ScanResultsModel*>();
    auto* records = main.findChild<ce::gui::AddressListModel*>();
    if (!type || !scanValue || !first || !next || !results || !records) {
        check(false, "the main window exposes its scan and address-list controls");
        return false;
    }
    ce::os::LinuxProcessHandle process(pid);
    auto found = [&] {
        for (int row = 0; row < results->rowCount(); ++row)
            if (results->addressAt(row) == value) return true;
        return false;
    };
    // GUI first scan over the whole target, then a next scan after a change.
    type->setCurrentIndex(2);   // 4 Bytes
    scanValue->setText("24681357");
    first->click();
    check(found(), "a GUI first scan over the whole target finds the field");
    int32_t changed = 24681358;
    auto wrote = process.write(value, &changed, sizeof(changed));
    scanValue->setText("24681358");
    next->click();
    check(wrote && found(), "a GUI next scan keeps the field after its value changes");
    // Address list: add the field and edit its value as a user would.
    int id = records->addEntry(value, ce::ValueType::Int32, "target value");
    int row = records->rowOfId(id);
    bool edited = row >= 0 && records->setData(records->index(row, 4), "13579", Qt::EditRole);
    int32_t observed = 0;
    auto read = process.read(value, &observed, sizeof(observed));
    check(edited && read && observed == 13579, "editing the address-list value writes the target");
    int checks = 6;
    char line[32] = {};
    // Pointer scan window: the static pointer to the field, then a rescan to
    // an address nothing points at drops it (programs with a static pointer).
    if (const char* pointerMode = std::getenv("WOLFCE_GATE_POINTER_SCAN")) {
        // "all": paths from any address (a JIT runtime keeps the field's
        // address in a heap object), else static paths only.
        const bool anyBase = std::string(pointerMode) == "all";
        ce::gui::PointerScanDialog dialog(&process);
        dialog.setTargetAddress(value);
        dialog.setStaticOnly(!anyBase);
        dialog.setLimits(1, anyBase ? 256 : 64);
        QPushButton* scan = nullptr;
        for (auto* b : dialog.findChildren<QPushButton*>()) if (b->text() == "Scan") scan = b;
        auto waitScan = [&](int ms) {
            for (int i = 0; i < ms / 10 && scan && scan->text() != "Scan"; ++i) { QApplication::processEvents(); usleep(10000); }
            return scan && scan->text() == "Scan";
        };
        if (scan) scan->click();
        auto* table = dialog.findChild<QTableWidget*>();
        const bool found = waitScan(240000) && table && table->rowCount() > 0;
        check(found, "the pointer scan window finds a path to the field");
        dialog.rescanTo(value + 0x100000);
        const bool dropped = waitScan(120000) && table && table->rowCount() == 0;
        check(found && dropped, "a rescan to an address nothing points at drops the paths");
        checks += 2;
    }
    if (const char* hookFile = std::getenv("WOLFCE_GATE_HOOK_SCRIPT")) {
        // An Auto Assembler script entry in the address list: its checkbox
        // enables the hook (the program's writer then stores 1000) and
        // disables it again (the original code back).
        std::ifstream in(hookFile);
        const std::string script((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        records->addScriptEntry("gate hook", QString::fromStdString(script));
        const int hookRow = records->rowCount() - 1;
        const bool enabled = records->setData(records->index(hookRow, 0), Qt::Checked, Qt::CheckStateRole);
        std::printf("GUI_TARGET_HOOKED\n");
        std::fflush(stdout);
        // A code-injection template keeps the program's behaviour (its cave
        // runs the original instructions): then the jump at the writer shows
        // the hook, and the value still goes up by one each call.
        // WOLFCE_GATE_HOOK_KEEPS names the hooked instruction.
        const char* keepsAt = std::getenv("WOLFCE_GATE_HOOK_KEEPS");
        const bool keeps = keepsAt != nullptr;
        const uintptr_t site = keeps ? static_cast<uintptr_t>(std::strtoull(keepsAt, nullptr, 0)) : writer;
        uint8_t during = 0, after = 0;
        int32_t start = 0;
        (void)process.read(value, &start, sizeof start);
        (void)process.read(site, &during, 1);
        (void)std::fgets(line, sizeof line, stdin);   // the gate called the writer
        int32_t hooked = 0;
        (void)process.read(value, &hooked, sizeof hooked);
        // WOLFCE_GATE_HOOK_ANY_CHANGE: a game, whose writer adds whatever the
        // game adds (a coin's worth), so any change shows it still computes.
        const bool anyChange = std::getenv("WOLFCE_GATE_HOOK_ANY_CHANGE") != nullptr;
        const bool computes = anyChange ? hooked != start : hooked == start + 1;
        check(enabled && (keeps ? during == 0xE9 && computes : hooked == 1000),
              "enabling an Auto Assembler script entry hooks the target");
        const bool disabled = records->setData(records->index(hookRow, 0), Qt::Unchecked, Qt::CheckStateRole);
        (void)process.read(site, &after, 1);
        std::printf("GUI_TARGET_UNHOOKED\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // the writer again: the original adds one
        int32_t restored = 0;
        (void)process.read(value, &restored, sizeof restored);
        check(disabled && (keeps ? after != 0xE9 && (anyChange ? restored != hooked : restored == hooked + 1) : restored == 1001),
              "disabling it restores the target's code");
        const int32_t back = 13579;   // as the address-list edit left it
        (void)process.write(value, &back, sizeof back);
        checks += 2;
    }
    if (library) {
        // Process > Inject Library...: a missing file is refused, a real
        // library loads once a thread runs user code (the gate makes one spin).
        QString why;
        check(!main.injectLibraryFile("/nonexistent/ce-probe.so", &why) && !why.isEmpty(),
              "Inject Library refuses a file that is not there, with the reason");
        std::printf("GUI_TARGET_SPIN\n");
        std::fflush(stdout);
        const bool go = std::fgets(line, sizeof line, stdin) != nullptr;
        const bool loaded = go && main.injectLibraryFile(QString::fromLocal8Bit(library), &why);
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        const std::string text((std::istreambuf_iterator<char>(maps)), std::istreambuf_iterator<char>());
        std::printf("GUI_TARGET_INJECTED\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // the gate stopped the spinning thread
        // A Windows DLL ("C:\\...\\version.dll") shows in the maps by its file name.
        std::string wanted = library;
        if (wanted.size() > 2 && wanted[1] == ':') {
            wanted = wanted.substr(wanted.find_last_of('\\') + 1);
            std::string lower = text;
            for (auto& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            check(loaded && lower.find(wanted) != std::string::npos, "Inject Library loads a Windows DLL into the target");
        } else {
            check(loaded && text.find(library) != std::string::npos, "Inject Library loads a real library into the target");
        }
        if (!loaded) std::printf("inject error: %s\n", qPrintable(why));
        checks += 2;
    }
    if (std::getenv("WOLFCE_GATE_FIND_WRITES")) {
        // Find out what writes to the field, from the main window: the
        // program's writer shows up; once stopped, a later write adds nothing.
        main.startFindWritesForTest(value);
        ce::gui::CodeFinderWindow* finder = main.findChild<ce::gui::CodeFinderWindow*>();
        auto* table = finder ? finder->findChild<QTableWidget*>() : nullptr;
        for (int i = 0; i < 30; ++i) { QApplication::processEvents(); usleep(10000); }
        std::printf("GUI_TARGET_WATCH\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // the gate made the program write the field
        bool seen = false;
        for (int i = 0; i < 300 && !seen; ++i) {
            QApplication::processEvents();
            usleep(10000);
            for (int row = 0; table && row < table->rowCount() && !seen; ++row) {
                const uintptr_t at = finder->rowAddressForTest(row);
                seen = at >= writer && at < writer + 0x100;
            }
        }
        check(seen, "Find out what writes lists the program's writer instruction");
        QString hitsBefore;
        if (table && table->rowCount() > 0 && table->item(0, 2)) hitsBefore = table->item(0, 2)->text();
        if (finder) QMetaObject::invokeMethod(finder, "onStop");
        for (int i = 0; i < 20; ++i) { QApplication::processEvents(); usleep(10000); }
        std::printf("GUI_TARGET_WATCH_STOPPED\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // another write, after the stop
        for (int i = 0; i < 50; ++i) { QApplication::processEvents(); usleep(10000); }
        const QString hitsAfter = table && table->rowCount() > 0 && table->item(0, 2) ? table->item(0, 2)->text() : QString();
        check(seen && hitsAfter == hitsBefore, "stopping it removes the watch: a later write is not counted");
        checks += 2;
    }
    // Memory Viewer > Tools > Call Function Here...: the program's writer run
    // from the GUI on one of its threads (the gate makes one spin); the gate
    // checks the program's counter.
    if (const char* call = std::getenv("WOLFCE_GATE_GUI_CALL"); call && *call) {
        char line[64];
        ce::gui::MemoryBrowser* callViewer = main.openMemoryView(writer);
        bool listed = false;
        for (auto* action : callViewer ? callViewer->findChildren<QAction*>() : QList<QAction*>())
            listed = listed || action->text() == "Call Function Here...";
        check(listed, "the Memory Viewer's Tools menu offers Call Function Here...");
        std::printf("GUI_TARGET_CALL_SPIN\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);
        QString outcome;
        const bool ran = main.callFunctionAt(writer, &outcome);
        std::printf("GUI_TARGET_CALLED ran=%d %s\n", ran ? 1 : 0, qPrintable(outcome));
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // the gate stopped the spinning thread
        if (callViewer) callViewer->close();
        ++checks;
    }
    // Debugger window: a breakpoint at the writer, hit by the program's own call.
    ce::gui::DebuggerWindow debugger(&process);
    for (int i = 0; i < 20; ++i) { QApplication::processEvents(); usleep(2000); }
    // WOLFCE_GATE_DEBUGGER_REFUSED: a target with no debugger backend (RISC-V,
    // 32-bit ARM); the window stays detached and its status names the reason.
    if (const char* reason = std::getenv("WOLFCE_GATE_DEBUGGER_REFUSED"); reason && *reason) {
        const QString status = debugger.statusTextForTest();
        check(!debugger.debugAttached() && status.contains(QString::fromUtf8(reason)),
              "the debugger window refuses the target with the reason");
        if (!status.contains(QString::fromUtf8(reason))) std::printf("debugger status: %s\n", qPrintable(status));
        checks -= 2;
        std::printf("GUI_TARGET_RESULT=%s checks=%d\n", failures ? "FAILED" : "PASSED", checks);
        return failures == 0;
    }
    check(debugger.debugAttached(), "the debugger window attaches to the target");
    debugger.addBreakpointAt(writer);
    QMetaObject::invokeMethod(&debugger, "onContinue");
    QApplication::processEvents();
    std::printf("GUI_TARGET_ARMED\n");
    bool hit = false;
    // A gate on a real game waits for a person (WOLFCE_GATE_DEBUGGER_WAIT, seconds).
    int waits = 1000;
    if (const char* seconds = std::getenv("WOLFCE_GATE_DEBUGGER_WAIT"); seconds && std::atoi(seconds) > 0)
        waits = std::min(std::atoi(seconds), 3600) * 100;
    for (int i = 0; i < waits && !hit; ++i) {
        QApplication::processEvents();
        usleep(10000);
        hit = debugger.debugStopped() && debugger.currentStopRip() == writer;
    }
    check(hit, "the debugger window stops at the writer when the program calls it");
    QMetaObject::invokeMethod(&debugger, "onDetach");
    QApplication::processEvents();
    check(!debugger.debugAttached(), "detaching the debugger window releases the target");
    std::printf("GUI_TARGET_RESULT=%s checks=%d\n", failures ? "FAILED" : "PASSED", checks);
    return failures == 0;
}
// `--ceserver-target PORT PID VALUE`: the same main-window scan and edit,
// with the target opened through a local ceserver (`cescan ceserver`).
static bool runCeserver(uint16_t port, pid_t pid, uintptr_t value, uintptr_t writer = 0) {
    ce::gui::MainWindow main;
    QString error;
    check(main.attachToCeserver("127.0.0.1", port, pid, &error), "the main window opens the target through ceserver");
    if (!error.isEmpty()) std::printf("ceserver attach error: %s\n", qPrintable(error));
    auto* type = main.findChild<QComboBox*>("scanValueType");
    auto* scanValue = main.findChild<QLineEdit*>("scanValue");
    auto* first = main.findChild<QPushButton*>("primaryButton");
    auto* next = main.findChild<QPushButton*>("nextScanButton");
    auto* results = main.findChild<ce::gui::ScanResultsModel*>();
    auto* records = main.findChild<ce::gui::AddressListModel*>();
    if (!type || !scanValue || !first || !next || !results || !records) return false;
    ce::os::LinuxProcessHandle local(pid);   // independent verification
    auto found = [&] {
        for (int row = 0; row < results->rowCount(); ++row)
            if (results->addressAt(row) == value) return true;
        return false;
    };
    type->setCurrentIndex(2);
    scanValue->setText("24681357");
    first->click();
    check(found(), "a GUI first scan over ceserver finds the field");
    int32_t changed = 24681358;
    auto wrote = local.write(value, &changed, sizeof(changed));
    scanValue->setText("24681358");
    next->click();
    check(wrote && found(), "a GUI next scan over ceserver keeps the field");
    int id = records->addEntry(value, ce::ValueType::Int32, "remote value");
    int row = records->rowOfId(id);
    bool edited = row >= 0 && records->setData(records->index(row, 4), "13579", Qt::EditRole);
    int32_t observed = 0;
    auto read = local.read(value, &observed, sizeof(observed));
    check(edited && read && observed == 13579, "an address-list edit over ceserver writes the target");
    // An Auto Assembler script entry over ceserver: memory allocated through
    // the server, the field written, and its disable writing it back and
    // freeing the block.
    char script[512];
    std::snprintf(script, sizeof script,
                  "[ENABLE]\nalloc(wolfmem,64)\nwolfmem:\ndd 1234\n%llX:\ndd #777\n[DISABLE]\n%llX:\ndd #13579\ndealloc(wolfmem)\n",
                  static_cast<unsigned long long>(value), static_cast<unsigned long long>(value));
    records->addScriptEntry("remote script", QString::fromLatin1(script));
    const int scriptRow = records->rowCount() - 1;
    // A refusal shows a message box: closed here, as a user would.
    QTimer dismiss;
    QObject::connect(&dismiss, &QTimer::timeout, [] {
        for (auto* w : QApplication::topLevelWidgets())
            if (auto* box = qobject_cast<QMessageBox*>(w); box && box->isVisible()) box->accept();
    });
    dismiss.start(100);
    const bool enabled = records->setData(records->index(scriptRow, 0), Qt::Checked, Qt::CheckStateRole);
    int32_t during = 0, after = 0;
    (void)local.read(value, &during, sizeof during);
#if !defined(__x86_64__) && !defined(__i386__)
    // Remote ARM and RISC-V scripts are refused with a message (the field
    // keeps its value); one that runs must write the field and be undone.
    bool undone = false;
    if (enabled) {
        undone = records->setData(records->index(scriptRow, 0), Qt::Unchecked, Qt::CheckStateRole);
        (void)local.read(value, &after, sizeof after);
    }
    std::printf("GUI_CESERVER_ARM_SCRIPT %s\n", enabled ? "ran" : "refused");
    check(enabled ? during == 777 && undone && after == 13579 : during == 13579,
          "an Auto Assembler script entry over ceserver on ARM or RISC-V is refused with a message, or runs and is undone");
#else
    const bool disabled = records->setData(records->index(scriptRow, 0), Qt::Unchecked, Qt::CheckStateRole);
    (void)local.read(value, &after, sizeof after);
    check(enabled && during == 777 && disabled && after == 13579,
          "an Auto Assembler script entry over ceserver allocates, writes and is undone");
#endif
    dismiss.stop();
    // The memory view over ceserver decodes the program's writer.
    int extra = 0;
    // WOLFCE_GATE_NO_DISASSEMBLER: a target with no instruction backend (RISC-V).
    if (writer && !std::getenv("WOLFCE_GATE_NO_DISASSEMBLER")) {
        ce::gui::MemoryBrowser* viewer = main.openMemoryView(writer);
        auto* view = viewer ? viewer->findChild<ce::gui::DisasmView*>() : nullptr;
        bool decoded = false;
        if (view) {
            viewer->resize(1000, 700);
            viewer->show();
            QApplication::processEvents();
            view->setAddress(writer);
            QApplication::processEvents();
            QKeyEvent down(QEvent::KeyPress, Qt::Key_Down, Qt::NoModifier);   // selects the first row
            QApplication::sendEvent(view, &down);
            // A Thumb function's address has its low bit set (32-bit ARM): the
            // view decodes Thumb at the even address below it.
            const uintptr_t code = view->thumbForTest() ? writer & ~uintptr_t(1) : writer;
            decoded = view->selectedAddress() == code && view->selectedSize() > 0;
            if (!decoded)
                std::printf("    view at %llx: selected %llx size %d current %llx\n", static_cast<unsigned long long>(writer),
                            static_cast<unsigned long long>(view->selectedAddress()), view->selectedSize(),
                            static_cast<unsigned long long>(view->currentAddress()));
        }
        check(decoded, "the memory view disassembles the program's code over ceserver");
        if (viewer) viewer->close();
        ++extra;
    }
    // The pointer scan window over its own ceserver connection: the static
    // pointer to the field, then a rescan to an address nothing points at.
    int checks = 5 + extra;
    if (const char* pointerMode = std::getenv("WOLFCE_GATE_POINTER_SCAN")) {
        auto connection = ce::gui::MainWindow::connectCeserver("127.0.0.1", port, pid);
        if (connection.handle) {
            const bool anyBase = std::string(pointerMode) == "all";
            ce::gui::PointerScanDialog dialog(connection.handle.get());
            dialog.setTargetAddress(value);
            dialog.setStaticOnly(!anyBase);
            dialog.setLimits(1, anyBase ? 256 : 64);
            QPushButton* scan = nullptr;
            for (auto* b : dialog.findChildren<QPushButton*>()) if (b->text() == "Scan") scan = b;
            auto waitScan = [&](int ms) {
                for (int i = 0; i < ms / 10 && scan && scan->text() != "Scan"; ++i) { QApplication::processEvents(); usleep(10000); }
                return scan && scan->text() == "Scan";
            };
            if (scan) scan->click();
            auto* table = dialog.findChild<QTableWidget*>();
            const bool found = waitScan(240000) && table && table->rowCount() > 0;
            check(found, "the pointer scan window finds a path to the field over ceserver");
            dialog.rescanTo(value + 0x100000);
            const bool dropped = waitScan(120000) && table && table->rowCount() == 0;
            check(found && dropped, "a rescan over ceserver to an address nothing points at drops the paths");
        } else {
            check(false, "a second ceserver connection for the pointer scan window");
        }
        checks += 2;
    }
    // Call Function Here... over ceserver: the server's createThread. The gate
    // keeps a thread running user code and checks the program's counter.
    if (std::getenv("WOLFCE_GATE_GUI_CALL") && writer) {
        char line[64];
        std::printf("GUI_CESERVER_CALL_SPIN\n");
        std::fflush(stdout);
        if (!std::fgets(line, sizeof line, stdin)) line[0] = 0;
        QString outcome;
        const bool ran = main.callFunctionAt(writer, &outcome);
        std::printf("GUI_CESERVER_CALLED ran=%d %s\n", ran ? 1 : 0, qPrintable(outcome));
        std::fflush(stdout);
        if (!std::fgets(line, sizeof line, stdin)) line[0] = 0;
    }
    // The server's own debugger (WOLFCE_GATE_REMOTE_DEBUG): Find out what
    // writes over ceserver names the writer and stops counting once stopped,
    // and Break and trace steps the program from its writer when it calls it.
    if (std::getenv("WOLFCE_GATE_REMOTE_DEBUG") && writer) {
        char line[64];
        main.startFindWritesForTest(value);
        ce::gui::CodeFinderWindow* finder = main.findChild<ce::gui::CodeFinderWindow*>();
        auto* table = finder ? finder->findChild<QTableWidget*>() : nullptr;
        for (int i = 0; i < 30; ++i) { QApplication::processEvents(); usleep(10000); }
        std::printf("GUI_CESERVER_WATCH\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // the gate made the program write the field
        bool seen = false;
        for (int i = 0; i < 500 && !seen; ++i) {
            QApplication::processEvents();
            usleep(10000);
            for (int r = 0; table && r < table->rowCount() && !seen; ++r) {
                const uintptr_t at = finder->rowAddressForTest(r);
                seen = at >= writer && at < writer + 0x100;
            }
        }
        check(seen, "Find out what writes over ceserver lists the program's writer instruction");
        QString hitsBefore;
        if (table && table->rowCount() > 0 && table->item(0, 2)) hitsBefore = table->item(0, 2)->text();
        if (finder) QMetaObject::invokeMethod(finder, "onStop");
        for (int i = 0; i < 50; ++i) { QApplication::processEvents(); usleep(10000); }
        std::printf("GUI_CESERVER_WATCH_STOPPED\n");
        std::fflush(stdout);
        (void)std::fgets(line, sizeof line, stdin);   // another write, after the stop
        for (int i = 0; i < 50; ++i) { QApplication::processEvents(); usleep(10000); }
        const QString hitsAfter = table && table->rowCount() > 0 && table->item(0, 2) ? table->item(0, 2)->text() : QString();
        check(seen && hitsAfter == hitsBefore, "stopping it over ceserver removes the watch: a later write is not counted");
        if (finder) finder->close();
        // Break and trace is in the Memory Viewer's Debug menu.
        main.openMemoryView(writer);
        QApplication::processEvents();
        QAction* traceAction = nullptr;
        for (auto* action : main.findChildren<QAction*>())
            if (action->text() == "Break and trace" && action->isEnabled()) traceAction = action;
        if (traceAction) traceAction->trigger();
        QApplication::processEvents();
        ce::gui::TracerWindow* tracer = main.findChild<ce::gui::TracerWindow*>();
        bool traced = false;
        if (tracer) {
            tracer->findChildren<QLineEdit*>()[0]->setText(QString::number(writer, 16));
            for (auto* spin : tracer->findChildren<QSpinBox*>()) if (spin->maximum() == 1'000'000) spin->setValue(8);
            for (auto* button : tracer->findChildren<QPushButton*>())
                if (button->text() == "Start Trace") button->click();
            for (int i = 0; i < 50; ++i) { QApplication::processEvents(); usleep(10000); }
            std::printf("GUI_CESERVER_TRACING\n");
            std::fflush(stdout);
            auto* view = tracer->findChild<QTableView*>();
            for (int i = 0; i < 3000 && !traced; ++i) {
                QApplication::processEvents();
                usleep(10000);
                if (view && view->model() && view->model()->rowCount() > 0) {
                    bool ok = false;
                    const uintptr_t at = view->model()->index(0, 1).data().toString().remove("0x").toULongLong(&ok, 16);
                    traced = ok && at == writer;
                    if (!traced && i % 500 == 0)
                        std::printf("    trace row 0: %s\n", qPrintable(view->model()->index(0, 1).data().toString()));
                }
            }
            tracer->close();
        }
        check(traced, "Break and trace over ceserver steps the program from its writer");
        checks += 3;
    }
    std::printf("GUI_CESERVER_RESULT=%s checks=%d\n", failures ? "FAILED" : "PASSED", checks);
    return failures == 0;
}
} // namespace gui_target_test
