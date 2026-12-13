// Headless (offscreen Qt) end-to-end smoke test for the emulator GuestScanDialog.
// Forks a child that poses as Dolphin (prctl comm) with a 16 MB guest-RAM buffer
// holding a known value, constructs the real dialog against it, drives an exact First
// Scan and a Next Scan by clicking the actual buttons, and checks the results table.
// This exercises the whole GUI path: probeTarget emulator detection -> guest-RAM
// candidate -> GuestView scan/narrow -> table population.

#include "gui/guest_scan_dialog.hpp"
#include "gui/console_ram_dialog.hpp"
#include <QComboBox>
#include <QListWidget>
#include "platform/linux/linux_process.hpp"
#include "core/target_profile.hpp"

#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

static QPushButton* buttonByText(QObject* parent, const QString& text) {
    for (auto* b : parent->findChildren<QPushButton*>())
        if (b->text() == text) return b;
    return nullptr;
}

// --console-ram PID ADDRESS MARKER SIZE [--place CONSOLE HOST]: Emulators > Find Console RAM... against
// a running emulator (test/console_ram_gate.py): the dialog finds the RAM, a
// SIZE-byte value (2 or 4) is added by console address, and the table address
// it gives (CONSOLE_RAM+offset, with CONSOLE_RAM as the dialog reported it)
// holds MARKER; an address outside the RAM adds nothing. With --place, the
// RAM is placed by ADDRESS being at HOST instead (the window's Place row).
// --console-trace PID ADDRESS SIZE CONSOLE [HOST]: the window's Break and
// Trace on the emulator's writer of ADDRESS lists the steps. The RAM is found,
// or with HOST placed as CONSOLE by the test program's marker (ADDRESS rounded
// down to 128 bytes: the Atari 2600 has no more) being at HOST.
static int consoleTraceCheck(int argc, char** argv) {
    QApplication app(argc, argv);
    ce::os::LinuxProcessHandle proc(static_cast<pid_t>(std::strtol(argv[2], nullptr, 10)));
    ce::gui::ConsoleRamDialog dialog(&proc);
    bool found = false;
    if (argc > 6 && *argv[6]) found = dialog.place(QString::fromLatin1(argv[5]), std::strtoull(argv[3], nullptr, 0) & ~uint64_t(0x7F),
                                                   std::strtoull(argv[6], nullptr, 0));
    else found = dialog.find();
    auto* address = dialog.findChild<QLineEdit*>("consoleAddress");
    auto* kind = dialog.findChild<QComboBox*>("consoleValueType");
    auto* trace = dialog.findChild<QPushButton*>("consoleTraceWriter");
    auto* hits = dialog.findChild<QListWidget*>("consoleScanHits");
    bool listed = false;
    if (found && address && kind && trace && hits) {
        address->setText(QString::fromLatin1(argv[3]));
        kind->setCurrentIndex(std::atoi(argv[4]) == 2 ? 1 : 2);
        trace->click();
        listed = hits->count() > 0;
    }
    std::printf("GUI_CONSOLE_TRACE_RESULT=%s (%d steps)\n", listed ? "PASSED" : "FAILED", hits ? hits->count() : -1);
    return listed ? 0 : 1;
}

static int consoleRamCheck(int argc, char** argv) {
    QApplication app(argc, argv);
    ce::os::LinuxProcessHandle proc(static_cast<pid_t>(std::strtol(argv[2], nullptr, 10)));
    ce::gui::ConsoleRamDialog dialog(&proc);
    uintptr_t base = 0;
    QString expression;
    ce::ValueType type{};
    QObject::connect(&dialog, &ce::gui::ConsoleRamDialog::found, [&](const ce::ConsoleRam& ram, const QString& symbol) { if (symbol == "CONSOLE_RAM") base = ram.hostBase; });
    QObject::connect(&dialog, &ce::gui::ConsoleRamDialog::addressSelected,
                     [&](const QString& e, ce::ValueType t, const QString&) { expression = e; type = t; });
    bool found = false;
    if (argc == 9 && !std::strcmp(argv[6], "--place")) {
        // An emulator with no interface to ask: the Place row, as a user fills it.
        auto* console = dialog.findChild<QComboBox*>("placeConsole");
        auto* consoleAddress = dialog.findChild<QLineEdit*>("placeConsoleAddress");
        auto* hostAddress = dialog.findChild<QLineEdit*>("placeHostAddress");
        auto* place = dialog.findChild<QPushButton*>("placeConsoleRam");
        if (console && consoleAddress && hostAddress && place) {
            console->setCurrentText(QString::fromLatin1(argv[7]));
            consoleAddress->setText(QString::fromLatin1(argv[3]));
            hostAddress->setText(QString::fromLatin1(argv[8]));
            place->click();
            found = !dialog.regions().empty() && console->currentText() == QString::fromLatin1(argv[7]);
        }
    } else {
        found = dialog.find();
    }
    auto* address = dialog.findChild<QLineEdit*>("consoleAddress");
    auto* kind = dialog.findChild<QComboBox*>("consoleValueType");
    auto* add = dialog.findChild<QPushButton*>("addConsoleAddress");
    if (!found || !address || !kind || !add) { std::printf("GUI_CONSOLE_RAM_RESULT=FAILED (not found)\n"); return 1; }
    address->setText(QString::fromLatin1(argv[3]));
    const int size = std::atoi(argv[5]);
    kind->setCurrentIndex(size == 2 ? 1 : 2);
    add->click();
    uint32_t value = 0;
    const uintptr_t host = base + expression.section('+', 1).toULongLong(nullptr, 16);
    // An emulator that keeps the console's big-endian bytes (Dolphin) says so,
    // and the record reads them in that order.
    const bool readBytes = expression.startsWith("CONSOLE_RAM+") && proc.read(host, &value, size);
    if (dialog.valuesBigEndian()) value = size == 2 ? __builtin_bswap16(static_cast<uint16_t>(value)) : __builtin_bswap32(value);
    const bool read = readBytes && value == std::strtoul(argv[4], nullptr, 0);
    // A cheat code (ADDRESS:VALUE, one byte at marker+1): one record that
    // freezes 0x5A when switched on, at the place of that console byte.
    QString cheatExpression, cheatValue;
    QObject::connect(&dialog, &ce::gui::ConsoleRamDialog::cheatSelected,
                     [&](const QString& e, ce::ValueType, const QString&, const QString& v, bool) { cheatExpression = e; cheatValue = v; });
    auto* code = dialog.findChild<QLineEdit*>("consoleCheatCode");
    auto* addCode = dialog.findChild<QPushButton*>("addConsoleCheat");
    const uint64_t cheatAt = std::strtoull(argv[3], nullptr, 0) + 1;
    bool cheat = false;
    if (code && addCode) {
        code->setText(QString::number(cheatAt, 16) + QStringLiteral(":5A"));
        addCode->click();
        const auto host = cheatExpression.startsWith("CONSOLE_RAM+") ? base + cheatExpression.section('+', 1).toULongLong(nullptr, 16) : 0;
        uint8_t byte = 0;
        // The record's place holds the byte the console sees at that console address.
        const auto expected = dialog.regions().front().readValue(proc, cheatAt, 1);
        cheat = host && cheatValue == QStringLiteral("90") && proc.read(host, &byte, 1) && expected && byte == *expected;
    }
    if (!cheat) std::printf("cheat code: %s = %s\n", cheatExpression.toUtf8().constData(), cheatValue.toUtf8().constData());
    // With WOLFCE_CONSOLE_SECOND_CODE (a code for the emulator's second RAM, a
    // 32X game's 68K RAM): its record names CONSOLE_RAM_2.
    if (const char* second = std::getenv("WOLFCE_CONSOLE_SECOND_CODE"); second && *second && code && addCode) {
        cheatExpression.clear();
        code->setText(QString::fromLatin1(second));
        addCode->click();
        std::printf("WINDOW_SECOND_RAM=%s (%s)\n", cheatExpression.startsWith("CONSOLE_RAM_2+") ? "PASSED" : "FAILED",
                    cheatExpression.toUtf8().constData());
    }
    // Scan in the window: First Scan finds the marker at its console address,
    // Next Scan keeps it, and a double-click adds it.
    bool scanned = false;
    auto* scanValue = dialog.findChild<QLineEdit*>("consoleScanValue");
    auto* first = dialog.findChild<QPushButton*>("consoleFirstScan");
    auto* next = dialog.findChild<QPushButton*>("consoleNextScan");
    auto* hits = dialog.findChild<QListWidget*>("consoleScanHits");
    if (scanValue && first && next && hits) {
        scanValue->setText(QString::fromLatin1(argv[4]));
        first->click();
        const auto atMarker = hits->findItems(QString::fromLatin1(argv[3]), Qt::MatchFixedString);
        next->click();
        const auto stillThere = hits->findItems(QString::fromLatin1(argv[3]), Qt::MatchFixedString);
        expression.clear();
        if (!stillThere.isEmpty()) emit hits->itemDoubleClicked(stillThere.front());
        scanned = !atMarker.isEmpty() && !stillThere.isEmpty() && expression.startsWith("CONSOLE_RAM+");
    }
    if (!scanned) std::printf("window scan failed\n");
    // With WOLFCE_CONSOLE_POINTERS (the gate planted a pointer at marker+0x20
    // to marker+0x10): Find Pointers lists the path to marker+0x14, Rescan keeps
    // it, and a double-click adds the value it leads to.
    bool pointers = true;
    if (std::getenv("WOLFCE_CONSOLE_POINTERS")) {
        auto* find = dialog.findChild<QPushButton*>("consoleFindPointers");
        auto* rescan = dialog.findChild<QPushButton*>("consoleRescanPointers");
        const uint64_t marker = std::strtoull(argv[3], nullptr, 0);
        const QString path = QStringLiteral("[0x%1]+0x4").arg(marker + 0x20, 0, 16).toUpper().replace("0X", "0x");
        pointers = false;
        if (find && rescan && hits) {
            address->setText(QString::number(marker + 0x14, 16));
            find->click();
            const bool listed = !hits->findItems(path, Qt::MatchFixedString).isEmpty();
            rescan->click();
            const auto kept = hits->findItems(path, Qt::MatchFixedString);
            expression.clear();
            if (!kept.isEmpty()) emit hits->itemDoubleClicked(kept.front());
            pointers = listed && !kept.isEmpty() && expression.startsWith("CONSOLE_RAM+");
            if (!pointers) std::printf("window pointers failed (%s listed=%d)\n", path.toUtf8().constData(), listed);
        }
    }
    // With WOLFCE_CONSOLE_CODE=ADDRESS:MNEMONIC: Disassemble lists the
    // console's code there, starting with that mnemonic.
    bool codeListed = true;
    if (const char* spec = std::getenv("WOLFCE_CONSOLE_CODE"); spec && *spec) {
        const QString text = QString::fromLatin1(spec);
        auto* disassemble = dialog.findChild<QPushButton*>("consoleDisassemble");
        codeListed = false;
        if (disassemble && hits) {
            address->setText(text.section(':', 0, 0));
            disassemble->click();
            const QString first = hits->count() ? hits->item(0)->text() : QString();
            codeListed = first.contains(QStringLiteral("  ") + text.section(':', 1) + QStringLiteral(" "));
            if (!codeListed) std::printf("window disassembly failed: %s\n", first.toUtf8().constData());
        }
    }
    // With WOLFCE_CONSOLE_WRITERS=ADDRESS:SIZE: Find What Writes lists the
    // emulator's instructions that write the counter there.
    bool writersListed = true;
    if (const char* spec = std::getenv("WOLFCE_CONSOLE_WRITERS"); spec && *spec) {
        const QString text = QString::fromLatin1(spec);
        auto* findWriters = dialog.findChild<QPushButton*>("consoleFindWriters");
        writersListed = false;
        if (findWriters && hits) {
            address->setText(text.section(':', 0, 0));
            kind->setCurrentIndex(text.section(':', 1) == QLatin1String("2") ? 1 : 2);
            findWriters->click();
            writersListed = hits->count() > 0;
            if (!writersListed) std::printf("window find what writes failed\n");
        }
    }
    scanned = scanned && pointers && codeListed && writersListed;
    const QString before = expression;
    address->setText(QString::number(std::strtoull(argv[3], nullptr, 0) + 0x10000000, 16));   // outside: nothing added
    add->click();
    const bool refused = expression == before;
    if (const char* shot = std::getenv("CONSOLE_RAM_SHOT")) {   // a picture for the docs and reviews
        address->setText(QString::fromLatin1(argv[3]));
        dialog.resize(820, 460);
        dialog.show();
        app.processEvents();
        dialog.grab().save(QString::fromLocal8Bit(shot));
    }
    std::printf("GUI_CONSOLE_RAM_RESULT=%s (%s, type %d)\n", read && refused && cheat && scanned ? "PASSED" : "FAILED",
                expression.toUtf8().constData(), int(type));
    return read && refused && cheat && scanned ? 0 : 1;
}

int main(int argc, char** argv) {
    if ((argc == 6 || argc == 9) && !std::strcmp(argv[1], "--console-ram")) return consoleRamCheck(argc, argv);
    if (argc >= 6 && !std::strcmp(argv[1], "--console-trace")) return consoleTraceCheck(argc, argv);
    // Child: name itself "dolphin-emu" and hold a 16 MB guest-RAM buffer whose only
    // occurrence of 12345 (i32) is at guest offset 0x1000.
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "dolphin-emu", 0, 0, 0);
        const size_t sz = 16u << 20;
        void* g = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g == MAP_FAILED) _exit(1);
        std::memset(g, 0, sz);
        int32_t needle = 12345;
        std::memcpy(static_cast<char*>(g) + 0x1000, &needle, sizeof(needle));
        for (;;) pause();
    }
    usleep(250000);   // let the child map and settle

    QApplication app(argc, argv);
    ce::os::LinuxProcessHandle proc(child);
    ce::gui::GuestScanDialog dlg(&proc);

    auto* valueEdit = dlg.findChild<QLineEdit*>();
    auto* table = dlg.findChild<QTableWidget*>();
    auto* firstBtn = buttonByText(&dlg, "First Scan");
    auto* nextBtn = buttonByText(&dlg, "Next Scan");
    const bool wired = valueEdit && table && firstBtn && nextBtn;

    auto* newBtn = buttonByText(&dlg, "New Scan");
    auto* unknownBtn = buttonByText(&dlg, "Unknown Scan");
    auto* increasedBtn = buttonByText(&dlg, "Increased");
    const bool wired2 = wired && newBtn && unknownBtn && increasedBtn;

    int firstRows = -1, nextRows = -1, incRows = -1;
    bool snapshotStatus = false;
    // The child's 16 MB buffer; under ASan the shadow's 256 MB come first.
    for (auto* combo : dlg.findChildren<QComboBox*>()) {
        const int at = combo->findText("(16 MB)", Qt::MatchContains);
        if (at >= 0) combo->setCurrentIndex(at);
    }
    if (wired2) {
        // 1) exact First Scan for the known value, then an exact Next Scan (unchanged).
        valueEdit->setText("12345");
        firstBtn->click();
        app.processEvents();
        firstRows = table->rowCount();
        nextBtn->click();
        app.processEvents();
        nextRows = table->rowCount();

        // 2) unknown-value scan + comparison narrowing: snapshot, raise the value in the
        //    target, then "Increased" must narrow to the one offset that grew.
        newBtn->click();
        unknownBtn->click();       // snapshots the region (value still 12345)
        app.processEvents();
        // The status reports the snapshot (bounded and read past any gaps).
        for (auto* label : dlg.findChildren<QLabel*>())
            if (label->text().startsWith("Snapshot taken (")) snapshotStatus = true;

        ce::TargetProfile prof = ce::probeTarget(child);
        for (const auto& guest : prof.guestCandidates) {
            if (guest.size != (16u << 20)) continue;
            uintptr_t hostAddr = guest.base + 0x1000;
            int32_t bigger = 99999;
            (void)proc.write(hostAddr, &bigger, sizeof(bigger));   // raise it above the snapshot
        }
        increasedBtn->click();
        app.processEvents();
        incRows = table->rowCount();
    }

    kill(child, SIGKILL);
    int status = 0;
    waitpid(child, &status, 0);

    const bool ok = wired2 && firstRows >= 1 && nextRows >= 1 && nextRows <= firstRows &&
                    incRows >= 1 && snapshotStatus;
    printf("gui guest-scan smoke: %s (wired=%d firstRows=%d nextRows=%d incRows=%d snapshotStatus=%d)\n",
           ok ? "OK" : "FAILED", wired2, firstRows, nextRows, incRows, snapshotStatus);
    return ok ? 0 : 1;
}
