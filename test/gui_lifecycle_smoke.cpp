#include "core/script_versions.hpp"
#include "core/aa_templates.hpp"
#include <QMenuBar>
#include <QFrame>
#include <QDialog>
#include <QPlainTextEdit>
#include <QListWidget>
#include <algorithm>
#include <QMouseEvent>
#include <QDockWidget>
#include <QToolBar>
#include "core/table_repair.hpp"
#include "core/trainer_export.hpp"
#include "core/signing.hpp"
#include "gui/valuegraph.hpp"
#include "core/ct_file.hpp"
#include "core/console_cheats.hpp"
#include <QDir>
#include "gui/mainwindow.hpp"
#include "gui/aboutdialog.hpp"
#include "gui/whats_new_dialog.hpp"
#include "gui/memorybrowser.hpp"
#include "gui/codefinder.hpp"
#include "gui/graphicalmemoryview.hpp"
#include "gui/tracerwindow.hpp"
#include "gui/debuggerwindow.hpp"
#include "gui/scripteditor.hpp"
#include "gui/i18n.hpp"
#include "core/expression.hpp"
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QTimer>
#include <QTextBrowser>
#include "core/value_io.hpp"

#include <QApplication>
#include <QToolButton>
#include <QCheckBox>
#include <QAction>
#include <QTemporaryDir>
#include <QProcessEnvironment>
#include "gui/table_updates_dialog.hpp"
#include "gui/gamepad_control.hpp"
#include "gui/peinfo.hpp"
#include "gui/cheat_keys.hpp"

namespace ce::gui { QString tableSettingsKey(const QString& path); }   // gui/wolf_auto.cpp
#include "core/wce_file.hpp"
#include <QFile>
#include <QThread>
#include <QTextLayout>
#include <QTextBlock>
#include <QScrollBar>
#include <QScrollArea>
#include <QStatusBar>
#include <QSettings>
#include <QShortcut>
#include <QJsonArray>
#include <QJsonObject>
#include <cstring>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <unistd.h>
#include <signal.h>
#include <cstdio>
#include <fstream>
#include <sys/ptrace.h>
#include <thread>
#include <atomic>
#include <chrono>
#include <array>
#include <bit>

alignas(8) static volatile int watched = 0;

static pid_t target() {
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (;;) { watched = watched + 1; usleep(1000); }
    }
    return child;
}

static bool targetProgresses(pid_t pid) {
    // Verify that teardown released ptrace ownership and that the original
    // application continues making progress, in addition to checking exit status.
    std::ifstream status("/proc/"+std::to_string(pid)+"/status");
    std::string field;
    bool detached=false;
    while (status>>field) {
        if (field=="TracerPid:") { int tracer=-1; status>>tracer; detached=tracer==0; break; }
        std::string rest; std::getline(status,rest);
    }
    if (!detached) return false;
    ce::os::LinuxProcessHandle process(pid);
    int before=0,after=0;
    auto read=process.read(reinterpret_cast<uintptr_t>(&watched),&before,sizeof(before));
    if (!read || *read!=sizeof(before)) return false;
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    while (std::chrono::steady_clock::now()<deadline) {
        usleep(1000);
        read=process.read(reinterpret_cast<uintptr_t>(&watched),&after,sizeof(after));
        if (!read || *read!=sizeof(after)) return false;
        if (after!=before) return true;
    }
    return false;
}

static bool trigger(QObject& window, const QString& text) {
    for (auto* action : window.findChildren<QAction*>()) {
        // A viewer frozen on an earlier target keeps its tools, disabled.
        if (action->text() == text && action->isEnabled()) { action->trigger(); return true; }
    }
    return false;
}

#include "gdb_gui_checks.inc"
#include "gui_injection_lifecycle_checks.inc"
#include "gui_editor_injection_checks.inc"

static bool allTypeModelChecks(const QString& screenshot = {}) {
    QTemporaryDir directory;
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* memory = static_cast<uint8_t*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (memory == MAP_FAILED) return false;
    const bool guarded = mprotect(memory + page, page, PROT_NONE) == 0;
    memory[page - 1] = 42;
    std::array<uint8_t,8> byteSample{42}, floatSample{};
    const float number = 2.5f;
    std::memcpy(floatSample.data(), &number, sizeof(number));
    ce::ScanResult result(directory.path().toStdString() + "/all");
    result.enableAllTypeCandidates();
    result.setDataFormat(std::endian::native == std::endian::big ? ce::ByteOrder::Big : ce::ByteOrder::Little, sizeof(uintptr_t));
    result.addAllTypeResult(reinterpret_cast<uintptr_t>(memory + page - 1), byteSample.data(), 1);
    result.addAllTypeResult(reinterpret_cast<uintptr_t>(floatSample.data()), floatSample.data(), 16);
    result.finalize();
    ce::os::LinuxProcessHandle process(getpid());
    ce::gui::ScanResultsModel model;
    model.setProcess(&process);
    model.setResult(&result, ce::ValueType::All, 8);
    ce::ValueIoOptions options;
    const auto expected = ce::decodeTypedValue(ce::ValueType::ByteArray, {floatSample.data(), 4}, options);
    bool saved = expected && model.displayValueAt(0, 2) == "2A" &&
        model.displayValueAt(1, 2) == QString::fromStdString(*expected);
    model.refreshRange(0, 1);
    bool live = model.displayValueAt(0, 1) == "2A" &&
        model.displayValueAt(1, 1) == model.displayValueAt(1, 2);
    floatSample[7] = 0xff;
    model.refreshRange(0, 1);
    bool padding = !model.data(model.index(1, 1), Qt::ForegroundRole).isValid() &&
        model.displayValueAt(1, 1) == model.displayValueAt(1, 2);
    memory[page - 1] = 43;
    model.refreshRange(0, 1);
    bool changed = model.displayValueAt(0, 1) == "2B" && model.displayValueAt(0, 2) == "2A" &&
        model.data(model.index(0, 1), Qt::ForegroundRole).isValid();
    bool rendered = true;
    if (!screenshot.isEmpty()) {
        QTableView view;
        view.setWindowTitle("All scan results");
        view.setModel(&model);
        view.resize(600, 220);
        view.resizeColumnsToContents();
        view.show();
        QApplication::processEvents();
        rendered = view.grab().save(screenshot);
    }
    munmap(memory, page * 2);
    std::printf("GUI All-type model: %s (guard=%d saved=%d live=%d padding=%d changed=%d screenshot=%d)\n",
        guarded && saved && live && padding && changed && rendered ? "OK" : "FAILED",
        guarded, saved, live, padding, changed, rendered);
    return guarded && saved && live && padding && changed && rendered;
}

// Table > Check for Table Updates...: a source suggested from the table is
// not used until confirmed; a confirmed one is saved; a local page is refused
// without a request.
static bool tableUpdateChecks() {
    QTemporaryDir dir;
    if (!dir.isValid()) return false;
    {
        QFile t(dir.filePath("Game.CT"));
        if (!t.open(QIODevice::WriteOnly)) return false;
        t.write("<CheatTable><Comments>From https://opencheattables.com/viewtopic.php?t=77 "
                "(tips: https://ko-fi.com/x)</Comments></CheatTable>");
        QFile u(dir.filePath("Local.CT"));
        if (!u.open(QIODevice::WriteOnly)) return false;
        u.write("<CheatTable/>");
    }
    const QString state = dir.filePath("sources.json");
    ce::gui::TableUpdatesDialog dialog(dir.path(), nullptr, state);
    auto* table = dialog.table();
    int game = -1, local = -1;
    for (int r = 0; r < table->rowCount(); ++r) {
        const QString name = table->item(r, 0)->text();
        if (name == "Game") game = r;
        if (name == "Local") local = r;
    }
    if (game < 0 || local < 0) { std::printf("table updates: rows missing\n"); return false; }
    const bool suggested = table->item(game, 1)->text() == "https://opencheattables.com/viewtopic.php?t=77" &&
                           dialog.checker()->sources().empty();
    table->selectRow(game);
    for (auto* b : dialog.findChildren<QPushButton*>()) if (b->text() == "Use Suggested Page") b->click();
    const bool confirmed = dialog.checker()->sources().count("Game.CT") == 1 && QFile::exists(state);
    table->item(local, 1)->setText("https://localhost/table.CT");
    bool doneSignal = false;
    QObject::connect(dialog.checker(), &ce::gui::TableUpdateChecker::done, [&](int, int) { doneSignal = true; });
    dialog.checker()->check({"Local.CT"});
    const auto& s = dialog.checker()->sources()["Local.CT"];
    const bool refused = doneSignal && s.status.find("not checked: local addresses") == 0 &&
                         table->item(local, 3)->text().startsWith("not checked");
    ce::gui::TableUpdateChecker reread(state);
    const bool saved = reread.sources().count("Game.CT") && reread.sources().count("Local.CT");
    const bool ok = suggested && confirmed && refused && saved;
    std::printf("table update dialog (suggest, confirm, refuse a local page, save): %s (%d%d%d%d)\n",
                ok ? "OK" : "FAILED", suggested, confirmed, refused, saved);
    return ok;
}

static bool usabilityChecks() {
    QTemporaryDir directory;
    ce::ScanResult result(directory.path().toStdString() + "/results");
    for (uint32_t i = 0; i < 25001; ++i) result.addResult(0x1000 + i * 4, &i, 4);
    result.finalize();
    ce::gui::ScanResultsModel results;
    results.setResult(&result, ce::ValueType::Int32, 4);
    bool incremental = results.rowCount() == 1000 && results.resultCount() == 25001;
    bool allValues = results.displayValueAt(25000, 1) == "25000";
    while (results.canFetchMore()) results.fetchMore();
    incremental = incremental && results.rowCount() == 25001 &&
        results.data(results.index(25000, 1), Qt::DisplayRole).toString() == "25000";
    incremental = incremental && results.rowCount(results.index(0, 0)) == 0 && !results.canFetchMore(results.index(0, 0));
    results.clear(); incremental = incremental && results.rowCount() == 0 && !results.canFetchMore();

    ce::ScanResult pointers(directory.path().toStdString() + "/pointers");
    uint32_t pointer = 0xFF123456;
    pointers.addResult(0x1000, &pointer, 4); pointers.finalize();
    results.setResult(&pointers, ce::ValueType::Pointer, 4);
    allValues = allValues && results.displayValueAt(0, 1) == "0xff123456";

    ce::ScanResult unicodeResults(directory.path().toStdString() + "/unicode");
    auto unicodeBytes = ce::encodeTypedValue(ce::ValueType::UnicodeString, "世界 😀");
    unicodeResults.addResult(0x1000, unicodeBytes->data(), unicodeBytes->size()); unicodeResults.finalize();
    results.setResult(&unicodeResults, ce::ValueType::UnicodeString, 40);
    allValues = allValues && results.displayValueAt(0, 1) == QString::fromUtf8("世界 😀");

    ce::os::LinuxProcessHandle process(getpid());
    ce::gui::AddressListModel records;
    records.setProcess(&process);
    bool errorReported = false;
    records.setActivationErrorCallback([&](const QString&, const QString&) { errorReported = true; });
    uint32_t number = 17;
    int scalar = records.rowCount();
    int scalarId = records.addEntry(reinterpret_cast<uintptr_t>(&number), ce::ValueType::Int32, "number");
    records.updateValues(&process);
    bool validation = !records.setData({}, "8", Qt::EditRole) && !records.setValue(scalarId, "17bad") && !records.setData(records.index(scalar, 4), "17bad", Qt::EditRole) &&
        number == 17 && records.entries()[scalar].currentValue == "17" && errorReported;
    char text[64] = "longer text";
    int string = records.rowCount();
    int stringId = records.addEntry(reinterpret_cast<uintptr_t>(text), ce::ValueType::String, "text");
    records.updateValues(&process);
    bool textWritten = records.setData(records.index(string, 4), QString::fromUtf8("世界"), Qt::EditRole);
    records.updateValues(&process);
    bool unicode = textWritten && records.entries()[string].currentValue == QString::fromUtf8("世界") && records.entries()[string].byteCount == 7 && text[6] == 0;
    bool cleared = records.setData(records.index(string, 4), "", Qt::EditRole) && text[0] == 0;
    records.updateValues(&process);
    cleared = cleared && records.entries()[string].currentValue.isEmpty();
    bool active = records.setActive(stringId, true);
    text[0] = 'X'; records.freezeWrite(&process);
    cleared = cleared && active && text[0] == 0;
    records.setActive(stringId, false);
    uint64_t large = 9007199254740993ULL;
    int largeRow = records.rowCount();
    int largeId = records.addEntry(reinterpret_cast<uintptr_t>(&large), ce::ValueType::Int64, "large");
    records.setSigned(largeId, false); records.updateValues(&process);
    records.setFreezeMode(largeRow, ce::FreezeMode::IncreaseOnly);
    bool largeFrozen = records.setActive(largeId, true);
    large = 9007199254740992ULL; records.freezeWrite(&process);
    validation = validation && largeFrozen && large == 9007199254740993ULL;
    records.setActive(largeId, false);
    unsigned char bytes[8] = {0xAA, 0xBB, 0xCC};
    int array = records.rowCount();
    records.addEntry(reinterpret_cast<uintptr_t>(bytes), ce::ValueType::ByteArray, "bytes", {}, 3);
    bool arrayValidation = !records.setData(records.index(array, 4), "90 XX 8B", Qt::EditRole) && bytes[0] == 0xAA;
    // Arrange keeps subtrees together: B moves above the whole group, and
    // indenting the group takes its child along.
    ce::gui::AddressListModel arranged;
    const int g = arranged.createGroup("G");
    const int a = arranged.createEntry(0x1000, ce::ValueType::Int32, "A");
    arranged.setIndent(a, 1);
    const int b = arranged.createEntry(0x2000, ce::ValueType::Int32, "B");
    const int moved = arranged.moveEntry(arranged.rowOfId(b), -1);
    bool arrange = moved == 0 && arranged.entries()[0].id == b && arranged.entries()[1].id == g &&
                   arranged.entries()[2].id == a;
    arranged.indentRows({arranged.rowOfId(g)});
    arrange = arrange && arranged.entries()[arranged.rowOfId(g)].indent == 1 &&
              arranged.entries()[arranged.rowOfId(a)].indent == 2;
    // Help > About names its version, credits the project it began from and
    // Cheat Engine's author, says it is not affiliated with Cheat Engine, and
    // credits the libraries.
    ce::gui::AboutDialog about;
    const QString credits = about.creditsTextForTest();
    const bool aboutOk = about.windowTitle().contains("Wolf CE") && credits.contains("not affiliated with Cheat Engine") &&
                         credits.contains("cheat-engine-linux") && credits.contains("Taceddin Sancak") && credits.contains("Dark Byte") &&
                         credits.contains("Keystone") && credits.contains("Capstone") && credits.contains("Lua");
    // What's New: the notes of this version from the built-in changelog; after
    // an update once, not again for the same version, and not after the box is ticked.
    QSettings().remove(ce::gui::WhatsNewDialog::kLastSeenKey);
    QSettings().remove(ce::gui::WhatsNewDialog::kHiddenKey);
    const auto firstEver = ce::gui::WhatsNewDialog::notesForStart(CECORE_VERSION, false);
    QSettings().setValue(ce::gui::WhatsNewDialog::kLastSeenKey, "0.9.0");
    const auto updated = ce::gui::WhatsNewDialog::notesForStart(CECORE_VERSION, true);
    const auto again = ce::gui::WhatsNewDialog::notesForStart(CECORE_VERSION, true);
    QSettings().setValue(ce::gui::WhatsNewDialog::kLastSeenKey, "0.9.0");
    QSettings().setValue(ce::gui::WhatsNewDialog::kHiddenKey, true);
    const auto hidden = ce::gui::WhatsNewDialog::notesForStart(CECORE_VERSION, true);
    QSettings().remove(ce::gui::WhatsNewDialog::kHiddenKey);
    ce::gui::WhatsNewDialog whatsNew(updated, true);
    const bool whatsNewOk = firstEver.empty() && !updated.empty() && updated.front().version == CECORE_VERSION && again.empty() &&
                            hidden.empty() && whatsNew.markdownForTest().contains(QStringLiteral("## " CECORE_VERSION));
    // Break and Trace conditions: Lua on the registers, 64-bit names with
    // their 32-bit aliases; a syntax error is reported, not run.
    ce::CpuContext context{};
    context.architecture = ce::CpuArchitecture::X86_64;
    context.rax = 0x100000005;
    context.rcx = 16;
    ce::gui::RegisterCondition condition;
    const bool compiled = condition.compile("EAX == 5 and RCX > 0x8 and RAX ~= 5").empty();
    const bool trueCase = compiled && condition(context);
    context.rcx = 1;
    const bool falseCase = !condition(context);
    ce::gui::RegisterCondition broken;
    const bool rejected = !broken.compile("RAX ==").empty() && !broken(context);
    const bool conditionOk = trueCase && falseCase && rejected;
    std::printf("gui usability: rows=%d export=%d validation=%d UTF8=%d clear=%d bytes=%d arrange=%d about=%d whatsnew=%d condition=%d\n",
        incremental, allValues, validation, unicode, cleared, arrayValidation, arrange, aboutOk, whatsNewOk, conditionOk);
    return incremental && allValues && validation && unicode && cleared && arrayValidation && arrange && aboutOk && whatsNewOk &&
           conditionOk;
}

// Help > Wolf CE Help shows the README; a link to one of the docs opens it in
// the same window, Back returns, and a missing page is refused.
static bool helpLinkChecks() {
    ce::gui::MainWindow main;
    QAction* helpAction = nullptr;
    for (auto* action : main.findChildren<QAction*>())
        if (action->text() == QStringLiteral("Wolf CE Help")) helpAction = action;
    if (!helpAction) { std::printf("help links: no Wolf CE Help action\n"); return false; }
    helpAction->trigger();
    QTextBrowser* view = nullptr;
    QDialog* dialog = nullptr;
    for (auto* d : main.findChildren<QDialog*>())
        if (auto* v = d->findChild<QTextBrowser*>(); v && d->isVisible()) { view = v; dialog = d; }
    if (!view) { std::printf("help links: the help window did not open\n"); return false; }
    QPushButton* back = nullptr;
    for (auto* b : dialog->findChildren<QPushButton*>())
        if (b->text() == QStringLiteral("Back")) back = b;
    const bool readme = view->toPlainText().contains(QStringLiteral("Wolf CE")) && back && !back->isEnabled();
    emit view->anchorClicked(QUrl(QStringLiteral("docs/MODDING.md#spot-what-changed")));
    const bool followed = view->toPlainText().contains(QStringLiteral("Spot What Changed")) &&
                          dialog->windowTitle().contains(QStringLiteral("MODDING.md")) && back && back->isEnabled();
    // A link inside docs/ resolves against docs/.
    emit view->anchorClicked(QUrl(QStringLiteral("LUAJIT.md")));
    const bool nested = view->toPlainText().contains(QStringLiteral("LuaJIT"));
    if (back) { back->click(); back->click(); }
    const bool returned = view->toPlainText().contains(QStringLiteral("Wolf CE")) && back && !back->isEnabled() &&
                          !dialog->windowTitle().contains(QStringLiteral(".md"));
    QTimer::singleShot(0, [] {
        for (auto* w : QApplication::topLevelWidgets())
            if (auto* box = qobject_cast<QMessageBox*>(w); box && box->isVisible()) box->accept();
    });
    emit view->anchorClicked(QUrl(QStringLiteral("../../etc/passwd.md")));
    const bool refused = view->toPlainText().contains(QStringLiteral("Wolf CE")) && !back->isEnabled();
    dialog->close();
    std::printf("help links: readme=%d followed=%d nested=%d back=%d refused=%d\n", readme, followed, nested, returned, refused);
    return readme && followed && nested && returned && refused;
}

// Save Scan, then a Next Scan with Compare to saved scan: Changed compares
// with the saved values, not with the last scan.
static bool savedScanGuiChecks() {
    alignas(16) int32_t values[4] = {100, 200, 300, 400};
    ce::gui::MainWindow main;
    main.attachToPid(getpid(), "saved scan fixture");
    auto* type = main.findChild<QComboBox*>("scanValueType");
    auto* comparison = main.findChild<QComboBox*>("scanComparison");
    auto* from = main.findChild<QLineEdit*>("scanFrom");
    auto* to = main.findChild<QLineEdit*>("scanTo");
    auto* first = main.findChild<QPushButton*>("primaryButton");
    auto* next = main.findChild<QPushButton*>("nextScanButton");
    auto* save = main.findChild<QPushButton*>("saveScanButton");
    auto* compare = main.findChild<QCheckBox*>("compareSavedScan");
    auto* results = main.findChild<ce::gui::ScanResultsModel*>();
    if (!type || !comparison || !from || !to || !first || !next || !save || !compare || !results) return false;
    const uintptr_t address = reinterpret_cast<uintptr_t>(values);
    from->setText(QString("0x%1").arg(address, 0, 16));
    to->setText(QString("0x%1").arg(address + sizeof(values) - 1, 0, 16));
    type->setCurrentIndex(2);        // 4 Bytes
    comparison->setCurrentIndex(4);  // Unknown initial value
    first->click();
    bool ok = results->rowCount() == 4 && save->isEnabled() && !compare->isEnabled();
    save->click();
    ok = ok && compare->isEnabled();
    values[0] = 101;                 // changed since the saved scan
    comparison->setCurrentIndex(8);  // Unchanged: drops values[0]
    next->click();
    ok = ok && results->rowCount() == 3;
    values[1] = 250;                 // changed since both scans
    compare->setChecked(true);
    comparison->setCurrentIndex(7);  // Changed, against the saved scan
    next->click();
    ok = ok && results->rowCount() == 1;
    first->click();                  // New Scan forgets the saved scan
    ok = ok && !compare->isChecked() && !compare->isEnabled();
    // Another process (here a re-attach) forgets it too: its addresses belong
    // to the old one.
    comparison->setCurrentIndex(4);
    first->click();
    save->click();
    main.attachToPid(getpid(), "saved scan fixture again");
    first->click();
    ok = ok && results->rowCount() == 4 && !compare->isEnabled();
    if (!ok) std::fprintf(stderr, "saved scan GUI check failed: rows=%d\n", results->rowCount());
    return ok;
}

static bool allTypeGuiScanChecks(const QString& screenshot = {}) {
    alignas(16) float number = 2.5f;
    ce::gui::MainWindow main;
    main.attachToPid(getpid(), "scan fixture");
    auto* type = main.findChild<QComboBox*>("scanValueType");
    auto* comparison = main.findChild<QComboBox*>("scanComparison");
    auto* lower = main.findChild<QLineEdit*>("scanValue");
    auto* upper = main.findChild<QLineEdit*>("scanValueUpper");
    auto* from = main.findChild<QLineEdit*>("scanFrom");
    auto* to = main.findChild<QLineEdit*>("scanTo");
    auto* first = main.findChild<QPushButton*>("primaryButton");
    auto* next = main.findChild<QPushButton*>("nextScanButton");
    auto* results = main.findChild<ce::gui::ScanResultsModel*>();
    auto* rounding = main.findChild<QComboBox*>("scanRounding");
    auto* tolerance = main.findChild<QLineEdit*>("scanTolerance");
    if (!type || !comparison || !lower || !upper || !from || !to || !first || !next || !results || !rounding || !tolerance) return false;
    const uintptr_t address = reinterpret_cast<uintptr_t>(&number);
    from->setText(QString("0x%1").arg(address, 0, 16));
    to->setText(QString("0x%1").arg(address + sizeof(number) - 1, 0, 16));
    type->setCurrentIndex(10);
    comparison->setCurrentIndex(3);
    lower->setText("2.0"); upper->setText("3.0");
    ce::ValueIoOptions options;
    auto expected = ce::decodeTypedValue(ce::ValueType::ByteArray,
        {reinterpret_cast<const uint8_t*>(&number), sizeof(number)}, options);
    first->click();
    bool firstBetween = expected && results->rowCount() == 1 &&
        results->displayValueAt(0, 2) == QString::fromStdString(*expected) && type->isEnabled();
    lower->setText("2.4"); upper->setText("2.6"); next->click();
    bool nextBetween = results->rowCount() == 1 &&
        results->displayValueAt(0, 2) == QString::fromStdString(*expected);
    int errors=0;
    QTimer dismiss;
    dismiss.setInterval(5);
    QObject::connect(&dismiss, &QTimer::timeout, [&] {
        if (auto* dialog=qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            ++errors; dialog->accept();
        }
    });
    upper->setText("2.6oops"); dismiss.start(); next->click(); dismiss.stop();
    bool malformed=errors==1 && results->rowCount()==1 && results->displayValueAt(0,2)==QString::fromStdString(*expected);
    type->setCurrentIndex(4); comparison->setCurrentIndex(0); lower->setText("2.5"); next->click();
    bool selection = results->rowCount() == 1 && results->displayValueAt(0, 2) == "2.5" && !type->isEnabled();
    first->click(); // New Scan releases the old typed session.
    type->setCurrentIndex(10); lower->setText("3e-2"); number=0.0f; first->click();
    bool scientific=results->rowCount()==0;
    first->click();type->setCurrentIndex(4);number=0.0f;first->click();
    bool typedScientific=results->rowCount()==0;
    first->click();number=0.05f;lower->setText("0.1");first->click();
    bool rounded=results->rowCount()==1 && results->displayValueAt(0,2)=="0.05" &&
        main.statusBar()->currentMessage().startsWith("First scan complete.");
    lower->setText("1e-1");next->click();rounded=rounded && results->rowCount()==1 &&
        main.statusBar()->currentMessage().startsWith("Next scan complete.");
    lower->setText("0.1oops");dismiss.start();next->click();dismiss.stop();
    bool typedMalformed=errors==2 && results->rowCount()==1 && results->displayValueAt(0,2)=="0.05";
    lower->setText("0.1");rounding->setCurrentIndex(3);tolerance->setText("oops");
    dismiss.start();next->click();dismiss.stop();
    bool invalidTolerance=errors==3 && results->rowCount()==1;
    tolerance->setText("0.05");next->click();bool extreme=results->rowCount()==1;
    tolerance->setText("1e8");bool wideTolerance=tolerance->hasAcceptableInput();
    tolerance->setText("0.000000000001");wideTolerance=wideTolerance && tolerance->hasAcceptableInput();
    tolerance->setText("0.05");
    bool rendered=true;
    if(!screenshot.isEmpty()) {
        main.resize(1200,800);main.show();QApplication::processEvents();
        rendered=main.grab().save(screenshot);
    }
    bool ok=firstBetween && nextBetween && selection && malformed && scientific && typedScientific && rounded &&
        typedMalformed && invalidTolerance && extreme && wideTolerance && rendered;
    std::printf("GUI All scan controls: %s (first-between=%d next-between=%d selection=%d malformed=%d scientific=%d)\n",
        firstBetween && nextBetween && selection && malformed && scientific ? "OK" : "FAILED",
        firstBetween, nextBetween, selection, malformed, scientific);
    std::printf("GUI floating scan controls: %s (scientific=%d rounded=%d malformed=%d tolerance=%d extreme=%d wide=%d screenshot=%d)\n",
        ok ? "OK" : "FAILED",typedScientific,rounded,typedMalformed,invalidTolerance,extreme,wideTolerance,rendered);
    return ok;
}

#include "gui_scan_format_checks.inc"
#include "gui_table_save_checks.inc"
#include "gui_hotkey_runtime_checks.inc"

static bool injectionTemplateChecks() {
    // This data has a valid x86 prologue and a distinct suffix for AOB uniqueness.
    alignas(16) static const uint8_t site[] = {0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
        0x90, 0x90, 0xc3, 0x57, 0xa8, 0x19, 0xd2, 0x45, 0x91, 0x3f, 0xb1, 0x16, 0xc5, 0xef,
        0x21, 0x42, 0x63, 0x84, 0x95, 0xb6, 0xc7, 0xd8, 0x59, 0x7a, 0x9b, 0xbc,
        0x11, 0x27, 0x39, 0x43, 0x58, 0x69, 0x70, 0x82, 0x9d, 0xa6, 0xb7, 0xc9,
        0xd4, 0xe5, 0xf1, 0x08, 0x14, 0x29, 0x32, 0x46, 0x5a, 0x67, 0x71, 0x8e,
        0x93, 0xa2, 0xb5, 0xc1, 0xde, 0xe9};
    ce::os::LinuxProcessHandle process(getpid());
    ce::AutoAssembler assembler;
    ce::gui::ScriptEditor editor(&process, &assembler);
    auto* input = editor.findChild<QPlainTextEdit*>();
    uintptr_t address = reinterpret_cast<uintptr_t>(site);
    editor.setInjectionAddress(address);
    bool ok = input;
    for (const auto& label : {"Code injection (at address)", "AOB injection", "Full code injection", "Pointer injection"}) {
        editor.setScript("");
        bool prefilled = false, prompted = false, unexpectedError = false;
        QTimer timer;
        timer.setInterval(5);
        QObject::connect(&timer, &QTimer::timeout, [&]() {
            if (auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget())) {
                if (dialog->windowTitle() == "Pointer injection") dialog->setTextValue("rdi");
                else {
                    prompted = true;
                    prefilled = ce::ExpressionParser(&process).parse(dialog->textValue().toStdString()) == address;
                }
                dialog->accept();
            } else if (auto* message = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                std::printf("template dialog error: %s\n", message->text().toUtf8().constData());
                unexpectedError = true; message->accept();
            }
        });
        timer.start();
        bool found = trigger(editor, label);
        timer.stop();
        QString script = input->toPlainText();
        bool generated = found && prompted && prefilled && !unexpectedError &&
            script.contains("assert(INJECT,55 48 89 E5 48 83 EC 10)") &&
            script.contains("  push rbp\n") && script.contains("  mov rbp, rsp\n") &&
            !script.contains("<address>") && !script.contains("<original");
        if (QString(label).startsWith("AOB")) generated = generated && script.contains("aobscanmodule(INJECT,");
        if (QString(label).startsWith("Pointer")) generated = generated && script.contains("mov [rel pPlayerBase], rdi");
        if (QString(label).startsWith("Full")) generated = generated && script.contains("originalcode:") && script.contains("exit:");
        std::printf("GUI template %s: %s\n", label, generated ? "OK" : "FAILED");
        ok = ok && generated;
    }
    return ok;
}

#include <QTreeWidget>
#include <QComboBox>

// ── Interface-language helpers for the screenshot review ──
// The review drives windows by their English source text. When a catalogue is
// loaded (CE_LANG) the widgets show the translation, so match the English source
// against the translated string too. kUiContexts lists every context that
// carries user-visible strings (tr() strings).
static const char* const kUiContexts[] = {
    // Member tr() calls use the namespaced context moc records at runtime.
    "ce::gui::AddressListModel", "ce::gui::AdvancedOptionsWindow", "ce::gui::AgentPanel",
    "ce::gui::BranchMapper", "ce::gui::BreakpointListWindow", "ce::gui::ChangeAddressDialog",
    "ce::gui::CodeFinderWindow", "ce::gui::CodeReferencesWindow", "ce::gui::DebuggerWindow",
    "ce::gui::DisasmView", "ce::gui::ElfInspector", "ce::gui::FilePatcher",
    "ce::gui::FindStaticsWindow", "ce::gui::FormDesigner", "ce::gui::GraphicalMemoryView",
    "ce::gui::GuestScanDialog", "ce::gui::HeapRegionsWindow", "ce::gui::HexView",
    "ce::gui::LuaConsole", "ce::gui::MainWindow", "ce::gui::MemPixelView",
    "ce::gui::MemoryBrowser", "ce::gui::MemoryFillDialog", "ce::gui::MemoryRegionsWindow",
    "ce::gui::MemviewPreferences", "ce::gui::ModuleListWindow", "ce::gui::MonoDissectorWindow",
    "ce::gui::OverlayWindow", "ce::gui::PointerScanDialog", "ce::gui::ProcessListDialog",
    "ce::gui::RegisterEditorWindow", "ce::gui::ScanResultsModel", "ce::gui::ScriptEditor",
    "ce::gui::SettingsDialog", "ce::gui::StackViewWindow", "ce::gui::StructureDissector",
    "ce::gui::ThreadListWindow", "ce::gui::TracerWindow", "ce::gui::UnrealBrowserWindow",
    // Free functions and classes without Q_OBJECT pass their context explicitly.
    "AgentPanel", "CodeFinderWindow", "DebuggerWindow", "FilePatcher", "FormDesigner",
    "GdbConnectionDialog", "GlobalHotkeyManager", "HeapRegionsWindow", "MainWindow",
    "MonoDissectorWindow", "QObject", "SecretStore", "SettingsDialog", "StructureDissector",
    "Theme", "TraceTableModel", "TracerWindow",
};

static bool uiTextIs(const QString& actual, const char* source) {
    if (actual == QLatin1String(source)) return true;
    for (const char* context : kUiContexts) {
        const QString translated = QCoreApplication::translate(context, source);
        if (translated != QLatin1String(source) && actual == translated) return true;
    }
    return false;
}

static bool uiTextIs(const QString& actual, const QString& source) {
    return uiTextIs(actual, source.toUtf8().constData());
}

// Select a combo item by its English source text, falling back to its translation.
static void uiSelect(QComboBox* combo, const char* source, const char* context) {
    if (!combo) return;
    const QString english = QString::fromLatin1(source);
    if (combo->findText(english) >= 0) { combo->setCurrentText(english); return; }
    const QString translated = QCoreApplication::translate(context, source);
    if (combo->findText(translated) >= 0) combo->setCurrentText(translated);
}

#include "test/gui_visual_review.hpp"

static bool visualInteractionChecks() {
    using namespace ce::gui;
    bool pickerOk = false, cancelOk = false, applyOk = false, fontOk = false, historyOk = false, syntaxOk = true;
    {
        ProcessListDialog picker;
        auto* list = picker.findChild<QTreeWidget*>();
        auto* filter = picker.findChild<QLineEdit*>();
        filter->setText("nonexistent_process_73acd");
        QMetaObject::invokeMethod(&picker, "onAccept", Qt::DirectConnection);
        pickerOk = picker.selectedPid() == 0 && picker.result() != QDialog::Accepted;
        for (auto* button : picker.findChildren<QPushButton*>())
            if (button->text() == "Open") pickerOk = pickerOk && !button->isEnabled();
        filter->clear();
        pickerOk = pickerOk && list->currentItem() && !list->currentItem()->isHidden();
        // Our own process is listed under its full name, owned by us, so it stays
        // visible with "Only my processes" on.
        bool ownListed = false;
        for (int i = 0; i < list->topLevelItemCount(); ++i)
            if (list->topLevelItem(i)->data(0, Qt::UserRole).toInt() == getpid()) {
                list->setCurrentItem(list->topLevelItem(i));
                ownListed = !list->topLevelItem(i)->isHidden();
            }
        pickerOk = pickerOk && ownListed;
        int selected = list->currentItem()->data(0, Qt::UserRole).toInt();
        QMetaObject::invokeMethod(&picker, "refreshList", Qt::DirectConnection);
        pickerOk = pickerOk && list->currentItem()->data(0, Qt::UserRole).toInt() == selected;
    }
    QSettings().setValue("display/hexUpper", true);
    auto editHexCase = [](SettingsDialog& settings) {
        for (auto* box : settings.findChildren<QCheckBox*>())
            if (box->text().startsWith("Uppercase hexadecimal")) { box->setChecked(false); return true; }
        return false;
    };
    {
        SettingsDialog settings;
        cancelOk = editHexCase(settings) && QSettings().value("display/hexUpper").toBool();
        settings.reject();
        cancelOk = cancelOk && QSettings().value("display/hexUpper").toBool();
    }
    {
        MainWindow main;
        auto* settings = qobject_cast<SettingsDialog*>(main.openSettingsDialog("Display"));
        applyOk = editHexCase(*settings);
        settings->findChild<QSpinBox*>("displayFontSize")->setValue(14);
        QMetaObject::invokeMethod(settings, "onApply", Qt::DirectConnection);
        applyOk = applyOk && !QSettings().value("display/hexUpper").toBool();
        fontOk = true;
        for (auto* view : main.findChildren<QTableView*>())
            if (qobject_cast<AddressListModel*>(view->model()) || qobject_cast<ScanResultsModel*>(view->model()))
                fontOk = fontOk && view->font().pointSize() == 14;
        settings->close();
    }
    QSettings().setValue("display/fontSize", 10);
    applyTheme(false);
    bool canvasOk = false, fillOk = false, preferencesOk = false;
    {
        QSettings().remove("disasm/colorDefault");
        MemviewPreferences preferences;
        preferences.show();
        for (auto* button : preferences.findChildren<QPushButton*>())
            if (button->text() == "Apply") button->click();
        preferencesOk = preferences.isVisible() && !QSettings().contains("disasm/colorDefault");
        preferences.reject();
    }
    {
        FormDesigner designer;
        designer.resize(900, 640);
        designer.show();
        designer.findChildren<QSpinBox*>()[0]->setValue(4000);
        QApplication::processEvents();
        for (auto* scroll : designer.findChildren<QScrollArea*>())
            if (scroll->widget()->objectName() == "formDesignerCanvas") {
                canvasOk = designer.width() < 2000 && scroll->horizontalScrollBar()->maximum() > 0;
                applyTheme(true);
                canvasOk = canvasOk && scroll->widget()->styleSheet().contains(editorPalette().canvas.name());
            }
        canvasOk = canvasOk && designer.findChild<QPlainTextEdit*>()->toPlainText().contains("form.Width = 4000");
    }
    applyTheme(false);
    {
        ce::os::LinuxProcessHandle process(getpid());
        uint8_t byte = 0xA5;
        MemoryFillDialog fill(&process, reinterpret_cast<uintptr_t>(&byte));
        auto fields = fill.findChildren<QLineEdit*>();
        fields[1]->setText("1"); fields[2]->setText("100");
        bool warned = false;
        QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, [&]() {
            if (auto* message = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                warned = message->text().contains("00 to FF");
                message->accept();
            }
        });
        timer.start(5);
        for (auto* button : fill.findChildren<QPushButton*>()) if (button->text() == "Fill") button->click();
        fillOk = warned && byte == 0xA5 && fill.result() != QDialog::Accepted;
    }
    {
        ce::AutoAssembler assembler;
        ScriptEditor editor(nullptr, &assembler);
        editor.setScript("{$if 1}\ndefine(name,\"//literal\") // actual comment\n");
        auto* input = editor.findChild<QPlainTextEdit*>();
        auto colorAt = [&](int line, int offset) {
            auto block = input->document()->findBlockByNumber(line);
            for (const auto& format : block.layout()->formats())
                if (offset >= format.start && offset < format.start + format.length)
                    return format.format.foreground().color();
            return QColor();
        };
        for (bool dark : {false, true}) {
            applyTheme(dark);
            QApplication::processEvents();
            syntaxOk = syntaxOk && colorAt(0, 5) == editorPalette().directive &&
                colorAt(1, 15) == editorPalette().string && colorAt(1, 28) == editorPalette().comment;
        }
        bool shortcut = false;
        for (auto* action : editor.actions())
            if (action->shortcut() == QKeySequence("Ctrl+I")) shortcut = true;
        syntaxOk = syntaxOk && shortcut && input->lineWrapMode() == QPlainTextEdit::NoWrap;
    }
    bool userTemplateOk = false;
    {
        // A template a table registered: in the Templates menu, with its
        // shortcut, changing the editor's script in one undo step.
        const int id = ce::registerUserAaTemplate("Wolf note", [](std::string& script) {
            script += "\n// wolf"; return true; }, "Ctrl+Shift+J");
        ce::AutoAssembler assembler;
        ScriptEditor editor(nullptr, &assembler);
        editor.setScript("nop");
        bool listed = false, keyed = false;
        for (auto* menu : editor.findChildren<QMenu*>()) {
            emit menu->aboutToShow();
            for (auto* action : menu->actions()) listed |= action->text() == "Wolf note";
        }
        for (auto* action : editor.actions()) keyed |= action->shortcut() == QKeySequence("Ctrl+Shift+J");
        const bool applied = editor.applyUserTemplate(id) && editor.scriptText() == "nop\n// wolf";
        auto* input = editor.findChild<QPlainTextEdit*>();
        input->undo();
        userTemplateOk = listed && keyed && applied && editor.scriptText() == "nop";
        ce::unregisterUserAaTemplate(id);
        userTemplateOk = userTemplateOk && !editor.applyUserTemplate(id);
    }
    applyTheme(false);
    {
        ce::LuaEngine engine;
        LuaConsole console(&engine);
        console.runForTest("print('readable output')");
        auto* output = console.findChild<QPlainTextEdit*>();
        auto colorAtEnd = [&]() {
            QTextCursor cursor(output->document());
            cursor.movePosition(QTextCursor::End);
            cursor.movePosition(QTextCursor::PreviousCharacter, QTextCursor::KeepAnchor);
            return cursor.charFormat().foreground().color();
        };
        historyOk = colorAtEnd() == editorPalette().text;
        applyTheme(true);
        historyOk = historyOk && colorAtEnd() == editorPalette().text && output->toPlainText().contains("readable output");
        applyTheme(false);
        historyOk = historyOk && colorAtEnd() == editorPalette().text;
    }
    bool ok = pickerOk && cancelOk && applyOk && fontOk && historyOk && syntaxOk && canvasOk && fillOk && preferencesOk &&
              userTemplateOk;
    std::printf("GUI visual interactions: %s (picker=%d cancel=%d apply=%d font=%d history=%d syntax=%d canvas=%d fill=%d preferences=%d "
                "templates=%d)\n",
        ok ? "OK" : "FAILED", pickerOk, cancelOk, applyOk, fontOk, historyOk, syntaxOk, canvasOk, fillOk, preferencesOk, userTemplateOk);
    return ok;
}

// Counts module list reads: a refresh or freeze pass reads it once, not once per record.
struct CountingProcess : ce::os::LinuxProcessHandle {
    using LinuxProcessHandle::LinuxProcessHandle;
    int moduleReads = 0;
    std::vector<ce::ModuleInfo> modules() override { ++moduleReads; return LinuxProcessHandle::modules(); }
};
alignas(8) static int32_t reviewValues[3] = {5, 6, 7};

// Main window runtime behaviour: one module list per pass, live values for
// frozen records, format changes that end a freeze, group toggles and their
// hotkeys, range removal, collapse after indenting, the display settings in
// the lists, and stale "Wait for process" hits.
static bool mainWindowRuntimeChecks(pid_t first, pid_t second) {
    using namespace ce::gui;
    CountingProcess process(getpid());
    AddressListModel records;
    records.setProcess(&process);
    const auto modules = process.modules();
    std::vector<int> ids;
    for (auto& value : reviewValues) {
        const auto where = ce::moduleOffsetString(modules, reinterpret_cast<uintptr_t>(&value));
        ids.push_back(records.addEntry(0, ce::ValueType::Int32, "value", QString::fromStdString(where)));
    }
    process.moduleReads = 0;
    records.updateValues(&process);
    bool oneRead = process.moduleReads == 1 && records.entries()[0].currentValue == "5" &&
        records.entries()[2].currentValue == "7";
    records.setFreezeMode(0, ce::FreezeMode::IncreaseOnly);
    for (int id : ids) oneRead = records.setActive(id, true) && oneRead;
    process.moduleReads = 0;
    records.freezeWrite(&process);
    oneRead = oneRead && process.moduleReads == 1;

    // An Increase Only record lets the value rise and shows it, but saves the frozen value.
    reviewValues[0] = 30;
    records.freezeWrite(&process);
    records.updateValues(&process);
    bool live = reviewValues[0] == 30 && records.entries()[0].currentValue == "30" &&
        records.entries()[0].frozenValue == "5" && records.toJson()[0].toObject()["value"].toString() == "5";

    // New byte order: the frozen text is not rewritten in it; the freeze ends.
    records.setEntryBigEndian(1, true);
    reviewValues[1] = 9;
    records.freezeWrite(&process);
    bool format = !records.entries()[1].active && reviewValues[1] == 9 && records.entries()[2].active;
    format = format && records.setActive(ids[1], true);
    records.setEntryBigEndian(1, true);   // unchanged order: the freeze stays
    format = format && records.entries()[1].active;

    // A cheat code's record freezes the code's value when switched on, not
    // the value it holds then (Emulators > Find Console RAM..., Add Code).
    records.setActive(ids[2], false);
    reviewValues[2] = 7;
    records.updateValues(&process);
    records.setEntryActivateValue(2, "99");
    format = format && records.setActive(ids[2], true) && records.entries()[2].frozenValue == "99";
    records.freezeWrite(&process);
    format = format && reviewValues[2] == 99 && records.toJson()[2].toObject()["activateValue"].toString() == "99";
    records.setActive(ids[2], false);

    // Toggling a group header reaches its children, as the check box does.
    AddressListModel tree;
    const int group = tree.createGroup("G");
    const int inner = tree.createGroup("H");
    tree.setIndent(inner, 1);
    tree.toggleActive(tree.rowOfId(group));
    bool groups = tree.entries()[0].active && tree.entries()[1].active;
    tree.toggleActive(tree.rowOfId(group));
    groups = groups && !tree.entries()[0].active && !tree.entries()[1].active;

    // A group and its subtree go in one removal.
    tree.createEntry(0x1000, ce::ValueType::Int32, "after");
    int removals = 0;
    QObject::connect(&tree, &QAbstractItemModel::rowsRemoved, [&] { ++removals; });
    bool removed = tree.removeEntries({0}) && tree.rowCount() == 1 && removals == 1;

    // CE's NoCheckbox="1": a row without a check box, which a click or Space
    // does not switch.
    AddressListModel labels;
    QJsonArray labelRows;
    labelRows.append(QJsonObject{{"id", 1}, {"description", "Info"}, {"group", true}, {"entryAttributes", "NoCheckbox=\"1\""}});
    labelRows.append(QJsonObject{{"id", 2}, {"description", "Normal"}, {"group", true}});
    bool noCheckbox = labels.fromJson(labelRows, false) &&
        !labels.data(labels.index(0, 0), Qt::CheckStateRole).isValid() &&
        !(labels.flags(labels.index(0, 0)) & Qt::ItemIsUserCheckable) &&
        (labels.flags(labels.index(1, 0)) & Qt::ItemIsUserCheckable);
    labels.toggleActive(0);
    noCheckbox = noCheckbox && !labels.entries()[0].active &&
        labels.toJson()[0].toObject()["entryAttributes"].toString() == "NoCheckbox=\"1\"";
    if (!noCheckbox) std::fprintf(stderr, "NoCheckbox row failed\n");

    bool collapse = false, hotkeys = false, display = false, stale = false, hideChildren = false, memrecLocal = false, sharedSymbols = false, luaSymbolsInAsm = false, tableCheck = false, viewTools = false, wolfShell = false;
    {
        MainWindow main;
        QTableView* table = nullptr;
        for (auto* view : main.findChildren<QTableView*>())
            if (qobject_cast<AddressListModel*>(view->model())) table = view;
        auto* model = table ? qobject_cast<AddressListModel*>(table->model()) : nullptr;
        if (model) {
            const int g = model->createGroup("G");
            model->setHotkeyKeys(model->rowOfId(g), "Ctrl+Shift+F9");
            const int h = model->createGroup("H");
            model->setIndent(h, 1);
            const int r = model->createEntry(0xabc, ce::ValueType::Int32, "R");
            model->setValueHotkeys(model->rowOfId(r), "Ctrl+Shift+F10", {}, "1", {}, {});
            model->toggleGroupCollapse(model->rowOfId(g));
            QApplication::processEvents();   // the queued hotkey rebuild
            // Indenting into a collapsed group hides the row.
            model->indentRows({model->rowOfId(r)});
            collapse = table->isRowHidden(model->rowOfId(h)) && table->isRowHidden(model->rowOfId(r));
            model->outdentRows({model->rowOfId(r)});
            collapse = collapse && !table->isRowHidden(model->rowOfId(r));
            // The group's toggle hotkey is registered and fires once per press;
            // increase repeats while held.
            QApplication::processEvents();
            bool toggle = false, increase = false;
            for (auto* shortcut : main.findChildren<QShortcut*>()) {
                if (shortcut->key() == QKeySequence("Ctrl+Shift+F9") && !shortcut->autoRepeat()) {
                    emit shortcut->activated();
                    toggle = model->entries()[model->rowOfId(h)].active;
                }
                if (shortcut->key() == QKeySequence("Ctrl+Shift+F10")) increase = shortcut->autoRepeat();
            }
            // "wolfce --press <keys>" (a desktop's own key binding) runs the
            // same action, whatever the spelling; unknown keys do nothing.
            {
                const bool before = model->entries()[model->rowOfId(h)].active;
                const bool pressed = main.pressHotkey("ctrl+shift+f9");
                const bool switched = model->entries()[model->rowOfId(h)].active != before;
                bool done = false;
                main.handleSecondStart({"wolfce", "--press", "Ctrl+Shift+F9"}, [&] { done = true; });
                const bool back = model->entries()[model->rowOfId(h)].active == before;
                const bool unknown = !main.pressHotkey("Ctrl+Alt+F3") && !main.pressHotkey("");
                if (!(pressed && switched && done && back && unknown))
                    std::printf("press: pressed=%d switched=%d done=%d back=%d unknown=%d\n", pressed, switched, done, back, unknown);
                toggle = toggle && pressed && switched && done && back && unknown;
            }
            hotkeys = toggle && increase;

            QSettings().setValue("display/hexUpper", true);
            QSettings().setValue("display/addressWidth", 0);
            auto* settings = qobject_cast<SettingsDialog*>(main.openSettingsDialog("Display"));
            QMetaObject::invokeMethod(settings, "onApply", Qt::DirectConnection);
            display = model->data(model->index(model->rowOfId(r), 2), Qt::DisplayRole).toString() == "0x00000ABC";
            settings->close();
            QApplication::processEvents();
            QSettings().setValue("display/hexUpper", false);
            QSettings().setValue("display/addressWidth", 1);
            settings = qobject_cast<SettingsDialog*>(main.openSettingsDialog("Display"));
            QMetaObject::invokeMethod(settings, "onApply", Qt::DirectConnection);
            display = display && model->data(model->index(model->rowOfId(r), 2), Qt::DisplayRole).toString() == "0x0000000000000abc";
            settings->close();

            // CE moHideChildren: the children of an inactive entry stay hidden
            // and appear when it is activated (tables use this so a script that
            // needs symbols from its parent cannot run before the parent).
            QJsonArray hideTable;
            hideTable.append(QJsonObject{{"id", 900}, {"description", "Open"}, {"group", true},
                                         {"activateChildren", false},
                                         {"optionsXml", "<Options moHideChildren=\"1\" moDeactivateChildrenAsWell=\"1\"/>"}});
            hideTable.append(QJsonObject{{"id", 901}, {"description", "child"}, {"indent", 1},
                                         {"address", "abc"}, {"type", "4 Bytes"}});
            const bool loaded = model->fromJson(hideTable, false);
            QApplication::processEvents();
            const int open = model->rowOfId(900), child = model->rowOfId(901);
            const bool hiddenFirst = loaded && child >= 0 && table->isRowHidden(child);
            model->setData(model->index(open, 0), Qt::Checked, Qt::CheckStateRole);
            QApplication::processEvents();
            const bool shown = model->entries()[open].active && !table->isRowHidden(child);
            model->setData(model->index(open, 0), Qt::Unchecked, Qt::CheckStateRole);
            QApplication::processEvents();
            hideChildren = hiddenFirst && shown && table->isRowHidden(child);
        }
        // A hit from a watch that a manual attach ended does not replace that target.
        const quint64 watch = main.processWatch_;
        main.attachToPid(first, "manual");
        main.autoAttach(second, "late", watch);
        QApplication::processEvents();
        stale = main.windowTitle().contains("manual") && !main.windowTitle().contains("late");

        // Table > Check Table Compatibility knows the GUI's form functions.
        {
            ce::CheatTable ct;
            ce::CheatEntry e;
            e.id = 1; e.description = "Form user";
            e.autoAsmScript = "[ENABLE]\n{$lua}\nlocal f = createForm(false) f.destroy() reallyMissingFn()\n{$asm}\n[DISABLE]\n";
            ct.entries = {e};
            const QString path = QDir::temp().filePath("wolf_table_check.CT");
            ct.save(path.toStdString());
            const QString text = main.tableCheckReport(path);
            QFile::remove(path);
            tableCheck = text.contains("reallyMissingFn") && !text.contains("createForm") && text.contains("1 Lua chunks");
            // Loading the table runs the same check and counts its problems.
            tableCheck = tableCheck && main.loadTableForTest(ct) && main.lastTableCheckProblems() == 1;
            if (!tableCheck) std::printf("table check report:\n%s\n", qPrintable(text));
        }

        // Gamepad control: Back + button toggles a favorite (here the table's
        // first cheats), Back+Start turns them off; off in Settings, nothing happens.
        bool gamepad = false;
        {
            ce::CheatTable ct;
            for (int i = 1; i <= 3; ++i) {
                ce::CheatEntry e;
                e.id = i; e.description = "Pad cheat " + std::to_string(i);
                e.address = reinterpret_cast<uintptr_t>(&watched); e.type = ce::ValueType::Int32; e.value = "7";
                ct.entries.push_back(e);
            }
            if (main.loadTableForTest(ct)) {
                auto activeOf = [&](int id) {
                    for (auto* v : main.findChildren<QTableView*>())
                        if (auto* m = qobject_cast<AddressListModel*>(v->model()))
                            for (const auto& e : m->entries()) if (e.id == id) return e.active;
                    return false;
                };
                ce::gui::GamepadControl::setCheatsEnabled(false);
                main.handleGamepadCombo("Back+B");
                const bool offIgnored = !activeOf(2);
                ce::gui::GamepadControl::setCheatsEnabled(true);
                const auto ids = main.gamepadCheatIds();
                main.handleGamepadCombo("Back+B");
                const bool toggled = activeOf(2) && !activeOf(1);
                main.handleGamepadCombo("Back+Y");   // no fourth cheat: nothing happens
                main.handleGamepadCombo("Back+Start");
                const bool allOff = !activeOf(1) && !activeOf(2) && !activeOf(3);
                ce::gui::GamepadControl::setCheatsEnabled(false);
                // The in-game overlay's text file and the layer added to a launched game.
                const QString overlayFile = QDir::temp().filePath("wolfce_overlay_smoke.txt");
                qputenv("WOLFCE_OVERLAY_FILE", overlayFile.toLocal8Bit());
                ce::gui::MainWindow::setInGameOverlayEnabled(true);
                main.handleGamepadCombo("Back+A");   // cheats off: no toggle, nothing to show
                ce::gui::GamepadControl::setCheatsEnabled(true);
                main.handleGamepadCombo("Back+C");   // not a cheat combination
                main.handleGamepadCombo("Back+A");
                main.applyOverlaySettings();
                QFile shown(overlayFile);
                const QString overlayText = shown.open(QIODevice::ReadOnly) ? QString::fromUtf8(shown.readAll()) : QString();
                QProcessEnvironment env;
                env.insert("VK_INSTANCE_LAYERS", "VK_LAYER_OTHER");
                main.addOverlayEnvironment(env);
                const bool library = !ce::gui::MainWindow::overlayLayerLibrary().isEmpty();
                const bool launchEnv = !library || env.value("VK_INSTANCE_LAYERS") == "VK_LAYER_OTHER:VK_LAYER_CE_linux_overlay";
                ce::gui::MainWindow::setInGameOverlayEnabled(false);
                main.applyOverlaySettings();
                const bool overlay = overlayText.startsWith("@top-center\nWolf CE: ") && overlayText.contains("On: Pad cheat 1") &&
                                     launchEnv && !QFile::exists(overlayFile);
                ce::gui::GamepadControl::setCheatsEnabled(false);
                qunsetenv("WOLFCE_OVERLAY_FILE");
                if (!overlay) std::printf("overlay: text=[%s] library=%d env=%s\n", qPrintable(overlayText), library,
                                          qPrintable(env.value("VK_INSTANCE_LAYERS")));
                gamepad = offIgnored && ids == std::vector<int>{1, 2, 3} && toggled && allOff && overlay;
                if (!gamepad) std::printf("gamepad: off=%d ids=%zu toggled=%d allOff=%d\n", offIgnored, ids.size(), toggled, allOff);
            }
        }
        tableCheck = tableCheck && gamepad;

        // View > Value Graph samples an entry; workspaces save and restore the layout.
        {
            QTableView* view = nullptr;
            for (auto* v : main.findChildren<QTableView*>())
                if (qobject_cast<AddressListModel*>(v->model())) view = v;
            auto* m = view ? qobject_cast<AddressListModel*>(view->model()) : nullptr;
            if (m) {
                const int id = m->createEntry(0x1000, ce::ValueType::Int32, "graphed");
                main.showValueGraph(id);
                auto* graph = main.valueGraphForTest();
                if (graph) { graph->sampleNow(); graph->sampleNow(); graph->sampleNow(); }
                main.saveWorkspace("wolf-test-layout");
                const bool listed = main.workspaceNames().contains("wolf-test-layout");
                const bool loaded = main.loadWorkspace("wolf-test-layout");
                QSettings().remove("workspaces/wolf-test-layout");
                viewTools = graph && graph->sampleCount() == 3 && listed && loaded &&
                            !main.workspaceNames().contains("wolf-test-layout");
                if (!viewTools) std::printf("view tools: graph=%d samples=%zu listed=%d loaded=%d\n",
                                            graph != nullptr, graph ? graph->sampleCount() : 0, listed, loaded);
                // PE Info on a file with a version resource (the fuzz seed): its strings are listed.
                const QString seed = QFileInfo(QStringLiteral(__FILE__)).absolutePath() + "/../fuzz/corpus/pe/version-resource";
                if (QFileInfo(seed).isFile()) {
                    ce::gui::PEInfoWindow pe(nullptr);
                    pe.setAttribute(Qt::WA_DeleteOnClose, false);
                    const bool shown = pe.showFile(seed);
                    const QString text = pe.allTextForTest();
                    const bool versionListed = shown && text.contains("ProductVersion: ++UE5+Release-5.5-CL-40574608") &&
                                               text.contains("CompanyName: A Studio");
                    if (!versionListed) std::printf("PE Info version strings missing:\n%s\n", qPrintable(text));
                    viewTools = viewTools && versionListed;
                }
            }
        }

        // Wolf CE shell: switches toggle records, the command bar lists the
        // menus, the sidebar exists and the Lua console opens docked.
        {
            QTableView* view = nullptr;
            for (auto* v : main.findChildren<QTableView*>())
                if (qobject_cast<AddressListModel*>(v->model())) view = v;
            auto* m = view ? qobject_cast<AddressListModel*>(view->model()) : nullptr;
            bool switched = false;
            auto click = [](QWidget* w, QPoint at) {
                QMouseEvent press(QEvent::MouseButtonPress, at, w->mapToGlobal(at), Qt::LeftButton, Qt::LeftButton, Qt::NoModifier);
                QMouseEvent release(QEvent::MouseButtonRelease, at, w->mapToGlobal(at), Qt::LeftButton, Qt::NoButton, Qt::NoModifier);
                QApplication::sendEvent(w, &press);
                QApplication::sendEvent(w, &release);
            };
            if (m && view) {
                // A group header switches without touching the target's memory.
                const int id = m->createGroup("switch me");
                QApplication::processEvents();
                const QModelIndex cell = m->index(m->rowOfId(id), 0);
                view->scrollTo(cell);
                const QRect rect = view->visualRect(cell);
                click(view->viewport(), rect.center());
                QApplication::processEvents();
                const bool on = m->entries()[m->rowOfId(id)].active;
                QLabel* counter = nullptr;
                for (auto* l : main.findChildren<QLabel*>()) if (l->text().endsWith("active")) counter = l;
                const bool counted = counter && counter->text().startsWith(QString::number(std::count_if(
                    m->entries().begin(), m->entries().end(), [](const auto& e) { return e.active && !e.isGroup; })));
                click(view->viewport(), view->visualRect(m->index(m->rowOfId(id), 0)).center());
                QApplication::processEvents();
                switched = on && counted && !m->entries()[m->rowOfId(id)].active;
                if (!switched) std::printf("switch check: on=%d counted=%d\n", on, counted);
            }
            const auto commands = main.commandList();
            const bool palette = std::any_of(commands.begin(), commands.end(),
                                             [](const auto& c) { return c.first.contains("Pointer scan"); });
            bool sidebar = main.findChild<QWidget*>("wolfNav") != nullptr && main.findChild<QWidget*>("nav-hunt") != nullptr;
            // Pages: each one opens, and the Lua studio page hosts the console.
            bool pagesOk = true;
            for (const char* id : {"start", "game", "hunt", "pointers", "inspect", "classic"}) {
                main.showPage(id);
                QApplication::processEvents();
                pagesOk = pagesOk && main.currentPageId() == id;
            }
            main.showLuaDock();
            QApplication::processEvents();
            auto* luaPage = main.findChild<QWidget*>("page-lua");
            bool docked = main.currentPageId() == "lua" && luaPage && !luaPage->findChildren<QMainWindow*>().isEmpty();
            docked = docked && pagesOk;
            // Hunt a value drives the same scanner: an unknown-value hunt, then
            // "it stayed the same", each leaves results on the page.
            bool hunted = false;
            if (auto* hunt = main.findChild<QWidget*>("page-hunt")) {
                main.showPage("hunt");
                if (auto* edit = hunt->findChild<QLineEdit*>()) edit->clear();
                QLabel* steps = nullptr;
                for (auto* l : hunt->findChildren<QLabel*>()) if (l->text().startsWith("Step")) steps = l;
                // Find with an empty box asks for a number instead of keeping
                // every value; I Can't See a Number is the way to do that.
                main.huntFirst();
                const QString asked = steps ? steps->text() : QString();
#ifdef __SANITIZE_ADDRESS__
                // The target is a fork of this test: under ASan an unknown
                // value hunt keeps every byte of its terabytes of shadow
                // memory (tens of GiB of temporary files). Not run there.
                const QString afterFirst = QStringLiteral("Step 2, places kept"), afterNext = afterFirst;
                const bool undoReady = true;
#else
                main.huntFirst(true);
                const QString afterFirst = steps ? steps->text() : QString();
                main.huntNext(8);   // unchanged
                const QString afterNext = steps ? steps->text() : QString();
                QPushButton* undo = nullptr;
                for (auto* b : hunt->findChildren<QPushButton*>()) if (b->text() == "Undo Last Answer") undo = b;
                const bool undoReady = undo && undo->isEnabled();
#endif
                // An Any number search for a typed value (the default type).
                QString anyStep;
                if (auto* edit = hunt->findChild<QLineEdit*>()) {
                    QComboBox* type = hunt->findChild<QComboBox*>();
                    if (type) type->setCurrentIndex(0);
                    edit->setText("1");
                    main.huntFirst();
                    anyStep = steps ? steps->text() : QString();
                    if (type && type->currentText() != "Any number") anyStep.clear();
                }
                if (!anyStep.startsWith("Step")) std::printf("hunt any number: '%s'\n", qPrintable(anyStep));
                hunted = anyStep.startsWith("Step") && asked.contains("I Can't See a Number") && afterFirst.startsWith("Step 2") &&
                         afterFirst.contains("places kept") && undoReady &&
                         (afterNext.startsWith("Step 2") || afterNext.startsWith("Step 3"));
                if (!hunted) std::printf("hunt check: asked='%s' first='%s' next='%s' undo=%d\n", qPrintable(asked),
                                         qPrintable(afterFirst), qPrintable(afterNext), (int)undoReady);
            }
            docked = docked && hunted;
            main.showPage("classic");
            // Automation: a table imported into the tables folder is found for
            // a game whose process it names; start at login writes an autostart
            // entry; a trusted table gets its saved cheats back.
            bool automation = false;
            {
                const QString src = QDir::temp().filePath("wolf_auto_test.CT");
                ce::CheatTable ct;
                ce::CheatEntry open;
                open.id = 1; open.description = "Open wolfgame.exe";
                open.autoAsmScript = "[ENABLE]\n[DISABLE]\n";
                ce::CheatEntry god;
                god.id = 2; god.description = "God Mode (player)";
                god.autoAsmScript = "[ENABLE]\n[DISABLE]\n";
                // A heading that hides its cheat while off (the Bloodborne
                // table's "Scripts"), and a cheat under it.
                ce::CheatEntry scripts;
                scripts.id = 3; scripts.description = "Scripts"; scripts.isGroup = true;
                scripts.activateChildren = false; scripts.deactivateChildren = false;
                scripts.optionsXml = "<Options moHideChildren=\"1\"/>";
                ce::CheatEntry stamina;
                stamina.id = 4; stamina.description = "Infinite Stamina";
                stamina.autoAsmScript = "[ENABLE]\n[DISABLE]\n";
                scripts.childIds = {4};
                stamina.parentId = 3;
                ct.entries = {open, god, scripts, stamina};
                ct.save(src.toStdString());
                const QString imported = MainWindow::importTable(src);
                // The same table again: no second copy, and one entry in lists.
                const bool oneCopy = MainWindow::importTable(src) == imported;
                const bool unique = MainWindow::withoutDuplicateTables({imported, src}) == QStringList{imported};
                // A copy made for Proton: preferred for the Windows game, not
                // for a native one of the same name.
                const QString protonCopy = MainWindow::tablesFolder() + "/wolf_auto_test (Proton).CT";
                QFile::remove(protonCopy);
                QFile::copy(imported, protonCopy);
                {
                    QFile f(protonCopy);   // a different file, not a duplicate of the import
                    if (f.open(QIODevice::Append)) f.write("<!-- Proton -->\n");
                }
                const bool protonPreferred = main.tableForGameForTest("steam-1234", "wolfgame.exe") == protonCopy &&
                                             main.tableForGameForTest("exe-wolfgame", "wolfgame") == imported;
                QFile::remove(protonCopy);
                if (!protonPreferred) std::printf("automation: Proton copy not chosen as expected\n");
                QFile::remove(src);
                const bool named = MainWindow::tableNamingProcess("wolfgame") == imported &&
                                   MainWindow::tableNamingProcess("bash").isEmpty();
                const bool inFolder = !imported.isEmpty() && imported.startsWith(MainWindow::tablesFolder()) && QFile::exists(imported);
                // The Start page lists it under Your tables.
                main.showPage("start");
                main.refreshStartPageForTest();
                // The picker's popup lists it, and searching narrows the list.
                bool listed = false;
                main.openTablePickerForTest();
                QApplication::processEvents();
                if (auto* list = main.findChild<QListWidget*>("tablePickerList")) {
                    for (int i = 0; i < list->count(); ++i)
                        if (list->item(i)->data(Qt::UserRole).toString() == QFileInfo(imported).absoluteFilePath()) listed = true;
                    if (auto* search = main.findChild<QLineEdit*>("tablePickerSearch")) {
                        search->setText("zzz-no-such-table");
                        int visible = 0;
                        for (int i = 0; i < list->count(); ++i) visible += list->item(i)->isHidden() ? 0 : 1;
                        listed = listed && visible == 0;
                    }
                    if (auto* popup = main.findChild<QWidget*>("tablePickerPopup")) popup->close();
                }
                if (!listed) std::printf("automation: imported table missing from Your tables\n");
                const bool matchedByText = main.tableForGameForTest("exe-wolfgame", "wolfgame") == imported;
                // A table whose text names no process but whose file has the
                // game's name (ARISTOS.CT for ARISTOS.exe) is that game's.
                const QString byName = MainWindow::tablesFolder() + "/Wolfnamed (Proton).CT";
                {
                    QFile f(byName);
                    if (f.open(QIODevice::WriteOnly))
                        f.write("<?xml version=\"1.0\"?>\n<CheatTable><CheatEntries/></CheatTable>\n");
                }
                const bool matchedByName = main.tableForGameForTest("exe-wolfnamed.exe", "WolfNamed.exe") == byName &&
                                           main.tableForGameForTest("exe-wolfname.exe", "wolfname.exe") != byName;
                QFile::remove(byName);
                if (!matchedByName) std::printf("automation: a table named like the game was not chosen for it\n");
                const bool matched = matchedByText && matchedByName;
                main.setTableTrusted(imported, true);
                const bool trusted = main.tableTrusted(imported);
                main.setStartAtLogin(true);
                QFile autostart(QDir(QString::fromLocal8Bit(qgetenv("XDG_CONFIG_HOME"))).filePath("autostart/wolf-ce.desktop"));
                const bool login = main.startsAtLogin() && autostart.open(QIODevice::ReadOnly) && autostart.readAll().contains("--tray");
                main.setStartAtLogin(false);
                const bool loginOff = !main.startsAtLogin();
                // Save and restore: turn God Mode on, save, turn it off, restore.
                main.loadTableFromPath(imported);
                QApplication::processEvents();
                // Loading it while another game is attached does not make it
                // that game's table (it names wolfgame.exe, not this one).
                bool notPaired = true;
                {
                    QSettings settings;
                    settings.beginGroup("games");
                    for (const QString& key : settings.childGroups())
                        if (settings.value(key + "/table").toString() == QFileInfo(imported).absoluteFilePath()) notPaired = false;
                }
                bool restored = false, favorite = false;
                if (m && main.currentTablePathForTest() == QFileInfo(imported).absoluteFilePath()) {
                    const int row = m->rowOfId(2);
                    m->setData(m->index(row, 0), Qt::Checked, Qt::CheckStateRole);
                    main.saveActiveCheatsForTest();
                    m->setData(m->index(m->rowOfId(2), 0), Qt::Unchecked, Qt::CheckStateRole);
                    main.restoreCheats();
                    restored = m->entries()[m->rowOfId(2)].active;
                    // Favorites win over what was on, and need no trust tick.
                    main.setTableTrusted(imported, false);
                    main.setFavoriteCheat(imported, 1, true);
                    m->setData(m->index(m->rowOfId(2), 0), Qt::Unchecked, Qt::CheckStateRole);
                    main.restoreCheats();
                    favorite = m->entries()[m->rowOfId(1)].active && !m->entries()[m->rowOfId(2)].active &&
                               main.favoriteCheats(imported) == QStringList{"1"};
                    m->setData(m->index(m->rowOfId(1), 0), Qt::Unchecked, Qt::CheckStateRole);
                    main.setFavoriteCheat(imported, 1, false);
                    // A favorite under a hiding heading: the heading goes on too.
                    main.setFavoriteCheat(imported, 4, true);
                    main.restoreCheats();
                    favorite = favorite && m->rowOfId(4) >= 0 && m->entries()[m->rowOfId(4)].active &&
                               m->entries()[m->rowOfId(3)].active;
                    main.setFavoriteCheat(imported, 4, false);
                }
                // Attaching to another game whose table is in the folder: the open
                // table (made for wolfgame) gives way to that game's own.
                bool switchedTable = false;
                {
                    ce::CheatTable other;
                    ce::CheatEntry e;
                    e.id = 1; e.description = "For wolfattachgame.exe";
                    e.autoAsmScript = "[ENABLE]\n[DISABLE]\n";
                    other.entries = {e};
                    const QString otherPath = MainWindow::tablesFolder() + "/wolf_attach_test.CT";
                    other.save(otherPath.toStdString());
                    const QString before = main.currentTablePathForTest();
                    main.attachToPid(second, "wolfattachgame");
                    for (int i = 0; i < 20; ++i) { QApplication::processEvents(); QThread::msleep(30); }
                    switchedTable = before == QFileInfo(imported).absoluteFilePath() &&
                                    main.currentTablePathForTest() == QFileInfo(otherPath).absoluteFilePath();
                    if (!switchedTable)
                        std::printf("automation: attach kept %s instead of the game's table\n", qPrintable(main.currentTablePathForTest()));
                    main.attachToPid(first, "manual");
                    for (int i = 0; i < 20; ++i) { QApplication::processEvents(); QThread::msleep(30); }
                    QFile::remove(otherPath);
                }
                // Cheats for another game (a program this one does not have) are
                // set aside on the Game page, with what they need.
                bool otherGames = false;
                {
                    ce::CheatTable mixed;
                    ce::CheatEntry here, there, under, plain;
                    here.id = 1; here.description = "Here"; here.autoAsmScript = "[ENABLE]\nlibc.so.6+10:\n  nop\n[DISABLE]\n";
                    there.id = 2; there.description = "There"; there.autoAsmScript = "[ENABLE]\naobscanmodule(a,Nope-Win64-Shipping.exe,90)\n[DISABLE]\n";
                    there.childIds = {3};
                    under.id = 3; under.parentId = 2; under.description = "Under it"; under.addressString = "Dax+10";
                    plain.id = 4; plain.description = "Plain"; plain.addressString = "1000";
                    // A program named in a message is not one the script needs (a
                    // Bloodborne table's Open script: its whole table was set aside).
                    ce::CheatEntry prose;
                    prose.id = 5; prose.description = "Open";
                    prose.autoAsmScript = "[ENABLE]\n{$lua}\nif not readInteger(0x1000) then\n"
                                          "  error(\"Game not found. Attach to Other-Port.exe (game 1.09).\")\nend\n{$asm}\n[DISABLE]\n";
                    mixed.entries = {here, there, under, plain, prose};
                    if (main.loadTableForTest(mixed)) {
                        QStringList missing;
                        const auto ids = main.cheatsForOtherGames(&missing);
                        otherGames = ids == std::set<int>{2, 3} && missing == QStringList{"Nope-Win64-Shipping.exe"};
                        main.showPage("game");
                        main.rebuildGamePageForTest();
                        bool noted = false;
                        for (auto* l : main.findChildren<QLabel*>())
                            if (l->text().contains("Nope-Win64-Shipping.exe") && l->text().contains("another game")) noted = true;
                        // A value card has a Freeze switch (the table editor's Active box)
                        // and a Watch button for the sidebar; "Pin" was taken for freezing.
                        bool freezeSwitch = false, watchButton = false;
                        for (auto* b : main.findChildren<QAbstractButton*>()) {
                            if (b->accessibleName() == "Freeze Plain" && b->isCheckable() && !b->isChecked()) freezeSwitch = true;
                            if (b->accessibleName() == "Watch Plain in the sidebar" && b->text() == "Watch") watchButton = true;
                        }
                        if (!freezeSwitch || !watchButton) std::printf("value card: freeze=%d watch=%d\n", freezeSwitch, watchButton);
                        noted = noted && freezeSwitch && watchButton;
                        // Find tables online: the banner offers it, named for the attached program.
                        const bool findTables = main.findChild<QPushButton*>("findTablesOnline") != nullptr &&
                                                !main.tableSearchGameName().isEmpty() &&
                                                main.findChild<QPushButton*>("createCheatWithAi") != nullptr &&
                                                main.findChild<QLineEdit*>("cheatWish") != nullptr;
                        // Steam Deck view: the cheats as big tiles that switch them.
                        main.setDeckView(true);
                        bool deckTiles = false;
                        for (auto* tile : main.findChildren<QPushButton*>("deckTile"))
                            if (tile->text() == "Here" && tile->isCheckable() && !tile->isChecked()) deckTiles = true;
                        if (const QByteArray dir = qgetenv("WOLFCE_DECK_SCREENSHOT"); !dir.isEmpty()) {
                            main.resize(1280, 800);
                            for (int i = 0; i < 10; ++i) { QApplication::processEvents(); QThread::msleep(5); }
                            main.grab().save(QString::fromLocal8Bit(dir));
                        }
                        main.setDeckView(false);
                        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);   // the old tiles go
                        const bool deckOff = main.findChildren<QPushButton*>("deckTile").isEmpty();
                        if (!deckTiles || !deckOff) std::printf("deck view: tiles=%d off=%d\n", deckTiles, deckOff);
                        otherGames = otherGames && noted && findTables && deckTiles && deckOff;
                        if (!otherGames) std::printf("other games: ids=%zu missing=%s noted=%d findTables=%d (%s)\n", ids.size(),
                                                     qPrintable(missing.join(",")), noted, findTables, qPrintable(main.tableSearchGameName()));
                    }
                }
                // The table against this game version: a pattern that is in the
                // program (its ELF header) and one that is not.
                bool buildChecked = false;
                {
                    ce::CheatTable patterns;
                    ce::CheatEntry ok, gone;
                    ok.id = 1; ok.description = "Still works";
                    ok.autoAsmScript = "[ENABLE]\naobscanmodule(a,gui_lifecycle_smoke,7F 45 4C 46)\n[DISABLE]\n";
                    gone.id = 2; gone.description = "Broken by an update";
                    gone.autoAsmScript = "[ENABLE]\naobscanmodule(b,gui_lifecycle_smoke,DE AD BE EF 01 23 45 67 89 AB CD EF 13 57)\n[DISABLE]\n";
                    patterns.entries = {ok, gone};
                    const QString path = MainWindow::tablesFolder() + "/wolf_build_test.CT";
                    patterns.save(path.toStdString());
                    main.loadTableFromPath(path);
                    main.checkTableForGameBuild(true);
                    for (int i = 0; i < 1500 && main.buildCheckForTest().running; ++i) { QApplication::processEvents(); QThread::msleep(20); }
                    const auto first = main.buildCheckForTest();
                    main.checkTableForGameBuild(false);   // the same build: the kept result, no scan
                    const auto again = main.buildCheckForTest();
                    // A result that came with a shared table (another PC's build id) is no game update;
                    // an older result of this PC is one.
                    bool sharedOk = false;
                    {
                        const QString key = "tables/" + ce::gui::tableSettingsKey(path) + "/build/" + first.program;
                        auto recheck = [&] {
                            main.checkTableForGameBuild(true);
                            for (int i = 0; i < 1500 && main.buildCheckForTest().running; ++i) { QApplication::processEvents(); QThread::msleep(20); }
                            for (int i = 0; i < 10; ++i) QApplication::processEvents();
                            return main.buildCheckForTest();
                        };
                        QSettings s;
                        s.setValue(key + "/id", "another-pc-build");
                        s.setValue(key + "/shared", true);
                        const auto fromShared = recheck();
                        const bool cleared = !QSettings().contains(key + "/shared");
                        QSettings().setValue(key + "/id", "this-pc-older-build");
                        const auto fromOwn = recheck();
                        sharedOk = !fromShared.updated && cleared && fromOwn.updated && fromOwn.buildId == first.buildId;
                        if (!sharedOk) std::printf("shared table check: shared.updated=%d cleared=%d own.updated=%d\n",
                                                   fromShared.updated, cleared, fromOwn.updated);
                    }
                    // A broken cheat: the Game page offers a repaired copy, whose review lists what was found.
                    main.showPage("game");
                    main.rebuildGamePageForTest();
                    const bool offered = main.findChild<QPushButton*>("repairTableCopy") != nullptr;
                    QString reviewed;
                    QTimer::singleShot(200, [&reviewed]() {
                        for (auto* w : QApplication::topLevelWidgets())
                            if (auto* d = qobject_cast<QDialog*>(w); d && d->isVisible() && d->windowTitle() == "Repair a Copy") {
                                if (auto* text = d->findChild<QPlainTextEdit*>()) reviewed = text->toPlainText();
                                d->reject();
                            }
                    });
                    ce::TableRepair repair;
                    repair.needsHandFix = {"'Broken by an update': the code that 'b' looks for is not in this version of the game."};
                    main.showTableRepair(repair);
                    const bool repairListed = offered && reviewed.contains("Not repaired") && reviewed.contains("Broken by an update");
                    // After a game update: a copy that was checked whole on the running build is
                    // the table opened for the game, in place of the remembered, broken original.
                    bool follows = false;
                    {
                        ce::CheatTable whole = patterns;
                        whole.entries = {ok};
                        whole.comment = "A repaired copy for gui_lifecycle_smoke.exe";
                        const QString copy = MainWindow::tablesFolder() + "/wolf_build_test (1.0).CT";
                        whole.save(copy.toStdString());
                        QSettings s;
                        s.setValue("games/exe-wolffollow/table", QFileInfo(path).absoluteFilePath());
                        s.setValue("games/exe-wolffollow/confirmed", true);
                        const bool before = main.tableForGameForTest("exe-wolffollow", "gui_lifecycle_smoke") == QFileInfo(path).absoluteFilePath();
                        const QString at = "tables/" + ce::gui::tableSettingsKey(copy) + "/build/" + first.program;
                        s.setValue(at + "/id", first.buildId);
                        s.setValue(at + "/broken", QStringList());
                        const QString picked = main.tableForGameForTest("exe-wolffollow", "gui_lifecycle_smoke");
                        follows = before && QFileInfo(picked).absoluteFilePath() == QFileInfo(copy).absoluteFilePath() &&
                                  !first.broken.isEmpty();
                        if (!follows) std::printf("table follows build: before=%d picked=%s broken=%d\n", before, qPrintable(picked),
                                                  static_cast<int>(first.broken.size()));
                        s.remove("tables/" + ce::gui::tableSettingsKey(copy));
                        s.remove("games/exe-wolffollow");
                        QFile::remove(copy);
                    }
                    const bool repairShown = repairListed && follows;
                    // A table's hooks for a newly opened process: MainForm.OnProcessOpened(pid, handle, caption) and onOpenProcess(pid).
                    bool processHooksOk = false;
                    {
                        auto& lua = main.luaEngineForTest();
                        const std::string hookError = lua.execute(
                            "wolfOpened='' MainForm.OnProcessOpened=function(pid, handle, caption) wolfOpened=wolfOpened..'form'..pid..caption end "
                            "function onOpenProcess(pid) wolfOpened=wolfOpened..'global' end "
                            "assert(type(MainForm.OnProcessOpened)=='function', 'reads back')");
                        lua.notifyProcessOpened("game");
                        const std::string seen = lua.evalToString("return wolfOpened").value_or("");
                        const std::string pidText = lua.process() ? std::to_string(lua.process()->pid()) : std::string("?");
                        const bool hooked = hookError.empty() && seen == "globalform" + pidText + "game";
                        lua.execute("MainForm.OnProcessOpened=nil onOpenProcess=nil");
                        const bool cleared = lua.execute("assert(MainForm.OnProcessOpened==nil)").empty();
                        processHooksOk = hooked && cleared;
                        if (!processHooksOk) std::printf("process hooks: %s (%s)\n", hookError.c_str(), lua.evalToString("return wolfOpened").value_or("?").c_str());
                    }
                    // One table for several game versions: the broken cheat keeps a second
                    // script that finds its code in this "game", and takes it when the table
                    // meets the game. The repair's review offers to keep the earlier scripts,
                    // and after an update the repair is offered at once.
                    bool versionsOk = false;
                    {
                        const std::string fits = "[ENABLE]\naobscanmodule(b,gui_lifecycle_smoke,7F 45 4C 46)\n[DISABLE]\n";
                        ce::CheatTable versions = patterns, other = patterns;
                        other.entries[1].autoAsmScript = fits;
                        const size_t kept = ce::keepScriptVersions(versions, other, "1.0", "2.0");
                        const QString versioned = MainWindow::tablesFolder() + "/wolf_versions_test.CT";
                        versions.save(versioned.toStdString());
                        main.loadTableFromPath(versioned);
                        main.checkTableForGameBuild(true);
                        for (int i = 0; i < 1500 && main.buildCheckForTest().running; ++i) { QApplication::processEvents(); QThread::msleep(20); }
                        for (int i = 0; i < 10; ++i) QApplication::processEvents();
                        const ce::CheatTable now = main.tableForTest();
                        const auto keptNow = ce::tableScriptVersions(now);
                        std::string script;
                        for (const auto& e : now.entries) if (e.description == "Broken by an update") script = e.autoAsmScript;
                        const bool took = kept == 1 && script == fits && main.buildCheckForTest().broken.isEmpty() && keptNow.size() == 1 &&
                                          keptNow[0].current == "1.0" && keptNow[0].others.size() == 1 && keptNow[0].others[0].label == "2.0" &&
                                          main.statusBar()->currentMessage().contains("1.0");
                        // The review of a repair that changed a script: the choice to keep the earlier one.
                        bool choice = false;
                        QTimer::singleShot(200, [&choice]() {
                            for (auto* w : QApplication::topLevelWidgets())
                                if (auto* d = qobject_cast<QDialog*>(w); d && d->isVisible() && d->windowTitle() == "Repair a Copy") {
                                    if (auto* box = d->findChild<QCheckBox*>()) choice = box->isChecked() && box->text().contains("both game versions");
                                    d->reject();
                                }
                        });
                        ce::TableRepair changed;
                        changed.table = now;
                        for (auto& e : changed.table.entries)
                            if (e.description == "Still works") e.autoAsmScript = "[ENABLE]\naobscanmodule(a,gui_lifecycle_smoke,7F 45 4C 46 02)\n[DISABLE]\n";
                        changed.changes.push_back({1, "Still works", "pattern", "a", "7F 45 4C 46", "7F 45 4C 46 02"});
                        main.showTableRepair(changed);
                        // The offer after an update: not in the way, with the repair one click away.
                        main.offerTableRepairForTest(1, 2);
                        bool offeredNow = false;
                        for (auto* w : QApplication::topLevelWidgets())
                            if (auto* box = qobject_cast<QMessageBox*>(w); box && box->isVisible() && box->windowTitle() == "The game was updated") {
                                bool button = false;
                                for (auto* b : box->buttons()) button = button || b->text() == "Repair a Copy...";
                                offeredNow = !box->isModal() && button && box->text().contains("2 cheat");
                                box->close();
                            }
                        versionsOk = took && choice && offeredNow;
                        if (!versionsOk) std::printf("script versions: kept=%zu took=%d choice=%d offered=%d broken=%d status=%s\n", kept, took, choice, offeredNow,
                                                     static_cast<int>(main.buildCheckForTest().broken.size()), qPrintable(main.statusBar()->currentMessage()));
                        QSettings().remove("tables/" + ce::gui::tableSettingsKey(versioned));
                        QFile::remove(versioned);
                        main.loadTableFromPath(path);
                    }
                    if (!repairListed) std::printf("repair: offered=%d reviewed=%s\n", offered, qPrintable(reviewed));
                    // In a narrow window the Game page wraps (the cheat picks, the table
                    // options, the long program line) instead of scrolling sideways.
                    bool narrowOk = false;
                    {
                        const QSize before = main.size();
                        main.resize(720, 640);
                        main.rebuildGamePageForTest();
                        for (int i = 0; i < 5; ++i) QApplication::processEvents();
                        int widest = -1;
                        if (auto* page = main.findChild<QWidget*>("page-game"))
                            for (auto* area : page->findChildren<QScrollArea*>())
                                widest = std::max(widest, area->horizontalScrollBar()->maximum());
                        narrowOk = widest == 0;
                        if (!narrowOk) std::printf("narrow Game page scrolls sideways by %d px\n", widest);
                        main.resize(before);
                        main.rebuildGamePageForTest();
                    }
                    // A table paired with another game says so, and Close table closes it
                    // (an unsaved-changes question, if any, answered "without saving").
                    bool otherGameOk = false;
                    {
                        const QString abs = QFileInfo(path).absoluteFilePath();
                        QSettings().setValue("games/steam-424242/table", abs);
                        main.rebuildGamePageForTest();
                        auto* note = main.findChild<QLabel*>("tableForAnotherGame");
                        auto* close = main.findChild<QPushButton*>("closeTableButton");
                        QTimer::singleShot(200, []() {
                            for (auto* w : QApplication::topLevelWidgets())
                                if (auto* box = qobject_cast<QMessageBox*>(w); box && box->isVisible())
                                    if (auto* discard = box->button(QMessageBox::Discard)) discard->click();
                        });
                        if (close) close->click();
                        for (int i = 0; i < 5; ++i) QApplication::processEvents();
                        otherGameOk = note && note->text().contains("another game") && close &&
                                      main.currentTablePathForTest().isEmpty() &&
                                      main.findChild<ce::gui::AddressListModel*>()->entries().empty();
                        QSettings().remove("games/steam-424242");
                        if (!otherGameOk) std::printf("other game: note=%d close=%d path=%s\n", note != nullptr, close != nullptr,
                                                      qPrintable(main.currentTablePathForTest()));
                        main.loadTableFromPath(path);
                    }
                    // Saved as .wce, the table carries the result.
                    const QString wcePath = MainWindow::tablesFolder() + "/wolf_build_test.wce";
                    main.saveTableToPath(wcePath);
                    QFile wf(wcePath);
                    const QByteArray wce = wf.open(QIODevice::ReadOnly) ? wf.readAll() : QByteArray();
                    wf.close();
                    QFile::remove(wcePath);
                    buildChecked = !first.running && first.patterns == 2 && first.broken == QStringList{"Broken by an update"} &&
                                   first.repairable == 0 && again.repairable == 0 &&   // the made-up pattern is nowhere near any code
                                   !again.running && again.broken == first.broken && again.buildId == first.buildId &&
                                   wce.contains("\"checks\"") && wce.contains("Broken by an update") && repairShown && versionsOk && processHooksOk && narrowOk &&
                                   otherGameOk && sharedOk;
                    if (!buildChecked)
                        std::printf("build check: running=%d patterns=%d broken=%s program=%s\n", first.running, first.patterns,
                                    qPrintable(first.broken.join(",")), qPrintable(first.program));
                    QFile::remove(path);
                }
                // Share Table reviews the copy; a trainer opens as only the Game page and leaves on request.
                bool trainerOk = false;
                {
                    ce::CheatTable tt;
                    ce::CheatEntry c; c.id = 1; c.description = "Trainer cheat"; c.addressString = "10"; c.hotkeyKeys = "F5";
                    tt.entries = {c};
                    main.loadTableForTest(tt);
                    QString review;
                    QTimer::singleShot(200, [&review]() {
                        for (auto* w : QApplication::topLevelWidgets())
                            if (auto* d = qobject_cast<QDialog*>(w); d && d->isVisible() && d->windowTitle() == "Share Table") {
                                if (auto* text = d->findChild<QPlainTextEdit*>("shareSummary")) review = text->toPlainText();
                                d->reject();
                            }
                    });
                    main.onShareTable();
                    ce::TrainerOptions options;
                    options.title = "Smoke";
                    options.cheats = {1};
                    options.programs = {"wolfce-no-such-game"};
                    options.author = "smoke";
                    const auto pkg = ce::makeTrainer(tt, {}, options);
                    const QString dir = MainWindow::tablesFolder() + "/smoke-trainer";
                    QDir().mkpath(dir);
                    { QFile outside(MainWindow::tablesFolder() + "/smoke-outside.txt"); outside.open(QIODevice::WriteOnly); outside.write("x"); }
                    { QFile inside(dir + "/inside.txt"); inside.open(QIODevice::WriteOnly); inside.write("x"); }
                    std::string error;
                    auto key = ce::sign::generate();
                    const bool written = ce::saveTrainer((dir + "/Smoke.wce").toStdString(), pkg, key ? &key->secretKey : nullptr, &error);
                    const bool isTrainer = MainWindow::isTrainerFile(dir + "/Smoke.wce") && !MainWindow::isTrainerFile(dir + "/inside.txt");
                    const QString report = main.checkTrainerReport(dir + "/Smoke.wce");
                    main.startTrainer(dir + "/Smoke.wce");
                    QApplication::processEvents();
                    auto* nav = main.findChild<QFrame*>("wolfNav");
                    auto* signerLabel = main.findChild<QLabel*>("trainerSigner");
                    // Its Lua reads only its own folder.
                    const std::string readOutside = main.luaEngineForTest().execute(
                        "local f = io.open('" + (MainWindow::tablesFolder() + "/smoke-outside.txt").toStdString() + "') if f then f:close() end");
                    const std::string readInside = main.luaEngineForTest().execute(
                        "local f = assert(io.open('" + (dir + "/inside.txt").toStdString() + "')) f:close()");
                    const bool inTrainer = main.inTrainerMode() && nav && nav->isHidden() && main.menuBar()->isHidden() &&
                                           main.currentPageId() == "game" && main.windowTitle().startsWith("Smoke Trainer") &&
                                           main.findChild<QPushButton*>("leaveTrainer") != nullptr &&
                                           readOutside.find("own folder") != std::string::npos && readInside.empty() &&
                                           (!key || (signerLabel && signerLabel->text().contains("Signed by key") &&
                                                     report.contains("Signed and unchanged")));
                    main.leaveTrainerMode();
                    const std::string readAfter = main.luaEngineForTest().execute(
                        "local f = io.open('" + (MainWindow::tablesFolder() + "/smoke-outside.txt").toStdString() + "') if f then f:close() end");
                    const bool left = !main.inTrainerMode() && !nav->isHidden() && !main.menuBar()->isHidden() && readAfter.empty();
                    QDir(dir).removeRecursively();
                    QFile::remove(MainWindow::tablesFolder() + "/smoke-outside.txt");
                    trainerOk = review.contains("1 cheat(s)") && written && isTrainer && inTrainer && left;
                    if (!trainerOk)
                        std::printf("trainer: review=%s written=%d isTrainer=%d inTrainer=%d left=%d title=%s outside=%s inside=%s report=%s\n",
                                    qPrintable(review), written, isTrainer, inTrainer, left, qPrintable(main.windowTitle()),
                                    readOutside.c_str(), readInside.c_str(), qPrintable(report));
                }
                // File > Convert to Wolf CE Table (.wce)...: the dialog explains the
                // two formats; Convert writes the .wce beside the .CT with the
                // table's favorites inside, opens it, and leaves the .CT alone.
                bool convertOk = false;
                {
                    ce::CheatTable ct;
                    ce::CheatEntry c; c.id = 1; c.description = "Converted cheat"; c.addressString = "10";
                    ct.entries = {c};
                    main.loadTableForTest(ct);
                    const QString ctPath = QFileInfo(MainWindow::tablesFolder() + "/wolf_convert_test.CT").absoluteFilePath();
                    const QString wcePath = QFileInfo(MainWindow::tablesFolder() + "/wolf_convert_test.wce").absoluteFilePath();
                    QFile::remove(wcePath);
                    const bool saved = main.saveTableToPath(ctPath);
                    main.setFavoriteCheat(ctPath, 1, true);
                    bool explained = false;
                    QTimer::singleShot(200, [&explained]() {
                        for (auto* w : QApplication::topLevelWidgets())
                            if (auto* d = qobject_cast<QDialog*>(w); d && d->isVisible() && d->windowTitle() == "Convert to Wolf CE Table") {
                                auto* text = d->findChild<QLabel*>("wceExplanation");
                                auto* convert = d->findChild<QPushButton*>("convertToWce");
                                explained = text && text->text().contains("presets and favorites") &&
                                            text->text().contains("Cheat Engine cannot open a .wce") && convert && convert->isEnabled();
                                if (const char* shot = std::getenv("WOLFCE_CONVERT_DIALOG_SHOT")) d->grab().save(shot);
                                if (convert && convert->isEnabled()) convert->click(); else d->reject();
                            }
                    });
                    main.onConvertToWce();
                    QFile wf(wcePath);
                    const QByteArray wce = wf.open(QIODevice::ReadOnly) ? wf.readAll() : QByteArray();
                    wf.close();
                    QString again;
                    const bool refusedTwice = !main.convertTableToWce(nullptr, &again) && again.contains("already");
                    convertOk = saved && explained && wce.contains("Converted cheat") && wce.contains("\"favorites\"") &&
                                main.currentTablePathForTest() == wcePath && QFile::exists(ctPath) &&
                                main.favoriteCheats(wcePath).contains("1") && refusedTwice;
                    if (!convertOk)
                        std::printf("convert: saved=%d explained=%d wce=%d path=%s ct=%d again=%s\n", saved, explained, int(wce.size()),
                                    qPrintable(main.currentTablePathForTest()), QFile::exists(ctPath), qPrintable(again));
                    main.setFavoriteCheat(ctPath, 1, false);
                    main.setFavoriteCheat(wcePath, 1, false);
                    QFile::remove(ctPath);
                    QFile::remove(wcePath);
                }
                // CE main window parts table scripts use (compact view, themes):
                // stand-ins that take settings and never appear; close callbacks.
                bool mainParts = false;
                {
                    const std::string err = main.luaEngineForTest().execute(
                        "local mf = getMainForm() mf.Splitter1.Visible = false mf.Panel5.Visible = true "
                        "mf.Foundlist3.Color = 0x202020 assert(mf.Foundlist3.Color == 0x202020, 'color kept') "
                        "assert(mf.NoSuchPart == nil, 'unknown names stay nil') "
                        "local f = createForm(false) local hits = 0 "
                        "local tok = f.registerCloseCallback(function() hits = hits + 1 end) "
                        "local tok2 = f.registerCloseCallback(function() hits = hits + 10 end) "
                        "f.unregisterCloseCallback(tok2) f.show() f.close() assert(hits == 1, 'close callbacks: ' .. hits)");
                    QWidget* holder = main.findChild<QWidget*>("ceMainFormStandIns");
                    QWidget* panel = holder ? holder->findChild<QWidget*>("Panel5") : nullptr;
                    mainParts = err.empty() && holder && !holder->isVisible() && panel && !panel->isVisible();
                    if (!mainParts) std::printf("main form parts: %s holder=%d\n", err.c_str(), holder != nullptr);
                }
                // Pointer records that cannot be read now are listed; plain ones are not.
                bool lostPointers = false;
                {
                    ce::CheatTable lt;
                    ce::CheatEntry lost, plain;
                    lost.id = 1; lost.description = "Lost pointer"; lost.addressString = "10"; lost.offsets = {0x8};
                    lost.type = ce::ValueType::Int32;
                    plain.id = 2; plain.description = "Plain value"; plain.address = reinterpret_cast<uintptr_t>(&watched);
                    plain.type = ce::ValueType::Int32;
                    lt.entries = {lost, plain};
                    if (main.loadTableForTest(lt)) {
                        for (int i = 0; i < 40; ++i) { QApplication::processEvents(); QThread::msleep(25); }
                        const QStringList found = main.unresolvedPointerRecords();
                        lostPointers = found == QStringList{"Lost pointer"};
                        if (!lostPointers) std::printf("lost pointers: %s\n", qPrintable(found.join(",")));
                    }
                }
                // Presets: saved from what is on, applied exactly, stepped through,
                // and kept in a .wce.
                bool presetsOk = false;
                {
                    ce::CheatTable pt;
                    for (int i = 1; i <= 3; ++i) {
                        ce::CheatEntry e;
                        e.id = i; e.description = "Preset cheat " + std::to_string(i);
                        e.address = reinterpret_cast<uintptr_t>(&watched); e.type = ce::ValueType::Int32; e.value = "5";
                        pt.entries.push_back(e);
                    }
                    const QString path = MainWindow::tablesFolder() + "/wolf_preset_test.CT";
                    pt.save(path.toStdString());
                    main.loadTableFromPath(path);
                    auto on = [&](int id) { return m && m->rowOfId(id) >= 0 && m->entries()[m->rowOfId(id)].active; };
                    if (m) {
                        m->setActive(1, true); m->setActive(2, true);
                        const bool savedA = main.saveCurrentAsPreset("Boss fight");
                        m->setActive(1, false); m->setActive(2, false); m->setActive(3, true);
                        const bool savedB = main.saveCurrentAsPreset("Farming");
                        main.applyPreset("Boss fight");
                        const bool a = on(1) && on(2) && !on(3);
                        main.applyNextPreset(1);
                        const bool b = !on(1) && !on(2) && on(3);
                        const QString wcePath = MainWindow::tablesFolder() + "/wolf_preset_test.wce";
                        main.saveTableToPath(wcePath);
                        QFile f(wcePath);
                        const bool inWce = f.open(QIODevice::ReadOnly) && f.readAll().contains("\"Boss fight\"");
                        f.close();
                        presetsOk = savedA && savedB && a && b && inWce && main.tablePresets(path).size() == 2;
                        if (!presetsOk) std::printf("presets: saved=%d%d a=%d b=%d wce=%d count=%zu\n", savedA, savedB, a, b, inWce,
                                                    main.tablePresets(path).size());
                        main.deletePreset("Boss fight");
                        main.deletePreset("Farming");
                        m->setActive(3, false);
                        QFile::remove(wcePath);
                    }
                    QFile::remove(path);
                }
                // Save as Wolf CE's own .wce and open it again: the cheats and the
                // table's favorite come back.
                bool wceTable = false;
                {
                    main.loadTableFromPath(imported);
                    const int before = m ? static_cast<int>(m->entries().size()) : -1;
                    main.setFavoriteCheat(imported, 2, true);
                    const QString wcePath = MainWindow::tablesFolder() + "/wolf_auto_test.wce";
                    const bool saved = main.saveTableToPath(wcePath);
                    main.setFavoriteCheat(imported, 2, false);
                    QFile f(wcePath);
                    const bool isWce = f.open(QIODevice::ReadOnly) && f.read(200).contains("\"wolfce-table\"");
                    f.close();
                    main.loadTableFromPath(wcePath);
                    wceTable = saved && isWce && m && static_cast<int>(m->entries().size()) == before &&
                               main.currentTablePathForTest() == QFileInfo(wcePath).absoluteFilePath() &&
                               main.favoriteCheats(wcePath) == QStringList{"2"};
                    if (!wceTable) std::printf("wce: saved=%d wce=%d entries=%d/%d fav=%s\n", saved, isWce,
                                               m ? (int)m->entries().size() : -1, before, qPrintable(main.favoriteCheats(wcePath).join(",")));
                    main.setFavoriteCheat(wcePath, 2, false);
                    QFile::remove(wcePath);
                    main.loadTableFromPath(imported);
                }
                // A second start of Wolf CE hands its arguments over: a table file
                // opens here, and a --launch game runs here and reports its end.
                bool handedOver = false;
                {
                    bool tableDone = false, gameEnded = false;
                    main.handleSecondStart({"wolfce", imported}, [&] { tableDone = true; });
                    const bool opened = tableDone && main.currentTablePathForTest() == QFileInfo(imported).absoluteFilePath();
                    main.handleSecondStart({"wolfce", "--launch", "true"}, [&] { gameEnded = true; });
                    for (int i = 0; i < 100 && !gameEnded; ++i) { QApplication::processEvents(); QThread::msleep(20); }
                    handedOver = opened && gameEnded && main.isVisible();
                    if (!handedOver) std::printf("second start: opened=%d ended=%d visible=%d\n", opened, gameEnded, main.isVisible());
                }
                automation = inFolder && matched && trusted && login && loginOff && restored && oneCopy && unique && named && favorite &&
                             notPaired && protonPreferred && listed && switchedTable && handedOver && wceTable && otherGames && buildChecked && presetsOk && mainParts && lostPointers && trainerOk && convertOk;
                if (!notPaired) std::printf("automation: a loaded table was paired with an unrelated game\n");
                if (!automation)
                    std::printf("automation: folder=%d matched=%d trusted=%d login=%d off=%d restored=%d copy=%d unique=%d named=%d fav=%d path=%s\n",
                                inFolder, matched, trusted, login, loginOff, restored, oneCopy, unique, named, favorite,
                                qPrintable(main.currentTablePathForTest()));
            }
            // Simple mode: the pages and menus for making cheats are hidden, the
            // ones for using them stay, a hidden menu's shortcut stays on the
            // window, and the switch brings everything back.
            bool simpleMode = false;
            {
                auto* advanced = main.findChild<QAbstractButton*>("nav-advanced");
                auto* pointers = main.findChild<QToolButton*>("nav-pointers");
                auto* hunt = main.findChild<QToolButton*>("nav-hunt");
                auto hiddenMenus = [&main]() {
                    int hidden = 0;
                    for (QAction* top : main.menuBar()->actions()) if (!top->isVisible()) ++hidden;
                    return hidden;
                };
                const bool before = advanced && advanced->isChecked() && pointers && !pointers->isHidden() && hiddenMenus() == 0;
                if (advanced) advanced->setChecked(false);
                bool keyKept = false;
                for (QAction* top : main.menuBar()->actions()) {
                    if (top->isVisible() || !top->menu() || keyKept) continue;
                    for (QAction* action : top->menu()->actions())
                        if (!action->shortcut().isEmpty()) { keyKept = main.actions().contains(action); break; }
                }
                const bool simple = pointers && pointers->isHidden() && hunt && !hunt->isHidden() && hiddenMenus() == 6 &&
                                    QSettings().value("ui/simple").toBool() && keyKept;
                if (advanced) advanced->setChecked(true);
                const bool back = pointers && !pointers->isHidden() && hiddenMenus() == 0;
                QSettings().remove("ui/simple");
                simpleMode = before && simple && back;
                if (!simpleMode) std::printf("simple mode: before=%d simple=%d back=%d key=%d hidden=%d\n", before, simple, back, keyKept, hiddenMenus());
            }
            // The game chip clicks the header's hidden open button: it must
            // live in the chip (it was freed with the interim widget tree,
            // and a click on the chip crashed).
            bool chipButton = false;
            if (auto* chip = main.findChild<QFrame*>("processChip"))
                chipButton = chip->findChild<QPushButton*>(QString(), Qt::FindDirectChildrenOnly) != nullptr;
            wolfShell = switched && palette && sidebar && docked && automation && simpleMode && chipButton;
            if (!wolfShell) std::printf("wolf shell: switched=%d palette=%d sidebar=%d docked=%d chip=%d\n", switched, palette, sidebar, docked, chipButton);
        }

        // CE gives a script's {$lua} blocks the running record as `memrec`, and
        // a timer the block starts keeps it after the script returns (the
        // Bloodborne table's one-shot cheats: local mr = memrec ... mr.Active = false).
        QTableView* list = nullptr;
        for (auto* view : main.findChildren<QTableView*>())
            if (qobject_cast<AddressListModel*>(view->model())) list = view;
        if (auto* m = list ? qobject_cast<AddressListModel*>(list->model()) : nullptr) {
            QJsonArray rec;
            rec.append(QJsonObject{{"id", 950}, {"description", "OneShot"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\n{$lua}\n_G.seenRecord = memrec and memrec.Description\n"
                        "local mr = memrec; local t = createTimer(nil, false); t.Interval = 20\n"
                        "t.OnTimer = function(tt) tt.destroy(); _G.timerRecord = memrec and memrec.Description; mr.Active = false end; t.Enabled = true\n"
                        "{$asm}\n[DISABLE]\n"}});
            if (m->fromJson(rec, false)) {
                m->setData(m->index(m->rowOfId(950), 0), Qt::Checked, Qt::CheckStateRole);
                for (int i = 0; i < 50 && m->entries()[m->rowOfId(950)].active; ++i) { QApplication::processEvents(); usleep(10000); }
                auto seen = main.luaEngineForTest().evalToString("return tostring(seenRecord) .. '|' .. tostring(timerRecord)");
                memrecLocal = seen && *seen == "OneShot|OneShot" && !m->entries()[m->rowOfId(950)].active;
                if (!memrecLocal) std::printf("memrec check: %s active=%d\n", seen ? seen->c_str() : "(error)", (int)m->entries()[m->rowOfId(950)].active);
            }
            // A symbol one record's script registers (registersymbol) reaches
            // Lua, so another record can getAddress it, as the Bloodborne
            // table's God Mode does after "Open"; disabling removes it.
            QJsonArray pair;
            pair.append(QJsonObject{{"id", 960}, {"description", "Open"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\nalloc(wolf_open_mem,64)\nregistersymbol(wolf_open_mem)\n"
                        "[DISABLE]\nunregistersymbol(wolf_open_mem)\ndealloc(wolf_open_mem)\n"}});
            pair.append(QJsonObject{{"id", 961}, {"description", "Uses it"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\n{$lua}\n_G.sharedSym = getAddress('wolf_open_mem')\n{$asm}\n[DISABLE]\n"}});
            if (m->fromJson(pair, false)) {
                m->setData(m->index(m->rowOfId(960), 0), Qt::Checked, Qt::CheckStateRole);
                m->setData(m->index(m->rowOfId(961), 0), Qt::Checked, Qt::CheckStateRole);
                QApplication::processEvents();
                auto got = main.luaEngineForTest().evalToString("return tostring(sharedSym ~= nil and sharedSym ~= 0)");
                const bool used = got && *got == "true" && m->entries()[m->rowOfId(961)].active;
                m->setData(m->index(m->rowOfId(961), 0), Qt::Unchecked, Qt::CheckStateRole);
                m->setData(m->index(m->rowOfId(960), 0), Qt::Unchecked, Qt::CheckStateRole);
                auto gone = main.luaEngineForTest().evalToString("return tostring(getAddressSafe('wolf_open_mem'))");
                sharedSymbols = used && gone && *gone == "nil";
                if (!sharedSymbols) std::printf("shared symbol check: used=%d gone=%s\n", (int)used, gone ? gone->c_str() : "(error)");
            }
            // The table's whole chain: an assembler registersymbol, a Lua
            // registerSymbol built from it ("Open" registers bbBase), and plain
            // assembler that writes to the Lua name ("bbBase+553E888: db 01").
            QJsonArray chain;
            chain.append(QJsonObject{{"id", 970}, {"description", "Alloc"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\nalloc(wolf_chain_mem,64)\nregistersymbol(wolf_chain_mem)\n"
                        "[DISABLE]\nunregistersymbol(wolf_chain_mem)\ndealloc(wolf_chain_mem)\n"}});
            chain.append(QJsonObject{{"id", 971}, {"description", "Lua name"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\n{$lua}\nregisterSymbol('wolfBase', getAddress('wolf_chain_mem'))\n{$asm}\n[DISABLE]\n"}});
            chain.append(QJsonObject{{"id", 972}, {"description", "Flag"}, {"type", "Auto Assembler Script"},
                {"asm", "[ENABLE]\nwolfBase+10:\ndb 01\n[DISABLE]\nwolfBase+10:\ndb 00\n"}});
            if (m->fromJson(chain, false)) {
                for (int id : {970, 971, 972}) {
                    m->setData(m->index(m->rowOfId(id), 0), Qt::Checked, Qt::CheckStateRole);
                    if (!m->entries()[m->rowOfId(id)].active) std::printf("chain record %d did not activate\n", id);
                }
                QApplication::processEvents();
                auto on = main.luaEngineForTest().evalToString("return tostring(readBytes(getAddress('wolf_chain_mem') + 0x10, 1))");
                // Registered names inside instruction operands, as the table's
                // Damage Multipliers ("mov rdx,[bbBase+553E878]") and Infinite
                // Items ("mov r11,bbBase+17365CF") use them.
                auto operands = main.luaEngineForTest().evalToString(
                    "local ok, err = autoAssemble('wolfBase+30:\\nmov rdx,[wolfBase+10]\\nmov r11,wolfBase+20') "
                    "local b = readBytes(getAddress('wolf_chain_mem') + 0x30, 1) "
                    "return tostring(ok) .. '|' .. tostring(b ~= nil and b ~= 0) .. '|' .. tostring(err)");
                if (!operands || operands->rfind("true|true", 0) != 0)
                    std::printf("operand symbol check: %s\n", operands ? operands->c_str() : "(error)");
                // Lua autoAssemble sees the same names (the gestures script: bbBase+50C2000:).
                auto viaLua = main.luaEngineForTest().evalToString(
                    "local ok, err = autoAssemble('wolfBase+20:\\ndb 05') "
                    "return tostring(ok) .. '|' .. tostring(readBytes(getAddress('wolf_chain_mem') + 0x20, 1))");
                m->setData(m->index(m->rowOfId(972), 0), Qt::Unchecked, Qt::CheckStateRole);
                auto off = main.luaEngineForTest().evalToString("return tostring(readBytes(getAddress('wolf_chain_mem') + 0x10, 1))");
                const bool allOn = m->entries()[m->rowOfId(972)].active == false && m->entries()[m->rowOfId(971)].active;
                for (int id : {971, 970}) m->setData(m->index(m->rowOfId(id), 0), Qt::Unchecked, Qt::CheckStateRole);
                luaSymbolsInAsm = allOn && on && *on == "1" && off && *off == "0" && viaLua && *viaLua == "true|5" &&
                                  operands && operands->rfind("true|true", 0) == 0;
                {
                    // A conditional cheat code as a table record (ce::consoleCheatScript): console RAM placed on
                    // a buffer of this program; the value is written only while the condition's byte matches.
                    auto lua = [&](const std::string& code) { auto r = main.luaEngineForTest().evalToString(code); return r ? *r : std::string("(error)"); };
                    ce::ConsoleCheatWrite write;
                    write.address = 0x7E0010; write.size = 1; write.value = 0x63;
                    write.when = ce::ConsoleCheatCondition{0x7E0020, 1, 0x20, ce::ConsoleCheatCondition::Compare::Equal};
                    // The whole SNES work RAM (128 KiB) in the attached program's own memory.
                    const std::string placedAt = lua(
                        "wolfConsole = allocateMemory(0x20000) writeBytes(wolfConsole + 0x10, 0) writeBytes(wolfConsole + 0x20, 0) "
                        "local r, e = placeConsoleRam('SNES', 0x7E0000, wolfConsole) "
                        "if r then return 'true' end return tostring(e)");
                    auto value = [&] { return lua("return tostring(readBytes(wolfConsole + 0x10, 1))"); };
                    m->addScriptEntry("While held: 99", QString::fromStdString(ce::consoleCheatScript({write}, "smoke")));
                    const int id = m->entries().back().id;
                    m->setData(m->index(m->rowOfId(id), 0), Qt::Checked, Qt::CheckStateRole);
                    auto wait = [&](int ms) { QElapsedTimer t; t.start(); while (t.elapsed() < ms) { QApplication::processEvents(); QThread::msleep(10); } };
                    wait(250);
                    const bool heldBack = m->entries()[m->rowOfId(id)].active && value() == "0";   // on, condition false
                    lua("writeBytes(wolfConsole + 0x20, 0x20)");   // "the button is held"
                    wait(250);
                    const bool written = value() == "99";
                    m->setData(m->index(m->rowOfId(id), 0), Qt::Unchecked, Qt::CheckStateRole);
                    lua("writeBytes(wolfConsole + 0x10, 0)");
                    wait(200);
                    const bool stopped = value() == "0";   // switched off: no more writes
                    const bool conditionalCode = placedAt == "true" && heldBack && written && stopped;
                    if (!conditionalCode) std::printf("conditional cheat code: placed=%s heldBack=%d written=%d stopped=%d value=%s\n",
                                                      placedAt.c_str(), heldBack, written, stopped, value().c_str());
                    luaSymbolsInAsm = luaSymbolsInAsm && conditionalCode;
                    // The cheat keys' schemes, and keys given in another scheme moving to the chosen one.
                    {
                        using namespace ce::gui;
                        QString scheme;
                        const bool schemes = cheatKey(1, "ctrl+alt+shift") == "Ctrl+Alt+Shift+1" && cheatKey(0, "ctrl+f") == "Ctrl+F10" &&
                                             cheatKey(10, "ctrl+shift").isEmpty() && cheatKeySlot("Ctrl+Shift+3", &scheme) == 3 &&
                                             scheme == "ctrl+shift" && cheatKeySlot("Shift+Ctrl+Alt+7") == 7 && cheatKeySlot("F5") == -1;
                        QSettings s;
                        const QVariant chosenBefore = s.value("hotkeys/cheatKeys"), overlayBefore = s.value("overlay/toggleKey");
                        s.remove("hotkeys/cheatKeys");                      // the default: Ctrl+Alt+Shift
                        s.setValue("overlay/toggleKey", "Ctrl+Shift+0");    // as 2.1.6 and earlier wrote it
                        const int given = m->addEntry(0x1000, ce::ValueType::Int32, "Given a key by Wolf CE");
                        const int typed = m->addEntry(0x1004, ce::ValueType::Int32, "A key the user typed");
                        m->setHotkeys(m->rowOfId(given), {ce::CheatHotkey{0, "Ctrl+Shift+2", "", ""}});
                        m->setHotkeys(m->rowOfId(typed), {ce::CheatHotkey{0, "Ctrl+H", "", ""}});
                        main.moveCheatKeysToSchemeForTest();
                        auto keyOf = [&](int id) { return QString::fromStdString(m->hotkeysOf(m->rowOfId(id)).at(0).keys); };
                        const bool movedToDefault = keyOf(given) == "Ctrl+Alt+Shift+2" && keyOf(typed) == "Ctrl+H" &&
                                                    !s.contains("overlay/toggleKey");
                        s.setValue("hotkeys/cheatKeys", "ctrl+f");
                        main.moveCheatKeysToSchemeForTest();
                        const bool movedToF = keyOf(given) == "Ctrl+F2" && keyOf(typed) == "Ctrl+H";
                        m->removeEntry(m->rowOfId(given));
                        m->removeEntry(m->rowOfId(typed));
                        if (chosenBefore.isValid()) s.setValue("hotkeys/cheatKeys", chosenBefore); else s.remove("hotkeys/cheatKeys");
                        if (overlayBefore.isValid()) s.setValue("overlay/toggleKey", overlayBefore); else s.remove("overlay/toggleKey");
                        const bool cheatKeysOk = schemes && movedToDefault && movedToF;
                        if (!cheatKeysOk) std::printf("cheat keys: schemes=%d default=%d f=%d key=%s\n", schemes, movedToDefault, movedToF,
                                                      qPrintable(keyOf(given)));
                        luaSymbolsInAsm = luaSymbolsInAsm && cheatKeysOk;
                    }
                    m->removeEntry(m->rowOfId(id));
                }
                if (!luaSymbolsInAsm) std::printf("lua autoAssemble check: %s\n", viaLua ? viaLua->c_str() : "(error)");
                if (!luaSymbolsInAsm) std::printf("lua symbol in asm check: on=%s off=%s rows=%d,%d,%d\n", on ? on->c_str() : "(error)", off ? off->c_str() : "(error)",
                    m->rowOfId(970), m->rowOfId(971), m->rowOfId(972));
            }
        }
    }
    QApplication::processEvents();
    const bool ok = oneRead && live && format && groups && removed && noCheckbox && collapse && hotkeys && display && stale && hideChildren && memrecLocal && sharedSymbols && luaSymbolsInAsm && tableCheck && viewTools && wolfShell;
    std::printf("GUI main window runtime: %s (modules=%d live=%d format=%d groups=%d removal=%d collapse=%d hotkeys=%d display=%d stale=%d hidechildren=%d memrec=%d symbols=%d luaInAsm=%d tablecheck=%d viewtools=%d shell=%d)\n",
        ok ? "OK" : "FAILED", oneRead, live, format, groups, removed, collapse, hotkeys, display, stale, hideChildren, memrecLocal, sharedSymbols, luaSymbolsInAsm, tableCheck, viewTools, wolfShell);
    return ok;
}

#include "test/gui_target_checks.inc"
#include "test/gui_a11y_checks.inc"

// A game started from Wolf CE is its child. While another thread of Wolf CE
// has that child in a ptrace stop (Find what writes, the debugger), the main
// window's look for an ended program must not take the stop for the end:
// Linux shows a traced child's stop to every thread of the tracer.
static bool tracedChildStaysOpen() {
    const pid_t game = target();
    if (game < 0) return false;
    bool ok = false;
    {
        ce::gui::MainWindow main;
        main.attachToPid(game, "child");
        std::atomic<int> state{0};
        std::thread tracer([&]() {
            if (ptrace(PTRACE_SEIZE, game, nullptr, nullptr) != 0 || ptrace(PTRACE_INTERRUPT, game, nullptr, nullptr) != 0) { state = -1; return; }
            state = 1;                                   // the stop is pending, not yet waited for
            while (state.load() != 2) usleep(2000);
            int status = 0;
            waitpid(game, &status, __WALL);
            ptrace(PTRACE_DETACH, game, nullptr, nullptr);
            state = 3;
        });
        while (state.load() == 0) usleep(1000);
        const bool traced = state.load() == 1;
        QElapsedTimer held; held.start();
        while (held.elapsed() < 1500) { QApplication::processEvents(); QThread::msleep(5); }   // several looks of the main window
        QPointer<ce::gui::MemoryBrowser> viewer = main.openMemoryView(reinterpret_cast<uintptr_t>(&watched));
        ok = traced && viewer;
        if (viewer) viewer->close();
        if (state.load() == 1) state = 2;
        tracer.join();
        QApplication::processEvents();
    }
    kill(game, SIGKILL);
    waitpid(game, nullptr, 0);
    std::printf("  a child stopped by Wolf CE's own tracing is not taken for an ended program: %s\n", ok ? "OK" : "FAILED");
    return ok;
}

// Each stage's deadline, longer by WOLFCE_SMOKE_DEADLINE_SCALE (1 to 50):
// under AddressSanitizer everything runs several times slower.
static unsigned smokeDeadline(unsigned seconds) {
    static const unsigned scale = [] {
        const int value = qEnvironmentVariableIntValue("WOLFCE_SMOKE_DEADLINE_SCALE");
        return static_cast<unsigned>(value < 1 ? 1 : value > 50 ? 50 : value);
    }();
    return seconds * scale;
}

int main(int argc, char** argv) {
    // Keep the last completed stage visible if the deadline terminates a CI
    // run while stdout is redirected to a file.
    std::setvbuf(stdout,nullptr,_IOLBF,0);
    alarm(smokeDeadline(60));   // about 20 s alone; more when other builds and tests share the CPU
    QTemporaryDir config;
    qputenv("XDG_CONFIG_HOME", config.path().toUtf8());
    qputenv("XDG_CACHE_HOME", config.path().toUtf8());
    qputenv("XDG_DATA_HOME", config.path().toUtf8());   // the tables folder
    // No session bus: the keyring code (Export Trainer looks up the signing key)
    // must never reach the user's own keyring or show its unlock prompt; without
    // a bus it keeps keys in memory for the run.
    qputenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/wolfce-smoke-bus");
    qputenv("QT_QPA_PLATFORM", "offscreen");
    if (argc == 2 && QString::fromLocal8Bit(argv[1]) == "--a11y") {
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("gui-a11y");
        return a11y_test::run();
    }
    if ((argc == 5 || argc == 6) && QString::fromLocal8Bit(argv[1]) == "--ceserver-target") {
        alarm(smokeDeadline(420));   // the pointer scan window over ceserver takes a while
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("gui-ceserver-target");
        return gui_target_test::runCeserver(static_cast<uint16_t>(std::strtoul(argv[2], nullptr, 10)),
            static_cast<pid_t>(std::strtol(argv[3], nullptr, 10)), std::strtoull(argv[4], nullptr, 0),
            argc == 6 ? std::strtoull(argv[5], nullptr, 0) : 0) ? 0 : 1;
    }
    if ((argc == 5 || argc == 6) && QString::fromLocal8Bit(argv[1]) == "--target") {
        alarm(smokeDeadline(argc == 6 ? 150 : 60));   // the injection stage waits on the gate twice
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("gui-target");
        return gui_target_test::run(static_cast<pid_t>(std::strtol(argv[2], nullptr, 10)),
            std::strtoull(argv[3], nullptr, 0), std::strtoull(argv[4], nullptr, 0), argc == 6 ? argv[5] : nullptr) ? 0 : 1;
    }
    if (argc == 4 && QString::fromLocal8Bit(argv[1]) == "--editor-injection-only") {
        alarm(smokeDeadline(45));
        signal(SIGPIPE, SIG_IGN);
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("gui-editor-injection");
        return gui_editor_injection_test::run(argv[2], argv[3]) ? 0 : 1;
    }
    if (argc == 4 && QString::fromLocal8Bit(argv[1]) == "--injection-lifecycle-only") {
        alarm(smokeDeadline(45));
        signal(SIGPIPE, SIG_IGN);
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("gui-injection");
        return gui_injection_test::run(argv[2], argv[3]) ? 0 : 1;
    }
    if (argc>=2 && QString::fromLocal8Bit(argv[1])=="--table-save-only") {
        QApplication app(argc,argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("table-save");
        return guiTableSaveChecks() ? 0:1;
    }
    if (argc >= 2 && QString::fromLocal8Bit(argv[1]) == "--scan-model-only") {
        QApplication app(argc, argv);
        app.setOrganizationName("cecore-test");
        app.setApplicationName("scan-model");
        const QString shot=argc==3 ? QString::fromLocal8Bit(argv[2]) : QString{};
        return usabilityChecks() && allTypeModelChecks(shot) && allTypeGuiScanChecks(shot.isEmpty() ? QString{} : shot+".controls.png") && guiScanFormatChecks(shot.isEmpty() ? QString{} : shot+".format.png") ? 0 : 1;
    }
    if (argc==4 && (QString::fromLocal8Bit(argv[1]).startsWith("gdb-") || QString::fromLocal8Bit(argv[1])=="qemu-gui")) {
        alarm(smokeDeadline(40));
        QApplication app(argc,argv);
        app.setOrganizationName("cecore-test");app.setApplicationName("gdb-gui");
        return gdbGuiChecks(QString::fromLocal8Bit(argv[1]),QString::fromLocal8Bit(argv[2]),QString::fromLocal8Bit(argv[3]).toInt());
    }
    pid_t first = target(), second = target();
    if (first < 0 || second < 0) return 1;
    QApplication app(argc, argv);
    app.setOrganizationName("cecore-test");
    app.setApplicationName("gui-lifecycle");
    // The screenshot review can render another interface language from a .qm: CE_LANG=<locale>.
    if (const QString language = qEnvironmentVariable("CE_LANG"); !language.isEmpty())
        ce::gui::installTranslators(app, language);
    if (argc == 3 && QString::fromLocal8Bit(argv[1]) == "--screenshots") {
        alarm(smokeDeadline(300));
        int result = renderGuiReview(QString::fromLocal8Bit(argv[2]), first, reinterpret_cast<uintptr_t>(&watched));
        kill(first, SIGKILL); kill(second, SIGKILL);
        waitpid(first, nullptr, 0); waitpid(second, nullptr, 0);
        return result;
    }
    bool usability = tracedChildStaysOpen() && tableUpdateChecks() && usabilityChecks() && allTypeModelChecks() && allTypeGuiScanChecks() && savedScanGuiChecks() && helpLinkChecks() && guiScanFormatChecks() && guiTableSaveChecks() && guiHotkeyRuntimeChecks() && injectionTemplateChecks() && visualInteractionChecks() &&
        mainWindowRuntimeChecks(first, second);
    bool windowsReleased = false, traceReleased = false, debuggerReleased = false, luaOpenAttaches = false, memoryViewLua = false;
    {
        ce::gui::MainWindow main;
        main.attachToPid(first, "first");
        // A table's openProcess(pid) attaches the window, not only the Lua
        // engine: the memory view then opens on that game.
        {
            auto& lua = main.luaEngineForTest();
            const std::string error = lua.execute("wolfLuaOpen = openProcess(" + std::to_string(second) + ")");
            app.processEvents();
            const std::string seen = lua.evalToString("return tostring(wolfLuaOpen) .. '|' .. tostring(getOpenedProcessID()) .. '|' .. "
                                                      "tostring(getMemoryViewForm() ~= nil)").value_or("?");
            luaOpenAttaches = error.empty() && main.currentPidForTest() == second &&
                              seen == std::to_string(second) + "|" + std::to_string(second) + "|true";
            if (!luaOpenAttaches) std::printf("Lua openProcess in the window: %s (%s), window pid %d\n", error.c_str(), seen.c_str(),
                                              static_cast<int>(main.currentPidForTest()));
            main.attachToPid(first, "first");
            app.processEvents();
        }
        // CE's Memoryview for table Lua: its two panes with their members and
        // events, marked addresses, and the selected function's disassembly.
        {
            auto& lua = main.luaEngineForTest();
            char setup[160];
            std::snprintf(setup, sizeof(setup), "W = 0x%llx F = 0x%llx",
                          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&watched) & ~uintptr_t(0xF)),
                          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&targetProgresses)));
            const std::string error = lua.execute(std::string(setup) + R"(
                local mv = getMemoryViewForm()
                local d, h = mv.DisassemblerView, mv.HexadecimalView
                assert(mv.ClassName == 'TMemoryBrowser' and d.ClassName == 'TDisassemblerview' and h.ClassName == 'THexView', 'classes')
                mv.addMarkedAddress(W) assert(mv.isMarkedAddress(W) and not mv.isMarkedAddress(W + 1), 'marked')
                mv.removeMarkedAddress(W) assert(not mv.isMarkedAddress(W), 'unmarked')
                mv.addMarkedAddress(W) mv.clearMarkedAddresses() assert(not mv.isMarkedAddress(W), 'cleared')
                local moved, picked = {}, {}
                h.OnAddressChange = function(sender, address) moved[#moved + 1] = address end
                h.OnByteSelect = function(sender, a, b) picked[#picked + 1] = a .. '-' .. b end
                assert(type(h.OnAddressChange) == 'function', 'reads back')
                h.Address = W
                assert(h.Address == W and moved[#moved] == W, 'address ' .. tostring(h.Address))
                h.SelectionStart = W h.SelectionStop = W + 3
                assert(h.HasSelection and h.SelectionStart == W and h.SelectionStop == W + 3, 'selection')
                assert(picked[#picked] == W .. '-' .. (W + 3), 'byte select ' .. tostring(picked[#picked]))
                assert(h.BytesPerLine == 16, 'bytes per line')
                h.DisplayType = 'dtSingle' assert(h.DisplayType == 'dtSingle', 'display type')
                h.DisplayType = 'dtByte'
                assert(not pcall(function() h.BytesPerLine = 8 end), 'read-only')
                local selections = {}
                d.OnSelectionChange = function(sender, a, b) selections[#selections + 1] = a end
                d.SelectedAddress = F
                assert(d.SelectedAddress == F and d.SelectedAddress2 == F and d.TopAddress == F, 'selected')
                assert(selections[#selections] == F and d.SelectionSize > 0, 'selection change')
                d.ShowJumplines = false assert(d.ShowJumplines == false, 'jumplines')
                d.ShowJumplines = true
                d.SpaceAboveLines = 2 assert(d.SpaceAboveLines == 2, 'space') d.SpaceAboveLines = 0
                wolfFunctionText = mv.disassembleSelectedFunction()
                assert(wolfFunctionText:find(string.format('^%016X %%- ', F)), 'starts at the function')
                assert(wolfFunctionText:find(' %- rets?%f[%A]') or wolfFunctionText:find(' %- ret\n') or wolfFunctionText:find(' %- ret$'), 'ends in its return')
                -- History: the window's back history as CE's OrderedList.
                local history = h.History
                local count = history.Count
                history.push(W) history:push(W + 0x10)
                assert(history.Count == count + 2 and history.peek() == W + 0x10, 'history push')
                assert(history:pop() == W + 0x10 and history.pop() == W and history.Count == count, 'history pop')
                while history.Count > 0 do history.pop() end
                assert(history.pop() == nil and history.peek() == nil, 'empty history')
                -- The render hooks: the text a value or a character shows.
                wolfValues, wolfCharacters = 0, 0
                h.OnValueRender = function(sender, address, text)
                  if type(address) == 'number' and type(text) == 'string' and sender == h then wolfValues = wolfValues + 1 end
                  return 'zz' end
                h.OnCharacterRender = function(sender, address, text) wolfCharacters = wolfCharacters + 1 end
                assert(type(h.OnValueRender) == 'function', 'render hook reads back')
                h.OnAddressChange = nil h.OnByteSelect = nil d.OnSelectionChange = nil
                assert(h.OnAddressChange == nil, 'cleared event')
            )");
            // Paint the hex pane: its render hooks run for each value and character.
            int painted = 0;
            for (QWidget* widget : QApplication::allWidgets())
                if (widget->inherits("ce::gui::HexView")) { widget->resize(600, 300); (void)widget->grab(); ++painted; }
            const std::string rendered = lua.evalToString(
                "local h = getMemoryViewForm().HexadecimalView "
                "local seen = wolfValues > 0 and wolfCharacters > 0 "
                "h.OnValueRender = nil h.OnCharacterRender = nil "
                "return tostring(seen) .. ' ' .. wolfValues .. ' ' .. wolfCharacters").value_or("?");
            // The disassembler's OnExtraLineRender: a red picture above the
            // function's first line moves the line down, and Osb shows it.
            std::snprintf(setup, sizeof(setup), "F = 0x%llx",
                          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&targetProgresses)));
            const std::string lineError = lua.execute(std::string(setup) + R"(
                local d = getMemoryViewForm().DisassemblerView
                d.TopAddress = F
                wolfLine = createBitmap(8, 6)
                for x = 0, 7 do for y = 0, 5 do wolfLine:setPixel(x, y, 0x0000FF) end end
                wolfLineCalls, wolfLineOk = 0, true
                d.OnExtraLineRender = function(sender, address, above, selected)
                  wolfLineCalls = wolfLineCalls + 1
                  if sender.Address ~= address or sender.Owner ~= d or type(above) ~= 'boolean' or type(selected) ~= 'boolean' then wolfLineOk = false end
                  if above and address == F then return wolfLine, 3, 0 end
                end
                assert(type(d.OnExtraLineRender) == 'function', 'line hook reads back')
            )");
            for (QWidget* widget : QApplication::allWidgets())
                if (widget->inherits("ce::gui::DisasmView")) { widget->resize(600, 300); (void)widget->grab(); }
            const std::string lines = lua.evalToString(R"(
                local d = getMemoryViewForm().DisassemblerView
                local osb = d.Osb
                local red = osb:getPixel(5, 2) == 0x0000FF
                d.OnExtraLineRender = nil
                local cleared = d.Osb:getPixel(5, 2) ~= 0x0000FF
                return tostring(wolfLineCalls > 1 and wolfLineOk and red and cleared and osb.Width > 0) ..
                  ' calls ' .. wolfLineCalls .. ' ok ' .. tostring(wolfLineOk) .. ' red ' .. tostring(red) .. ' cleared ' .. tostring(cleared))").value_or("?");
            const bool lineImages = lineError.empty() && lines.rfind("true", 0) == 0;
            if (!lineImages) std::printf("Disassembler OnExtraLineRender: %s %s\n", lineError.c_str(), lines.c_str());
            memoryViewLua = error.empty() && painted > 0 && rendered.rfind("true", 0) == 0 && lineImages;
            if (error.empty() && !memoryViewLua) std::printf("Memoryview render hooks: painted %d, %s\n", painted, rendered.c_str());
            if (!memoryViewLua) std::printf("Memoryview from Lua: %s\n%s\n", error.c_str(), lua.evalToString("return wolfFunctionText").value_or("").c_str());
        }
        QPointer<ce::gui::MemoryBrowser> viewer = main.openMemoryView(reinterpret_cast<uintptr_t>(&watched));
        trigger(main, "Graphical memory view");
        QPointer<ce::gui::GraphicalMemoryView> pixels = main.findChild<ce::gui::GraphicalMemoryView*>();
        main.startFindWritesForTest(reinterpret_cast<uintptr_t>(&watched));
        QPointer<ce::gui::CodeFinderWindow> finder = main.findChild<ce::gui::CodeFinderWindow*>();
        QThread::msleep(40);
        bool hadWindows = pixels && finder && viewer;
        main.attachToPid(second, "second");
        app.processEvents();
        windowsReleased = hadWindows && !pixels && !finder && viewer;

        main.openMemoryView(reinterpret_cast<uintptr_t>(&watched));
        trigger(main, "Break and trace");
        QPointer<ce::gui::TracerWindow> tracer = main.findChild<ce::gui::TracerWindow*>();
        if (tracer) {
            tracer->findChildren<QLineEdit*>()[0]->setText("1");
            for (auto* button : tracer->findChildren<QPushButton*>())
                if (button->text() == "Start Trace") button->click();
            QThread::msleep(100);
            main.attachToPid(first, "first again");
            app.processEvents();
            traceReleased = !tracer;
        }
        main.openMemoryView(reinterpret_cast<uintptr_t>(&watched));
        trigger(main, "Full debugger");
        debuggerReleased = main.findChild<ce::gui::DebuggerWindow*>() != nullptr;
    }
    app.processEvents();
    int firstStatus=0,secondStatus=0;
    auto firstWait=waitpid(first,&firstStatus,WNOHANG);
    auto secondWait=waitpid(second,&secondStatus,WNOHANG);
    if (firstWait!=0 || secondWait!=0)
        std::printf("GUI target wait results: first=%ld status=0x%x second=%ld status=0x%x\n",
                    static_cast<long>(firstWait),firstStatus,static_cast<long>(secondWait),secondStatus);
    bool targetsRunning=firstWait>=0 && secondWait>=0 &&
        (firstWait==0 || WIFSTOPPED(firstStatus)) && (secondWait==0 || WIFSTOPPED(secondStatus)) &&
        targetProgresses(first) && targetProgresses(second);
    kill(first, SIGKILL); kill(second, SIGKILL);
    waitpid(first, nullptr, 0); waitpid(second, nullptr, 0);
    bool ok = usability && windowsReleased && traceReleased && debuggerReleased && targetsRunning && luaOpenAttaches && memoryViewLua;
    std::printf("gui lifecycle smoke: %s (windows=%d trace=%d debugger=%d targets=%d luaOpen=%d memoryView=%d)\n",
                ok ? "OK" : "FAILED", windowsReleased, traceReleased, debuggerReleased, targetsRunning, luaOpenAttaches, memoryViewLua);
    return ok ? 0 : 1;
}
