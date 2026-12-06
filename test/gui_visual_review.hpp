#pragma once
#include <QThread>
// Render real widgets for repeatable visual inspection in an isolated settings store.
#include "core/table_repair.hpp"
#include "gui/theme.hpp"
#include "gui/processlistdialog.hpp"
#include "gui/settingsdialog.hpp"
#include "gui/changeaddressdialog.hpp"
#include "gui/pointerscan_dialog.hpp"
#include "gui/scripteditor.hpp"
#include "gui/luaconsole.hpp"
#include "gui/structuredissector.hpp"
#include "gui/memoryregions.hpp"
#include "gui/modulelist.hpp"
#include "gui/threadlist.hpp"
#include "gui/monodissector.hpp"
#include "gui/advancedoptions.hpp"
#include "gui/branchmapper.hpp"
#include "gui/codereferences.hpp"
#include "gui/elfinspector.hpp"
#include "gui/filepatcher.hpp"
#include "gui/findstaticswindow.hpp"
#include "gui/formdesigner.hpp"
#include "gui/graphicalmemoryview.hpp"
#include "gui/guest_scan_dialog.hpp"
#include "gui/heapregions.hpp"
#include "gui/memoryfill.hpp"
#include "gui/memviewpreferences.hpp"
#include "gui/registereditor.hpp"
#include "gui/stackview.hpp"
#include "gui/unitybrowser.hpp"
#include "gui/unrealbrowser.hpp"
#include "gui/godotbrowser.hpp"
#include "gui/cppclassbrowser.hpp"
#include "gui/console_ram_dialog.hpp"
#include "core/injection_gen.hpp"
#include <QDir>
#include <QSettings>
#include <QListWidget>
#include <QTabWidget>
#include <QHeaderView>
#include <QTextEdit>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QFile>
#include <QProcess>
#include <QFileInfo>
#include <QMenuBar>
#include <QMenu>
#include <QElapsedTimer>
#include <QProgressBar>
#include <QComboBox>
#include <QTimer>
#include <functional>
#include <memory>
#include <set>

__attribute__((noinline)) static int visualReviewCode(int x) { volatile int n = x; return n * 3 + 7; }

static int renderGuiReview(const QString& directory, pid_t pid, uintptr_t valueAddress) {
    using namespace ce::gui;
    QDir().mkpath(directory);
    QJsonArray files;
    bool saved = true;
    auto capture = [&](QWidget& w, const QString& name, QSize size = {}) {
        if (size.isValid()) w.resize(size);
        w.show();
        for (int i = 0; i < 12; ++i) { QApplication::processEvents(); QThread::msleep(5); }
        // Item views lay their rows out lazily; settle them before grabbing.
        for (auto* view : w.findChildren<QAbstractItemView*>()) view->doItemsLayout();
        QString file = name + ".png";
        saved = w.grab().save(directory + "/" + file) && saved;
        files.append(QJsonObject{{"file", file}, {"width", w.width()}, {"height", w.height()}});
        w.hide();
    };
    // Pictures that could not be taken: named at the end, and the run fails,
    // so a window is never left out of a review without a word.
    QStringList missed;
    auto pump = [](int rounds = 12) { for (int i = 0; i < rounds; ++i) { QApplication::processEvents(); QThread::msleep(5); } };
    auto grabTo = [&](QWidget* w, const QString& name) {
        QString file = name + ".png";
        saved = w->grab().save(directory + "/" + file) && saved;
        files.append(QJsonObject{{"file", file}, {"width", w->width()}, {"height", w->height()}});
    };
    // Open something (a modal dialog, a window, a context menu), then capture and
    // close whatever new top-level widget appeared. Works for exec() and show().
    auto captureNew = [&](const std::function<void()>& open, const QString& name, QSize size = {}) {
        std::set<QWidget*> before;
        for (auto* w : QApplication::topLevelWidgets()) if (w->isVisible()) before.insert(w);
        bool done = false;
        auto take = [&]() {
            if (done) return;
            done = true;
            QWidget* found = nullptr;
            for (auto* w : QApplication::topLevelWidgets())
                if (w->isVisible() && !before.count(w)) found = w;
            if (!found) { std::printf("visual review: nothing opened for %s\n", qPrintable(name)); missed << name; return; }
            if (size.isValid()) found->resize(size);
            pump();
            grabTo(found, name);
            if (auto* dialog = qobject_cast<QDialog*>(found)) dialog->reject();
            else found->close();
        };
        // The timer belongs to `guard`: it cannot fire after this returns.
        QObject guard;
        QTimer::singleShot(250, &guard, take);
        open();
        QElapsedTimer waited; waited.start();
        while (!done && waited.elapsed() < 2000) pump(1);
        take();
        pump();
    };
    // Open a context menu, pick one of its items, and capture the dialog it opens.
    auto captureMenuAction = [&](const std::function<void()>& openMenu, const QString& actionText, const QString& name) {
        std::set<QWidget*> before;
        for (auto* w : QApplication::topLevelWidgets()) if (w->isVisible()) before.insert(w);
        bool done = false;
        // Both timers belong to `guard`, so one still pending when the wait
        // below gives up (a slow machine) is cancelled, never run on the
        // finished frame's variables.
        QObject guard;
        QTimer::singleShot(250, &guard, [&]() {
            auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            QAction* chosen = nullptr;
            std::function<void(QMenu*)> find = [&](QMenu* m) {
                for (auto* a : m->actions()) {
                    if (uiTextIs(a->text(), actionText)) chosen = a;
                    else if (a->menu()) find(a->menu());
                }
            };
            if (menu) find(menu);
            if (menu) menu->close();
            if (!chosen) { std::printf("visual review: no menu item %s\n", qPrintable(actionText)); missed << name; done = true; return; }
            // The window may take a while on a busy machine: looked for every
            // 100 ms, for up to five seconds, after the item's own first wait.
            auto tries = std::make_shared<int>(0);
            auto look = std::make_shared<std::function<void()>>();
            *look = [&, tries, look]() {
                QWidget* found = nullptr;
                for (auto* w : QApplication::topLevelWidgets())
                    if (w->isVisible() && !before.count(w) && !qobject_cast<QMenu*>(w)) found = w;
                if (!found && ++*tries < 50) { QTimer::singleShot(100, &guard, *look); return; }
                if (found) {
                    pump();
                    grabTo(found, name);
                    if (auto* dialog = qobject_cast<QDialog*>(found)) dialog->reject(); else found->close();
                } else { std::printf("visual review: %s opened nothing\n", qPrintable(actionText)); missed << name; }
                done = true;
            };
            QTimer::singleShot(actionText.startsWith("Find") ? 1500 : 300, &guard, *look);
            chosen->trigger();
        });
        openMenu();
        QElapsedTimer waited; waited.start();
        while (!done && waited.elapsed() < 10000) pump(1);
        if (!done) { std::printf("visual review: %s did not finish in time\n", qPrintable(name)); missed << name; }
        pump();
    };
    auto clickText = [](QWidget& w, const QString& text) {
        for (auto* b : w.findChildren<QPushButton*>()) if (uiTextIs(b->text(), text) && b->isEnabled()) { b->click(); return true; }
        return false;
    };
    // Wait (pumping events) until `done` holds or the timeout passes.
    auto waitFor = [&](const std::function<bool()>& done, int ms) {
        QElapsedTimer t; t.start();
        while (!done() && t.elapsed() < ms) pump(2);
    };
    auto firstTableRows = [](QWidget& w) {
        int rows = 0;
        for (auto* t : w.findChildren<QTableWidget*>()) if (t->isVisible()) rows = std::max(rows, t->rowCount());
        return rows;
    };
    auto captureMenus = [&](QMainWindow& window, const QString& stem) {
        for (auto* action : window.menuBar()->actions()) {
            auto* menu = action->menu();
            if (!menu) continue;
            menu->popup(window.mapToGlobal(QPoint(0, 0)));
            pump();
            grabTo(menu, stem + "-" + action->text().remove('&').remove('.').toLower());
            menu->hide();
        }
    };
    ce::os::LinuxProcessHandle process(pid);
    QTemporaryDir resultsDir;
    ce::ScanResult results(resultsDir.path().toStdString() + "/results");
    for (uint32_t i = 0; i < 24; ++i) results.addResult(valueAddress + i * 4, &i, 4);
    results.finalize();
    for (bool dark : {false, true}) {
        QSettings().setValue(kDarkThemeKey, dark);
        applyTheme(dark);
        QString prefix = dark ? "dark-" : "light-";
        {
            MainWindow main;
            capture(main, prefix + "main-empty", {920, 760});
            main.attachToPid(pid, "Example Game (64-bit)");
            auto* model = main.findChild<AddressListModel*>();
            model->addEntry(valueAddress, ce::ValueType::Int32, "Player health");
            model->addEntry(valueAddress, ce::ValueType::Float, "Movement speed");
            model->addEntry(valueAddress, ce::ValueType::Int32, "A descriptive cheat name that should remain readable when resizing");
            model->addGroup("Player settings");
            model->addScriptEntry("God Mode (player)", "[ENABLE]\n[DISABLE]\n");
            model->addScriptEntry("Infinite Stamina (player only)", "[ENABLE]\n[DISABLE]\n");
            main.findChild<ScanResultsModel*>()->setResult(&results, ce::ValueType::Int32, 4);
            model->updateValues(&process);
            const QString foundZero = QCoreApplication::translate("MainWindow", "Found: %1").arg(0);
            const QString foundTwentyFour = QCoreApplication::translate("MainWindow", "Found: %1").arg(24);
            for (auto* label : main.findChildren<QLabel*>())
                if (uiTextIs(label->text(), "Found: 0") || label->text() == foundZero)
                    label->setText(foundTwentyFour);
            capture(main, prefix + "main-populated", {1000, 780});
            // The Start page lists the tables folder: two example tables, one
            // made for Proton, checked in the background.
            for (const char* name : {"Example Game", "Example Game (Proton)"}) {
                ce::CheatTable example;
                ce::CheatEntry entry;
                entry.id = 1; entry.description = "Infinite health"; entry.autoAsmScript = "[ENABLE]\n[DISABLE]\n";
                example.entries = {entry};
                if (std::string(name).find("Proton") != std::string::npos) {   // a different file, not a copy
                    entry.id = 2; entry.description = "Infinite ammo";
                    example.entries.push_back(entry);
                }
                example.save((MainWindow::tablesFolder() + "/" + name + ".CT").toStdString());
            }
            main.showPage("start");
            for (int i = 0; i < 20; ++i) { QApplication::processEvents(); QThread::msleep(40); }
            capture(main, prefix + "page-start", {1000, 780});
            main.openTablePickerForTest();
            for (int i = 0; i < 10; ++i) { QApplication::processEvents(); QThread::msleep(30); }
            if (auto* popup = main.findChild<QWidget*>("tablePickerPopup")) {
                capture(*popup, prefix + "table-picker");
                popup->close();
            }
            // The same pages on a wide monitor: on the left, nothing past the edge.
            // 1080p, 2K and 4K (unscaled; scaled 4K lays out like the smaller ones).
            for (QSize screen : {QSize(1920, 1040), QSize(2560, 1400), QSize(3840, 2100)})
                for (const char* page : {"start", "game", "hunt", "pointers", "inspect", "lua", "classic"}) {
                    main.resize(screen);
                    main.showPage(page);
                    QApplication::processEvents();
                    capture(main, prefix + QString("wide%1-").arg(screen.width()) + page, screen);
                }
            main.resize(1000, 780);
            // Wolf CE pages with the same table: Game, Hunt a value, Classic, Inspect.
            for (const char* page : {"game", "hunt", "classic", "inspect", "lua"}) {
                main.showPage(page);
                QApplication::processEvents();
                capture(main, prefix + "page-" + page, {1000, 780});
            }
            main.showPage("game");
            // The README picture (docs/screenshot.png): CE_README_GAME names a build of
            // test/readme_game.c, which prints the addresses of its health, ammo, gold
            // and speed; it is named "game", attached and scanned for real.
            if (const char* gamePath = std::getenv("CE_README_GAME"); dark && gamePath) {
                QProcess game;
                game.start(QString::fromLocal8Bit(gamePath), {});
                if (game.waitForStarted(3000) && game.waitForReadyRead(3000)) {
                    const QStringList addresses = QString::fromLatin1(game.readLine()).split(' ', Qt::SkipEmptyParts);
                    MainWindow readme;
                    readme.attachToPid(static_cast<pid_t>(game.processId()), QFileInfo(gamePath).fileName());
                    auto* table = readme.findChild<AddressListModel*>();
                    const char* names[] = {"Health", "Ammo", "Gold", "Movement speed"};
                    for (int i = 0; i < 4 && i < addresses.size(); ++i)
                        table->addEntry(addresses[i].trimmed().toULongLong(nullptr, 16),
                                        i == 3 ? ce::ValueType::Float : ce::ValueType::Int32, names[i]);
                    table->groupSelectedRows({0, 1, 2, 3}, "Player");
                    readme.findChild<QLineEdit*>("scanValue")->setText("100");
                    for (auto* button : readme.findChildren<QPushButton*>())
                        if (uiTextIs(button->text(), "First Scan")) button->click();
                    readme.resize(1100, 760);
                    readme.show();
                    // Let the scan finish and the address list's live values refresh.
                    QElapsedTimer settle; settle.start();
                    while (settle.elapsed() < 1500) pump(1);
                    capture(readme, "readme-main", {1100, 760});
                }
                game.kill();
                game.waitForFinished(2000);
            }
            capture(main, prefix + "main-compact", {760, 600});
            auto* settings = qobject_cast<SettingsDialog*>(main.openSettingsDialog("Display"));
            settings->findChild<QSpinBox*>("displayFontSize")->setValue(14);
            QMetaObject::invokeMethod(settings, "onApply", Qt::DirectConnection);
            settings->close();
            capture(main, prefix + "main-large-font", {1000, 820});
            QSettings().setValue("display/fontSize", 10);
            settings = qobject_cast<SettingsDialog*>(main.openSettingsDialog("Display"));
            settings->findChild<QSpinBox*>("displayFontSize")->setValue(10);
            QMetaObject::invokeMethod(settings, "onApply", Qt::DirectConnection);
            settings->close();

            main.resize(1000, 780);
            main.show();
            pump();
            captureMenus(main, prefix + "menu");
            // Scan-option states: float rounding + tolerance, a range scan, text.
            auto* valueType = main.findChild<QComboBox*>("scanValueType");
            auto* comparison = main.findChild<QComboBox*>("scanComparison");
            uiSelect(valueType, "Float", "MainWindow");
            uiSelect(main.findChild<QComboBox*>("scanRounding"), "Extreme", "MainWindow");
            uiSelect(comparison, "Value between...", "MainWindow");
            capture(main, prefix + "main-float-between", {1000, 780});
            uiSelect(valueType, "String", "MainWindow");
            uiSelect(comparison, "Exact Value", "MainWindow");
            capture(main, prefix + "main-string", {1000, 780});
            uiSelect(valueType, "4 Bytes", "MainWindow");
            auto* progress = main.findChild<QProgressBar*>();
            progress->setValue(42); progress->setVisible(true);
            capture(main, prefix + "main-scanning", {1000, 780});
            progress->setVisible(false);
            model->toggleActive(0);
            main.show();
            pump();
            auto* table = main.findChild<QTableView*>();
            for (auto* view : main.findChildren<QTableView*>())
                if (qobject_cast<AddressListModel*>(view->model())) table = view;
            table->selectRow(0);
            captureNew([&] { emit table->customContextMenuRequested(table->visualRect(model->index(0, 1)).center()); },
                       prefix + "menu-address-entry");
            auto entryMenu = [&] { emit table->customContextMenuRequested(table->visualRect(model->index(0, 1)).center()); };
            for (const auto& [action, name] : std::vector<std::pair<QString, QString>>{
                     {"Change address...", "entry-change-address"}, {"Set value...", "entry-set-value"},
                     {"Set/Change hotkeys...", "entry-hotkeys"},
                     {"Set value codec...", "entry-codec"}, {"Dropdown options...", "entry-dropdown"},
                     {"Add to new group...", "entry-group"}, {"Change Color...", "entry-color"},
                     {"Find what writes to this address", "entry-find-writes"},
                     {"Pointer scan for this address", "entry-pointer-scan"}})
                captureMenuAction(entryMenu, action, prefix + "dialog-" + name);
            // A real First Scan, so the results list and its menu show live data.
            uiSelect(main.findChild<QComboBox*>("scanValueType"), "4 Bytes", "MainWindow");
            uiSelect(main.findChild<QComboBox*>("scanComparison"), "Exact Value", "MainWindow");
#ifdef __SANITIZE_ADDRESS__
            // Under AddressSanitizer the target (a fork of this program)
            // holds terabytes of zeroed shadow memory: a scan for 0 wrote
            // a hundred GiB of results. Any less common value will do.
            main.findChild<QLineEdit*>("scanValue")->setText("1");
#else
            main.findChild<QLineEdit*>("scanValue")->setText("0");
#endif
            for (auto* button : main.findChildren<QPushButton*>())
                if (uiTextIs(button->text(), "First Scan")) button->click();
            // Until the scan's results are in the table (a busy machine takes longer).
            {
                QElapsedTimer scanWait; scanWait.start();
                auto rows = [&main] {
                    for (auto* view : main.findChildren<QTableView*>())
                        if (qobject_cast<ScanResultsModel*>(view->model())) return view->model()->rowCount();
                    return 0;
                };
                while (rows() < 2 && scanWait.elapsed() < 8000) pump(4);
            }
            pump(40);
            capture(main, prefix + "main-after-scan", {1000, 780});
            main.show();
            pump();
            for (auto* view : main.findChildren<QTableView*>())
                if (qobject_cast<ScanResultsModel*>(view->model())) {
                    view->selectRow(1);
                    captureNew([&] { emit view->customContextMenuRequested(view->visualRect(view->model()->index(1, 0)).center()); },
                               prefix + "menu-result");
                }
            auto openAction = [&](const QString& text) {
                return [&main, text] {
                    for (auto* action : main.findChildren<QAction*>())
                        if (uiTextIs(action->text(), text)) { action->trigger(); return; }
                    std::printf("visual review: no action %s\n", qPrintable(text));
                };
            };
            for (const auto& [action, name] : std::vector<std::pair<QString, QString>>{
                     {"About", "about"}, {"What's New...", "whats-new"}, {"Process/System Info", "process-info"},
                     {"Speedhack...", "speedhack"}, {"Show Cheat Table Lua Script", "table-lua"},
                     {"Auto Assemble...", "auto-assemble"}, {"Connect to Wolf CE Server...", "ceserver"},
                     {"Connect to GDB / QEMU...", "gdb"}, {"Memory Allocations...", "allocations"},
                     {"Structure Spider...", "structure-spider"}, {"Group Scan Generator...", "group-scan"},
                     {"Wait for process...", "wait-process"}, {"Export Trainer...", "export-trainer"},
                     {"Share Table...", "share-table"}, {"Browse Shared Tables...", "shared-tables"},
                     // Breakpoint list and Lua Engine... open the debugger (a process is
                     // needed) and a dock in the main window, which its own shots show.
                     {"LÖVE / Lua browser...", "lua-browser"},
                     {"Create Form...", "create-form"}, {"Wolf CE Help", "help"},
                     {"Lua Studio...", "lua-studio"}, {"RPG Maker save editor...", "rpgmaker-save"},
                     {"GameMaker data...", "gamemaker-data"}, {"Ren'Py / Python browser...", "renpy-browser"},
                     {"Java classes...", "java-classes"}, {"Inject Library...", "inject-library"},
                     {"Appearance Finder...", "appearance-finder"}, {"Game Profiles...", "game-profiles"},
                     {"Modding Guide...", "modding-guide"},
                     {"RE Engine classes...", "re-engine-classes"},
                     {"Settings...", "settings-from-menu"}, {"Save Memory Region...", "save-region"}})
                captureNew(openAction(action), prefix + "dialog-" + name);
            captureNew(openAction("Overlay..."), prefix + "dialog-overlay");
            // The review of a repaired table copy (Game page, after a game update).
            {
                ce::TableRepair repair;
                repair.changes = {{1, "Infinite Ammo", "pattern", "AMMO", "89 83 A8 01 00 00 48 8B CB", "89 83 ?? 01 00 00 48 8B CB"},
                                  {2, "God Mode", "restore", "HP", "48 8B 00 48 8B 00", "48 8B 00 48 85 C0"}};
                repair.needsHandFix = {"'Speed': the code that 'SPD' looks for changed (byte 3 of 16), inside the bytes the cheat "
                                       "overwrites, so its copy of the game's instructions is out of date."};
                captureNew([&main, repair] { main.showTableRepair(repair); }, prefix + "dialog-repair-copy", {900, 560});
            }
            // The Memory Viewer as the app opens it: its View/Debug menus are filled
            // by the main window.
            if (auto* viewer = main.openMemoryView(reinterpret_cast<uintptr_t>(&visualReviewCode))) {
                viewer->resize(1000, 720);
                pump();
                captureMenus(*viewer, prefix + "memory-menu");
                viewer->close();
                pump();
            } else {
                std::printf("visual review: the Memory Viewer did not open\n");
                missed << prefix + "memory-menu-*";
            }
            for (auto* button : main.findChildren<QPushButton*>()) {
                if (uiTextIs(button->text(), "Add Address")) captureNew([button] { button->click(); }, prefix + "dialog-add-address");
                if (uiTextIs(button->text(), "Table Extras")) captureNew([button] { button->click(); }, prefix + "dialog-comments");
                if (uiTextIs(button->text(), "Advanced Options")) captureNew([button] { button->click(); }, prefix + "dialog-advanced-options");
            }
        }
        {
            ProcessListDialog picker;
            capture(picker, prefix + "processes", {600, 500});
            picker.findChild<QLineEdit*>()->setText("nonexistent_process_73acd");
            capture(picker, prefix + "processes-empty", {460, 480});
        }
        {
            SettingsDialog settings;
            auto* nav = settings.findChild<QListWidget*>();
            for (int i = 0; i < nav->count(); ++i) {
                nav->setCurrentRow(i);
                capture(settings, prefix + "settings-" + QString::number(i), {720, 500});
            }
        }
        {
            MemoryBrowser browser(&process);
            browser.gotoAddress(reinterpret_cast<uintptr_t>(&visualReviewCode));
            capture(browser, prefix + "memory", {1000, 720});

        }
        {
            ce::AutoAssembler assembler;
            ScriptEditor editor(&process, &assembler);
            editor.setScript("[ENABLE]\n// Edit the code below\ndefine(INJECT,game.bin+0x100)\nalloc(newmem,$1000,INJECT)\nlabel(return)\nnewmem:\n  mov eax,[rel INJECT+0x40]\n  jmp return\nINJECT:\n  jmp near newmem\nreturn:\n[DISABLE]\nINJECT:\n  db 8B 05 3A 00 00 00\ndealloc(newmem)\n");
            auto* output = editor.findChild<QTextEdit*>();
            output->setTextColor(editorPalette().success); output->append("Script executed successfully.");
            output->setTextColor(editorPalette().error); output->append("Example error: the bytes at the injection site changed.");
            capture(editor, prefix + "assembler", {820, 580});
            capture(editor, prefix + "assembler-compact", {520, 400});
        }
        {
            ce::LuaEngine engine;
            LuaConsole console(&engine);
            console.runForTest("print('Player health:', 100)");
            console.runForTest("error('Example diagnostic')");
            console.runForTest("local t = {health = 100, ammo = 30}; for k, v in pairs(t) do print(k, v) end");
            console.runForTest("print(string.format('%08X', readInteger(0) or 0))");
            capture(console, prefix + "lua", {760, 440});
        }
        {
            StructureDissector structure(&process, valueAddress);
            capture(structure, prefix + "structure", {1050, 620});
        }
        {
            PointerScanDialog pointers(&process);
            capture(pointers, prefix + "pointers", {820, 500});
            pointers.setTargetAddress(valueAddress);
            pointers.findChildren<QSpinBox*>()[0]->setValue(2);
            pointers.resize(820, 500); pointers.show(); pump();
            clickText(pointers, "Scan");
            waitFor([&] { return firstTableRows(pointers) > 0; }, 20000);
            capture(pointers, prefix + "pointers-results", {820, 500});
        }
        {
            ChangeAddressDialog address("[game.bin+0x120]+0x20", ce::ValueType::Int32, false, 1, nullptr, true, &process);
            capture(address, prefix + "address", {520, 430});
        }
        {
            ModuleListWindow modules(&process);
            capture(modules, prefix + "modules", {900, 560});
            MemoryRegionsWindow regions(&process);
            capture(regions, prefix + "regions", {900, 560});
            ThreadListWindow threads(&process);
            capture(threads, prefix + "threads", {700, 420});
            DebuggerWindow debugger(&process);
            capture(debugger, prefix + "debugger", {1000, 720});
            debugger.show();
            pump();
            captureNew([&] { QMetaObject::invokeMethod(&debugger, "onAddDataBreakpoint", Qt::DirectConnection); },
                       prefix + "dialog-data-breakpoint");
            debugger.hide();
        }
        { AdvancedOptionsWindow window(&process); capture(window, prefix + "advanced"); }
        // The engine browsers, as they open on a program that is none of their engines.
        { UnityBrowserWindow window(&process); capture(window, prefix + "unity-browser", {900, 600}); }
        { UnrealBrowserWindow window(&process); capture(window, prefix + "unreal-browser", {900, 600}); }
        { GodotBrowserWindow window(&process); capture(window, prefix + "godot-browser", {900, 600}); }
        { CppClassBrowserWindow window(&process); capture(window, prefix + "cpp-classes", {900, 600}); }
        { ConsoleRamDialog window(&process); capture(window, prefix + "console-ram", {760, 520}); }
        { BranchMapper window(&process); capture(window, prefix + "branches"); }
        {
            CodeReferencesWindow window(&process);
            capture(window, prefix + "references");
            window.resize(900, 560); window.show(); pump();
            clickText(window, "Analyze");
            waitFor([&] { return firstTableRows(window) > 0; }, 30000);
            if (auto* tabs = window.findChild<QTabWidget*>())
                for (int i = 0; i < tabs->count(); ++i) {
                    tabs->setCurrentIndex(i);
                    capture(window, prefix + "references-" + QString::number(i), {900, 560});
                }
        }
        {
            ElfInspector window(QCoreApplication::applicationFilePath());
            capture(window, prefix + "elf");
            if (auto* tabs = window.findChild<QTabWidget*>())
                for (int i = 1; i < tabs->count(); ++i) {
                    tabs->setCurrentIndex(i);
                    capture(window, prefix + "elf-" + QString::number(i), {900, 640});
                }
        }
        { FilePatcher window; capture(window, prefix + "file-patcher"); }
        {
            FindStaticsWindow window(&process);
            capture(window, prefix + "find-statics");
            window.resize(720, 540); window.show(); pump();
            clickText(window, "Scan");
            waitFor([&] { return firstTableRows(window) > 0; }, 30000);
            capture(window, prefix + "find-statics-results", {720, 540});
        }
        {
            FormDesigner window;
            capture(window, prefix + "form-designer");
            window.findChildren<QSpinBox*>()[0]->setValue(2000);
            capture(window, prefix + "form-designer-large-canvas", {900, 640});
        }
        {
            GraphicalMemoryView window(&process);
            capture(window, prefix + "graphical-memory");
            window.gotoAddress(valueAddress);
            capture(window, prefix + "graphical-memory-populated");
        }
        { GuestScanDialog window(&process); capture(window, prefix + "guest-scan"); }
        { HeapRegionsWindow window(&process); capture(window, prefix + "heaps"); }
        { MemoryFillDialog window(&process, valueAddress); capture(window, prefix + "fill"); }
        { MemviewPreferences window; capture(window, prefix + "disasm-preferences"); }
        { RegisterEditorWindow window(&process); capture(window, prefix + "registers"); }
        { StackViewWindow window(&process); capture(window, prefix + "stack"); }
        { MonoDissectorWindow window(&process); capture(window, prefix + "mono"); }
    }
    QFile manifest(directory + "/screenshots.json");
    if (manifest.open(QIODevice::WriteOnly)) manifest.write(QJsonDocument(files).toJson());
    if (!missed.isEmpty()) std::printf("GUI visual review: not taken: %s\n", qPrintable(missed.join(", ")));
    const bool complete = saved && missed.isEmpty();
    std::printf("GUI visual review: %lld screenshots, %s\n", static_cast<long long>(files.size()), complete ? "OK" : "FAILED");
    return complete ? 0 : 1;
}
