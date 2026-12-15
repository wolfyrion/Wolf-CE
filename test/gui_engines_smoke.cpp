// Offscreen smoke test of the engine windows (gui/engine_windows): the RPG
// Maker save editor (a value edited in the list and saved, the original kept
// as .bak), the GameMaker data viewer (a data.win's names, filtered, and a
// value search in this process's memory), and the
// Ren'Py / Python browser on this machine's python3 as a child.
#include "gui/engine_windows.hpp"
#include "gui/appearancefinder.hpp"
#include "gui/gameprofiles.hpp"
#include "gui/moddingguide.hpp"
#include "analysis/appearance.hpp"
#include "scripting/lua_engine.hpp"
#include "core/autoasm.hpp"
#include "analysis/mono_dissector.hpp"
#include "core/rpgmaker_save.hpp"
#include "core/json.hpp"
#include "platform/linux/linux_process.hpp"

#include <QApplication>
#include <QComboBox>
#include <QTabWidget>
#include <QDir>
#include <QPushButton>
#include <QFile>
#include <QFileInfo>
#include <QLineEdit>
#include <QListWidget>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>

#include <csignal>
#include <cstdlib>
#include <cstdio>
#include <sys/wait.h>
#include <unistd.h>

static int failed = 0;
// WOLFCE_ENGINES_SHOTS=dir saves the new windows as images, for a visual review.
static void shot(QWidget& window, const char* name) {
    const QByteArray dir = qgetenv("WOLFCE_ENGINES_SHOTS");
    if (dir.isEmpty()) return;
    QApplication::processEvents();
    window.grab().save(QString::fromUtf8(dir) + "/" + name + ".png");
}
static void check(const char* what, bool ok) {
    std::printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
    if (!ok) ++failed;
}

static QTreeWidgetItem* itemWithPath(QTreeWidget* tree, const QString& path) {
    for (QTreeWidgetItemIterator it(tree); *it; ++it)
        if ((*it)->data(0, Qt::UserRole + 1).toString() == path) return *it;
    return nullptr;
}

// `--renpy PID` / `--python PID MODULE`: the Ren'Py / Python browser and the
// Appearance Finder on a running Python game (test/engines: renpy_game with
// test/renpy_game_gate.py, pygame_game.py with test/engine_games_gate.py):
// the module with money 1234 and hair_color, and skin_tone found and edited.
static int pythonGame(pid_t pid, const char* module, const char* tag) {
    ce::os::LinuxProcessHandle game(pid);
    ce::gui::RenpyBrowserWindow browser(&game);
    browser.show();
    const bool connected = browser.connectToGame();
    browser.showModule(QString::fromUtf8(module));
    QString money, hair;
    for (int i = 0; i < browser.variables()->topLevelItemCount(); ++i) {
        auto* item = browser.variables()->topLevelItem(i);
        if (item->text(0) == "money") money = item->text(2);
        if (item->text(0) == "hair_color") hair = item->text(2);
    }
    check("Ren'Py / Python browser: the game's variables with their values", connected && money == "1234" && hair.contains("auburn"));
    // A float edited in the Value column changes in place; an int is not editable.
    auto rowNamed = [&](const char* name) -> QTreeWidgetItem* {
        for (int i = 0; i < browser.variables()->topLevelItemCount(); ++i)
            if (browser.variables()->topLevelItem(i)->text(0) == name) return browser.variables()->topLevelItem(i);
        return nullptr;
    };
    bool edited = false;
    QString after = "(no skin_tone row)";
    if (auto* skin = rowNamed("skin_tone")) {
        skin->setText(2, "0.6");
        for (int i = 0; i < 20; ++i) QApplication::processEvents();
        auto* again = rowNamed("skin_tone");
        after = again ? again->text(2) : QString("(gone)");
        edited = again && again->text(2).startsWith("0.6");
    }
    if (!edited) std::printf("  skin_tone after the edit: %s\n", qPrintable(after));
    auto* moneyRow = rowNamed("money");
    check("Ren'Py / Python browser: a float edited in place, an int not editable",
          edited && moneyRow && !(moneyRow->flags() & Qt::ItemIsEditable));
    ce::gui::AppearanceFinderWindow finder(&game);
    finder.setHelperAnswerForTest(0);
    const bool found = finder.find();
    int row = -1;
    for (int r = 0; r < static_cast<int>(finder.fields().size()); ++r)
        if (finder.fields()[static_cast<size_t>(r)].name == "skin_tone") row = r;
    check("Appearance Finder: skin_tone found by its name", found && row >= 0);
    const bool set = row >= 0 && finder.setValue(row, "0.75") && finder.fields()[static_cast<size_t>(row)].value == "0.75";
    check("Appearance Finder: skin_tone changed in the game", set);
    std::printf("%s_GUI %s\n", tag, failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}

// `--look PID FIELD VALUE`: the Appearance Finder alone on a running game
// (test/engine_games_gate.py's MonoGame game): FIELD found by its name and
// set to VALUE in the game.
static int lookGame(pid_t pid, const char* name, const char* value) {
    ce::os::LinuxProcessHandle game(pid);
    ce::gui::AppearanceFinderWindow finder(&game);
    finder.setHelperAnswerForTest(0);
    const bool found = finder.find();
    int row = -1;
    for (int r = 0; r < static_cast<int>(finder.fields().size()); ++r)
        if (finder.fields()[static_cast<size_t>(r)].name == name) row = r;
    check("Appearance Finder: the field found by its name", found && row >= 0);
    const bool set = row >= 0 && finder.setValue(row, value) && finder.fields()[static_cast<size_t>(row)].value == value;
    check("Appearance Finder: the field changed in the game", set);
    std::printf("LOOK_GUI %s\n", failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}

// `--luajit PID`: the LÖVE / Lua browser and the Appearance Finder on a
// running LuaJIT game (test/engines/love_game, test/engine_games_gate.py):
// the globals, the player table opened, a number and a
// boolean changed in the browser, and player.skin_tone found and changed.
static int luajitGame(pid_t pid) {
    ce::os::LinuxProcessHandle game(pid);
    ce::gui::LuaBrowserWindow browser(&game);
    browser.show();
    const bool connected = browser.connectToGame();
    auto valueOf = [&](const QString& name) {
        for (int i = 0; i < browser.variables()->topLevelItemCount(); ++i)
            if (browser.variables()->topLevelItem(i)->text(0) == name) return browser.variables()->topLevelItem(i)->text(2);
        return QString();
    };
    check("LÖVE / Lua browser: the globals with their values", connected && valueOf("wolf_marker") == "31337" && valueOf("hair_color") == "auburn");
    const bool opened = browser.showTable("player");
    check("LÖVE / Lua browser: the player table", opened && valueOf("name") == "Wolf" && valueOf("height") == "1.75");
    check("LÖVE / Lua browser: a string is refused", !browser.setValue("name", "Fox"));
    browser.showTable("");
    check("LÖVE / Lua browser: a number changed in place", browser.setValue("money", "4321") && valueOf("money") == "4321");
    check("LÖVE / Lua browser: a boolean changed in place", browser.setValue("has_key", "false") && valueOf("has_key") == "false");
    ce::gui::AppearanceFinderWindow finder(&game);
    finder.setHelperAnswerForTest(0);
    const bool found = finder.find();
    int row = -1;
    for (int r = 0; r < static_cast<int>(finder.fields().size()); ++r)
        if (finder.fields()[static_cast<size_t>(r)].name == "skin_tone" &&
            finder.fields()[static_cast<size_t>(r)].className == "player")
            row = r;
    check("Appearance Finder: player.skin_tone found by its name", found && row >= 0);
    const bool set = row >= 0 && finder.setValue(row, "0.75") && finder.fields()[static_cast<size_t>(row)].value == "0.75";
    check("Appearance Finder: player.skin_tone changed in the game", set);
    std::printf("LUAJIT_GUI %s\n", failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (argc == 3 && QString::fromLocal8Bit(argv[1]) == "--renpy") return pythonGame(static_cast<pid_t>(std::atoi(argv[2])), "store", "RENPY");
    // `--python PID MODULE`: the same for a Python game's own module (Pygame: __main__).
    if (argc == 3 && QString::fromLocal8Bit(argv[1]) == "--luajit") return luajitGame(static_cast<pid_t>(std::atoi(argv[2])));
    if (argc == 5 && QString::fromLocal8Bit(argv[1]) == "--look") return lookGame(static_cast<pid_t>(std::atoi(argv[2])), argv[3], argv[4]);
    if (argc == 4 && QString::fromLocal8Bit(argv[1]) == "--python") return pythonGame(static_cast<pid_t>(std::atoi(argv[2])), argv[3], "PYTHON");

    // RPG Maker: an MV save written for the test, changed in the list, saved.
    {
        const QString path = QDir::tempPath() + "/wolfce-engines-smoke.rpgsave";
        ce::RpgMakerSave save;
        ce::json::parse("{\"party\":{\"_gold\":350,\"_actors\":[1],\"_items\":{\"1\":3}},"
                        "\"actors\":{\"_data\":[null,{\"_actorId\":1,\"_name\":\"Harold\",\"_level\":5,\"_hp\":120,\"_mp\":30}]},"
                        "\"switches\":{\"_data\":[null,true,false]},\"variables\":{\"_data\":[null,0,42]}}",
                        save.contents);
        {
            QFile file(path);
            file.open(QIODevice::WriteOnly | QIODevice::Truncate);
            const std::string bytes = ce::writeRpgMakerSave(save);
            file.write(bytes.data(), static_cast<qint64>(bytes.size()));
        }
        QFile::remove(path + ".bak");
        ce::gui::RpgMakerSaveWindow window;
        window.show();
        const bool opened = window.openFile(path);
        auto* gold = itemWithPath(window.tree(), "party._gold");
        auto* name = itemWithPath(window.tree(), "actors._data.1._name");
        auto* sw = itemWithPath(window.tree(), "switches._data.2");
        check("the save opens with gold, an actor and switches", opened && gold && name && sw && gold->text(0) == "350");
        if (gold) gold->setText(0, "99999");
        if (name) name->setText(0, "Wolf \"the\" Brave");
        if (sw) sw->setCheckState(0, Qt::Checked);
        check("edits in the list change the save", window.valueText("party._gold") == "99999" &&
                                                         window.valueText("actors._data.1._name") == "\"Wolf \\\"the\\\" Brave\"" &&
                                                         window.valueText("switches._data.2") == "true" && window.modified());
        if (gold) gold->setText(0, "not a number");
        app.processEvents();
        check("a value that is not JSON is refused", window.valueText("party._gold") == "99999");
        const bool saved = window.saveFile();
        QFile reread(path);
        reread.open(QIODevice::ReadOnly);
        const QByteArray bytes = reread.readAll();
        auto back = ce::parseRpgMakerSave(std::string(bytes.constData(), static_cast<size_t>(bytes.size())));
        check("saved, with the original as .bak",
              saved && QFile::exists(path + ".bak") && back && ce::summarizeRpgMakerSave(*back).gold == 99999);
        QFile::remove(path);
        QFile::remove(path + ".bak");
    }

    // RPG Maker VX Ace: the fuzz seed's save (Ruby Marshal), changed in the list, saved.
    {
        const QString path = QDir::tempPath() + "/wolfce-engines-smoke.rvdata2";
        QFile::remove(path);
        QFile::copy(QStringLiteral(WOLFCE_SOURCE_DIR "/fuzz/corpus/ruby_marshal/vxace-save.rvdata2"), path);
        QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner);
        ce::gui::RpgMakerSaveWindow window;
        window.show();
        const bool opened = window.openFile(path);
        auto* gold = itemWithPath(window.tree(), "party._gold");
        auto* hp = itemWithPath(window.tree(), "actors._data.1._hp");
        check("a VX Ace save opens with its gold and actor", opened && gold && hp && gold->text(0) == "1234" && hp->text(0) == "300");
        if (gold) gold->setText(0, "777");
        if (hp) hp->setText(0, "\"text\"");   // a string where a number is: refused
        app.processEvents();
        const bool saved = window.saveFile();
        QFile reread(path);
        reread.open(QIODevice::ReadOnly);
        const QByteArray bytes = reread.readAll();
        auto back = ce::parseRpgMakerSave(std::string(bytes.constData(), static_cast<size_t>(bytes.size())));
        const auto s = back ? ce::summarizeRpgMakerSave(*back) : ce::RpgMakerSummary{};
        check("its gold changed and saved, a string for HP refused",
              saved && back && back->format == ce::RpgMakerSaveFormat::VXAce && s.gold == 777 && !s.actors.empty() && s.actors[0].hp == 300);
        QFile::remove(path);
        QFile::remove(path + ".bak");
    }

    // GameMaker: the fuzz seed's data.win.
    {
        ce::gui::GameMakerDataWindow window;
        window.show();
        const bool opened = window.openFile(QStringLiteral(WOLFCE_SOURCE_DIR "/fuzz/corpus/gamemaker_data/data.win"));
        auto* tree = window.tree();
        check("data.win opens with its sections", opened && tree->topLevelItemCount() == 5 &&
                                                      tree->topLevelItem(0)->text(0) == "Global variables (1)" &&
                                                      tree->topLevelItem(2)->text(0) == "Objects (2)");
        // The filter keeps the names that match.
        auto* filter = window.findChild<QLineEdit*>();
        if (filter) filter->setText("enemy");
        check("the filter", filter && tree->topLevelItem(2)->text(0) == "Objects (1)" &&
                                tree->topLevelItem(2)->child(0)->text(0) == "obj_enemy");
        check("a file that is not one is refused", !window.openFile(QStringLiteral(WOLFCE_SOURCE_DIR "/README.md")));
    }

    // GameMaker values in memory: this process stands in for the game.
    {
        struct RValue { double real; uint32_t flags; uint32_t kind; };
        auto* rvalues = static_cast<RValue*>(std::calloc(4, sizeof(RValue)));
        rvalues[1] = {4321.25, 0, 0};   // a variable
        rvalues[2] = {4321.25, 0, 1};   // not a number
        // The search reads this process through /proc, which the compiler
        // cannot see: make it store the values before each search.
        auto publish = [&] { asm volatile("" : : "r"(rvalues) : "memory"); };
        publish();
        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::GameMakerDataWindow window(&self);
        window.show();
        quint64 added = 0;
        QObject::connect(&window, &ce::gui::GameMakerDataWindow::addValueRequested,
                         [&](quint64 address, const QString&) { added = address; });
        const int first = window.searchValue("4321.25", false);
        rvalues[1].real = 4000.0;
        publish();
        const int next = window.searchValue("4000", true);
        auto* values = window.values();
        const bool one = next == 1 && values->topLevelItemCount() == 1 && values->topLevelItem(0)->text(1) == "4000";
        if (one) emit values->itemDoubleClicked(values->topLevelItem(0), 0);
        check("a first scan, a next scan and the place added",
              first >= 1 && one && added == reinterpret_cast<quint64>(&rvalues[1]));
        check("0 and text are refused", window.searchValue("0", false) == -1 && window.searchValue("lots", false) == -1);
        std::free(rvalues);
    }

    // RPG Maker values in memory: a V8 small integer in a 32-bit slot.
    {
        auto* goldSlots = static_cast<uint32_t*>(std::calloc(8, sizeof(uint32_t)));
        goldSlots[3] = 5150 * 2;   // gold 5150, kept doubled
        auto publish = [&] { asm volatile("" : : "r"(goldSlots) : "memory"); };
        publish();
        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::RpgMakerSaveWindow window(&self);
        window.show();
        quint64 added = 0;
        QString label;
        QObject::connect(&window, &ce::gui::RpgMakerSaveWindow::addValueRequested, [&](quint64 address, const QString& l) {
            added = address;
            label = l;
        });
        auto* panel = window.valueSearch();
        const int first = panel ? panel->search("5150", false) : -1;
        goldSlots[3] = 4999 * 2;
        publish();
        const int next = panel ? panel->search("4999", true) : -1;
        QTreeWidget* results = panel ? panel->results() : nullptr;
        const bool one = next == 1 && results && results->topLevelItemCount() == 1 &&
                         results->topLevelItem(0)->text(1).startsWith("4999");
        if (one) emit results->itemDoubleClicked(results->topLevelItem(0), 0);
        check("RPG Maker: a first scan, a next scan and the place added",
              first >= 1 && one && added == reinterpret_cast<quint64>(&goldSlots[3]) && label.contains("doubled"));
        const bool set = window.setPlaceValue(0, 99999);
        publish();
        check("RPG Maker: a value set in the game, kept doubled", set && goldSlots[3] == 99999u * 2);
        std::free(goldSlots);
    }

    // RE Engine classes: from a program file (a small database made for the
    // tests), a class expands to what its objects hold; a process that is
    // not an RE Engine game and a file without a database say so.
    {
        ce::gui::ReEngineClassesWindow window(nullptr);
        window.show();
        const bool read = window.readFromFile(QStringLiteral(WOLFCE_SOURCE_DIR "/fuzz/corpus/re_engine/tdb71-objects"));
        window.filter("player");
        QTreeWidget* list = window.classes();
        QTreeWidgetItem* player = list->topLevelItemCount() ? list->topLevelItem(0) : nullptr;
        check("RE Engine: classes from a program file, the exact name first",
              read && list->topLevelItemCount() == 2 && player && player->text(0) == "game.Player" && player->text(2) == "game.Base" &&
                  window.statusText().contains("2 class"));
        if (player) player->setExpanded(true);
        QApplication::processEvents();
        QStringList rows;
        for (int i = 0; player && i < player->childCount(); ++i)
            rows << player->child(i)->text(0) + "|" + player->child(i)->text(1) + "|" + player->child(i)->text(2) + "|" + player->child(i)->text(3);
        check("RE Engine: an object's fields by offset, the inherited one named, then the statics",
              rows == QStringList{"id|+0|System.Int32|game.Base", "hp|+8|System.Single|", "items|+10|game.Item[]|", "Default|static|game.Player|"});
        if (rows.size() != 4) printf("    %s\n", qPrintable(rows.join(" ; ")));
        // WOLFCE_RE_ENGINE_SHOT=file.png: the window as it looks, for review.
        if (const QByteArray shot = qgetenv("WOLFCE_RE_ENGINE_SHOT"); !shot.isEmpty()) {
            QApplication::processEvents();
            window.grab().save(QString::fromLocal8Bit(shot));
        }
        window.filter("item[]");
        check("RE Engine: an array type is found by its element's name", list->topLevelItemCount() == 1 && list->topLevelItem(0)->text(0) == "game.Item[]");
        check("RE Engine: a file without a type database is refused with the reason",
              !window.readFromFile(QStringLiteral(WOLFCE_SOURCE_DIR "/CMakeLists.txt")) && window.statusText().contains("no RE Engine type database") &&
                  !window.readFromGame());
        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::ReEngineClassesWindow other(&self);
        check("RE Engine: a process that is not an RE Engine game is refused", !other.readFromGame() && other.classes()->topLevelItemCount() == 0);
    }

    // Java classes: a process that is not a JVM is refused without a signal.
    {
        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::JavaClassesWindow window(&self);
        window.show();
        check("Java: a process that is not a JVM is refused", !window.refresh() && window.classes()->topLevelItemCount() == 0);
    }

    // Java: a real JVM on this machine, its classes, objects and a value set.
    if (::access("/usr/bin/java", X_OK) == 0 && !ce::findCompanionLibrary("libwolfce_java_agent.so").empty()) {
        char dir[] = "/tmp/wolfce-gui-java-XXXXXX";
        if (mkdtemp(dir)) {
            {
                QFile source(QString(dir) + "/Game.java");
                source.open(QIODevice::WriteOnly);
                source.write("public class Game {\n"
                             "  static class Hero { int health = 100; }\n"
                             "  static final Hero hero = new Hero();\n"
                             "  public static void main(String[] a) throws Exception {\n"
                             "    System.out.println(\"READY\"); System.out.flush(); Thread.sleep(120000);\n"
                             "  }\n"
                             "}\n");
            }
            int out[2];
            if (pipe(out) == 0) {
                const pid_t game = fork();
                if (!game) {
                    dup2(out[1], 1); close(out[0]); close(out[1]);
                    if (chdir(dir) != 0) _exit(126);
                    execl("/usr/bin/java", "java", "Game.java", nullptr);
                    _exit(127);
                }
                close(out[1]);
                char ready[6] = {};
                const bool up = read(out[0], ready, 6) == 6;
                bool listed = false, shown = false, set = false, frozen = false;
                if (up) {
                    ce::os::LinuxProcessHandle proc(game);
                    ce::gui::JavaClassesWindow window(&proc);
                    window.show();
                    listed = window.refresh();
                    bool hero = false;
                    for (int i = 0; i < window.classes()->topLevelItemCount(); ++i)
                        if (window.classes()->topLevelItem(i)->text(0) == "Game$Hero") hero = true;
                    listed = listed && hero && window.findPlayer() >= 1 &&
                             window.classes()->topLevelItem(0)->text(0) == "Game$Hero" && !window.classes()->topLevelItem(0)->isHidden();
                    if (!listed) for (int i = 0; i < 5 && i < window.classes()->topLevelItemCount(); ++i)
                        std::printf("    top %d: %s\n", i, qPrintable(window.classes()->topLevelItem(i)->text(0)));
                    shown = window.showObjects("Game$Hero") && window.objects()->topLevelItemCount() == 1 &&
                            window.objects()->topLevelItem(0)->childCount() == 1 &&
                            window.objects()->topLevelItem(0)->child(0)->text(1) == "100";
                    if (shown) {
                        const long long tag = window.objects()->topLevelItem(0)->child(0)->data(0, Qt::UserRole).toLongLong();
                        set = window.setField("Game$Hero", tag, "health", "777") &&
                              window.objects()->topLevelItem(0)->child(0)->text(1) == "777";
                    }
                    // The table script "Add to Table, Frozen..." makes: enabled, it
                    // keeps the value against the game's own writes; disabled, it lets go.
                    const QString script = ce::gui::JavaClassesWindow::freezeScript("Game$Hero", false, "health", "4242");
                    ce::LuaEngine lua;
                    lua.setProcess(&proc);
                    ce::AutoAssembler autoAsm;
                    autoAsm.setLuaEvaluator([&](const std::string& chunk) { return lua.evalToString(chunk); });
                    auto enabled = autoAsm.execute(proc, script.toStdString());
                    window.setField("Game$Hero", 0, "health", "1");   // refused (not static): stays as it is
                    const long long tag = window.objects()->topLevelItem(0)->child(0)->data(0, Qt::UserRole).toLongLong();
                    window.setField("Game$Hero", tag, "health", "5");  // the game's own write, as it were
                    usleep(400000);
                    window.showObjects("Game$Hero");
                    const bool kept = window.objects()->topLevelItem(0)->child(0)->text(1) == "4242";
                    auto disabled = autoAsm.disable(proc, script.toStdString(), enabled.disableInfo);
                    window.setField("Game$Hero", tag, "health", "6");
                    usleep(300000);
                    window.showObjects("Game$Hero");
                    const bool released = window.objects()->topLevelItem(0)->child(0)->text(1) == "6";
                    frozen = enabled.success && kept && disabled.success && released;
                    if (!frozen) std::printf("    freeze: enabled=%d kept=%d released=%d %s\n", enabled.success, kept, released, enabled.error.c_str());
                }
                kill(game, SIGTERM);
                waitpid(game, nullptr, 0);
                close(out[0]);
                check("Java: the classes of a real JVM, with Game$Hero", listed);
                check("Java: a class's object and its value through the helper", shown);
                check("Java: a value set in the game from the window", set);
                check("Java: the freeze script keeps a value while enabled and lets go when disabled", frozen);
            }
            QDir(dir).removeRecursively();
        }
    }

    // Ren'Py / Python: this machine's python3 with a store module.
    if (::access("/usr/bin/python3", X_OK) == 0) {
        int fds[2];
        if (pipe(fds) != 0) return 1;
        const pid_t child = fork();
        if (child == 0) {
            dup2(fds[1], 1);
            close(fds[0]);
            execl("/usr/bin/python3", "python3", "-c",
                  "import sys, types, time\n"
                  "store = types.ModuleType('store'); sys.modules['store'] = store\n"
                  "store.gold = 1234; store.health = 87.5; store.name = 'Eileen'\n"
                  "print('ready', flush=True)\n"
                  "time.sleep(30)\n",
                  static_cast<char*>(nullptr));
            _exit(127);
        }
        close(fds[1]);
        char ready[6] = {};
        const bool started = read(fds[0], ready, 5) == 5;
        close(fds[0]);
        ce::os::LinuxProcessHandle proc(child);
        ce::gui::RenpyBrowserWindow window(&proc);
        window.show();
        const bool connected = started && window.connectToGame();
        window.showModule("store");
        auto* vars = window.variables();
        QString gold, health;
        quint64 healthAddress = 0;
        for (int i = 0; i < vars->topLevelItemCount(); ++i) {
            auto* item = vars->topLevelItem(i);
            if (item->text(0) == "gold") gold = item->text(2);
            if (item->text(0) == "health") { health = item->text(2); healthAddress = item->data(0, Qt::UserRole).toULongLong(); }
        }
        check("the store first, with its variables", connected && window.modules()->count() > 1 &&
                                                         window.modules()->item(0)->text() == "store" && gold == "1234" &&
                                                         health == "87.5" && healthAddress != 0);
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
    } else {
        std::printf("  Ren'Py browser: SKIPPED (no /usr/bin/python3)\n");
    }
    ce::gui::RenpyBrowserWindow none(nullptr);
    check("without a process it says so", !none.connectToGame());

    // LÖVE / Lua browser: a LuaJIT child with a player table, a number
    // changed in place.
    if (::access("/usr/bin/luajit", X_OK) == 0) {
        int fds[2];
        if (pipe(fds) != 0) return 1;
        const pid_t child = fork();
        if (child == 0) {
            dup2(fds[1], 1);
            close(fds[0]);
            execl("/usr/bin/luajit", "luajit", "-e",
                  "gold = 1234; player = { skin_tone = 0.5, name = 'Wolf' }\n"
                  "io.write('ready'); io.flush()\n"
                  "local t = os.time() while os.time() - t < 30 do end\n",
                  static_cast<char*>(nullptr));
            _exit(127);
        }
        close(fds[1]);
        char ready[6] = {};
        const bool started = read(fds[0], ready, 5) == 5;
        close(fds[0]);
        ce::os::LinuxProcessHandle proc(child);
        ce::gui::LuaBrowserWindow window(&proc);
        window.show();
        const bool connected = started && window.connectToGame();
        auto valueOf = [&](const QString& name) {
            for (int i = 0; i < window.variables()->topLevelItemCount(); ++i)
                if (window.variables()->topLevelItem(i)->text(0) == name) return window.variables()->topLevelItem(i)->text(2);
            return QString();
        };
        const QString gold = valueOf("gold");
        const bool player = window.showTable("player") && valueOf("name") == "Wolf";
        const bool set = window.setValue("skin_tone", "0.25") && valueOf("skin_tone") == "0.25";
        check("LÖVE / Lua browser: the globals, a table and a number changed", connected && gold == "1234" && player && set &&
                                                                              !window.showTable("nothing"));
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
    } else {
        std::printf("  LÖVE / Lua browser: SKIPPED (no /usr/bin/luajit)\n");
    }
    ce::gui::LuaBrowserWindow noLua(nullptr);
    check("LÖVE / Lua browser: without a process it says so", !noLua.connectToGame());

    // Appearance Finder: look fields of a source over this process's memory,
    // edited in place, filtered by part, and added to the table.
    {
        static struct Look { uint64_t header[2]; int32_t hairStyle; float skin[4]; float speed; } look{};
        look.hairStyle = 2;
        look.skin[0] = 0.5f; look.skin[1] = 0.5f; look.skin[2] = 0.5f; look.skin[3] = 1;
        struct Source final : ce::LookSource {
            std::string engine() const override { return "Test"; }
            std::vector<ce::LookClassInfo> classes() override {
                ce::LookClassInfo cls;
                cls.name = "Game.CharacterAppearance";
                cls.id = 1;
                auto field = [](const char* name, int32_t offset, ce::ValueType type, ce::LookShape shape) {
                    ce::LookFieldInfo f; f.name = name; f.offset = offset; f.type = type; f.shape = shape; return f;
                };
                cls.fields = {field("hairStyle", offsetof(Look, hairStyle), ce::ValueType::Int32, ce::LookShape::Scalar),
                              field("skinColor", offsetof(Look, skin), ce::ValueType::Float, ce::LookShape::Color),
                              field("walkSpeed", offsetof(Look, speed), ce::ValueType::Float, ce::LookShape::Scalar)};
                return {cls};
            }
            std::vector<ce::LookObject> objects(const ce::LookClassInfo&, size_t) override {
                return {{reinterpret_cast<uintptr_t>(&look), "me"}};
            }
        } source;
        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::AppearanceFinderWindow window(&self);
        window.show();
        const bool found = window.findIn(source);
        QTableWidget* table = window.table();
        int skinRow = -1, hairRow = -1;
        for (int row = 0; row < table->rowCount(); ++row) {
            if (table->item(row, 1)->text() == "skinColor") skinRow = row;
            if (table->item(row, 1)->text() == "hairStyle") hairRow = row;
        }
        check("Appearance Finder: the look fields listed, the walking speed left out",
              found && table->rowCount() == 2 && skinRow >= 0 && hairRow >= 0 &&
                  table->item(skinRow, 3)->text() == "(0.5, 0.5, 0.5, 1)");
        if (skinRow >= 0 && hairRow >= 0) {
            table->item(skinRow, 3)->setText("#FF8000");   // an edit in the Value cell
            const bool colour = look.skin[0] == 1.0f && look.skin[2] == 0.0f && table->item(skinRow, 3)->text().startsWith("(1, ");
            const bool refused = !window.setValue(hairRow, "x") && look.hairStyle == 2;
            look.hairStyle = 5;
            window.refresh();
            const bool reread = table->item(hairRow, 3)->text() == "5" && table->item(hairRow, 3)->font().bold();
            check("Appearance Finder: a colour edited in place, a bad number refused, changed values in bold",
                  colour && refused && reread);
            int added = 0;
            QObject::connect(&window, &ce::gui::AppearanceFinderWindow::addRecordRequested, &window,
                             [&added](quint64, int, const QString&) { ++added; });
            table->clearSelection();
            table->selectRow(skinRow);
            for (auto* button : window.findChildren<QPushButton*>())
                if (button->text() == "Add to Table") button->click();
            check("Appearance Finder: a colour goes to the table as r, g, b and a", added == 4);
            for (auto* combo : window.findChildren<QComboBox*>()) combo->setCurrentIndex(1);   // Hair only
            shot(window, "appearance-finder");
        check("Appearance Finder: the part filter hides the other rows",
                  !table->isRowHidden(hairRow) && table->isRowHidden(skinRow));
        }
        ce::gui::AppearanceFinderWindow empty(nullptr);
        check("Appearance Finder: without a process it says so", !empty.find() && empty.statusText().contains("process"));
    }

    // Spot What Changed: a child whose look changes on command.
    {
        static struct { float color[4]; int32_t hair; } look{{0.2f, 0.3f, 0.4f, 1.0f}, 3};
        int commands[2], acks[2];
        if (pipe(commands) == 0 && pipe(acks) == 0) {
            const pid_t child = fork();
            if (child == 0) {
                close(commands[1]); close(acks[0]);
                char c;
                while (read(commands[0], &c, 1) == 1) {
                    if (c == 'c') { look.color[0] = 0.9f; look.hair = 5; }
                    if (c == 'b') { look.color[0] = 0.2f; look.hair = 3; }
                    asm volatile("" : : "r"(&look) : "memory");
                    if (write(acks[1], &c, 1) != 1) break;
                }
                _exit(0);
            }
            close(commands[0]); close(acks[1]);
            auto step = [&](char c) { char r; return write(commands[1], &c, 1) == 1 && read(acks[0], &r, 1) == 1; };
            ce::os::LinuxProcessHandle game(child);
            ce::gui::AppearanceFinderWindow window(&game);
            window.show();
            using Step = ce::gui::AppearanceFinderWindow::ChangeStep;
            bool ok = window.changeStep(Step::Start) && step('q') && window.changeStep(Step::Nothing) && step('c') &&
                      window.changeStep(Step::Changed) && step('b') && window.changeStep(Step::Back);
            QTableWidget* table = window.changeTable();
            int colourRow = -1;
            const QString address = QStringLiteral("0x%1").arg(reinterpret_cast<quint64>(look.color), 0, 16);
            for (int row = 0; row < table->rowCount(); ++row)
                if (table->item(row, 4)->text() == address) colourRow = row;
            check("Spot What Changed: the colour that changed with the look is listed", ok && colourRow >= 0 &&
                      window.changeStatusText().contains("left"));
            bool edited = false;
            if (colourRow >= 0) {
                table->item(colourRow, 1)->setText("0.5, 0.5, 0.5, 1");
                float now[4] = {};
                (void)game.read(reinterpret_cast<uintptr_t>(look.color), now, sizeof now);
                edited = now[0] == 0.5f && table->item(colourRow, 1)->text() == "(0.5, 0.5, 0.5, 1)";
            }
            check("Spot What Changed: a place edited in the game", edited);
            for (auto* tabs : window.findChildren<QTabWidget*>()) tabs->setCurrentIndex(1);
            shot(window, "spot-what-changed");
            close(commands[1]);
            waitpid(child, nullptr, 0);
            close(acks[0]);
        }
        ce::gui::AppearanceFinderWindow none(nullptr);
        check("Spot What Changed: without a process it says so", !none.changeStep(ce::gui::AppearanceFinderWindow::ChangeStep::Start));
    }

    // Game Profiles: built-ins listed, a file imported and exported, the
    // finder showing a profile's anti-cheat warning and saving fields to it.
    {
        const QString folder = QDir::tempPath() + "/wolfce-smoke-profiles";
        QDir(folder).removeRecursively();
        ce::gui::GameProfilesWindow window(nullptr, folder);
        window.show();
        const int builtin = window.list()->count();
        const bool elden = window.select("elden-ring") && window.detailsText().contains("untested") &&
                           window.detailsText().contains("anti-cheat");
        check("Game Profiles: the built-in profiles, Elden Ring's anti-cheat warning shown", builtin == 32 && elden);
        shot(window, "game-profiles");
        const QString shared = QDir::tempPath() + "/wolfce-smoke-shared.json";
        {
            ce::GameProfile own;
            own.name = "Smoke Game";
            own.executables = {"smokegame"};
            own.looks = {{"hair", "Hair", "Appearance", "hairStyle", ""}};
            QFile file(shared);
            file.open(QIODevice::WriteOnly | QIODevice::Truncate);
            const std::string text = ce::writeGameProfile(own);
            file.write(text.data(), static_cast<qint64>(text.size()));
        }
        const bool imported = window.importFile(shared) && window.list()->count() == builtin + 1 &&
                              window.detailsText().contains("Appearance.hairStyle");
        const QString out = QDir::tempPath() + "/wolfce-smoke-exported.json";
        QFile::remove(out);
        const bool exported = window.exportTo(out) && QFile::exists(out);
        QFile junk(QDir::tempPath() + "/wolfce-smoke-junk.json");
        junk.open(QIODevice::WriteOnly | QIODevice::Truncate);
        junk.write("{\"format\":\"other\"}");
        junk.close();
        const bool refused = !window.importFile(junk.fileName()) && window.statusText().contains("Not a game profile");
        check("Game Profiles: a shared file imported and exported, another JSON file refused", imported && exported && refused);
        {
            // Shared as text: copied from one window, pasted into another one's empty folder.
            window.select("smoke-game");
            const QString text = window.currentAsText();
            const QString other = QDir::tempPath() + "/wolfce-smoke-profiles-2";
            QDir(other).removeRecursively();
            ce::gui::GameProfilesWindow second(nullptr, other);
            const bool pasted = text.contains("wolfce-game-profile") && second.importText("  " + text + "\n") &&
                                second.list()->count() == builtin + 1 && second.detailsText().contains("Appearance.hairStyle");
            const bool junkText = !second.importText("hello") && second.statusText().contains("Not a game profile");
            check("Game Profiles: a profile copied as text and pasted elsewhere, other text refused", pasted && junkText);
            // New from This Game: this test program is the game; it has no profile yet.
            ce::os::LinuxProcessHandle me(getpid());
            ce::gui::GameProfilesWindow mine(&me, other);
            const int before = mine.list()->count();
            const bool made = mine.newFromGame() && mine.list()->count() == before + 1 && mine.current() &&
                              !mine.current()->tested() && !mine.current()->executables.empty() &&
                              mine.statusText().contains("untested");
            const bool once = !mine.newFromGame() && mine.statusText().contains("already");
            const bool needsGame = !second.newFromGame() && second.statusText().contains("Open a game first");
            check("Game Profiles: New from This Game makes one untested profile for the open program", made && once && needsGame);
            QDir(other).removeRecursively();
        }

        ce::os::LinuxProcessHandle self(getpid());
        ce::gui::AppearanceFinderWindow finder(&self);
        finder.setProfilesFolder(folder);
        finder.setProfile(*ce::matchGameProfile(ce::builtinGameProfiles(), "eldenring.exe"));
        check("Appearance Finder: a profile's anti-cheat warning and where to change the look on top",
              finder.bannerText().startsWith("Warning:") && finder.bannerText().contains("Roundtable"));
        static struct { uint64_t header[2]; int32_t hairStyle; } look{{0, 0}, 6};
        struct Source final : ce::LookSource {
            std::string engine() const override { return "Test"; }
            std::vector<ce::LookClassInfo> classes() override {
                ce::LookClassInfo cls; cls.name = "Game.CharacterAppearance"; cls.id = 1;
                ce::LookFieldInfo f; f.name = "hairStyle"; f.offset = 0x10; f.type = ce::ValueType::Int32;
                cls.fields = {f};
                return {cls};
            }
            std::vector<ce::LookObject> objects(const ce::LookClassInfo&, size_t) override {
                return {{reinterpret_cast<uintptr_t>(&look), ""}};
            }
        } source;
        finder.findIn(source);
        const QString saved = finder.saveToProfile(false);
        auto reread = ce::allGameProfiles(folder.toStdString());
        const auto* er = ce::matchGameProfile(reread, "eldenring.exe");
        check("Appearance Finder: found fields saved to the game's profile by class and field",
              !saved.isEmpty() && er && er->looks.size() == 1 && er->looks[0].className == "CharacterAppearance" &&
                  er->looks[0].field == "hairStyle");
        QDir(folder).removeRecursively();
        QFile::remove(shared); QFile::remove(out); QFile::remove(junk.fileName());
    }

    // Modding Guide: a section shown, a ROM patched into a copy.
    {
        ce::gui::ModdingGuideWindow guide;
        guide.show();
        const bool sections = guide.showSection("unreal") && guide.text().contains("UE4SS") && !guide.showSection("nope");
        shot(guide, "modding-guide");
        const QString dir = QDir::tempPath() + "/wolfce-smoke-patch";
        QDir(dir).removeRecursively();
        QDir().mkpath(dir);
        auto write = [](const QString& path, const QByteArray& bytes) {
            QFile f(path); f.open(QIODevice::WriteOnly | QIODevice::Truncate); f.write(bytes);
        };
        write(dir + "/game.gb", QByteArray(16, '\0'));
        write(dir + "/fix.ips", QByteArray("PATCH\x00\x00\x01\x00\x02hi" "EOF", 15));
        const bool patched = guide.applyPatch(dir + "/game.gb", dir + "/fix.ips", dir + "/game-patched.gb") &&
                             QFileInfo(dir + "/game-patched.gb").size() == 16 && guide.statusText().contains("IPS");
        const bool refused = !guide.applyPatch(dir + "/game.gb", dir + "/fix.ips", dir + "/game.gb") &&
                             guide.statusText().startsWith("Not patched");
        check("Modding Guide: sections shown; a ROM patched into a copy, never over itself", sections && patched && refused);
        QDir(dir).removeRecursively();
    }

    std::printf("%s\n", failed ? "ENGINES_SMOKE FAILED" : "ENGINES_SMOKE OK");
    return failed ? 1 : 0;
}
