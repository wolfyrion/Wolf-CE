// Offscreen smoke test of the C++ class browser on this process: the test's
// own classes are found by name with their base class, a class expands to
// its live objects, and an object can be sent to the address list.
#include <csignal>
#include <sys/wait.h>
#include <sys/mman.h>
#include "analysis/red4_types.hpp"
#include "gui/cppclassbrowser.hpp"
#include "platform/linux/linux_process.hpp"
#include "analysis/unreal_finder.hpp"

#include <filesystem>
#include <QApplication>
#include <QTreeWidget>

#include <cstdio>
#include <unistd.h>

namespace wolf_cpp_smoke {
struct Creature { virtual ~Creature() = default; virtual int health() const { return hp; } int hp = 100; };
struct Hero : Creature { int health() const override { return hp * 2; } int gold = 7; float wound = 0.0f; };
} // namespace wolf_cpp_smoke

// A function of this program: an object's first word points into the program.
static void programMark() {}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    int failed = 0;
    auto check = [&](const char* what, bool ok) {
        printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
        failed += ok ? 0 : 1;
    };
    static wolf_cpp_smoke::Creature* hero = new wolf_cpp_smoke::Hero;   // a static pointer: "the game points to it"
    // An object of the base class itself, so the program holds the base's
    // vtable too (a class nobody constructs on its own may have none).
    static wolf_cpp_smoke::Creature* plain = new wolf_cpp_smoke::Creature;
    (void)plain;

    ce::os::LinuxProcessHandle proc(getpid());
    ce::gui::CppClassBrowserWindow window(&proc);
    quint64 added = 0, dissected = 0;
    QString label;
    QObject::connect(&window, &ce::gui::CppClassBrowserWindow::addAddressRequested, [&](quint64 address, const QString& text) { added = address; label = text; });
    QObject::connect(&window, &ce::gui::CppClassBrowserWindow::dissectRequested, [&](quint64 address) { dissected = address; });
    window.show();
    check("the program's classes are read", window.readClasses() && window.classCount() >= 2);

    window.filter("wolf_cpp_smoke::hero");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* item = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
    check("a class is found by part of its name, with its base class",
          item && item->text(0) == "wolf_cpp_smoke::Hero" && item->text(2).contains("wolf_cpp_smoke::Creature"));
    bool objectShown = false, pointerShown = false;
    if (item) {
        window.expandClass(item);
        const QString want = QStringLiteral("0x%1").arg(reinterpret_cast<quintptr>(hero), 0, 16);
        for (int i = 0; i < item->childCount(); ++i) {
            if (item->child(i)->text(1) != want) continue;
            objectShown = true;
            pointerShown = item->child(i)->text(2).contains(QStringLiteral("the game points to it at"));
        }
    }
    check("expanding the class lists its live object", objectShown);
    check("and says where the program keeps its pointer", pointerShown);
    // The Hero's 7 gold is found by its value, with a path from the program's pointer.
    bool goldFound = false;
    if (item) {
        const int places = window.findValue(item, "7");
        for (int i = 0; i < item->childCount(); ++i)
            goldFound = goldFound || (item->child(i)->text(0) == "7 as i32" && item->child(i)->text(2).startsWith("[gui_cppclasses_smoke+") &&
                                      item->child(i)->text(2).contains("]+C "));
        goldFound = goldFound && places >= 1 && window.findValue(item, "not a number") == 0;
    }
    check("a value is found in the class's objects, with a path that survives a restart", goldFound);
    // The value changes in the "game": a second search keeps only the place that followed.
    bool followed = false;
    if (item) {
        auto* live = static_cast<wolf_cpp_smoke::Hero*>(hero);
        const int first = window.findValue(item, "7");          // the gold, as before
        live->gold = 9; live->hp = 9;                           // now two places hold 9: the gold, and the hit points
        const int one = window.findValue(item, "9");            // only the gold held 7 before
        bool goldKept = false;
        for (int i = 0; i < item->childCount(); ++i)
            if (item->child(i)->text(0) == "9 as i32") goldKept = goldKept || item->child(i)->text(2).contains("]+C ");
        followed = first >= 1 && one == 1 && goldKept;
        if (!followed) {
            printf("    first=%d one=%d goldKept=%d\n", first, one, goldKept);
            for (int i = 0; i < item->childCount(); ++i) printf("    %s | %s | %s\n", qPrintable(item->child(i)->text(0)), qPrintable(item->child(i)->text(1)), qPrintable(item->child(i)->text(2)));
        }
        live->gold = 7; live->hp = 100;
    }
    check("a second search keeps only the place whose value followed", followed);
    // A game that keeps what it shows as a base and a change beside it: the
    // hit points stay 100, a wound of -20 appears, the player sees 80. No place
    // went from 100 to 80, so the places that hold the change are offered.
    bool changeOffered = false;
    if (item) {
        auto* live = static_cast<wolf_cpp_smoke::Hero*>(hero);
        window.findValue(item, "100");
        live->wound = -20.0f;
        const int after = window.findValue(item, "80");
        for (int i = 0; i < item->childCount(); ++i)
            changeOffered = changeOffered || (item->child(i)->text(0) == "the change -20 as float" && item->child(i)->text(2).contains("]+10 "));
        changeOffered = changeOffered && after >= 1 && window.statusText().contains("no place went from 100 to 80");
        if (!changeOffered) {
            printf("    after=%d status=%s\n", after, qPrintable(window.statusText()));
            for (int i = 0; i < item->childCount(); ++i) printf("    %s | %s\n", qPrintable(item->child(i)->text(0)), qPrintable(item->child(i)->text(2)));
        }
        live->wound = 0.0f;
    }
    check("when no place followed, the places that hold the change are offered", changeOffered);
    // (That a class without objects of its own lists those of the classes
    // built on it is checked in cecore_test: read in this process itself,
    // the window's own copies of a vtable's address look like objects.)

    window.filter("wolf_cpp_smoke");
    check("shorter names come first", tree->topLevelItemCount() == 2 && tree->topLevelItem(0)->text(0) == "wolf_cpp_smoke::Hero");
    // WOLFCE_CPPCLASSES_SHOT=file.png: the window as it looks, for review.
    if (const QByteArray shot = qgetenv("WOLFCE_CPPCLASSES_SHOT"); !shot.isEmpty()) {
        window.filter("smoke");
        if (tree->topLevelItemCount()) tree->topLevelItem(0)->setExpanded(true);
        QApplication::processEvents();
        window.grab().save(QString::fromLocal8Bit(shot));
    }
    // Without a text the likely player classes come first, in bold.
    window.filter(QString());
    check("without a text the class named Hero is among the first, in bold",
          tree->topLevelItemCount() >= 2 && tree->topLevelItem(0)->text(0) == "wolf_cpp_smoke::Hero" && tree->topLevelItem(0)->font(0).bold());
    window.filter("no class has this name");
    check("a text no class contains shows none", tree->topLevelItemCount() == 0);
    (void)added; (void)dissected; (void)label;

    // A REDengine 4 game: no class names in the program, but the script file
    // in the game's folder has them (the two-class bundle of the fuzz seeds,
    // copied to <game>/r6/cache as the game keeps it).
    {
        namespace fs = std::filesystem;
        const fs::path game = fs::temp_directory_path() / ("wolfce-cppsmoke-" + std::to_string(getpid()));
        std::error_code ec;
        fs::create_directories(game / "r6" / "cache", ec);
        fs::create_directories(game / "bin" / "x64", ec);
        fs::copy_file(fs::path(WOLFCE_SOURCE_DIR) / "fuzz" / "corpus" / "redscripts" / "two-classes", game / "r6" / "cache" / "final.redscripts",
                      fs::copy_options::overwrite_existing, ec);
        const std::string program = (game / "bin" / "x64" / "Game.exe").string();
        check("the script file is found from the program's folder",
              ce::redscriptsFileNear(program) == (game / "r6" / "cache" / "final.redscripts").string() &&
                  ce::redscriptsFileNear("/nonexistent/bin/x64/Game.exe").empty());
        ce::gui::CppClassBrowserWindow scripted(&proc);
        const bool read = scripted.readScriptClasses(QString::fromStdString(ce::redscriptsFileNear(program)));
        scripted.filter(QString());
        QTreeWidget* list = scripted.tree();
        QTreeWidgetItem* player = list->topLevelItemCount() ? list->topLevelItem(0) : nullptr;
        check("a script file's classes are listed, the player's first",
              read && scripted.showsScriptClasses() && scripted.classCount() == 2 && player && player->text(0) == "PlayerPuppet" &&
                  player->text(2) == "gamePuppet" && player->font(0).bold() && scripted.statusText().contains("not addresses"));
        if (player) player->setExpanded(true);
        QApplication::processEvents();
        bool own = false, inherited = false;
        for (int i = 0; player && i < player->childCount(); ++i) {
            own = own || (player->child(i)->text(1).isEmpty() && !player->child(i)->text(2).isEmpty());
            inherited = inherited || player->child(i)->text(1) == "gamePuppet";
        }
        check("expanding one lists its fields with their types, the inherited ones named", player && player->childCount() == 3 && own && inherited);
        // The "game" now holds the class's record as REDengine 4 keeps it
        // (in this test's own memory): the fields come with their offsets.
        {
            // On the heap, and volatile so the compiler keeps the writes nothing in this program reads.
            volatile uint64_t* record = new uint64_t[8]();
            volatile uint64_t* entries = new uint64_t[2]();
            volatile uint64_t (*properties)[8] = new uint64_t[2][8]();
            record[3] = ce::red4NameHash("PlayerPuppet");                       // +0x18
            record[5] = reinterpret_cast<uint64_t>(entries);                        // +0x28
            record[6] = (uint64_t(2) << 32) | 2;                                // capacity, size
            const char* names[2] = {"m_health", "m_vehicle"};
            for (int i = 0; i < 2; ++i) {
                entries[i] = reinterpret_cast<uint64_t>(&properties[i][0]);
                properties[i][1] = ce::red4NameHash(names[i]);                  // +8
                properties[i][4] = static_cast<uint64_t>(0x2C0 + i * 8);        // +0x20
            }
            scripted.filter("PlayerPuppet");
            QTreeWidgetItem* live = list->topLevelItemCount() ? list->topLevelItem(0) : nullptr;
            if (live) live->setExpanded(true);
            QApplication::processEvents();
            bool health = false, vehicle = false;
            for (int i = 0; live && i < live->childCount(); ++i) {
                health = health || (live->child(i)->text(0) == "m_health" && live->child(i)->text(1) == "+2C0" && live->child(i)->text(2) == "Float");
                vehicle = vehicle || (live->child(i)->text(0) == "m_vehicle" && live->child(i)->text(1) == "+2C8");
            }
            check("with the game's class record in memory the fields come with their offsets",
                  live && live->childCount() == 2 && health && vehicle && scripted.statusText().contains("read from the running game"));
            if (!(live && live->childCount() == 2 && health && vehicle)) {
                printf("    %s\n", qPrintable(scripted.statusText()));
                for (int i = 0; live && i < live->childCount(); ++i) printf("    %s | %s | %s\n", qPrintable(live->child(i)->text(0)), qPrintable(live->child(i)->text(1)), qPrintable(live->child(i)->text(2)));
            }
            record[3] = 0;
            delete[] record; delete[] entries; delete[] properties;
        }
        // A live object, in a separate process laid out as REDengine 4 does: a
        // program pointer first, itself at +8, the class record at +0x30 and
        // its value holder at +0x38, where m_health (+0x2C0) is 42.5. A child
        // and not this process: here Wolf CE's own reads leave copies of the
        // class record on the heap, which a game does not have.
        {
            int ready[2] = {-1, -1};
            const bool piped = pipe(ready) == 0;
            const pid_t child = piped ? fork() : -1;
            if (child == 0) {
                close(ready[0]);
                // mmap only: no allocator in a forked child of a threaded program.
                auto* page = static_cast<uint8_t*>(mmap(nullptr, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
                auto* rec = reinterpret_cast<uint64_t*>(page + 0x800);            // the class record, with memory before it
                auto* list = reinterpret_cast<uint64_t*>(page + 0xC00);           // its property list
                auto* props = reinterpret_cast<uint64_t(*)[8]>(page + 0xD00);     // two property records
                auto* object = reinterpret_cast<uint64_t*>(page + 0x1000);
                uint8_t* holder = page + 0x2000;
                rec[3] = ce::red4NameHash("PlayerPuppet");
                rec[5] = reinterpret_cast<uint64_t>(list);
                rec[6] = (uint64_t(2) << 32) | 2;
                const char* fieldNames[2] = {"m_health", "m_vehicle"};
                for (int i = 0; i < 2; ++i) {
                    list[i] = reinterpret_cast<uint64_t>(&props[i][0]);
                    props[i][1] = ce::red4NameHash(fieldNames[i]);
                    props[i][4] = static_cast<uint64_t>(0x2C0 + i * 8);
                }
                object[0] = reinterpret_cast<uint64_t>(&programMark);
                object[1] = reinterpret_cast<uint64_t>(object);
                object[6] = reinterpret_cast<uint64_t>(rec);
                object[7] = reinterpret_cast<uint64_t>(holder);
                const float healthValue = 42.5f;
                std::memcpy(holder + 0x2C0, &healthValue, 4);
                if (::write(ready[1], "r", 1) != 1) _exit(1);
                for (;;) pause();
            }
            char signal = 0;
            if (piped) close(ready[1]);
            const bool started = child > 0 && ::read(ready[0], &signal, 1) == 1;
            if (piped) close(ready[0]);
            bool liveFirst = false, valueShown = false;
            QString status;
            if (started) {
                ce::os::LinuxProcessHandle game(child);
                ce::gui::CppClassBrowserWindow inGame(&game);
                inGame.readScriptClasses(QString::fromStdString(ce::redscriptsFileNear(program)));
                inGame.filter("PlayerPuppet");
                auto* tree = inGame.findChild<QTreeWidget*>();
                QTreeWidgetItem* cls = tree && tree->topLevelItemCount() ? tree->topLevelItem(0) : nullptr;
                if (cls) cls->setExpanded(true);
                QApplication::processEvents();
                if (cls && cls->childCount()) {
                    QTreeWidgetItem* first = cls->child(0);
                    liveFirst = first->text(0) == "live object";
                    for (int i = 0; i < first->childCount(); ++i) valueShown = valueShown || first->child(i)->text(0) == "m_health = 42.5";
                }
                status = inGame.statusText();
            }
            if (child > 0) { kill(child, SIGKILL); waitpid(child, nullptr, 0); }
            check("a live object of the class comes first, with its field's value read from its value holder",
                  started && liveFirst && valueShown && status.contains("1 live"));
            if (!(liveFirst && valueShown)) printf("    %s\n", qPrintable(status));
        }
        scripted.filter("game");
        check("the filter works on script classes", list->topLevelItemCount() == 1 && list->topLevelItem(0)->text(0) == "gamePuppet");
        check("a file that is not a script bundle is refused with the reason",
              !scripted.readScriptClasses(QStringLiteral(WOLFCE_SOURCE_DIR "/CMakeLists.txt")) && !scripted.showsScriptClasses() &&
                  !scripted.statusText().isEmpty());
        if (const QByteArray shot = qgetenv("WOLFCE_CPPCLASSES_SHOT"); !shot.isEmpty()) {
            scripted.readScriptClasses(QString::fromStdString(ce::redscriptsFileNear(program)));
            scripted.filter(QString());
            if (list->topLevelItemCount()) list->topLevelItem(0)->setExpanded(true);
            QApplication::processEvents();
            scripted.grab().save(QString::fromLocal8Bit(shot) + ".scripts.png");
        }
        fs::remove_all(game, ec);
    }

    ce::gui::CppClassBrowserWindow none(nullptr);
    check("without a process it says so", !none.readClasses());
    printf("gui cpp classes smoke: %s\n", failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}
