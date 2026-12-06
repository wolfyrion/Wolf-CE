// Offscreen smoke test of the Unity browser on this process: an IL2CPP class
// layout given to the bridge cache, and a runtime class with two live
// objects laid out on the heap the way IL2CPP keeps them. Exit 0 on success.
//
// With --mono <pid> (test/native_mono_gate.py): the browser on a running Mono
// game (test/native_mono_game.cs), through the Mono helper.
#include "gui/unitybrowser.hpp"
#include "gui/structuredissector.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "platform/linux/linux_process.hpp"

#include <sys/mman.h>
#include <sys/prctl.h>
#include <QApplication>
#include <QLabel>
#include <QTreeWidget>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>

// --find-player <pid> <field>: on a running Unity Mono game (read only): the
// window's Find the player opens the first class, its most used live object
// is chosen, and double-clicking <field> asks for that object's field.
static int findPlayerSmoke(pid_t pid, const char* fieldName) {
    ce::os::LinuxProcessHandle proc(pid);
    ce::gui::UnityBrowserWindow window(&proc);
    QString expression;
    QObject::connect(&window, &ce::gui::UnityBrowserWindow::addFieldRequested,
                     [&](const QString& e, quint32, int, const QString&) { expression = e; });
    window.show();
    if (!window.connectToMono()) {
        QString why;
        for (auto* label : window.findChildren<QLabel*>()) if (!label->text().isEmpty()) why = label->text();
        printf("FIND_PLAYER connect FAILED: %s\n", qPrintable(why));
        return 1;
    }
    window.findPlayer();
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* cls = tree->topLevelItemCount() ? tree->topLevelItem(0) : nullptr;
    printf("first class: %s\n", cls ? qPrintable(cls->text(0)) : "-");
    QTreeWidgetItem* fields = cls && cls->childCount() == 2 ? cls->child(0) : nullptr;
    QTreeWidgetItem* objects = cls && cls->childCount() == 2 ? cls->child(1) : nullptr;
    printf("%s\n", objects ? qPrintable(objects->text(0)) : "no objects");
    QTreeWidgetItem* field = nullptr;
    for (int i = 0; fields && i < fields->childCount(); ++i)
        if (fields->child(i)->text(0) == QString::fromLocal8Bit(fieldName)) field = fields->child(i);
    if (field) emit tree->itemDoubleClicked(field, 0);
    bool ok = false;
    const QStringList parts = expression.split("+0x");
    int32_t value = 0;
    if (parts.size() == 2) {
        const uintptr_t address = parts[0].toULongLong(&ok, 16) + parts[1].toULongLong(nullptr, 16);
        ok = ok && proc.read(address, &value, sizeof value).value_or(0) == sizeof value;
    }
    printf("field %s -> '%s' = %d\n", fieldName, qPrintable(expression), value);
    printf("FIND_PLAYER %s\n", ok ? "OK" : "FAILED");
    return ok ? 0 : 1;
}

static int monoSmoke(pid_t pid) {
    ce::os::LinuxProcessHandle proc(pid);
    ce::gui::UnityBrowserWindow window(&proc);
    QString expression;
    int valueType = -1;
    QObject::connect(&window, &ce::gui::UnityBrowserWindow::addFieldRequested, [&](const QString& e, quint32, int t, const QString&) {
        expression = e;
        valueType = t;
    });
    window.show();
    const bool connected = window.connectToMono();
    window.searchClasses("wolf.game.player");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* item = nullptr;
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
        if (tree->topLevelItem(i)->text(0) == "Player") item = tree->topLevelItem(i);
    if (item) window.expandClass(item);
    QTreeWidgetItem* fields = item && item->childCount() == 2 ? item->child(0) : nullptr;
    QTreeWidgetItem* objects = item && item->childCount() == 2 ? item->child(1) : nullptr;
    QTreeWidgetItem *health = nullptr, *lives = nullptr;
    for (int i = 0; fields && i < fields->childCount(); ++i) {
        if (fields->child(i)->text(0) == "Health") health = fields->child(i);
        if (fields->child(i)->text(0) == "Lives") lives = fields->child(i);
    }
    const bool listed = connected && health && health->text(1) == "0x0010" && health->text(2) == "int" && lives &&
                        lives->text(1).startsWith("0x") && objects && objects->childCount() == 1;
    printf("  Mono: the class, its fields, a static's address and its live object: %s\n", listed ? "OK" : "FAILED");
    if (!listed)
        printf("    connected=%d classes=%d fields=%d health=%s lives=%s objects=%d\n", connected, tree->topLevelItemCount(),
               fields ? fields->childCount() : -1, health ? qPrintable(health->text(1)) : "-", lives ? qPrintable(lives->text(1)) : "-",
               objects ? objects->childCount() : -1);
    bool added = false;
    if (listed) {
        // One live object: it is the base at once.
        emit tree->itemDoubleClicked(health, 0);
        const QString object = objects->child(0)->text(1);
        added = expression == object + "+0x10" && valueType == static_cast<int>(ce::ValueType::Int32);
        emit tree->itemDoubleClicked(lives, 0);
        added = added && expression == lives->text(1) && valueType == static_cast<int>(ce::ValueType::Int32);
        if (!added) printf("    expression '%s', type %d\n", qPrintable(expression), valueType);
    }
    printf("  Mono: an instance field at the object and a static at its address: %s\n", added ? "OK" : "FAILED");
    // The Structure Dissector types the live object's bytes from its class.
    bool dissected = false;
    if (listed) {
        bool okAddress = false;
        const quint64 object = objects->child(0)->text(1).toULongLong(&okAddress, 16);
        ce::gui::StructureDissector dissector(&proc, static_cast<uintptr_t>(object));
        QString why;
        dissected = okAddress && dissector.typeAsMonoClass(QString(), &why) && dissector.typedClassName() == "Wolf.Game.Player" &&
                    dissector.fieldNameForTest(0x10) == "Health" && dissector.fieldTypeForTest(0x10) == ce::ValueType::Int32 &&
                    dissector.fieldNameForTest(0x18) == "Gold" && dissector.fieldTypeForTest(0x18) == ce::ValueType::Int64;
        if (!dissected) printf("    dissector: %s, class '%s'\n", qPrintable(why), qPrintable(dissector.typedClassName()));
    }
    printf("  Mono: Type as Unity labels the object's bytes from its own class: %s\n", dissected ? "OK" : "FAILED");
    const bool ok = listed && added && dissected;
    printf("GUI_UNITY_MONO_SMOKE %s\n", ok ? "OK" : "FAILED");
    return ok ? 0 : 1;
}

// With --dotnet <pid> (test/coreclr_gate.py): the browser on a running .NET
// (CoreCLR) game, test/coreclr_game.cs, read through wolfce-dotnet-helper.
static int dotnetSmoke(pid_t pid) {
    ce::os::LinuxProcessHandle proc(pid);
    ce::gui::UnityBrowserWindow window(&proc);
    QString expression;
    int valueType = -1;
    QObject::connect(&window, &ce::gui::UnityBrowserWindow::addFieldRequested, [&](const QString& e, quint32, int t, const QString&) {
        expression = e;
        valueType = t;
    });
    window.show();
    const bool connected = window.connectToGame();   // a .NET game: no question asked
    window.searchClasses("wolf.game.player");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* item = nullptr;
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
        if (tree->topLevelItem(i)->text(0) == "Player") item = tree->topLevelItem(i);
    if (item) window.expandClass(item);
    QTreeWidgetItem* fields = item && item->childCount() == 2 ? item->child(0) : nullptr;
    QTreeWidgetItem* objects = item && item->childCount() == 2 ? item->child(1) : nullptr;
    QTreeWidgetItem *health = nullptr, *lives = nullptr, *level = nullptr;
    for (int i = 0; fields && i < fields->childCount(); ++i) {
        if (fields->child(i)->text(0) == "Health") health = fields->child(i);
        if (fields->child(i)->text(0) == "Lives") lives = fields->child(i);
        if (fields->child(i)->text(0) == "Level") level = fields->child(i);
    }
    // CoreCLR: Level (the parent's) at 0x8, Health at 0xc, after the MethodTable.
    const bool listed = connected && health && health->text(1) == "0x000c" && health->text(2) == "int" && level &&
                        level->text(1) == "0x0008" && lives && lives->text(1).startsWith("0x") && objects &&
                        objects->childCount() == 1;
    printf("  .NET: the class, its fields (the parent's too), a static's address and its live object: %s\n", listed ? "OK" : "FAILED");
    if (!listed)
        printf("    connected=%d classes=%d fields=%d health=%s level=%s lives=%s objects=%d\n", connected, tree->topLevelItemCount(),
               fields ? fields->childCount() : -1, health ? qPrintable(health->text(1)) : "-", level ? qPrintable(level->text(1)) : "-",
               lives ? qPrintable(lives->text(1)) : "-", objects ? objects->childCount() : -1);
    bool added = false;
    if (listed) {
        emit tree->itemDoubleClicked(health, 0);
        const QString object = objects->child(0)->text(1);
        added = expression == object + "+0xc" && valueType == static_cast<int>(ce::ValueType::Int32);
        emit tree->itemDoubleClicked(lives, 0);
        added = added && expression == lives->text(1) && valueType == static_cast<int>(ce::ValueType::Int32);
        if (!added) printf("    expression '%s', type %d\n", qPrintable(expression), valueType);
    }
    printf("  .NET: an instance field at the object and a static at its address: %s\n", added ? "OK" : "FAILED");
    // The Structure Dissector types the live object's bytes from its own type
    // (the parent's Level too), and by the class's name. CoreCLR lays the
    // object reference (Name) before the long (Gold).
    bool dissected = false;
    if (listed) {
        bool okAddress = false;
        const quint64 object = objects->child(0)->text(1).toULongLong(&okAddress, 16);
        ce::gui::StructureDissector own(&proc, static_cast<uintptr_t>(object));
        ce::gui::StructureDissector named(&proc, static_cast<uintptr_t>(object));
        QString why, whyNamed;
        auto typed = [](ce::gui::StructureDissector& d) {
            return d.typedClassName() == "Wolf.Game.Player" && d.fieldNameForTest(0x8) == "Level" &&
                   d.fieldNameForTest(0xc) == "Health" && d.fieldTypeForTest(0xc) == ce::ValueType::Int32 &&
                   d.fieldNameForTest(0x10) == "Name" && d.fieldNameForTest(0x18) == "Gold" &&
                   d.fieldTypeForTest(0x18) == ce::ValueType::Int64;
        };
        ce::gui::StructureDissector missing(&proc, static_cast<uintptr_t>(object));
        QString whyMissing;
        dissected = okAddress && own.typeAsDotNet(QString(), &why) && typed(own) &&
                    named.typeAsDotNet("Player", &whyNamed) && typed(named) &&
                    !missing.typeAsDotNet("NoSuchClass", &whyMissing) && whyMissing.contains("NoSuchClass");
        if (!dissected) {
            printf("    dissector: %s / %s / %s, class '%s'; fields:", qPrintable(why), qPrintable(whyNamed), qPrintable(whyMissing),
                   qPrintable(own.typedClassName()));
            for (int at = 0; at <= 0x20; at += 4)
                printf(" %x=%s/%d", at, qPrintable(own.fieldNameForTest(at)), static_cast<int>(own.fieldTypeForTest(at)));
            printf("\n");
        }
    }
    printf("  .NET: Type as .NET labels the object's bytes from its own type and by name: %s\n", dissected ? "OK" : "FAILED");
    const bool ok = listed && added && dissected;
    printf("GUI_UNITY_DOTNET_SMOKE %s\n", ok ? "OK" : "FAILED");
    return ok ? 0 : 1;
}

// The IL2CPP runtime path: a stand-in native game (test/fake_il2cpp_game.c
// with test/fake_gameassembly.c) whose classes come from its il2cpp_*
// functions through the helper, as for a game with an unreadable
// global-metadata.dat.
static bool il2cppRuntimeSmoke() {
#if defined(CE_FAKE_IL2CPP_GAME) && defined(__x86_64__)
    int out[2];
    if (pipe(out)) return false;
    const pid_t game = fork();
    if (!game) {
        dup2(out[1], 1); close(out[0]); close(out[1]);
        execl(CE_FAKE_IL2CPP_GAME, CE_FAKE_IL2CPP_GAME, CE_FAKE_GAMEASSEMBLY, nullptr);
        _exit(127);
    }
    close(out[1]);
    char ready[6] = {};
    const bool up = read(out[0], ready, 6) == 6 && std::memcmp(ready, "READY", 5) == 0;
    bool ok = false;
    if (up) {
        ce::os::LinuxProcessHandle proc(game);
        ce::gui::UnityBrowserWindow window(&proc);
        window.show();
        const bool connected = window.connectToIl2CppRuntime();
        window.searchClasses("boss");
        QTreeWidget* tree = window.tree();
        QTreeWidgetItem* item = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
        if (item) window.expandClass(item);
        QTreeWidgetItem* fields = item && item->childCount() == 2 ? item->child(0) : nullptr;
        QTreeWidgetItem *hp = nullptr, *health = nullptr;
        for (int i = 0; fields && i < fields->childCount(); ++i) {
            if (fields->child(i)->text(0) == "hp") hp = fields->child(i);
            if (fields->child(i)->text(0) == "health") health = fields->child(i);
        }
        ok = connected && item && item->text(0) == "Boss" && hp && hp->text(1) == "0x0018" && health &&
             health->text(1) == "0x0010" && health->text(3) == "Game.Player" && ::kill(game, 0) == 0;
        if (!ok)
            printf("    connected=%d classes=%d fields=%d\n", connected, tree->topLevelItemCount(), fields ? fields->childCount() : -1);
    }
    kill(game, SIGKILL);
    waitpid(game, nullptr, 0);
    close(out[0]);
    printf("  IL2CPP runtime: a class and its fields (its base class's too) from the game's runtime: %s\n", ok ? "OK" : "FAILED");
    return ok;
#else
    return true;
#endif
}

// The fixture process: the class, its strings and two objects in a mapping
// at a fixed address, nothing else of interest, then it waits to be read.
static constexpr uintptr_t kFixtureBase = 0x7e5000000000;
static int fixtureProcess() {
    auto* arena = static_cast<char*>(mmap(reinterpret_cast<void*>(kFixtureBase), 0x10000, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
    if (arena != reinterpret_cast<char*>(kFixtureBase)) return 126;
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
    auto* strings = arena + 0x100;
    std::memcpy(strings, "\0WolfSmoke\0WolfSmokeHero\0Image", 31);
    auto* klass = reinterpret_cast<uint64_t*>(arena + 0x1000);   // about sizeof(Il2CppClass) follows, zero
    klass[0] = reinterpret_cast<uint64_t>(strings + 25);   // image
    klass[2] = reinterpret_cast<uint64_t>(strings + 11);   // name
    klass[3] = reinterpret_cast<uint64_t>(strings + 1);    // namespaze
    auto* first = reinterpret_cast<uint64_t*>(arena + 0x4000);
    auto* second = reinterpret_cast<uint64_t*>(arena + 0x8000);
    reinterpret_cast<int32_t*>(first)[4] = 100;   // health at 0x10
    first[0] = reinterpret_cast<uint64_t>(klass);
    second[0] = reinterpret_cast<uint64_t>(klass);
    for (;;) pause();
}

[[maybe_unused]] static bool fixtureSmoke() {
    // The "game": the class record, its strings and two objects at a fixed
    // address in a small process of its own (this program started again
    // with --fixture, before Qt). Read in this process, or in a fork of
    // it, the search also met what the heap happened to hold: a stale
    // pointer equal to the class's address, left by an earlier mapping at
    // the same place, made a third "object" in about one run in ten.
    auto* arena = reinterpret_cast<char*>(kFixtureBase);
    auto* klass = reinterpret_cast<uint64_t*>(arena + 0x1000);
    auto* first = reinterpret_cast<uint64_t*>(arena + 0x4000);
    auto* second = reinterpret_cast<uint64_t*>(arena + 0x8000);

    ce::Il2CppBinaryLayout layout;
    layout.ok = true;
    ce::Il2CppClassLayout cls;
    cls.image = "Assembly-CSharp.dll"; cls.namespaceName = "WolfSmoke"; cls.name = "WolfSmokeHero"; cls.parentName = "UnityEngine.MonoBehaviour";
    ce::Il2CppResolvedField health; health.name = "health"; health.offset = 0x10; health.typeEnum = 8; health.typeName = "System.Int32";
    ce::Il2CppResolvedField speed; speed.name = "speed"; speed.offset = 0x14; speed.typeEnum = 0xC; speed.typeName = "System.Single";
    cls.fields = {health, speed};
    layout.classes = {cls};
    const pid_t game = fork();
    if (game == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        execl("/proc/self/exe", "gui_unity_smoke", "--fixture", static_cast<char*>(nullptr));
        _exit(127);
    }
    struct EndGame { pid_t pid; ~EndGame() { if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, nullptr, 0); } } } endGame{game};
    ce::os::LinuxProcessHandle proc(game);
    // Wait until the fixture is in place (the second object is written last).
    for (int tries = 0; tries < 500; ++tries) {
        uint64_t header = 0;
        if (proc.read(reinterpret_cast<uintptr_t>(second), &header, sizeof header) && header == reinterpret_cast<uint64_t>(klass)) break;
        usleep(10000);
    }
    ce::cacheIl2CppBridge(proc, ce::Il2CppBridge::fromLayout(layout, 0x7f0000000000, "GameAssembly.so"));

    ce::gui::UnityBrowserWindow window(&proc);
    QString expression;
    int valueType = -1;
    QObject::connect(&window, &ce::gui::UnityBrowserWindow::addFieldRequested, [&](const QString& e, quint32, int t, const QString&) {
        expression = e;
        valueType = t;
    });
    window.show();
    const bool connected = window.connectToGame();
    window.searchClasses("smokehero");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* item = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
    if (item) window.expandClass(item);
    QTreeWidgetItem* fields = item && item->childCount() == 2 ? item->child(0) : nullptr;
    QTreeWidgetItem* objects = item && item->childCount() == 2 ? item->child(1) : nullptr;
    // Both objects are listed, and only they.
    auto listedObject = [&](void* object) {
        for (int i = 0; objects && i < objects->childCount(); ++i)
            if (objects->child(i)->text(1) == QStringLiteral("0x%1").arg(reinterpret_cast<quint64>(object), 0, 16)) return true;
        return false;
    };
    const bool listed = connected && item && item->text(0) == "WolfSmokeHero" && fields && fields->childCount() == 2 &&
                        listedObject(first) && listedObject(second) && objects->childCount() == 2;
    printf("  the class, its fields and its two live objects: %s\n", listed ? "OK" : "FAILED");
    if (!listed)
        printf("    connected=%d classes=%d children=%d fields=%d objects=%d\n", connected, tree->topLevelItemCount(),
               item ? item->childCount() : -1, fields ? fields->childCount() : -1, objects ? objects->childCount() : -1);

    // Several objects: none is the base until one is double-clicked.
    bool added = false;
    if (listed) {
        emit tree->itemDoubleClicked(fields->child(0), 0);
        const bool askedForBase = (objects->childCount() == 1 || expression.isEmpty()) &&
                                  valueType == static_cast<int>(ce::ValueType::Int32);
        QTreeWidgetItem* firstObject = nullptr;
        for (int i = 0; i < objects->childCount(); ++i)
            if (objects->child(i)->text(1) == QStringLiteral("0x%1").arg(reinterpret_cast<quint64>(first), 0, 16))
                firstObject = objects->child(i);
        if (firstObject) emit tree->itemDoubleClicked(firstObject, 0);
        emit tree->itemDoubleClicked(fields->child(0), 0);
        added = askedForBase && firstObject &&
                expression == QStringLiteral("0x%1+0x10").arg(reinterpret_cast<quint64>(first), 0, 16);
        if (!added) printf("    expression '%s', type %d\n", qPrintable(expression), valueType);
    }
    printf("  a field is added at the chosen object, as an Int32: %s\n", added ? "OK" : "FAILED");
    // Find the player: the hero class first, opened.
    window.findPlayer();
    QTreeWidgetItem* hero = tree->topLevelItemCount() >= 1 ? tree->topLevelItem(0) : nullptr;
    const bool player = hero && hero->text(0) == "WolfSmokeHero" && hero->isExpanded() && hero->childCount() == 2;
    printf("  Find the player lists the hero class first and opens it: %s\n", player ? "OK" : "FAILED");
    window.searchClasses("nothing-like-this");
    const bool empty = tree->topLevelItemCount() == 0;
    ce::cacheIl2CppBridge(proc, nullptr);
    return listed && added && player && empty;
}

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--fixture") == 0) return fixtureProcess();
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (argc == 3 && std::strcmp(argv[1], "--mono") == 0) return monoSmoke(static_cast<pid_t>(std::atoi(argv[2])));
    if (argc == 3 && std::strcmp(argv[1], "--dotnet") == 0) return dotnetSmoke(static_cast<pid_t>(std::atoi(argv[2])));
    if (argc == 4 && std::strcmp(argv[1], "--find-player") == 0)
        return findPlayerSmoke(static_cast<pid_t>(std::atoi(argv[2])), argv[3]);

    // Under ASan the object search would walk the fixture's terabytes of
    // shadow memory (it is this program too): its checks run without ASan.
#ifdef __SANITIZE_ADDRESS__
    const bool objects = true;
    printf("  (the fixture's live objects: skipped under ASan, its shadow memory is terabytes)\n");
#else
    const bool objects = fixtureSmoke();
#endif
    const bool runtime = il2cppRuntimeSmoke();
    const bool ok = objects && runtime;
    printf("GUI_UNITY_SMOKE %s\n", ok ? "OK" : "FAILED");
    return ok ? 0 : 1;
}
