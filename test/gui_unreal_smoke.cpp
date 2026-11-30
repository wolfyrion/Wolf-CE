// Offscreen smoke test for the Unreal Engine browser: the tables of
// test/unreal_fixture.c are laid out in this process, which the window reads
// like a game (no ptrace needed). It finds GNames and GObjects itself, lists
// a class by part of its name, shows its properties with offsets and types,
// finds its live object and makes it the base of a property it adds.

#include "gui/unrealbrowser.hpp"
#include "gui/structuredissector.hpp"
#include "gui/appearancefinder.hpp"
#include "analysis/appearance.hpp"
#include "analysis/unreal_reader.hpp"
#include "platform/linux/linux_process.hpp"

#include <QApplication>
#include <QTreeWidget>

#include <cstdio>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>

extern "C" void unreal_fixture_setup(uintptr_t* namesAddress, uintptr_t* objectsAddress);

static int failures = 0;
static void check(const char* name, bool ok) {
    std::printf("  %s: %s\n", name, ok ? "OK" : "FAILED");
    if (!ok) ++failures;
}

static QTreeWidgetItem* child(QTreeWidgetItem* item, const QString& prefix) {
    for (int i = 0; item && i < item->childCount(); ++i)
        if (item->child(i)->text(0).startsWith(prefix)) return item->child(i);
    return nullptr;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    uintptr_t names = 0, objects = 0;
    unreal_fixture_setup(&names, &objects);
    std::printf("── Unreal Engine browser ──\n");

    ce::os::LinuxProcessHandle process(getpid());
    ce::gui::UnrealBrowserWindow window(&process);
    window.show();
    check("finds GNames and GObjects in the game", window.connectToGame());

    window.searchClasses("paw");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* pawn = nullptr;
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
        if (tree->topLevelItem(i)->text(0) == "Pawn") pawn = tree->topLevelItem(i);
    check("a class found by part of its name", pawn && tree->topLevelItemCount() == 1);
    if (!pawn) return 1;

    window.expandClass(pawn);
    QTreeWidgetItem* properties = child(pawn, "Properties");
    QTreeWidgetItem* health = child(properties, "Health");
    QTreeWidgetItem* speed = child(properties, "Speed[3]");
    QTreeWidgetItem* root = child(properties, "RootComponent");
    check("properties with offsets and types, inherited ones too",
          properties && properties->childCount() == 3 && health && health->text(1) == "0x02a0" &&
              health->text(2) == "FloatProperty" && speed && root && root->text(0).contains("(Actor)"));
    QTreeWidgetItem* live = child(pawn, "Live objects");
    if (live) live->setExpanded(true);
    pawn->setExpanded(true);
    if (argc > 1) { QApplication::processEvents(); window.grab().save(argv[1]); }   // gui_unreal_smoke shot.png
    check("its live object", live && live->childCount() == 1 && live->child(0)->text(0) == "Pawn_0");

    int added = 0;
    QString expression, label;
    quint32 offset = 0;
    int type = -1;
    QObject::connect(&window, &ce::gui::UnrealBrowserWindow::addPropertyRequested,
                     [&](const QString& e, quint32 o, int t, const QString& l) { ++added; expression = e; offset = o; type = t; label = l; });
    emit tree->itemDoubleClicked(health, 0);
    const bool onObject = added == 1 && live && expression == live->child(0)->text(1) + "+0x2a0" && offset == 0x2a0 &&
        type == static_cast<int>(ce::ValueType::Float) && label == "Pawn.Health";
    check("a property is added at the one live object, as a Float", onObject);

    check("value types follow the property type and size",
          ce::gui::unrealTypeToValueType("DoubleProperty", 8) == ce::ValueType::Double &&
              ce::gui::unrealTypeToValueType("ObjectProperty", 8) == ce::ValueType::Pointer &&
              ce::gui::unrealTypeToValueType("StructProperty", 24) == ce::ValueType::Double &&
              ce::gui::unrealTypeToValueType("StructProperty", 12) == ce::ValueType::Float &&
              ce::gui::unrealTypeToValueType("BoolProperty", 1) == ce::ValueType::Byte &&
              ce::gui::unrealTypeToValueType("EnumProperty", 1) == ce::ValueType::Byte);

    // The Structure Dissector types the live object's bytes from its class.
    if (live && live->childCount() == 1) {
        bool okAddress = false;
        const quint64 object = live->child(0)->text(1).toULongLong(&okAddress, 16);
        ce::gui::StructureDissector dissector(&process, static_cast<uintptr_t>(object));
        QString why;
        const bool typed = okAddress && dissector.typeAsUnrealClass(QString(), &why);
        check("Type as Unreal labels an object's bytes from its own class",
              typed && dissector.typedClassName() == "Pawn" && dissector.fieldNameForTest(0x2a0) == "Health" &&
                  dissector.fieldTypeForTest(0x2a0) == ce::ValueType::Float);
        if (!typed) std::printf("    %s\n", qPrintable(why));
        QString missing;
        check("and says so for a class it cannot find", !dissector.typeAsUnrealClass("NoSuchClassHere", &missing) &&
                                                         missing.contains("NoSuchClassHere"));
    }

    window.searchClasses("no such class at all");
    check("a search without results empties the list", tree->topLevelItemCount() == 0);

    // Find the player: the PlayerController's AcknowledgedPawn, no class name typed.
    const bool foundPlayer = window.findPlayer();
    QTreeWidgetItem* playerClass = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
    check("Find the player shows the character's class, its object chosen",
          foundPlayer && playerClass && playerClass->text(0) == "Pawn" && playerClass->isExpanded() &&
              playerClass->childCount() == 2);

    // The appearance finder's Unreal source: the player's character with its
    // plain properties (the object property left out), and no look field in it.
    {
        ce::UnrealReader reader(process, names, objects);
        auto source = ce::unrealLookSource(process, reader);
        const auto classes = source->classes();
        const ce::LookClassInfo* pawnClass = nullptr;
        for (const auto& cls : classes) if (cls.name.ends_with("Pawn")) pawnClass = &cls;
        bool typed = false;
        if (pawnClass && pawnClass->fields.size() == 3)
            typed = pawnClass->fields[0].name == "Health" && pawnClass->fields[0].type == ce::ValueType::Float &&
                    pawnClass->fields[1].name == "Speed" && pawnClass->fields[1].type == ce::ValueType::Int32;
        check("appearance source: the player's class with its plain properties and its object",
              pawnClass && typed && pawnClass->knownObjects.size() == 1 && pawnClass->bonus > 0);
        check("appearance source: health and speed are not the look", ce::findLooks(process, *source).empty());
        ce::gui::AppearanceFinderWindow finder(&process);
        finder.show();
        check("Appearance Finder: the Unreal game found, and it says no look field is there yet",
              !finder.find() && finder.statusText().startsWith("Unreal Engine") && finder.statusText().contains("no look field"));
    }

    // A process without Unreal tables (sleep): opening the browser searches
    // only the game module; all memory only after the user says yes, since
    // that search crashed Remnant: From the Ashes under Proton.
    if (pid_t other = fork(); other == 0) {
        execlp("sleep", "sleep", "30", static_cast<char*>(nullptr));
        _exit(127);
    } else if (other > 0) {
        usleep(200 * 1000);
        ce::os::LinuxProcessHandle sleeper(other);
        ce::gui::UnrealBrowserWindow none(&sleeper);
        auto status = [&] { return none.statusText(); };
        const bool quiet = !none.connectToGame();
        check("not in the game module: nothing found, and it says how to search all memory",
              quiet && status().contains("Find GNames and GObjects"));
        none.setAllMemoryAnswerForTest(0);
        check("all memory declined: nothing searched or found", !none.connectToGame(true) && status().contains("No Unreal Engine"));
        none.setAllMemoryAnswerForTest(1);
        check("all memory searched when the user says yes: still nothing in sleep", !none.connectToGame(true));
        kill(other, SIGKILL);
        waitpid(other, nullptr, 0);
    }

    std::printf("%s\n", failures ? "GUI_UNREAL_SMOKE FAILED" : "GUI_UNREAL_SMOKE OK");
    return failures ? 1 : 0;
}
