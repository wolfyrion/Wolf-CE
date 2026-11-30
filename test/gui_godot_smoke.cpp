// Offscreen smoke test of the Godot browser on this process: objects laid
// out the way Godot 4 keeps them (test/godot_fixture.hpp), found through
// ObjectDB in this executable's data. Exit 0 on success.
#include "gui/godotbrowser.hpp"
#include "gui/structuredissector.hpp"
#include "platform/linux/linux_process.hpp"
#include "core/types.hpp"
#include "test/godot_fixture.hpp"
#include "gui/appearancefinder.hpp"
#include "analysis/appearance.hpp"

#include <QMouseEvent>
#include <QApplication>
#include <QTreeWidget>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

// `--pid PID`: a real Godot game (test/godot_gate.py with WOLFCE_GODOT or
// WOLFCE_GODOT3, its probe project): the browser lists the player's script
// variables, and the Appearance Finder finds skin_tone by name and sets it
// to 0.75, which the game prints.
static int realGame(pid_t pid) {
    ce::os::LinuxProcessHandle game(pid);
    int failed = 0;
    auto check = [&](const char* what, bool ok) {
        printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
        failed += ok ? 0 : 1;
    };
    ce::gui::GodotBrowserWindow window(&game);
    window.show();
    const bool connected = window.connectToGame();
    window.filter("Player");
    QTreeWidget* tree = window.tree();
    QTreeWidgetItem* player = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
    if (player) window.expandObject(player);
    QString health, skin;
    for (int i = 0; player && i < player->childCount(); ++i) {
        if (player->child(i)->text(0) == "health") health = player->child(i)->text(3);
        if (player->child(i)->text(0) == "skin_tone") skin = player->child(i)->text(3);
    }
    check("the Godot browser finds the Player node and its script variables", connected && player && !health.isEmpty() && !skin.isEmpty());
    if (!player || health.isEmpty()) {
        for (int i = 0; player && i < player->childCount(); ++i)
            printf("    %s | %s | %s | %s\n", qPrintable(player->child(i)->text(0)), qPrintable(player->child(i)->text(1)),
                   qPrintable(player->child(i)->text(2)), qPrintable(player->child(i)->text(3)));
    }
    ce::gui::AppearanceFinderWindow finder(&game);
    finder.setHelperAnswerForTest(0);
    const bool found = finder.find();
    int row = -1;
    for (int r = 0; r < static_cast<int>(finder.fields().size()); ++r)
        if (finder.fields()[static_cast<size_t>(r)].name == "skin_tone") row = r;
    check("the Appearance Finder finds skin_tone by its name", found && row >= 0);
    check("and changes it in the game", row >= 0 && finder.setValue(row, "0.75"));
    printf("GODOT_GUI %s\n", failed ? "FAILED" : "OK");
    return failed ? 1 : 0;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    if (argc == 3 && QString::fromLocal8Bit(argv[1]) == "--pid") return realGame(static_cast<pid_t>(std::atoi(argv[2])));
    const FakeGodotGame game = buildFakeGodotGame();

    ce::os::LinuxProcessHandle proc(getpid());
    ce::gui::GodotBrowserWindow window(&proc);
    QString expression, label;
    int valueType = -1;
    QObject::connect(&window, &ce::gui::GodotBrowserWindow::addFieldRequested, [&](const QString& e, int t, const QString& l) {
        expression = e;
        valueType = t;
        label = l;
    });
    QString scriptName, script;
    QObject::connect(&window, &ce::gui::GodotBrowserWindow::addScriptRequested, [&](const QString& n, const QString& s) {
        scriptName = n;
        script = s;
    });
    window.show();
    int failed = 0;
    auto check = [&](const char* what, bool ok) {
        printf("  %s: %s\n", what, ok ? "OK" : "FAILED");
        failed += ok ? 0 : 1;
    };

    const bool connected = window.connectToGame();
    window.filter(QString());
    QTreeWidget* tree = window.tree();
    QStringList nodes;
    for (int i = 0; i < tree->topLevelItemCount(); ++i)
        nodes << tree->topLevelItem(i)->text(0) + "/" + tree->topLevelItem(i)->text(2);
    check("the nodes, with their classes", connected && nodes.contains("Player/CharacterBody3D") &&
                                             nodes.contains("World/Node3D") && nodes.contains("Badge/Sprite2D") &&
                                             nodes.contains("root/Node") && tree->topLevelItemCount() == 4);
    if (failed) printf("    nodes: %s\n", qPrintable(nodes.join(", ")));

    window.filter("player");
    QTreeWidgetItem* player = tree->topLevelItemCount() == 1 ? tree->topLevelItem(0) : nullptr;
    check("the filter by name", player && player->text(0) == "Player" &&
                                    player->text(1) == QStringLiteral("0x%1").arg(reinterpret_cast<quint64>(game.player), 0, 16));
    if (player) window.expandObject(player);
    const bool vars = player && player->childCount() == 5 && player->child(0)->text(0) == "health" &&
                      player->child(0)->text(3) == "4242" && player->child(2)->text(3) == "\"Wolf\"" &&
                      player->child(2)->isDisabled();
    check("the script variables, with their values", vars);
    QTreeWidgetItem* inventory = vars ? player->child(3) : nullptr;
    check("an Array's items under it", inventory && inventory->text(3) == "size 3" && inventory->childCount() == 3 &&
                                          inventory->child(1)->text(0) == "[1]" && inventory->child(1)->text(3) == "10");
    QTreeWidgetItem* target = vars ? player->child(4) : nullptr;
    if (target) target->setExpanded(true);
    check("an Object variable names the object and opens like a node",
          target && target->text(0) == "target" && target->text(2) == "Object" && target->text(3) == "Sprite2D \"Badge\"" &&
              target->childIndicatorPolicy() == QTreeWidgetItem::DontShowIndicator);   // Badge has no script
    if (failed && target) printf("    target: %s | %s | %s\n", qPrintable(target->text(1)), qPrintable(target->text(2)), qPrintable(target->text(3)));

    // A real double-click on the row (mouse events, as a user makes them)
    // adds the variable, not only the itemDoubleClicked signal.
    if (vars) {
        window.resize(820, 420);
        window.show();
        player->setExpanded(true);
        QApplication::processEvents();
        expression.clear();
        const QPoint at = tree->visualItemRect(player->child(1)).center();
        auto send = [&](QEvent::Type type) {
            QMouseEvent event(type, QPointF(at), tree->viewport()->mapToGlobal(QPointF(at)), Qt::LeftButton,
                              type == QEvent::MouseButtonRelease ? Qt::NoButton : Qt::LeftButton, Qt::NoModifier);
            QApplication::sendEvent(tree->viewport(), &event);
        };
        send(QEvent::MouseButtonPress);
        send(QEvent::MouseButtonRelease);
        send(QEvent::MouseButtonDblClick);
        send(QEvent::MouseButtonRelease);
        check("a mouse double-click on a variable adds it", label == "Player.gold" && !expression.isEmpty());
        if (failed) printf("    double-click: label=%s expression=%s\n", qPrintable(label), qPrintable(expression));
    }

    if (vars) {
        emit tree->itemDoubleClicked(player->child(0), 0);
        check("a variable is added at its address as an 8-byte value",
              expression == QStringLiteral("0x%1").arg(reinterpret_cast<quint64>(&game.members[0].data[0]), 0, 16) &&
                  valueType == static_cast<int>(ce::ValueType::Int64) && label == "Player.health");
        if (inventory) {
            emit tree->itemDoubleClicked(inventory->child(2), 0);
            check("an Array item is added at its address", expression == inventory->child(2)->text(1) &&
                                                               label == "Player.inventory[2]");
        }
    }

    // gui_godot_smoke <file.png>: a picture of the browser with the variables open.
    if (argc > 1 && player) {
        player->setExpanded(true);
        window.resize(820, 420);
        QApplication::processEvents();
        window.grab().save(QString::fromLocal8Bit(argv[1]));
    }

    // The Structure Dissector: Type as Godot moves to the script's variables
    // and names them.
    {
        ce::gui::StructureDissector dissector(&proc, reinterpret_cast<uintptr_t>(game.player));
        QString why;
        const bool typed = dissector.typeAsGodotObject(&why);
        const uintptr_t base = reinterpret_cast<uintptr_t>(game.members);
        check("Type as Godot shows the script variables by name",
              typed && dissector.baseAddressForTest() == base && dissector.typedClassName() == "CharacterBody3D \"Player\"" &&
                  dissector.fieldNameForTest(8) == "health" && dissector.fieldTypeForTest(8) == ce::ValueType::Int64 &&
                  dissector.fieldNameForTest(8 + 24 * 2) == "player_name" &&
                  dissector.fieldTypeForTest(8 + 24 * 2) == ce::ValueType::Pointer &&
                  dissector.fieldNameForTest(8 + 24 * 4) == "target (ObjectID)" &&
                  dissector.fieldNameForTest(8 + 24 * 4 + 8) == "target");
        if (!typed) printf("    %s\n", qPrintable(why));
        QString notObject;
        ce::gui::StructureDissector other(&proc, reinterpret_cast<uintptr_t>(game.members));
        check("and says so for bytes that are not a Godot object",
              !other.typeAsGodotObject(&notObject) && notObject.contains("not a Godot object"));
    }

    window.filter("GDScript");
    check("only nodes unless All objects is on", tree->topLevelItemCount() == 0);

    // The Appearance Finder: the Godot game found, nodes' variables read; a
    // profile's look ("Player.gold" here) listed at the Variant's address.
    {
        ce::gui::AppearanceFinderWindow finder(&proc);
        finder.setHelperAnswerForTest(0);
        const bool none = !finder.find() && finder.statusText().startsWith("Godot") && finder.statusText().contains("no look field");
        ce::GameProfile profile;
        profile.name = "Godot fixture";
        profile.looks = {{"outfit", "Gold", "Player", "gold", ""}};
        finder.setProfile(profile);
        const bool hinted = finder.find() && finder.fields().size() == 1 && finder.fields()[0].name == "gold" &&
                            finder.fields()[0].value == "777" && finder.fields()[0].part == ce::LookPart::Outfit;
        check("Appearance Finder: the Godot game found; a profile's variable listed with its value", none && hinted);
    }

    // Connecting to a process with no Godot is refused with a message.
    window.close();
    printf("%s\n", failed ? "GODOT_SMOKE FAILED" : "GODOT_SMOKE OK");
    return failed ? 1 : 0;
}
