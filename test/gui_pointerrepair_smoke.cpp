// Offscreen smoke test for Repair Pointer Path...: this process plays a game
// after an update. Its value is reached through a static pointer one slot
// after where the record's path starts now (the base moved); the dialog
// reads this process's pointers in the background, lists the shifted path
// first when given the value, and returns it when picked.

#include "gui/pointer_repair_dialog.hpp"

#include <QApplication>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QTableWidget>

#include <cstdio>
#include <fstream>
#include <string>
#include <unistd.h>

struct Player { int32_t pad[8]; int32_t health; };
static Player g_player{{}, 4711};
// The old base (what the record points at) and, 8 bytes on, the one the
// updated game uses. Both static: one holds nothing, one the player.
static Player* volatile g_slots[2] = {nullptr, &g_player};

static int failures = 0;
static void check(const char* name, bool ok) {
    std::printf("  %s: %s\n", name, ok ? "OK" : "FAILED");
    if (!ok) ++failures;
}

// This executable's name and lowest mapped address, as PointerMap names modules.
static bool ownModule(std::string& name, uintptr_t& base) {
    char exe[4096] = {};
    const ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0) return false;
    const std::string path(exe, static_cast<size_t>(n));
    name = path.substr(path.rfind('/') + 1);
    std::ifstream maps("/proc/self/maps");
    for (std::string line; std::getline(maps, line);)
        if (line.size() > path.size() && line.compare(line.size() - path.size(), path.size(), path) == 0) {
            base = std::stoull(line.substr(0, line.find('-')), nullptr, 16);
            return true;
        }
    return false;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    std::printf("── Repair Pointer Path ──\n");
    std::string module;
    uintptr_t base = 0;
    check("this test finds its own module", ownModule(module, base));

    const uintptr_t oldSlot = reinterpret_cast<uintptr_t>(&g_slots[0]) - base;
    ce::PointerPath broken{module, base, oldSlot, {static_cast<int32_t>(offsetof(Player, health))}};
    ce::PointerPath fixed = broken;
    fixed.baseOffset = oldSlot + sizeof(void*);

    ce::gui::PointerRepairDialog dialog(getpid(), broken, ce::ValueType::Int32);
    dialog.show();
    dialog.valueEdit()->setText("4711");
    dialog.search();
    QElapsedTimer timer;
    timer.start();
    while (dialog.searching() && timer.elapsed() < 60000) QApplication::processEvents(QEventLoop::AllEvents, 20);
    check("the game's pointers are read in the background and the search ends", !dialog.searching());

    QTableWidget* results = dialog.results();
    const bool first = results->rowCount() >= 1 &&
                       results->item(0, 0)->text() == QString::fromStdString(fixed.toString()) &&
                       results->item(0, 2)->text() == "4711" && results->item(0, 3)->text() == "+0x8";
    check("the moved base leading to the value comes first", first);
    if (!first && results->rowCount() > 0)
        std::printf("    first: %s %s %s\n", qPrintable(results->item(0, 0)->text()), qPrintable(results->item(0, 2)->text()),
                    qPrintable(results->item(0, 3)->text()));

    if (argc > 1) dialog.grab().save(argv[1]);   // gui_pointerrepair_smoke shot.png
    emit results->cellDoubleClicked(0, 0);
    check("picking it returns it as the record's address",
          dialog.result() == QDialog::Accepted && dialog.chosenExpression() == QString::fromStdString(fixed.toString()) &&
              ce::pointerPathFromExpression(dialog.chosenExpression().toStdString()).has_value());

    std::printf("%s\n", failures ? "GUI_POINTERREPAIR_SMOKE FAILED" : "GUI_POINTERREPAIR_SMOKE OK");
    return failures ? 1 : 0;
}
