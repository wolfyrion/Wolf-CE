#pragma once
/// Emulators > Find Console RAM...: asks the running emulator where the
/// console's RAM is (platform/linux/console_ram_finder), lists it, and adds
/// values to the table by console address. The table keeps them as
/// CONSOLE_RAM+offset, a symbol this dialog registers, so they follow the RAM
/// when the emulator restarts and the dialog is opened again.
#include "core/console_ram.hpp"
#include "core/types.hpp"
#include "platform/process_api.hpp"

#include <QDialog>
#include <vector>

class QComboBox;
class QListWidget;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace ce::gui {

class ConsoleRamDialog : public QDialog {
    Q_OBJECT
public:
    explicit ConsoleRamDialog(ce::ProcessHandle* proc, QWidget* parent = nullptr);
    /// Runs the search (the dialog does on first show); false when none was found.
    bool find();
    /// Places the RAM by one value whose console and host addresses are known
    /// (ce::placeConsoleRam), for emulators with no interface to ask.
    bool place(const QString& console, uint64_t consoleAddress, uint64_t hostAddress);
    /// Imports a RetroArch .cht file's codes as records; the number added.
    int importCheatFile(const QString& path);
    const std::vector<ce::ConsoleRam>& regions() const { return regions_; }
    /// The emulator keeps the console's values in the console's big-endian
    /// byte order (Dolphin): a record added from here reads them that way.
    bool valuesBigEndian() const {
        return !regions_.empty() && regions_.front().bigEndianConsole && regions_.front().swizzle == 0;
    }

signals:
    /// A console RAM was found: register `symbol` (CONSOLE_RAM for the first,
    /// CONSOLE_RAM_2 for a 32X game's 68K RAM) at its host base.
    void found(const ce::ConsoleRam& ram, const QString& symbol);
    /// A value to add to the table: its address expression (CONSOLE_RAM+0x...),
    /// type and description.
    void addressSelected(const QString& expression, ce::ValueType type, const QString& description);
    /// A cheat code's write: the record freezes `value` when switched on, and
    /// is switched on now when `enable`.
    void cheatSelected(const QString& expression, ce::ValueType type, const QString& description,
                       const QString& value, bool enable);
    /// A cheat with a conditional code ("only while a button is held"): one
    /// script record (ce::consoleCheatScript). It is added switched off:
    /// table scripts ask before they run.
    void cheatScriptSelected(const QString& description, const QString& script);

protected:
    void showEvent(QShowEvent* event) override;

private:
    void use(std::vector<ce::ConsoleRam> regions);
    void addValue();
    void addCheat(const QString& description, const QString& code, bool enable);
    void importCheats();
    void scan(bool next);
    /// Pointer paths to the console address field (rescan: keep the listed ones that lead there now).
    void pointers(bool rescan);
    /// The console's code at the console address field, listed in the hits list.
    void disassemble();
    /// The emulator's host instructions that write the console address field (3 seconds).
    void findWriters();
    /// Breaks on the emulator's writer of the console address field and single-steps (32 steps).
    void traceWriter();
    ce::ProcessHandle* proc_;
    std::vector<ce::ConsoleRam> regions_;
    /// The index in regions_ of the RAM holding console `address` (0 when none does).
    size_t regionAt(uint64_t address) const { return size_t(&ce::consoleRamAt(regions_, address) - regions_.data()); }
    bool searched_ = false;
    QTableWidget* table_;
    QLabel* status_;
    QLineEdit* address_;
    QComboBox* type_;
    QLineEdit* description_;
    QPushButton* add_;
    QLineEdit* code_;
    QPushButton* addCode_;
    QPushButton* import_;
    QLineEdit* scanValue_;
    QPushButton* firstScan_;
    QPushButton* nextScan_;
    QPushButton* findPointers_;
    QPushButton* rescanPointers_;
    QPushButton* disassemble_;
    QPushButton* findWriters_;
    QPushButton* traceWriter_;
    QListWidget* hits_;
    QComboBox* placeConsole_;
    QLineEdit* placeConsoleAddress_;
    QLineEdit* placeHostAddress_;
    std::vector<uint64_t> lastHits_;
};

}  // namespace ce::gui
