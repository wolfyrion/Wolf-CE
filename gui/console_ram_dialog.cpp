#include "gui/console_ram_dialog.hpp"

#include "gui/theme.hpp"
#include "platform/linux/console_ram_finder.hpp"
#include "core/console_cheats.hpp"
#include "core/console_disasm.hpp"
#include "platform/linux/console_writers.hpp"

#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ce::gui {

namespace {
// The console RAM scan type of a value type (ce::parseConsoleScanQuery) and its size.
const char* scanType(ce::ValueType type) {
    switch (type) {
    case ce::ValueType::Byte: return "u8";
    case ce::ValueType::Int16: return "u16";
    case ce::ValueType::Float: return "f32";
    case ce::ValueType::Double: return "f64";
    case ce::ValueType::String: return "string";
    default: return "u32";
    }
}
size_t valueLength(ce::ValueType type) {
    return type == ce::ValueType::Byte || type == ce::ValueType::String ? 1 : type == ce::ValueType::Int16 ? 2
         : type == ce::ValueType::Double ? 8 : 4;
}
QString hex(uint64_t value) { return QStringLiteral("0x%1").arg(value, 0, 16).toUpper().replace("0X", "0x"); }
}  // namespace

ConsoleRamDialog::ConsoleRamDialog(ce::ProcessHandle* proc, QWidget* parent) : QDialog(parent), proc_(proc) {
    setWindowTitle(tr("Find Console RAM"));
    resize(900, 380);
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Wolf CE asks the emulator's core where the console's RAM is (or places it by one "
                                "known value, below), then works with console addresses, the ones cheat codes and "
                                "guides use."));
    intro->setWordWrap(true);
    intro->setProperty("secondary", true);
    layout->addWidget(intro);

    table_ = new QTableWidget(0, 6);
    table_->setHorizontalHeaderLabels({tr("Console"), tr("Region"), tr("Console addresses"), tr("Size"),
                                       tr("Layout"), tr("Core")});
    styleDataTable(table_);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    setEmptyHint(table_, tr("No console RAM found yet."));
    layout->addWidget(table_, 1);
    status_ = new QLabel;
    status_->setWordWrap(true);
    layout->addWidget(status_);

    auto* form = new QFormLayout;
    address_ = new QLineEdit;
    address_->setObjectName("consoleAddress");
    address_->setPlaceholderText(tr("e.g. 0x7E0F34"));
    address_->setProperty("monospace", true);
    type_ = new QComboBox;
    type_->setObjectName("consoleValueType");
    type_->addItem(tr("Byte"), int(ce::ValueType::Byte));
    type_->addItem(tr("2 Bytes"), int(ce::ValueType::Int16));
    type_->addItem(tr("4 Bytes"), int(ce::ValueType::Int32));
    type_->addItem(tr("Float"), int(ce::ValueType::Float));
    type_->addItem(tr("Double"), int(ce::ValueType::Double));
    type_->addItem(tr("Text"), int(ce::ValueType::String));
    description_ = new QLineEdit;
    description_->setPlaceholderText(tr("Lives, Gold, ..."));
    form->addRow(tr("Console address"), address_);
    form->addRow(tr("Value type"), type_);
    form->addRow(tr("Description"), description_);
    code_ = new QLineEdit;
    code_->setObjectName("consoleCheatCode");
    code_->setPlaceholderText(tr("Pro Action Replay, GameShark, CodeBreaker or ADDRESS:VALUE; several joined with +"));
    code_->setProperty("monospace", true);
    form->addRow(tr("Cheat code"), code_);
    layout->addLayout(form);

    // Scan by the value the game shows, then add a hit by double-click.
    auto* scanRow = new QHBoxLayout;
    scanValue_ = new QLineEdit;
    scanValue_->setObjectName("consoleScanValue");
    scanValue_->setPlaceholderText(tr("Value to find, as in the game (a number, or text with the Text type)"));
    firstScan_ = new QPushButton(tr("First Scan"));
    firstScan_->setObjectName("consoleFirstScan");
    nextScan_ = new QPushButton(tr("Next Scan"));
    nextScan_->setObjectName("consoleNextScan");
    firstScan_->setEnabled(false);
    nextScan_->setEnabled(false);
    scanRow->addWidget(new QLabel(tr("Scan")));
    scanRow->addWidget(scanValue_, 1);
    scanRow->addWidget(firstScan_);
    scanRow->addWidget(nextScan_);
    // The game's own pointers to the console address above, and a rescan of
    // them after the emulator restarts or the level changes.
    findPointers_ = new QPushButton(tr("Find Pointers"));
    findPointers_->setObjectName("consoleFindPointers");
    findPointers_->setToolTip(tr("Pointer paths in the console's RAM that lead to the console address above"));
    findPointers_->setEnabled(false);
    rescanPointers_ = new QPushButton(tr("Rescan Pointers"));
    rescanPointers_->setObjectName("consoleRescanPointers");
    rescanPointers_->setToolTip(tr("Keep the listed paths that lead to the console address above now"));
    rescanPointers_->setEnabled(false);
    // The tools that work on the console address above, on their own row.
    auto* toolsRow = new QHBoxLayout;
    toolsRow->addWidget(new QLabel(tr("At the console address")));
    toolsRow->addStretch();
    toolsRow->addWidget(findPointers_);
    toolsRow->addWidget(rescanPointers_);
    disassemble_ = new QPushButton(tr("Disassemble"));
    disassemble_->setObjectName("consoleDisassemble");
    disassemble_->setToolTip(tr("The console's own code at the console address above, in its CPU"));
    disassemble_->setEnabled(false);
    toolsRow->addWidget(disassemble_);
    findWriters_ = new QPushButton(tr("Find What Writes"));
    findWriters_->setObjectName("consoleFindWriters");
    findWriters_->setToolTip(tr("Watch the console address above for 3 seconds and list the emulator's instructions "
                                "that write it"));
    findWriters_->setEnabled(false);
    toolsRow->addWidget(findWriters_);
    traceWriter_ = new QPushButton(tr("Break and Trace"));
    traceWriter_->setObjectName("consoleTraceWriter");
    traceWriter_->setToolTip(tr("Stop the emulator at the instruction that writes the console address above and "
                                "step through what it does next"));
    traceWriter_->setEnabled(false);
    toolsRow->addWidget(traceWriter_);
    layout->addLayout(scanRow);
    layout->addLayout(toolsRow);
    hits_ = new QListWidget;
    hits_->setObjectName("consoleScanHits");
    hits_->setProperty("monospace", true);
    hits_->setMaximumHeight(120);
    setEmptyHint(hits_, tr("Scan hits appear here; double-click one to add it to the table."));
    layout->addWidget(hits_);
    connect(firstScan_, &QPushButton::clicked, this, [this] { scan(false); });
    connect(nextScan_, &QPushButton::clicked, this, [this] { scan(true); });
    connect(scanValue_, &QLineEdit::returnPressed, this, [this] { scan(!lastHits_.empty()); });
    connect(findPointers_, &QPushButton::clicked, this, [this] { pointers(false); });
    connect(disassemble_, &QPushButton::clicked, this, &ConsoleRamDialog::disassemble);
    connect(findWriters_, &QPushButton::clicked, this, &ConsoleRamDialog::findWriters);
    connect(traceWriter_, &QPushButton::clicked, this, &ConsoleRamDialog::traceWriter);
    connect(rescanPointers_, &QPushButton::clicked, this, [this] { pointers(true); });
    connect(hits_, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem* item) {
        // A pointer path adds the value where it leads now.
        const QString path = item->data(Qt::UserRole + 1).toString();
        if (!path.isEmpty() && !regions_.empty()) {
            const auto parsed = ce::parseConsolePointerPath(path.toStdString());
            const auto at = parsed ? ce::resolveConsolePointerPath(*proc_, regions_.front(), *parsed) : std::nullopt;
            if (!at) { status_->setText(tr("%1 does not lead into the console RAM now.").arg(path)); return; }
            address_->setText(hex(*at));
            if (description_->text().trimmed().isEmpty()) description_->setText(path);
        } else {
            address_->setText(item->data(Qt::UserRole).toString());
        }
        addValue();
    });

    // For an emulator with no interface to ask: one value whose host address
    // (from a scan) and console address (from the emulator's memory viewer or a
    // cheat code) are both known places the whole RAM.
    auto* placeRow = new QHBoxLayout;
    placeConsole_ = new QComboBox;
    placeConsole_->setObjectName("placeConsole");
    for (const auto& known : ce::knownConsoleLayouts())
        placeConsole_->addItem(QString::fromUtf8(known.console.data(), int(known.console.size())));
    placeConsoleAddress_ = new QLineEdit;
    placeConsoleAddress_->setObjectName("placeConsoleAddress");
    placeConsoleAddress_->setPlaceholderText(tr("console address"));
    placeConsoleAddress_->setProperty("monospace", true);
    placeHostAddress_ = new QLineEdit;
    placeHostAddress_->setObjectName("placeHostAddress");
    placeHostAddress_->setPlaceholderText(tr("host address (from a scan)"));
    placeHostAddress_->setProperty("monospace", true);
    auto* placeButton = new QPushButton(tr("Place"));
    placeButton->setObjectName("placeConsoleRam");
    placeRow->addWidget(new QLabel(tr("Other emulators")));
    placeRow->addWidget(placeConsole_);
    placeRow->addWidget(placeConsoleAddress_, 1);
    placeRow->addWidget(new QLabel(tr("is at")));
    placeRow->addWidget(placeHostAddress_, 1);
    placeRow->addWidget(placeButton);
    layout->addLayout(placeRow);
    connect(placeButton, &QPushButton::clicked, this, [this] {
        auto number = [](QString text, bool* ok) {
            text = text.trimmed();
            if (text.startsWith('$')) text = text.mid(1);
            else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
            return text.toULongLong(ok, 16);
        };
        bool okConsole = false, okHost = false;
        const uint64_t consoleAddress = number(placeConsoleAddress_->text(), &okConsole);
        const uint64_t hostAddress = number(placeHostAddress_->text(), &okHost);
        if (!okConsole || !okHost) { status_->setText(tr("Enter both addresses in hexadecimal.")); return; }
        place(placeConsole_->currentText(), consoleAddress, hostAddress);
    });

    auto* buttons = new QHBoxLayout;
    auto* again = new QPushButton(tr("Find Again"));
    add_ = new QPushButton(tr("Add to Table"));
    add_->setObjectName("addConsoleAddress");
    add_->setProperty("primary", true);
    add_->setEnabled(false);
    auto* close = new QPushButton(tr("Close"));
    buttons->addWidget(again);
    import_ = new QPushButton(tr("Import Cheats (.cht)..."));
    import_->setObjectName("importConsoleCheats");
    import_->setEnabled(false);
    buttons->addWidget(import_);
    buttons->addStretch();
    addCode_ = new QPushButton(tr("Add Code"));
    addCode_->setObjectName("addConsoleCheat");
    addCode_->setEnabled(false);
    buttons->addWidget(addCode_);
    buttons->addWidget(add_);
    buttons->addWidget(close);
    layout->addLayout(buttons);
    connect(again, &QPushButton::clicked, this, [this] { find(); });
    connect(add_, &QPushButton::clicked, this, &ConsoleRamDialog::addValue);
    connect(address_, &QLineEdit::returnPressed, this, &ConsoleRamDialog::addValue);
    connect(addCode_, &QPushButton::clicked, this, [this] {
        addCheat(description_->text().trimmed(), code_->text().trimmed(), false);
    });
    connect(code_, &QLineEdit::returnPressed, addCode_, &QPushButton::click);
    connect(import_, &QPushButton::clicked, this, &ConsoleRamDialog::importCheats);
    connect(close, &QPushButton::clicked, this, &QDialog::accept);
}

void ConsoleRamDialog::showEvent(QShowEvent* event) {
    QDialog::showEvent(event);
    if (!searched_) find();
}

bool ConsoleRamDialog::find() {
    searched_ = true;
    regions_.clear();
    table_->setRowCount(0);
    add_->setEnabled(false);
    addCode_->setEnabled(false);
    import_->setEnabled(false);
    if (!proc_) {
        status_->setText(tr("Open the emulator's process first."));
        return false;
    }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto result = ce::os::findConsoleRam(*proc_);
    QApplication::restoreOverrideCursor();
    if (!result) {
        QString why = QString::fromStdString(result.error());   // a core message: starts in lower case
        if (!why.isEmpty()) why[0] = why[0].toUpper();
        status_->setText(tr("%1. For any other emulator, place the RAM below by one value: find its host address "
                            "with a scan (Emulators > Console RAM scan... or the main scan) and its console address "
                            "in the emulator's memory viewer or a cheat code.")
                             .arg(why));
        return false;
    }
    use(std::move(*result));
    return true;
}

bool ConsoleRamDialog::place(const QString& console, uint64_t consoleAddress, uint64_t hostAddress) {
    searched_ = true;
    if (!proc_) { status_->setText(tr("Open the emulator's process first.")); return false; }
    auto placed = ce::placeConsoleRam(*proc_, console.toStdString(), consoleAddress, static_cast<uintptr_t>(hostAddress));
    if (!placed) { status_->setText(QString::fromStdString(placed.error())); return false; }
    use({std::move(*placed)});
    return true;
}

void ConsoleRamDialog::use(std::vector<ce::ConsoleRam> regions) {
    table_->setRowCount(0);
    regions_ = std::move(regions);
    for (const auto& r : regions_) {
        const int row = table_->rowCount();
        table_->insertRow(row);
        const QString layout = r.swizzle == 3 ? tr("32-bit words in PC order")
                             : r.swizzle == 1 ? tr("16-bit words in PC order") : tr("as the console");
        const QStringList cells = {QString::fromStdString(r.console), QString::fromStdString(r.region),
                                   hex(r.consoleBase) + QStringLiteral(" - ") + hex(r.consoleBase + r.size - 1),
                                   formatByteSize(r.size),
                                   (r.bigEndianConsole ? tr("big-endian, ") : tr("little-endian, ")) + layout,
                                   QString::fromStdString(r.source)};
        for (int c = 0; c < cells.size(); ++c) table_->setItem(row, c, new QTableWidgetItem(cells[c]));
    }
    // CONSOLE_RAM is the first RAM's (a 32X game: its SDRAM), CONSOLE_RAM_2 the
    // second's (its Mega Drive 68K RAM): records name the RAM that holds them.
    for (size_t i = 0; i < regions_.size(); ++i) emit found(regions_[i], QString::fromStdString(ce::consoleRamSymbol(i)));
    status_->setText(tr("Found. Table records use CONSOLE_RAM+offset, so they follow the RAM; open this window again "
                        "after the emulator restarts."));
    add_->setEnabled(true);
    addCode_->setEnabled(true);
    import_->setEnabled(true);
    firstScan_->setEnabled(true);
    findPointers_->setEnabled(true);
    disassemble_->setEnabled(true);
    findWriters_->setEnabled(true);
    traceWriter_->setEnabled(true);
}

void ConsoleRamDialog::pointers(bool rescan) {
    if (regions_.empty()) return;
    QString text = address_->text().trimmed();
    if (text.startsWith('$')) text = text.mid(1);
    else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
    bool ok = false;
    const uint64_t target = text.toULongLong(&ok, 16);
    const ce::ConsoleRam& ram = ce::consoleRamAt(regions_, target);
    if (!ok || !ram.containsConsole(target, 1)) {
        status_->setText(tr("Enter the value's console address above (from a scan), then find its pointers."));
        return;
    }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QStringList paths;
    if (rescan) {
        for (int i = 0; i < hits_->count(); ++i) {
            const QString path = hits_->item(i)->data(Qt::UserRole + 1).toString();
            const auto parsed = ce::parseConsolePointerPath(path.toStdString());
            if (parsed && ce::resolveConsolePointerPath(*proc_, ram, *parsed) == std::optional<uint64_t>(target)) paths << path;
        }
    } else {
        for (const auto& path : ce::consolePointerScan(*proc_, ram, target, 2, 0x1000, 500))
            paths << QString::fromStdString(ce::formatConsolePointerPath(path));
    }
    QApplication::restoreOverrideCursor();
    hits_->clear();
    lastHits_.clear();
    nextScan_->setEnabled(false);
    for (const QString& path : paths) {
        auto* item = new QListWidgetItem(path, hits_);
        item->setData(Qt::UserRole + 1, path);
    }
    rescanPointers_->setEnabled(!paths.isEmpty());
    status_->setText(rescan ? tr("%n pointer path(s) still lead to %1.", nullptr, int(paths.size())).arg(hex(target))
                            : tr("%n pointer path(s) lead to %1 (two levels, offsets up to 0x1000). After the game "
                                 "moves the value, scan for it again, enter its new address and press Rescan Pointers.",
                                 nullptr, int(paths.size())).arg(hex(target)));
}

void ConsoleRamDialog::disassemble() {
    if (regions_.empty()) return;
    QString text = address_->text().trimmed();
    if (text.startsWith('$')) text = text.mid(1);
    else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
    bool ok = false;
    const uint64_t address = text.toULongLong(&ok, 16);
    if (!ok) { status_->setText(tr("Enter a console address above to disassemble there.")); return; }
    const auto code = ce::disassembleConsole(*proc_, ce::consoleRamAt(regions_, address), address, 64);
    if (!code) { status_->setText(QString::fromStdString(code.error())); return; }
    hits_->clear();
    lastHits_.clear();
    nextScan_->setEnabled(false);
    rescanPointers_->setEnabled(false);
    for (const auto& ins : *code) {
        QString bytes;
        for (unsigned char c : ins.bytes) bytes += QStringLiteral("%1").arg(c, 2, 16, QLatin1Char('0'));
        auto* item = new QListWidgetItem(QStringLiteral("%1  %2  %3").arg(hex(ins.address), bytes.leftJustified(12),
                                                                           QString::fromStdString(ins.text)), hits_);
        item->setData(Qt::UserRole, hex(ins.address));
    }
    status_->setText(tr("%1 code at %2 (%n instruction(s)).", nullptr, int(code->size()))
                         .arg(QString::fromStdString(ce::consoleCpu(ce::consoleRamAt(regions_, address))), hex(address)));
}

void ConsoleRamDialog::findWriters() {
    if (regions_.empty()) return;
    QString text = address_->text().trimmed();
    if (text.startsWith('$')) text = text.mid(1);
    else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
    bool ok = false;
    const uint64_t address = text.toULongLong(&ok, 16);
    if (!ok) { status_->setText(tr("Enter the value's console address above, then find what writes it.")); return; }
    const auto type = static_cast<ce::ValueType>(type_->currentData().toInt());
    const size_t length = type == ce::ValueType::Byte || type == ce::ValueType::String ? 1
                        : type == ce::ValueType::Int16 ? 2 : type == ce::ValueType::Double ? 8 : 4;
    status_->setText(tr("Watching %1 for 3 seconds...").arg(hex(address)));
    status_->repaint();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto writers = ce::os::findConsoleWriters(*proc_, ce::consoleRamAt(regions_, address), address, length, 3.0);
    QApplication::restoreOverrideCursor();
    if (!writers) { status_->setText(QString::fromStdString(writers.error())); return; }
    hits_->clear();
    lastHits_.clear();
    nextScan_->setEnabled(false);
    rescanPointers_->setEnabled(false);
    for (const auto& w : *writers)
        new QListWidgetItem(QStringLiteral("%1  %2  %3").arg(w.hitCount, 8).arg(hex(w.instructionAddress),
                                                               QString::fromStdString(w.instructionText)), hits_);
    status_->setText(tr("%n host instruction(s) of the emulator wrote %1 (the emulator's own code, not the console's).",
                        nullptr, int(writers->size())).arg(hex(address)));
}

void ConsoleRamDialog::traceWriter() {
    if (regions_.empty()) return;
    QString text = address_->text().trimmed();
    if (text.startsWith('$')) text = text.mid(1);
    else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
    bool ok = false;
    const uint64_t address = text.toULongLong(&ok, 16);
    if (!ok) { status_->setText(tr("Enter the value's console address above, then break and trace.")); return; }
    const auto type = static_cast<ce::ValueType>(type_->currentData().toInt());
    const size_t length = type == ce::ValueType::Byte || type == ce::ValueType::String ? 1
                        : type == ce::ValueType::Int16 ? 2 : type == ce::ValueType::Double ? 8 : 4;
    status_->setText(tr("Finding the writer of %1 and waiting for it to run...").arg(hex(address)));
    status_->repaint();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto trace = ce::os::traceConsoleWriter(*proc_, ce::consoleRamAt(regions_, address), address, length, 32);
    QApplication::restoreOverrideCursor();
    if (!trace) { status_->setText(QString::fromStdString(trace.error())); return; }
    hits_->clear();
    lastHits_.clear();
    nextScan_->setEnabled(false);
    rescanPointers_->setEnabled(false);
    for (const auto& step : trace->steps)
        new QListWidgetItem(QStringLiteral("%1  %2  %3").arg(hex(step.address), QString::fromStdString(step.instruction),
                                                             QString::fromStdString(step.memoryNote)), hits_);
    status_->setText(tr("%n step(s) from the emulator's writer of %1 at %2 (the emulator's own code).", nullptr,
                        int(trace->steps.size())).arg(hex(address), hex(trace->writer.instructionAddress)));
}

void ConsoleRamDialog::addValue() {
    if (regions_.empty()) return;
    // Console addresses are hexadecimal, with or without 0x or $.
    bool ok = false;
    QString text = address_->text().trimmed();
    if (text.startsWith('$')) text = text.mid(1);
    else if (text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) text = text.mid(2);
    const uint64_t hexAddress = text.toULongLong(&ok, 16);
    if (!ok || text.isEmpty()) { status_->setText(tr("Enter a console address, such as 0x7E0F34.")); return; }
    const auto type = static_cast<ce::ValueType>(type_->currentData().toInt());
    const size_t length = valueLength(type);
    const size_t index = regionAt(hexAddress);
    const ce::ConsoleRam& ram = regions_[index];
    if (type == ce::ValueType::String && ram.swizzle) {
        status_->setText(tr("This emulator stores the console's bytes swapped in words, so text cannot be a table "
                            "record here; add it as bytes."));
        return;
    }
    const auto host = ram.hostAddress(hexAddress, length);
    if (!host) {
        status_->setText(tr("%1 is not in the console RAM (%2 - %3), or a value of this size cannot sit there in this "
                            "emulator's layout.").arg(hex(hexAddress), hex(ram.consoleBase), hex(ram.consoleBase + ram.size - 1)));
        return;
    }
    const QString expression = QString::fromStdString(ce::consoleRamSymbol(index)) + QStringLiteral("+") + hex(*host - ram.hostBase);
    const QString description = description_->text().trimmed().isEmpty()
        ? tr("%1 %2").arg(QString::fromStdString(ram.console), hex(hexAddress)) : description_->text().trimmed();
    emit addressSelected(expression, type, description);
    status_->setText(tr("Added %1 (%2).").arg(description, expression));
}

void ConsoleRamDialog::addCheat(const QString& description, const QString& code, bool enable) {
    if (regions_.empty() || code.isEmpty()) return;
    auto writes = ce::parseConsoleCheat(regions_.front().console, code.toStdString());
    if (!writes) { status_->setText(QString::fromStdString(writes.error())); return; }
    // Check every write first: a code is added whole or not at all. Each one
    // goes to the RAM that holds it (a 32X game's codes are mostly for its 68K RAM).
    bool conditional = false;
    for (const auto& w : *writes) {
        if (!regions_[regionAt(w.address)].hostAddress(w.address, w.size)) {
            status_->setText(tr("%1 is outside the console RAM, or a %2-byte value cannot sit there in this emulator's "
                                "layout.").arg(hex(w.address)).arg(w.size));
            return;
        }
        if (w.when && !regions_[regionAt(w.when->address)].hostAddress(w.when->address, w.when->size)) {
            status_->setText(tr("The code's condition reads %1, which is outside the console RAM.").arg(hex(w.when->address)));
            return;
        }
        conditional = conditional || w.when.has_value();
    }
    const QString name = description.isEmpty() ? code : description;
    if (conditional) {
        // "Only while ...": a record cannot wait for a value, a script can. One script for the whole cheat.
        static int serial = 0;
        const std::string key = std::to_string(QDateTime::currentMSecsSinceEpoch()) + "_" + std::to_string(++serial);
        emit cheatScriptSelected(name, QString::fromStdString(ce::consoleCheatScript(*writes, key)));
        status_->setText(tr("Added %1 as a script, because the code only acts while a value matches (%2). Switch it on "
                            "in the table.").arg(name, QString::fromStdString(writes->front().when
                                ? writes->front().when->text()
                                : std::find_if(writes->begin(), writes->end(), [](const auto& w) { return w.when.has_value(); })->when->text())));
        (void)enable;   // a script is never switched on unasked
        return;
    }
    int n = 0;
    for (const auto& w : *writes) {
        const size_t index = regionAt(w.address);
        const ce::ConsoleRam& ram = regions_[index];
        const auto host = *ram.hostAddress(w.address, w.size);
        const ce::ValueType type = w.size == 1 ? ce::ValueType::Byte : w.size == 2 ? ce::ValueType::Int16 : ce::ValueType::Int32;
        const QString label = writes->size() == 1 ? name : tr("%1 (%2)").arg(name).arg(++n);
        emit cheatSelected(QString::fromStdString(ce::consoleRamSymbol(index)) + QStringLiteral("+") + hex(host - ram.hostBase), type, label,
                           QString::number(w.value), enable);
    }
    status_->setText(tr("Added %1: switch it on in the table to apply the code.").arg(name));
}

void ConsoleRamDialog::scan(bool next) {
    if (regions_.empty()) return;
    const auto type = static_cast<ce::ValueType>(type_->currentData().toInt());
    // Text is searched as typed; numbers without the spaces around them.
    const QString text = type == ce::ValueType::String ? scanValue_->text() : scanValue_->text().trimmed();
    const auto query = ce::parseConsoleScanQuery(scanType(type), text.toStdString());
    if (!query) { status_->setText(QString::fromStdString(query.error())); return; }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    std::vector<uint64_t> hits;
    for (const auto& ram : regions_) {
        auto found = ce::scanConsoleRam(*proc_, ram, *query, next ? &lastHits_ : nullptr);
        hits.insert(hits.end(), found.begin(), found.end());
    }
    QApplication::restoreOverrideCursor();
    lastHits_ = std::move(hits);
    hits_->clear();
    rescanPointers_->setEnabled(false);
    for (size_t i = 0; i < lastHits_.size() && i < 500; ++i) {
        auto* item = new QListWidgetItem(hex(lastHits_[i]), hits_);
        item->setData(Qt::UserRole, hex(lastHits_[i]));
    }
    nextScan_->setEnabled(!lastHits_.empty());
    status_->setText(tr("%n console address(es) hold %1%2.", nullptr, int(lastHits_.size())).arg(text)
                         .arg(lastHits_.size() > 500 ? tr(" (the first 500 are listed)") : QString()));
}

void ConsoleRamDialog::importCheats() {
    const QString path = QFileDialog::getOpenFileName(this, tr("Import Cheats"), QString(), tr("Cheat files (*.cht *.pnach *.ini *.db);;All files (*)"));
    if (path.isEmpty()) return;
    importCheatFile(path);
}

int ConsoleRamDialog::importCheatFile(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > (1 << 20)) {
        status_->setText(tr("Could not read %1 (a cheat file is at most 1 MiB).").arg(path));
        return 0;
    }
    // RetroArch .cht, PCSX2 .pnach, PPSSPP's CWCheat file or Dolphin's [Gecko] section.
    auto cheats = ce::parseConsoleCheatFile(file.readAll().toStdString());
    if (!cheats) { status_->setText(QString::fromStdString(cheats.error())); return 0; }
    int added = 0;
    QStringList skipped;
    for (const auto& c : *cheats) {
        auto writes = ce::parseConsoleCheat(regions_.front().console, c.code);
        bool fits = bool(writes);
        if (fits)
            for (const auto& w : *writes)
                fits = fits && regions_[regionAt(w.address)].hostAddress(w.address, w.size).has_value() &&
                       (!w.when || regions_[regionAt(w.when->address)].hostAddress(w.when->address, w.when->size).has_value());
        if (!fits) { skipped << QString::fromStdString(c.description); continue; }
        addCheat(QString::fromStdString(c.description), QString::fromStdString(c.code), c.enabled);
        ++added;
    }
    status_->setText(skipped.isEmpty() ? tr("Imported %n cheat(s).", nullptr, added)
                                       : tr("Imported %1; skipped %2 (ROM patches, codes this build does not read or other RAM): %3")
                                             .arg(added).arg(skipped.size()).arg(skipped.join(QStringLiteral(", "))));
    return added;
}

}  // namespace ce::gui
