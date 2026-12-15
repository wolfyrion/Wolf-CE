#include <QClipboard>
#include "analysis/re_engine.hpp"
#include "gui/engine_windows.hpp"

#include "core/gamemaker_values.hpp"
#include "core/json.hpp"
#include "gui/theme.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/unity_player.hpp"
#include "platform/linux/jvm_attach.hpp"
#include "platform/process_api.hpp"
#include "scripting/lua_long_call.hpp"

#include <QApplication>
#include <QFile>
#include <QLocale>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace ce::gui {

namespace {
constexpr int kPathRole = Qt::UserRole + 1;
constexpr int kKindRole = Qt::UserRole + 2;   // "string", "bool", "number", "json"

std::string fileBytes(const QString& path, bool* ok) {
    QFile file(path);
    *ok = file.open(QIODevice::ReadOnly);
    if (!*ok) return {};
    const QByteArray data = file.readAll();
    return std::string(data.constData(), static_cast<size_t>(data.size()));
}
}  // namespace

// ── RPG Maker MV and MZ saves ─────────────────────────────────────────────

// ── Value in the game ─────────────────────────────────────────────────────

ValueSearchPanel::ValueSearchPanel(const QString& emptyHint, Search searchFn, Rows rowsFn, QWidget* parent)
    : QWidget(parent), search_(std::move(searchFn)), rows_(std::move(rowsFn)) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* row = new QHBoxLayout;
    row->addWidget(new QLabel(tr("Value in the game:")));
    valueEdit_ = new QLineEdit;
    valueEdit_->setPlaceholderText(tr("health, money... as the game shows it"));
    valueEdit_->setClearButtonEnabled(true);
    row->addWidget(valueEdit_, 1);
    auto* first = new QPushButton(tr("First Scan"));
    first->setProperty("primary", true);
    auto* next = new QPushButton(tr("Next Scan"));
    row->addWidget(first);
    row->addWidget(next);
    layout->addLayout(row);
    connect(first, &QPushButton::clicked, this, [this] { search(valueEdit_->text(), false); });
    connect(next, &QPushButton::clicked, this, [this] { search(valueEdit_->text(), true); });
    connect(valueEdit_, &QLineEdit::returnPressed, this, [this] { search(valueEdit_->text(), hasPlaces()); });
    results_ = new QTreeWidget;
    results_->setColumnCount(2);
    results_->setHeaderLabels({tr("Address"), tr("Value")});
    results_->setRootIsDecorated(false);
    results_->setAlternatingRowColors(true);
    results_->setProperty("monospace", true);
    setEmptyHint(results_, emptyHint);
    connect(results_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (item) emit placeActivated(results_->indexOfTopLevelItem(item), item->data(0, Qt::UserRole).toULongLong());
    });
    layout->addWidget(results_, 1);
}

int ValueSearchPanel::search(const QString& text, bool next) {
    QString why;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const int count = search_(text.trimmed(), next && found_ > 0, &why);
    QApplication::restoreOverrideCursor();
    if (count < 0) { emit message(why); return -1; }
    found_ = count;
    showRows();
    emit message(count == 0 ? tr("Nothing in the game holds %1.").arg(text.trimmed())
                 : count == 1 ? tr("One place: double-click it to add it to the address list.")
                 : tr("%n place(s). Change the value in the game, then Next Scan.", nullptr, count));
    return count;
}

void ValueSearchPanel::showRows() {
    results_->clear();
    int shown = 0;
    for (const auto& [address, value] : rows_()) {
        auto* item = new QTreeWidgetItem(results_, {QStringLiteral("%1").arg(address, 0, 16).toUpper(), value});
        item->setData(0, Qt::UserRole, QVariant::fromValue<quint64>(address));
        if (++shown >= 2000) break;
    }
}

// Whole numbers, as the game shows them ("1,234" or "1234").
static std::optional<qint64> wholeNumber(const QString& text) {
    bool ok = false;
    qint64 value = QLocale().toLongLong(text, &ok);
    if (!ok) value = text.toLongLong(&ok);
    return ok ? std::optional<qint64>(value) : std::nullopt;
}

RpgMakerSaveWindow::RpgMakerSaveWindow(ce::ProcessHandle* process, QWidget* parent) : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("RPG Maker Save Editor"));
    resize(720, 620);
    auto* bar = addToolBar(tr("File"));
    bar->setObjectName("rpgmakerToolbar");
    bar->addAction(tr("Open Save..."), this, &RpgMakerSaveWindow::openDialog);
    auto* saveAction = bar->addAction(tr("Save"), this, [this] { saveFile(); });
    saveAction->setShortcut(QKeySequence::Save);
    bar->addAction(tr("Save As..."), this, [this] {
        const QString path = QFileDialog::getSaveFileName(this, tr("Save as"), path_);
        if (!path.isEmpty()) saveFileAs(path);
    });

    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setAccessibleName(tr("Save contents"));
    tree_->setHeaderLabels({tr("Value"), tr("Setting")});
    tree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    tree_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed |
                           QAbstractItemView::SelectedClicked);
    setEmptyHint(tree_, tr("Open an RPG Maker MV (www/save/*.rpgsave), MZ (save/*.rmmzsave), XP (Save*.rxdata), VX (Save*.rvdata) or VX Ace (Save*.rvdata2) save."));
    connect(tree_, &QTreeWidget::itemChanged, this, &RpgMakerSaveWindow::edited);
    layout->addWidget(tree_, 1);

    // Any value by its path, for what the list does not show.
    auto* row = new QHBoxLayout;
    pathEdit_ = new QLineEdit;
    pathEdit_->setAccessibleName(tr("Value path"));
    pathEdit_->setPlaceholderText(tr("Path, as party._gold or variables._data.12"));
    valueEdit_ = new QLineEdit;
    valueEdit_->setAccessibleName(tr("New value (JSON)"));
    valueEdit_->setPlaceholderText(tr("JSON value: 5, true, \"text\""));
    auto* setButton = new QPushButton(tr("Set"));
    connect(setButton, &QPushButton::clicked, this, [this] {
        if (setValue(pathEdit_->text().trimmed(), valueEdit_->text().trimmed())) fill();
    });
    row->addWidget(pathEdit_, 2);
    row->addWidget(valueEdit_, 1);
    row->addWidget(setButton);
    layout->addLayout(row);
    if (process_) {
        // The running game: whole numbers as V8 keeps them in its objects.
        valueSearch_ = new ValueSearchPanel(
            tr("With the game running: type a number it shows (gold, HP, an item count), First Scan; change it in the "
               "game, type the new number, Next Scan. Double-click a place to add it."),
            [this](const QString& text, bool next, QString* why) {
                const auto value = wholeNumber(text);
                if (!value) { *why = tr("Type a whole number."); return -1; }
                if (next) places_ = ce::refineV8Smis(*process_, places_, *value);
                else {
                    if (*value == 0) { *why = tr("Search for a number other than 0 first."); return -1; }
                    places_ = ce::findV8Smis(*process_, *value);
                }
                return static_cast<int>(places_.size());
            },
            [this] {
                std::vector<std::pair<quint64, QString>> rows;
                for (const auto& place : places_) {
                    const auto now = ce::readV8Smi(*process_, place);
                    rows.emplace_back(place.address, (now ? QString::number(*now) : QStringLiteral("??")) +
                                                         (place.layout == ce::V8SmiLayout::Compressed ? tr("  (32-bit slot)") : QString()));
                    if (rows.size() >= 2000) break;
                }
                return rows;
            });
        connect(valueSearch_, &ValueSearchPanel::message, this, [this](const QString& text) { setStatus(text); });
        connect(valueSearch_, &ValueSearchPanel::placeActivated, this, [this](int index, quint64) {
            if (index < 0 || static_cast<size_t>(index) >= places_.size()) return;
            const auto& place = places_[static_cast<size_t>(index)];
            // A 64-bit slot keeps the number as a plain int32 in its upper half;
            // a 32-bit slot keeps it doubled.
            if (place.layout == ce::V8SmiLayout::Full) emit addValueRequested(place.address + 4, tr("RPG Maker value"));
            else emit addValueRequested(place.address, tr("RPG Maker value (kept doubled: write 2x the number)"));
        });
        layout->addWidget(valueSearch_, 1);
    }
    setCentralWidget(central);
    status_ = new QLabel(process_ ? tr("No save open. The value search works on the running game.") : tr("No save open."));
    statusBar()->addWidget(status_, 1);
}

bool RpgMakerSaveWindow::setPlaceValue(int index, qint64 value) {
    if (!process_ || index < 0 || static_cast<size_t>(index) >= places_.size()) return false;
    return ce::writeV8Smi(*process_, places_[static_cast<size_t>(index)], value);
}

void RpgMakerSaveWindow::setStatus(const QString& text, bool error) {
    status_->setText(text);
    status_->setStyleSheet(error ? QString("color: %1;").arg(editorPalette().error.name()) : QString());
}

void RpgMakerSaveWindow::openDialog() {
    const QString path = QFileDialog::getOpenFileName(this, tr("Open an RPG Maker save"), QFileInfo(path_).absolutePath(),
                                                      tr("RPG Maker saves (*.rpgsave *.rmmzsave *.rxdata *.rvdata *.rvdata2);;All files (*)"));
    if (!path.isEmpty()) openFile(path);
}

bool RpgMakerSaveWindow::openFile(const QString& path) {
    bool ok = false;
    const std::string bytes = fileBytes(path, &ok);
    if (!ok) { setStatus(tr("Cannot read %1.").arg(path), true); return false; }
    std::string error;
    auto save = ce::parseRpgMakerSave(bytes, &error);
    if (!save) { setStatus(tr("%1: %2").arg(QFileInfo(path).fileName(), QString::fromStdString(error)), true); return false; }
    save_ = std::move(save);
    names_ = ce::rpgMakerGameNames(path.toStdString());
    path_ = path;
    modified_ = backedUp_ = false;
    fill();
    setWindowTitle(tr("RPG Maker Save Editor - %1").arg(QFileInfo(path).fileName()));
    setStatus(tr("%1 save%2. Double-click a value to change it, then Save.")
                  .arg(QString::fromStdString(ce::rpgMakerFormatName(save_->format)),
                       names_ && !names_->title.empty() ? tr(" of %1").arg(QString::fromStdString(names_->title)) : QString()));
    return true;
}

void RpgMakerSaveWindow::fill() {
    if (!save_) return;
    filling_ = true;
    tree_->clear();
    const auto s = ce::summarizeRpgMakerSave(*save_);
    auto group = [&](const QString& title) {
        auto* item = new QTreeWidgetItem(tree_, {title});
        item->setFirstColumnSpanned(true);
        item->setExpanded(true);
        return item;
    };
    auto value = [&](QTreeWidgetItem* parent, const QString& label, const std::string& path) {
        const auto* v = ce::rpgMakerValue(*save_, path);
        if (!v) return;
        auto* item = new QTreeWidgetItem(parent);
        item->setText(1, label);
        item->setData(0, kPathRole, QString::fromStdString(path));
        item->setToolTip(0, QString::fromStdString(path));
        if (v->isBool()) {
            item->setData(0, kKindRole, "bool");
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(0, v->boolValue ? Qt::Checked : Qt::Unchecked);
            item->setText(0, v->boolValue ? tr("on") : tr("off"));
        } else {
            item->setData(0, kKindRole, v->isString() ? "string" : v->isNumber() ? "number" : "json");
            item->setText(0, v->isString() ? QString::fromStdString(v->stringValue) : QString::fromStdString(ce::json::dump(*v)));
            item->setFlags(item->flags() | Qt::ItemIsEditable);
        }
    };
    auto* general = group(tr("Party"));
    value(general, tr("Gold"), "party._gold");
    value(general, tr("Steps"), "party._steps");
    for (const auto& a : s.actors) {
        auto* actor = group(tr("Actor %1: %2").arg(a.id).arg(QString::fromStdString(a.name)));
        const std::string base = "actors._data." + std::to_string(a.id) + ".";
        value(actor, tr("Name"), base + "_name");
        value(actor, tr("Level"), base + "_level");
        value(actor, tr("HP"), base + "_hp");
        value(actor, tr("MP"), base + "_mp");
        value(actor, tr("SP"), base + "_sp");   // XP
        value(actor, tr("TP"), base + "_tp");
    }
    // "Item 5: Potion" when the game's data names it.
    auto named = [&](const QString& label, const std::vector<std::string>* names, int id) {
        const std::string n = names ? ce::rpgMakerName(*names, id) : std::string();
        return n.empty() ? label : tr("%1: %2").arg(label, QString::fromStdString(n));
    };
    auto counts = [&](const QString& title, const char* path, const QString& label,
                      const std::vector<std::pair<int, int64_t>>& items, const std::vector<std::string>* names) {
        if (items.empty()) return;
        auto* g = group(title);
        for (const auto& [id, n] : items) value(g, named(label.arg(id), names, id), std::string(path) + "." + std::to_string(id));
    };
    counts(tr("Items"), "party._items", tr("Item %1"), s.items, names_ ? &names_->items : nullptr);
    counts(tr("Weapons"), "party._weapons", tr("Weapon %1"), s.weapons, names_ ? &names_->weapons : nullptr);
    counts(tr("Armors"), "party._armors", tr("Armor %1"), s.armors, names_ ? &names_->armors : nullptr);
    if (!s.variables.empty()) {
        auto* g = group(tr("Variables (set ones)"));
        for (const auto& [i, text] : s.variables)
            value(g, named(tr("Variable %1").arg(i), names_ ? &names_->variables : nullptr, i), "variables._data." + std::to_string(i));
    }
    if (const auto* switches = ce::rpgMakerValue(*save_, "switches._data"); switches && switches->isArray()) {
        auto* g = group(tr("Switches"));
        g->setExpanded(false);
        for (size_t i = 1; i < switches->arrayValue.size() && i < 5000; ++i)
            if (switches->arrayValue[i].isBool())
                value(g, named(tr("Switch %1").arg(int(i)), names_ ? &names_->switches : nullptr, int(i)), "switches._data." + std::to_string(i));
    }
    filling_ = false;
}

void RpgMakerSaveWindow::edited(QTreeWidgetItem* item, int column) {
    if (filling_ || column != 0 || !save_) return;
    const QString path = item->data(0, kPathRole).toString();
    if (path.isEmpty()) return;
    const QString kind = item->data(0, kKindRole).toString();
    QString json = item->text(0).trimmed();
    if (kind == "bool") json = item->checkState(0) == Qt::Checked ? "true" : "false";
    else if (kind == "string") json = "\"" + QString::fromStdString(ce::json::escape(item->text(0).toStdString())) + "\"";
    if (!setValue(path, json)) {
        QTimer::singleShot(0, this, [this] { fill(); });   // back to the save's value
        return;
    }
    if (kind == "bool") {
        filling_ = true;
        item->setText(0, item->checkState(0) == Qt::Checked ? tr("on") : tr("off"));
        filling_ = false;
    }
}

bool RpgMakerSaveWindow::setValue(const QString& path, const QString& jsonText) {
    if (!save_) { setStatus(tr("Open a save first."), true); return false; }
    std::string error;
    if (!ce::setRpgMakerValue(*save_, path.toStdString(), jsonText.toStdString(), &error)) {
        setStatus(QString::fromStdString(error), true);
        return false;
    }
    modified_ = true;
    setStatus(tr("%1 = %2. Save to keep it.").arg(path, jsonText));
    return true;
}

QString RpgMakerSaveWindow::valueText(const QString& path) const {
    if (!save_) return {};
    const auto* v = ce::rpgMakerValue(*save_, path.toStdString());
    return v ? QString::fromStdString(ce::json::dump(*v)) : QString();
}

bool RpgMakerSaveWindow::saveFile() { return saveFileAs(path_); }

bool RpgMakerSaveWindow::saveFileAs(const QString& path) {
    if (!save_ || path.isEmpty()) return false;
    if (path == path_ && !backedUp_ && QFile::exists(path)) {
        QFile::remove(path + ".bak");
        if (!QFile::copy(path, path + ".bak")) { setStatus(tr("Cannot keep a copy as %1.bak").arg(path), true); return false; }
        backedUp_ = true;
    }
    const std::string bytes = ce::writeRpgMakerSave(*save_);
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
        file.write(bytes.data(), static_cast<qint64>(bytes.size())) != static_cast<qint64>(bytes.size())) {
        setStatus(tr("Cannot write %1.").arg(path), true);
        return false;
    }
    modified_ = false;
    setStatus(path == path_ ? tr("Saved (the original is kept as %1.bak).").arg(QFileInfo(path).fileName()) : tr("Saved as %1.").arg(path));
    return true;
}

// ── GameMaker data.win ────────────────────────────────────────────────────

GameMakerDataWindow::GameMakerDataWindow(ce::ProcessHandle* process, QWidget* parent)
    : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("GameMaker Data"));
    resize(640, 640);
    auto* bar = addToolBar(tr("File"));
    bar->setObjectName("gamemakerToolbar");
    bar->addAction(tr("Open data.win..."), this, &GameMakerDataWindow::openDialog);
    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    filter_ = new QLineEdit;
    filter_->setAccessibleName(tr("Filter names"));
    filter_->setPlaceholderText(tr("Filter names"));
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::textChanged, this, &GameMakerDataWindow::filter);
    layout->addWidget(filter_);
    tree_ = new QTreeWidget;
    tree_->setAccessibleName(tr("GameMaker data"));
    tree_->setHeaderHidden(true);
    tree_->setProperty("monospace", true);
    setEmptyHint(tree_, tr("Open a GameMaker game's data.win (game.unx on Linux) to see its objects, rooms, "
                           "scripts and variables."));
    layout->addWidget(tree_, 1);
    if (process_) {
        // GameMaker keeps every number as a double tagged "real"; searching
        // for those alone skips the other copies of the number in memory.
        valueSearch_ = new ValueSearchPanel(
            tr("Type a number the game shows and press First Scan; change it in the game, "
               "type the new number and press Next Scan. Double-click a place to add it."),
            [this](const QString& text, bool next, QString* why) {
                bool ok = false;
                double value = QLocale().toDouble(text, &ok);
                if (!ok) value = text.toDouble(&ok);
                if (!ok) { *why = tr("Type a number."); return -1; }
                if (next) found_ = ce::refineGameMakerReals(*process_, found_, value);
                else {
                    if (value == 0) { *why = tr("Search for a number other than 0 first."); return -1; }
                    found_ = ce::findGameMakerReals(*process_, value);
                }
                return static_cast<int>(found_.size());
            },
            [this] {
                std::vector<std::pair<quint64, QString>> rows;
                for (uintptr_t address : found_) {
                    double now = 0;
                    auto got = process_->read(address, &now, sizeof now);
                    rows.emplace_back(address, got && *got == sizeof now ? QString::number(now, 'g', 15) : QStringLiteral("??"));
                    if (rows.size() >= 2000) break;
                }
                return rows;
            });
        connect(valueSearch_, &ValueSearchPanel::message, this, [this](const QString& text) { status_->setText(text); });
        connect(valueSearch_, &ValueSearchPanel::placeActivated, this,
                [this](int, quint64 address) { emit addValueRequested(address, tr("GameMaker value")); });
        layout->addWidget(valueSearch_, 1);
    }
    setCentralWidget(central);
    status_ = new QLabel(tr("No file open."));
    statusBar()->addWidget(status_, 1);
}

int GameMakerDataWindow::searchValue(const QString& text, bool next) {
    return valueSearch_ ? valueSearch_->search(text, next) : -1;
}

void GameMakerDataWindow::openDialog() {
    const QString path = QFileDialog::getOpenFileName(this, tr("Open a GameMaker data file"), QString(),
                                                      tr("GameMaker data (data.win game.unx game.ios *.win);;All files (*)"));
    if (!path.isEmpty()) openFile(path);
}

bool GameMakerDataWindow::openFile(const QString& path) {
    bool ok = false;
    const std::string bytes = fileBytes(path, &ok);
    std::string error = ok ? std::string() : "cannot read the file";
    std::optional<ce::GameMakerData> data;
    if (ok) data = ce::parseGameMakerData(bytes, &error);
    if (!data) {
        status_->setText(tr("%1: %2").arg(QFileInfo(path).fileName(), QString::fromStdString(error)));
        return false;
    }
    data_ = std::move(data);
    status_->setText(tr("%1, version %2.%3.%4.%5, bytecode %6%7")
                         .arg(QString::fromStdString(data_->displayName.empty() ? data_->name : data_->displayName))
                         .arg(data_->major).arg(data_->minor).arg(data_->release).arg(data_->build).arg(data_->bytecodeVersion)
                         .arg(data_->compiled ? tr(", compiled (YYC)") : QString()));
    filter(filter_->text());
    return true;
}

void GameMakerDataWindow::filter(const QString& text) {
    tree_->clear();
    if (!data_) return;
    auto section = [&](const QString& title, const std::vector<std::string>& names) {
        auto* group = new QTreeWidgetItem(tree_);
        int shown = 0;
        for (const auto& name : names) {
            const QString n = QString::fromStdString(name);
            if (!text.isEmpty() && !n.contains(text, Qt::CaseInsensitive)) continue;
            if (++shown <= 5000) new QTreeWidgetItem(group, {n});
        }
        group->setText(0, tr("%1 (%2)").arg(title).arg(shown));
        group->setExpanded(!text.isEmpty() || shown <= 50);
    };
    section(tr("Global variables"), ce::gameMakerGlobals(*data_));
    section(tr("Instance variables"), ce::gameMakerInstanceVariables(*data_));
    section(tr("Objects"), data_->objects);
    section(tr("Rooms"), data_->rooms);
    section(tr("Scripts"), data_->scripts);
}

// ── Ren'Py and other Python 3 games ───────────────────────────────────────

RenpyBrowserWindow::RenpyBrowserWindow(ce::ProcessHandle* process, QWidget* parent) : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("Ren'Py / Python Browser"));
    resize(860, 600);
    auto* bar = addToolBar(tr("Game"));
    bar->setObjectName("renpyToolbar");
    auto* refresh = bar->addAction(tr("Refresh"), this, [this] {
        const QString current = modules_->currentItem() ? modules_->currentItem()->text() : QString("store");
        if (connectToGame()) showModule(current);
    });
    refresh->setToolTip(tr("Find the game's Python interpreter again and read its modules now"));
    auto* split = new QSplitter;
    modules_ = new QListWidget;
    modules_->setAccessibleName(tr("Python modules"));
    modules_->setProperty("monospace", true);
    setEmptyHint(modules_, tr("The game's Python modules."));
    connect(modules_, &QListWidget::currentTextChanged, this, &RenpyBrowserWindow::showModule);
    auto* right = new QWidget;
    auto* rightLayout = new QVBoxLayout(right);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    filter_ = new QLineEdit;
    filter_->setAccessibleName(tr("Filter variables"));
    filter_->setPlaceholderText(tr("Filter variables"));
    filter_->setClearButtonEnabled(true);
    rightLayout->addWidget(filter_);
    variables_ = new QTreeWidget;
    variables_->setAccessibleName(tr("Variables"));
    variables_->setHeaderLabels({tr("Variable"), tr("Type"), tr("Value")});
    variables_->setRootIsDecorated(false);
    variables_->setProperty("monospace", true);
    variables_->setSortingEnabled(true);
    variables_->setContextMenuPolicy(Qt::CustomContextMenu);
    setEmptyHint(variables_, tr("Pick a module (Ren'Py keeps a game's variables in store)."));
    rightLayout->addWidget(variables_, 1);
    connect(filter_, &QLineEdit::textChanged, this, [this](const QString& text) {
        for (int i = 0; i < variables_->topLevelItemCount(); ++i) {
            auto* item = variables_->topLevelItem(i);
            item->setHidden(!text.isEmpty() && !item->text(0).contains(text, Qt::CaseInsensitive) &&
                            !item->text(2).contains(text, Qt::CaseInsensitive));
        }
    });
    connect(variables_, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& at) {
        auto* item = variables_->itemAt(at);
        if (!item || !item->data(0, Qt::UserRole).toULongLong()) return;
        QMenu menu(this);
        menu.addAction(tr("Add to Address List (as a Double)"), this, [this, item] {
            emit addFieldRequested(item->data(0, Qt::UserRole).toULongLong(), item->text(0));
        });
        menu.exec(variables_->viewport()->mapToGlobal(at));
    });
    connect(variables_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int column) {
        if (column == 2 && (item->flags() & Qt::ItemIsEditable)) variables_->editItem(item, 2);
    });
    connect(variables_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int column) {
        if (filling_ || column != 2 || !runtime_ || !process_) return;
        const QString name = item->text(0), value = item->text(2).trimmed();
        auto done = ce::writePythonFloat(*process_, *runtime_, item->data(1, Qt::UserRole).toULongLong(), value.toStdString());
        if (done) status_->setText(tr("%1 is now %2.").arg(name, value));
        else status_->setText(tr("%1 not changed: %2").arg(name, QString::fromStdString(done.error())));
        // Read the module again once this edit's signal has returned (the
        // item it came from is replaced).
        QTimer::singleShot(0, this, [this] { if (auto* current = modules_->currentItem()) showModule(current->text()); });
    });
    split->addWidget(modules_);
    split->addWidget(right);
    split->setStretchFactor(1, 3);
    setCentralWidget(split);
    status_ = new QLabel;
    statusBar()->addWidget(status_, 1);
}

bool RenpyBrowserWindow::connectToGame() {
    modules_->clear();
    variables_->clear();
    moduleList_.clear();
    if (!process_) { status_->setText(tr("Open the game's process first.")); return false; }
    runtime_ = ce::findPythonRuntime(*process_);
    if (!runtime_) { status_->setText(tr("No Python interpreter in this process. The browser reads Ren'Py 8 and 7 and other "
                                                       "Python 3 and 2.7 games (Pygame).")); return false; }
    moduleList_ = ce::pythonModules(*process_, *runtime_);
    std::sort(moduleList_.begin(), moduleList_.end(), [](const auto& a, const auto& b) {
        if ((a.name == "store") != (b.name == "store")) return a.name == "store";
        return a.name < b.name;
    });
    for (const auto& m : moduleList_) modules_->addItem(QString::fromStdString(m.name));
    status_->setText(tr("%n module(s), Python %1. A float changes in place (double-click its value); ints and strings "
                        "are shared and stay as they are.", nullptr,
                        static_cast<int>(moduleList_.size()))
                         .arg(runtime_->python2 ? QStringLiteral("2.7")
                              : runtime_->strData == 40 ? QStringLiteral("3.12 or later") : QStringLiteral("3.11 or earlier")));
    return true;
}

void RenpyBrowserWindow::showModule(const QString& name) {
    filling_ = true;
    variables_->setSortingEnabled(false);
    variables_->clear();
    if (!runtime_ || !process_) return;
    for (const auto& m : moduleList_) {
        if (QString::fromStdString(m.name) != name) continue;
        for (const auto& v : ce::pythonDictVariables(*process_, *runtime_, m.dict)) {
            if (v.name.rfind("__", 0) == 0) continue;   // __name__, __doc__, ...
            auto* item = new QTreeWidgetItem(variables_, {QString::fromStdString(v.name), QString::fromStdString(v.type),
                                                         QString::fromStdString(v.value)});
            item->setData(0, Qt::UserRole, static_cast<qulonglong>(v.valueAddress));
            item->setData(1, Qt::UserRole, static_cast<qulonglong>(v.object));
            if (v.valueAddress) item->setFlags(item->flags() | Qt::ItemIsEditable);   // a float: in place
        }
        auto* current = modules_->currentItem();
        if (!current || current->text() != name)
            if (auto found = modules_->findItems(name, Qt::MatchExactly); !found.isEmpty()) {
                modules_->blockSignals(true);
                modules_->setCurrentItem(found.front());
                modules_->blockSignals(false);
            }
        break;
    }
    variables_->setSortingEnabled(true);
    variables_->sortByColumn(0, Qt::AscendingOrder);
    filling_ = false;
    emit filter_->textChanged(filter_->text());
}

// ── LÖVE, Defold and other LuaJIT games ───────────────────────────────────

LuaBrowserWindow::LuaBrowserWindow(ce::ProcessHandle* process, QWidget* parent) : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("LÖVE / Lua Browser"));
    resize(760, 600);
    auto* bar = addToolBar(tr("Game"));
    bar->setObjectName("luaToolbar");
    auto* refresh = bar->addAction(tr("Refresh"), this, [this] { if (connectToGame()) showTable(pathEdit_->text()); });
    refresh->setToolTip(tr("Find the game's Lua state again and read the table now"));
    auto* up = bar->addAction(tr("Up"), this, [this] {
        const qsizetype dot = path_.lastIndexOf('.');
        showTable(dot < 0 ? QString() : path_.left(dot));
    });
    up->setToolTip(tr("Go to the table that holds this one"));
    pathEdit_ = new QLineEdit;
    pathEdit_->setAccessibleName(tr("Table path"));
    pathEdit_->setPlaceholderText(tr("Table (empty for the globals): player, game.player"));
    pathEdit_->setProperty("monospace", true);
    connect(pathEdit_, &QLineEdit::returnPressed, this, [this] { showTable(pathEdit_->text().trimmed()); });
    bar->addWidget(pathEdit_);
    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    filter_ = new QLineEdit;
    filter_->setAccessibleName(tr("Filter variables"));
    filter_->setPlaceholderText(tr("Filter variables"));
    filter_->setClearButtonEnabled(true);
    layout->addWidget(filter_);
    variables_ = new QTreeWidget;
    variables_->setAccessibleName(tr("Variables"));
    variables_->setHeaderLabels({tr("Name"), tr("Type"), tr("Value")});
    variables_->setRootIsDecorated(false);
    variables_->setProperty("monospace", true);
    variables_->setSortingEnabled(true);
    variables_->setContextMenuPolicy(Qt::CustomContextMenu);
    setEmptyHint(variables_, tr("The game's globals and tables. Double-click a table to open it."));
    layout->addWidget(variables_, 1);
    setCentralWidget(central);
    connect(filter_, &QLineEdit::textChanged, this, [this](const QString& text) {
        for (int i = 0; i < variables_->topLevelItemCount(); ++i) {
            auto* item = variables_->topLevelItem(i);
            item->setHidden(!text.isEmpty() && !item->text(0).contains(text, Qt::CaseInsensitive) &&
                            !item->text(2).contains(text, Qt::CaseInsensitive));
        }
    });
    connect(variables_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int column) {
        if (item->text(1) == "table") showTable(path_.isEmpty() ? item->text(0) : path_ + "." + item->text(0));
        else if (column == 2 && (item->flags() & Qt::ItemIsEditable)) variables_->editItem(item, 2);
    });
    connect(variables_, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* item, int column) {
        if (filling_ || column != 2) return;
        const QString value = item->text(2);
        if (!setValue(item->text(0), value)) showTable(path_);
    });
    connect(variables_, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& at) {
        auto* item = variables_->itemAt(at);
        if (!item || item->text(1) != "number" || !item->data(0, Qt::UserRole).toULongLong()) return;
        QMenu menu(this);
        const QString label = path_.isEmpty() ? item->text(0) : path_ + "." + item->text(0);
        menu.addAction(tr("Add to Address List (as a Double)"), this, [this, item, label] {
            emit addFieldRequested(item->data(0, Qt::UserRole).toULongLong(), label);
        });
        menu.exec(variables_->viewport()->mapToGlobal(at));
    });
    status_ = new QLabel;
    statusBar()->addWidget(status_, 1);
}

bool LuaBrowserWindow::connectToGame() {
    variables_->clear();
    state_.reset();
    if (!process_) { status_->setText(tr("Open the game's process first.")); return false; }
    auto states = ce::runPumped([&] { return ce::findLuaJitStates(*process_); });
    if (states.empty()) { status_->setText(tr("No LuaJIT state in this process. The browser reads LÖVE, Defold and other LuaJIT games; "
                                                   "for any other game, Spot What Changed in the Appearance Finder works without names.")); return false; }
    state_ = states.front();
    return showTable(QString());
}

bool LuaBrowserWindow::showTable(const QString& path) {
    if (!state_ || !process_) return false;
    auto table = ce::luaTableAt(*process_, *state_, path.toStdString());
    if (!table) { status_->setText(tr("No table at %1 (the names are case-sensitive; Up goes back).").arg(path)); return false; }
    filling_ = true;
    variables_->setSortingEnabled(false);
    variables_->clear();
    path_ = path;
    pathEdit_->setText(path);
    const auto entries = ce::luaTableVariables(*process_, *state_, *table);
    for (const auto& v : entries) {
        auto* item = new QTreeWidgetItem(variables_, {QString::fromStdString(v.name), QString::fromStdString(v.type),
                                                     QString::fromStdString(v.value)});
        item->setData(0, Qt::UserRole, static_cast<qulonglong>(v.valueAddress));
        if (v.valueAddress) item->setFlags(item->flags() | Qt::ItemIsEditable);
    }
    variables_->setSortingEnabled(true);
    variables_->sortByColumn(0, Qt::AscendingOrder);
    filling_ = false;
    emit filter_->textChanged(filter_->text());
    status_->setText(tr("%1: %n entries. Numbers and booleans change in place (double-click the value).", nullptr,
                        static_cast<int>(entries.size()))
                         .arg(path.isEmpty() ? tr("Globals") : path));
    return true;
}

bool LuaBrowserWindow::setValue(const QString& name, const QString& value) {
    if (!state_ || !process_) return false;
    for (int i = 0; i < variables_->topLevelItemCount(); ++i) {
        auto* item = variables_->topLevelItem(i);
        if (item->text(0) != name) continue;
        const auto slot = static_cast<uintptr_t>(item->data(0, Qt::UserRole).toULongLong());
        if (!slot) { status_->setText(tr("%1 is a %2; only numbers and booleans change in place.").arg(name, item->text(1))); return false; }
        auto done = ce::writeLuaValue(*process_, slot, value.trimmed().toStdString());
        if (!done) { status_->setText(tr("%1 not changed: %2").arg(name, QString::fromStdString(done.error()))); return false; }
        showTable(path_);
        status_->setText(tr("%1 is now %2.").arg(name, value.trimmed()));
        return true;
    }
    status_->setText(tr("No %1 here.").arg(name));
    return false;
}

// ── Java games ────────────────────────────────────────────────────────────

// ── RE Engine classes ──
struct ReEngineClassesWindow::Database { ce::ReTypeDatabase types; };

ReEngineClassesWindow::~ReEngineClassesWindow() = default;

ReEngineClassesWindow::ReEngineClassesWindow(ce::ProcessHandle* process, QWidget* parent) : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("RE Engine Classes"));
    resize(900, 680);
    auto* bar = addToolBar(tr("RE Engine"));
    bar->setObjectName("reEngineToolbar");
    auto* game = bar->addAction(tr("Read from the game"), this, [this] { if (readFromGame()) filter(filter_->text()); });
    game->setToolTip(tr("Read the type database from the running game's memory"));
    auto* file = bar->addAction(tr("Open a program file..."), this, [this] {
        const QString path = QFileDialog::getOpenFileName(this, tr("An RE Engine game's program"), QString(), tr("Programs (*.exe);;All files (*)"));
        if (!path.isEmpty() && readFromFile(path)) filter(filter_->text());
    });
    file->setToolTip(tr("Read the type database from a game's program file: the game does not have to run"));
    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    filter_ = new QLineEdit;
    filter_->setAccessibleName(tr("Filter classes"));
    filter_->setPlaceholderText(tr("part of a class name (player, vital, inventory), then Enter…"));
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::returnPressed, this, [this] { filter(filter_->text()); });
    layout->addWidget(filter_);
    classes_ = new QTreeWidget;
    classes_->setAccessibleName(tr("Classes and their fields"));
    classes_->setColumnCount(4);
    classes_->setHeaderLabels({tr("Class / field"), tr("Offset"), tr("Type / base class"), tr("Declared by")});
    classes_->setAlternatingRowColors(true);
    classes_->setProperty("monospace", true);
    classes_->setColumnWidth(0, 360);
    classes_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    classes_->resizeColumnToContents(2);   // room for the whole title "Type / base class"
    classes_->header()->setStretchLastSection(true);
    setEmptyHint(classes_, tr("Read the classes from the game or from its program file, then type part of a name. Expand a class for what its objects hold."));
    connect(classes_, &QTreeWidget::itemExpanded, this, &ReEngineClassesWindow::expand);
    classes_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(classes_, &QTreeWidget::customContextMenuRequested, this, [this](const QPoint& at) {
        QTreeWidgetItem* item = classes_->itemAt(at);
        if (!item) return;
        QMenu menu(this);
        menu.addAction(tr("Copy name"), this, [item] { QApplication::clipboard()->setText(item->text(0)); });
        if (!item->text(2).isEmpty()) menu.addAction(tr("Copy type"), this, [item] { QApplication::clipboard()->setText(item->text(2)); });
        if (item->parent() && !item->text(2).isEmpty())
            menu.addAction(tr("Show the type"), this, [this, item] { filter_->setText(item->text(2)); filter(item->text(2)); });
        menu.exec(classes_->viewport()->mapToGlobal(at));
    });
    layout->addWidget(classes_, 1);
    setCentralWidget(central);
    status_ = new QLabel(tr("Not read yet."));
    status_->setWordWrap(true);
    statusBar()->addWidget(status_, 1);
}

QString ReEngineClassesWindow::statusText() const { return status_->text(); }

void ReEngineClassesWindow::loaded(const QString& from) {
    classes_->clear();
    status_->setText(tr("Format version %1: %2 types, %3 fields, read from %4. Type part of a class name and press Enter.")
                         .arg(db_->types.version()).arg(db_->types.typeCount()).arg(db_->types.fieldCount()).arg(from));
}

bool ReEngineClassesWindow::readFromGame() {
    if (!process_) { status_->setText(tr("No process is open: open the game, or read its program file.")); return false; }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto opened = ce::openReTypeDatabase(*process_);
    QApplication::restoreOverrideCursor();
    if (!opened) { status_->setText(QString::fromStdString(opened.error())); return false; }
    db_ = std::make_unique<Database>(Database{std::move(*opened)});
    loaded(tr("the game's memory"));
    return true;
}

bool ReEngineClassesWindow::readFromFile(const QString& path) {
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto opened = ce::openReTypeDatabaseFile(path.toStdString());
    QApplication::restoreOverrideCursor();
    if (!opened) { status_->setText(tr("%1: %2").arg(QFileInfo(path).fileName(), QString::fromStdString(opened.error()))); return false; }
    db_ = std::make_unique<Database>(Database{std::move(*opened)});
    loaded(QFileInfo(path).fileName());
    return true;
}

void ReEngineClassesWindow::filter(const QString& text) {
    classes_->clear();
    if (!db_) return;
    const QString want = text.trimmed();
    if (want.isEmpty()) { status_->setText(tr("%1 types. Type part of a class name and press Enter.").arg(db_->types.typeCount())); return; }
    constexpr size_t kMost = 300;
    const auto found = db_->types.find(want.toStdString(), kMost);
    for (uint32_t index : found) {
        const auto type = db_->types.type(index);
        if (!type) continue;
        const auto parent = db_->types.type(type->parent);
        auto* item = new QTreeWidgetItem(classes_, {QString::fromStdString(type->name), QString(),
                                                    parent ? QString::fromStdString(parent->name) : QString(), QString()});
        item->setData(0, Qt::UserRole, index);
        item->setToolTip(0, QString::fromStdString(type->name));
        item->setToolTip(2, tr("Its base class"));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
    }
    status_->setText(found.size() >= kMost ? tr("The first %1 classes that match; type more of the name.").arg(kMost)
                                           : tr("%n class(es) match. Expand one for what its objects hold.", nullptr, static_cast<int>(found.size())));
}

void ReEngineClassesWindow::expand(QTreeWidgetItem* item) {
    if (!db_ || !item || item->parent() || item->childCount()) return;
    const uint32_t index = item->data(0, Qt::UserRole).toUInt();
    int shown = 0;
    for (const auto& of : db_->types.objectFields(index)) {
        if (++shown > 2000) break;
        const auto type = db_->types.type(of.field.type);
        const auto owner = of.owner == index ? std::nullopt : db_->types.type(of.owner);
        auto* child = new QTreeWidgetItem(item, {QString::fromStdString(of.field.name), QStringLiteral("+%1").arg(of.field.offset, 0, 16).toUpper(),
                                                 type ? QString::fromStdString(type->name) : QString(),
                                                 owner ? QString::fromStdString(owner->name) : QString()});
        child->setToolTip(1, tr("From where an object's fields start (after the object's own header)"));
    }
    for (const auto& field : db_->types.fields(index)) {
        if (!field.isStatic || ++shown > 2000) continue;
        const auto type = db_->types.type(field.type);
        new QTreeWidgetItem(item, {QString::fromStdString(field.name), tr("static"), type ? QString::fromStdString(type->name) : QString(), QString()});
    }
    if (!shown) new QTreeWidgetItem(item, {tr("no fields"), QString(), QString(), QString()});
}

JavaClassesWindow::JavaClassesWindow(ce::ProcessHandle* process, QWidget* parent) : QMainWindow(parent), process_(process) {
    setWindowTitle(tr("Java Classes"));
    resize(720, 640);
    auto* bar = addToolBar(tr("Java"));
    bar->setObjectName("javaToolbar");
    auto* again = bar->addAction(tr("Refresh"), this, [this] { refresh(); });
    again->setToolTip(tr("Count the game's objects again (the JVM pauses the game briefly to count)"));
    auto* player = bar->addAction(tr("Find the player"), this, [this] { findPlayer(); });
    player->setToolTip(tr("Show only the classes most likely to hold the player's values (Player, Hero, PlayerData...), best first"));
    auto* central = new QWidget;
    auto* layout = new QVBoxLayout(central);
    filter_ = new QLineEdit;
    filter_->setAccessibleName(tr("Filter classes"));
    filter_->setPlaceholderText(tr("Filter classes: player, inventory, the game's package..."));
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::textChanged, this, &JavaClassesWindow::filter);
    layout->addWidget(filter_);
    classes_ = new QTreeWidget;
    classes_->setAccessibleName(tr("Java classes"));
    classes_->setColumnCount(3);
    classes_->setHeaderLabels({tr("Class"), tr("Objects"), tr("Bytes")});
    classes_->setRootIsDecorated(false);
    classes_->setAlternatingRowColors(true);
    classes_->setSortingEnabled(true);
    classes_->setProperty("monospace", true);
    classes_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    setEmptyHint(classes_, tr("Open a Java game (Minecraft, Project Zomboid, Starsector...), then Refresh."));
    connect(classes_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        if (!helperAllowed_) {
            const auto answer = QMessageBox::question(this, tr("Java Classes"),
                tr("To show the objects of %1 and their values, the game's JVM loads a small Wolf CE helper "
                   "(a JVMTI agent). It reads values, and changes one only when you edit it here.\n\n"
                   "Load the helper?").arg(item->text(0)));
            if (answer != QMessageBox::Yes) return;
            helperAllowed_ = true;
        }
        showObjects(item->text(0));
    });
    objects_ = new QTreeWidget;
    objects_->setAccessibleName(tr("Live objects"));
    objects_->setColumnCount(3);
    objects_->setHeaderLabels({tr("Field"), tr("Value"), tr("Type")});
    objects_->setAlternatingRowColors(true);
    objects_->setProperty("monospace", true);
    objects_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    objects_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed);
    setEmptyHint(objects_, tr("Double-click a class to see its objects and their values; edit a number to change it in the game."));
    connect(objects_, &QTreeWidget::itemChanged, this, &JavaClassesWindow::edited);
    objects_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(objects_, &QTreeWidget::customContextMenuRequested, this, &JavaClassesWindow::objectMenu);
    auto* split = new QSplitter(Qt::Vertical);
    split->addWidget(classes_);
    split->addWidget(objects_);
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    layout->addWidget(split, 1);
    setCentralWidget(central);
    status_ = new QLabel(tr("Not read yet."));
    statusBar()->addWidget(status_, 1);
}

bool JavaClassesWindow::refresh() {
    classes_->clear();
    if (!process_) { status_->setText(tr("Open a process first.")); return false; }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto version = ce::os::javaCommand(process_->pid(), "VM.version");
    auto histogram = version ? ce::os::javaCommand(process_->pid(), "GC.class_histogram") : version;
    QApplication::restoreOverrideCursor();
    if (!histogram) {
        status_->setText(tr("Not a Java game Wolf CE can ask: %1").arg(QString::fromStdString(histogram.error())));
        return false;
    }
    const auto rows = ce::os::parseJavaClassHistogram(*histogram);
    classes_->setSortingEnabled(false);
    for (const auto& row : rows) {
        auto* item = new QTreeWidgetItem(classes_);
        item->setText(0, QString::fromStdString(row.name));
        item->setData(1, Qt::DisplayRole, QVariant::fromValue<qulonglong>(row.instances));
        item->setData(2, Qt::DisplayRole, QVariant::fromValue<qulonglong>(row.bytes));
    }
    classes_->setSortingEnabled(true);
    classes_->sortByColumn(2, Qt::DescendingOrder);
    const QString vm = QString::fromStdString(*version).section('\n', 0, 0).trimmed();
    status_->setText(tr("%n class(es) with objects. %1", nullptr, static_cast<int>(rows.size())).arg(vm));
    filter(filter_->text());
    return true;
}

bool JavaClassesWindow::showObjects(const QString& className) {
    if (!process_) return false;
    // The histogram's names are Java's ("Game$Hero"); the helper takes them as they are.
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const std::string agent = ce::findCompanionLibrary("libwolfce_java_agent.so");
    auto text = ce::os::javaAgentRequest(process_->pid(), agent, {"objects", className.toStdString(), "64"});
    QApplication::restoreOverrideCursor();
    if (!text) {
        status_->setText(tr("The helper could not read %1: %2").arg(className, QString::fromStdString(text.error())));
        return false;
    }
    std::vector<ce::os::JavaFieldValue> statics;
    const auto objects = ce::os::parseJavaAgentObjects(*text, &statics);
    filling_ = true;
    objects_->clear();
    shownClass_ = className;
    auto addFields = [&](QTreeWidgetItem* parent, const std::vector<ce::os::JavaFieldValue>& fields, long long tag) {
        for (const auto& f : fields) {
            auto* row = new QTreeWidgetItem(parent, {QString::fromStdString(f.name), QString::fromStdString(f.value),
                                                     QString::fromStdString(ce::os::javaTypeName(f.signature))});
            row->setData(0, Qt::UserRole, QVariant::fromValue<qlonglong>(tag));
            row->setData(1, Qt::UserRole, QString::fromStdString(f.value));
            // Numbers and booleans can be set; strings and references cannot.
            if (f.signature.size() == 1) row->setFlags(row->flags() | Qt::ItemIsEditable);
        }
    };
    if (!statics.empty()) {
        auto* group = new QTreeWidgetItem(objects_, {tr("Static fields")});
        addFields(group, statics, 0);
        group->setExpanded(true);
    }
    for (const auto& o : objects) {
        auto* group = new QTreeWidgetItem(objects_, {tr("Object %1").arg(o.tag)});
        addFields(group, o.fields, o.tag);
        group->setExpanded(objects.size() <= 4);
    }
    filling_ = false;
    status_->setText(tr("%1: %n live object(s). Edit a number to change it in the game.", nullptr,
                        static_cast<int>(objects.size())).arg(className));
    return true;
}

bool JavaClassesWindow::setField(const QString& className, long long tag, const QString& field, const QString& value) {
    if (!process_) return false;
    const std::string agent = ce::findCompanionLibrary("libwolfce_java_agent.so");
    auto done = ce::os::javaAgentRequest(process_->pid(), agent,
                                         {"set", className.toStdString(), tag ? std::to_string(tag) : std::string("static"),
                                          field.toStdString(), value.trimmed().toStdString()});
    if (!done) {
        status_->setText(tr("Not set: %1").arg(QString::fromStdString(done.error())));
        return false;
    }
    showObjects(className);
    status_->setText(tr("%1 set to %2.").arg(field, value.trimmed()));
    return true;
}

void JavaClassesWindow::edited(QTreeWidgetItem* item, int column) {
    if (filling_ || column != 1 || !item || !item->parent()) return;
    const QString before = item->data(1, Qt::UserRole).toString();
    if (item->text(1) == before) return;
    // The list is filled again after the change: not from inside this signal
    // of one of its own items.
    const QString cls = shownClass_, field = item->text(0), value = item->text(1);
    const long long tag = item->data(0, Qt::UserRole).toLongLong();
    QTimer::singleShot(0, this, [this, cls, tag, field, value] {
        if (!setField(cls, tag, field, value)) {
            const QString why = status_->text();
            showObjects(cls);   // the value as it is in the game
            status_->setText(why);
        }
    });
}

QString JavaClassesWindow::freezeScript(const QString& className, bool isStatic, const QString& field, const QString& value) {
    const QString target = isStatic ? QStringLiteral("static") : QStringLiteral("all");
    return QStringLiteral(
        "[ENABLE]\n{$lua}\n-- Keeps %1.%3 at %4 (Wolf CE's helper in the game sets it ten times a second).\n"
        "local ok, why = javaFreeze(\"%1\", \"%2\", \"%3\", %4)\n"
        "if not ok then error(\"cannot freeze %1.%3: \" .. tostring(why)) end\n"
        "[DISABLE]\n{$lua}\njavaUnfreeze(\"%1\", \"%2\", \"%3\")\n").arg(className, target, field, value);
}

void JavaClassesWindow::objectMenu(const QPoint& at) {
    QTreeWidgetItem* item = objects_->itemAt(at);
    if (!item || !item->parent() || !(item->flags() & Qt::ItemIsEditable)) return;
    const QString cls = shownClass_, field = item->text(0), value = item->text(1);
    const long long tag = item->data(0, Qt::UserRole).toLongLong();
    QMenu menu(this);
    menu.addAction(tr("Freeze at %1").arg(value), this, [this, cls, tag, field, value] {
        const std::string agent = ce::findCompanionLibrary("libwolfce_java_agent.so");
        auto done = ce::os::javaAgentRequest(process_->pid(), agent,
            {"freeze", cls.toStdString(), tag ? std::to_string(tag) : std::string("static"), field.toStdString(), value.toStdString()});
        status_->setText(done ? tr("%1 is kept at %2 until Wolf CE closes or the game ends.").arg(field, value)
                              : tr("Not frozen: %1").arg(QString::fromStdString(done.error())));
    });
    menu.addAction(tr("Add to Table, Frozen..."), this, [this, cls, tag, field, value] {
        emit addScriptRequested(tr("Java: %1.%2 = %3").arg(cls, field, value), freezeScript(cls, tag == 0, field, value));
        status_->setText(tr("Enable the script in the table to keep %1 at %2 (every live %3).").arg(field, value, cls));
    });
    menu.exec(objects_->viewport()->mapToGlobal(at));
}

int JavaClassesWindow::findPlayer() {
    std::vector<std::string> names;
    // The JDK's own classes (java.lang.Character...) are never the game's.
    for (int i = 0; i < classes_->topLevelItemCount(); ++i) {
        const QString name = classes_->topLevelItem(i)->text(0);
        const bool jdk = name.startsWith("java.") || name.startsWith("javax.") || name.startsWith("jdk.") ||
                         name.startsWith("sun.") || name.startsWith("com.sun.");
        names.push_back(jdk ? std::string() : name.toStdString());
    }
    const auto ranked = ce::likelyPlayerClasses(names, 20);
    classes_->setSortingEnabled(false);
    std::vector<QTreeWidgetItem*> best;
    for (size_t index : ranked) best.push_back(classes_->topLevelItem(static_cast<int>(index)));
    for (int i = 0; i < classes_->topLevelItemCount(); ++i) classes_->topLevelItem(i)->setHidden(true);
    for (auto* item : best) classes_->takeTopLevelItem(classes_->indexOfTopLevelItem(item));   // best first, at the top
    for (size_t i = 0; i < best.size(); ++i) {
        classes_->insertTopLevelItem(static_cast<int>(i), best[i]);
        best[i]->setHidden(false);
    }
    status_->setText(best.empty() ? tr("No class name points at the player; filter by the game's package instead.")
                                  : tr("%n class(es) likely to hold the player's values, best first; double-click one.", nullptr,
                                       static_cast<int>(best.size())));
    return static_cast<int>(best.size());
}

void JavaClassesWindow::filter(const QString& text) {
    for (int i = 0; i < classes_->topLevelItemCount(); ++i) {
        auto* item = classes_->topLevelItem(i);
        item->setHidden(!text.isEmpty() && !item->text(0).contains(text, Qt::CaseInsensitive));
    }
}

}  // namespace ce::gui
