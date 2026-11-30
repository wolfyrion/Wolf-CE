#include "gui/unrealbrowser.hpp"
#include "gui/theme.hpp"
#include "analysis/unreal_finder.hpp"
#include "analysis/unreal_reader.hpp"
#include "scripting/lua_long_call.hpp"

#include <QApplication>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QProgressDialog>
#include <QPushButton>
#include <QRegularExpression>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <atomic>
#include <chrono>
#include <future>

namespace ce::gui {

namespace { constexpr size_t kShownClasses = 200; }

namespace {

constexpr int kKindRole = Qt::UserRole + 1;      // "cls", "props", "prop", "objects", "obj"
constexpr int kAddressRole = Qt::UserRole + 2;   // a class's or an object's address
constexpr int kOffsetRole = Qt::UserRole + 3;
constexpr int kTypeRole = Qt::UserRole + 4;
constexpr int kLabelRole = Qt::UserRole + 5;
constexpr int kChosenRole = Qt::UserRole + 6;    // a class item's chosen live object
constexpr int kSymbolRole = Qt::UserRole + 7;    // a class item's registered symbol
constexpr int kFilledRole = Qt::UserRole + 8;
constexpr int kNameRole = Qt::UserRole + 9;      // a property's own name (a struct field: the top property's)
constexpr int kInnerRole = Qt::UserRole + 10;    // a struct field: its offset inside that top property
constexpr int kDepthRole = Qt::UserRole + 11;    // a struct field: how deep inside top-level properties

QTreeWidgetItem* classItemOf(QTreeWidgetItem* item) {
    for (; item; item = item->parent())
        if (item->data(0, kKindRole).toString() == "cls") return item;
    return nullptr;
}

QString hex(quint64 value) { return QStringLiteral("0x%1").arg(value, 0, 16); }

} // namespace

ce::ValueType unrealTypeToValueType(const QString& type, int size) {
    if (type == "FloatProperty") return ce::ValueType::Float;
    if (type == "DoubleProperty") return ce::ValueType::Double;
    if (type == "BoolProperty" || type == "ByteProperty" || type == "Int8Property") return ce::ValueType::Byte;
    if (type == "Int16Property" || type == "UInt16Property") return ce::ValueType::Int16;
    if (type == "IntProperty" || type == "UInt32Property") return ce::ValueType::Int32;
    if (type == "Int64Property" || type == "UInt64Property") return ce::ValueType::Int64;
    if (type.endsWith("ObjectProperty") || type == "ClassProperty" || type == "InterfaceProperty")
        return ce::ValueType::Pointer;
    // A struct starts with its first member: a vector is three floats (UE 4)
    // or doubles (UE 5, 24 bytes).
    if (type == "StructProperty") return size == 24 || size == 32 ? ce::ValueType::Double : ce::ValueType::Float;
    switch (size) {
        case 1: return ce::ValueType::Byte;
        case 2: return ce::ValueType::Int16;
        case 8: return ce::ValueType::Int64;
        default: return ce::ValueType::Int32;
    }
}

UnrealBrowserWindow::UnrealBrowserWindow(ce::ProcessHandle* proc, QWidget* parent) : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Unreal Engine Browser"));
    resize(820, 680);

    auto* bar = new QToolBar;
    bar->setMovable(false);
    auto* connectAct = bar->addAction(tr("Find GNames and GObjects"));
    connectAct->setToolTip(tr("Search the game for Unreal Engine's name table and object list"));
    connect(connectAct, &QAction::triggered, this, [this] { connectToGame(true); });
    auto* playerAct = bar->addAction(tr("Find the player"));
    playerAct->setToolTip(tr("The character you play, through the game's PlayerController: no class name needed"));
    connect(playerAct, &QAction::triggered, this, [this] { findPlayer(); });
    bar->addSeparator();
    bar->addWidget(new QLabel(QStringLiteral(" ") + tr("Class:") + QStringLiteral(" ")));
    search_ = new QLineEdit;
    search_->setPlaceholderText(tr("part of a class name, then Enter…"));
    search_->setClearButtonEnabled(true);
    connect(search_, &QLineEdit::returnPressed, this, [this] { searchClasses(search_->text()); });
    bar->addWidget(search_);
    addToolBar(bar);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setColumnCount(4);
    tree_->setHeaderLabels({tr("Name"), tr("Offset / address"), tr("Type"), tr("Holds / path")});
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->resizeColumnToContents(1);   // room for the whole title "Offset / address"
    tree_->setAlternatingRowColors(true);
    tree_->setProperty("monospace", true);
    setEmptyHint(tree_, tr("Find GNames and GObjects, then search for a class by part of its name."));
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &UnrealBrowserWindow::showContextMenu);
    connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) {
        const QString kind = item->data(0, kKindRole).toString();
        if (kind == "cls") expandClass(item);
        else if (kind == "prop") expandStruct(item);
    });
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString kind = item->data(0, kKindRole).toString();
        QTreeWidgetItem* cls = classItemOf(item);
        if (kind == "obj" && cls) {
            // The object becomes the base of the properties added from here.
            cls->setData(0, kChosenRole, item->data(0, kAddressRole));
            for (int i = 0; i < item->parent()->childCount(); ++i) {
                QFont font = item->parent()->child(i)->font(0);
                font.setBold(item->parent()->child(i) == item);
                item->parent()->child(i)->setFont(0, font);
            }
            status_->setText(tr("Properties of %1 are now added at %2.").arg(cls->text(0), hex(item->data(0, kAddressRole).toULongLong())));
            emit objectActivated(item->data(0, kAddressRole).toULongLong());
            return;
        }
        if (kind != "prop" || !cls) return;
        const quint32 offset = item->data(0, kOffsetRole).toUInt();
        const QString label = item->data(0, kLabelRole).toString();
        const QString symbol = cls->data(0, kSymbolRole).toString();
        const quint64 chosen = cls->data(0, kChosenRole).toULongLong();
        QString expression;
        const quint32 inner = item->data(0, kInnerRole).toUInt();
        if (!symbol.isEmpty()) {
            expression = symbol + "." + item->data(0, kNameRole).toString();
            if (inner) expression += QStringLiteral("+0x%1").arg(inner, 0, 16);   // a field of a struct property
        } else if (chosen) expression = QStringLiteral("%1+0x%2").arg(hex(chosen)).arg(offset, 0, 16);
        emit addPropertyRequested(expression, offset, item->data(0, kTypeRole).toInt(), label);
    });
    v->addWidget(tree_);
    status_ = new QLabel(tr("Not connected."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
}

bool UnrealBrowserWindow::connectToGame(bool offerAllMemory) {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    ce::ProcessHandle& proc = *proc_;
    ce::UnrealFindOptions options;
    options.ranges = ce::unrealModuleRanges(proc);
    std::optional<ce::UnrealGlobals> found;
    if (!options.ranges.empty()) {
        // On a worker thread while the window keeps drawing (runPumped).
        status_->setText(tr("Searching the game's code and data for GNames and GObjects…"));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        found = ce::runPumped([&] { return ce::findUnrealGlobals(proc, options); });
        QApplication::restoreOverrideCursor();
    }
    if (!found && offerAllMemory) found = searchAllMemory();
    if (!found) {
        globals_.reset();
        status_->setText(offerAllMemory
            ? tr("No Unreal Engine name table and object list found. Is it an Unreal Engine 4 or 5 game, past its menus?")
            : tr("GNames and GObjects are not in the game's code and data. Click Find GNames and GObjects to "
                 "search all of the game's memory (slow; save your game first)."));
        return false;
    }
    setGlobals(*found);
    return true;
}

QString UnrealBrowserWindow::statusText() const { return status_->text(); }

std::optional<ce::UnrealGlobals> UnrealBrowserWindow::searchAllMemory() {
    int answer = allMemoryAnswerForTest_;
    if (answer < 0) {
        QMessageBox box(QMessageBox::Warning, tr("Search all memory?"),
                        tr("GNames and GObjects are not in the game's code and data."),
                        QMessageBox::NoButton, this);
        box.setInformativeText(tr("Wolf CE can search all of the game's writable memory instead. It reads up to "
                                  "1 GB and can take a minute, and Remnant: From the Ashes crashed soon after this "
                                  "search under Proton. Save your game first. You can cancel it."));
        auto* yes = box.addButton(tr("Search All Memory"), QMessageBox::AcceptRole);
        box.addButton(QMessageBox::Cancel);
        box.setDefaultButton(QMessageBox::Cancel);
        box.exec();
        answer = box.clickedButton() == yes ? 1 : 0;
    }
    if (answer != 1) return std::nullopt;

    ce::ProcessHandle& proc = *proc_;
    std::atomic<bool> cancel{false};
    ce::UnrealFindOptions options;   // no ranges: every writable region
    options.cancel = &cancel;
    QProgressDialog progress(tr("Searching all of the game's memory for GNames and GObjects…"), tr("Cancel"), 0, 0, this);
    progress.setWindowTitle(tr("Unreal Engine Browser"));
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    progress.show();
    auto task = std::async(std::launch::async, [&] { return ce::findUnrealGlobals(proc, options); });
    while (task.wait_for(std::chrono::milliseconds(30)) != std::future_status::ready) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 30);
        if (progress.wasCanceled()) cancel = true;
    }
    auto found = task.get();
    progress.close();
    if (cancel) {
        status_->setText(tr("Search of all memory cancelled."));
        return std::nullopt;
    }
    return found;
}

void UnrealBrowserWindow::setGlobals(const ce::UnrealGlobals& globals) {
    globals_ = globals;
    QString engine;
    if (proc_)
        if (auto version = ce::unrealEngineVersion(*proc_, ce::unrealModuleRanges(*proc_)))
            engine = QString::fromStdString(*version) + QStringLiteral(": ");
    if (!globals.layoutEra.empty())
        engine += tr("layout %1, ").arg(QString::fromStdString(globals.layoutEra));
    status_->setText(engine + tr("GNames %1 (%2), GObjects %3: %4 objects. Search for a class.")
                         .arg(hex(globals.names))
                         .arg(globals.layout.names == ce::UnrealNameTable::NamePool ? "FNamePool" : "TNameEntryArray")
                         .arg(hex(globals.objects))
                         .arg(globals.objectCount));
    search_->setFocus();
}

void UnrealBrowserWindow::searchClasses(const QString& text) {
    if (!globals_ && !connectToGame()) return;
    tree_->clear();
    if (text.trimmed().isEmpty()) return;
    ce::UnrealReader reader(*proc_, globals_->names, globals_->objects, globals_->layout);
    size_t total = 0;
    const std::string wanted = text.trimmed().toStdString();
    status_->setText(tr("Searching the game's classes…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto found = ce::runPumped([&] { return reader.searchClasses(wanted, kShownClasses, 2'000'000, &total); });
    QApplication::restoreOverrideCursor();
    for (const auto& cls : found) {
        auto* item = new QTreeWidgetItem(tree_, {QString::fromStdString(cls.name), QString(),
                                                 QString::fromStdString(cls.className), QString::fromStdString(cls.path)});
        item->setData(0, kKindRole, "cls");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(cls.address));
        item->setToolTip(0, QString::fromStdString(cls.fullName()));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
    }
    if (found.empty()) status_->setText(tr("No class or struct with \"%1\" in its name.").arg(text));
    else if (total > found.size())
        status_->setText(tr("Showing the first %1 of %2 classes and structs: type more of the name to narrow it.")
                             .arg(found.size()).arg(total));
    else
        status_->setText(tr("Found %n class(es) or struct(s); expand one for its properties and live objects.", nullptr,
                            static_cast<int>(found.size())));
}

bool UnrealBrowserWindow::findPlayer() {
    if (!globals_ && !connectToGame()) return false;
    ce::UnrealReader reader(*proc_, globals_->names, globals_->objects, globals_->layout);
    status_->setText(tr("Looking for the player in the game world…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto players = ce::runPumped([&] { return reader.players(4); });
    QApplication::restoreOverrideCursor();
    if (players.empty()) {
        status_->setText(tr("No player yet: the game has no PlayerController with a character. Load into the game world, then try again."));
        return false;
    }
    tree_->clear();
    for (const auto& player : players) {
        auto cls = reader.object(player.pawn.classAddress);
        const QString name = QString::fromStdString(cls ? cls->name : player.pawn.className);
        auto* item = new QTreeWidgetItem(tree_, {name, QString(), QString::fromStdString(cls ? cls->className : std::string()),
                                                 QString::fromStdString(cls ? cls->path : std::string())});
        item->setData(0, kKindRole, "cls");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(player.pawn.classAddress));
        item->setToolTip(0, tr("The player's character, %1 at %2").arg(QString::fromStdString(player.pawn.name), hex(player.pawn.address)));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        item->setExpanded(true);   // fills properties and live objects
        item->setData(0, kChosenRole, QVariant::fromValue<quint64>(player.pawn.address));   // this one, even with several live
    }
    const auto& first = players.front();
    status_->setText(tr("The player: %1 at %2 (controller %3). Double-click a property to add it for this character.")
                         .arg(QString::fromStdString(first.pawn.name), hex(first.pawn.address), hex(first.controller.address)));
    return true;
}

void UnrealBrowserWindow::expandClass(QTreeWidgetItem* classItem) {
    if (!globals_ || !classItem || classItem->data(0, kFilledRole).toBool()) return;
    classItem->setData(0, kFilledRole, true);
    ce::UnrealReader reader(*proc_, globals_->names, globals_->objects, globals_->layout);
    const uintptr_t address = classItem->data(0, kAddressRole).toULongLong();

    auto* props = new QTreeWidgetItem(classItem, {tr("Properties")});
    props->setData(0, kKindRole, "props");
    addProperties(props, reader, address, 0, QString(), QString(), 0);
    props->setText(0, tr("Properties (%1)").arg(props->childCount()));

    auto* objects = new QTreeWidgetItem(classItem, {tr("Live objects")});
    objects->setData(0, kKindRole, "objects");
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto live = ce::runPumped([&] { return reader.instances(address, 64); });
    QApplication::restoreOverrideCursor();
    for (const auto& object : live) {
        auto* item = new QTreeWidgetItem(objects, {QString::fromStdString(object.name), hex(object.address),
                                                   QString::fromStdString(object.className), QString::fromStdString(object.path)});
        item->setData(0, kKindRole, "obj");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(object.address));
        item->setToolTip(0, tr("Double-click to add this object's properties"));
    }
    objects->setText(0, tr("Live objects (%1)").arg(live.size()));
    // With one live object (a player, a game mode), it is the base right away.
    if (live.size() == 1) classItem->setData(0, kChosenRole, QVariant::fromValue<quint64>(live.front().address));
    props->setExpanded(true);
}

// The properties of a class or struct under `parent`. A struct property's
// fields are added at `base` + their offset when it is expanded; `top` is the
// name of the class property they sit in, for symbol.Property expressions.
void UnrealBrowserWindow::addProperties(QTreeWidgetItem* parent, const ce::UnrealReader& reader, uintptr_t structAddress,
                                        quint32 base, const QString& top, const QString& labelPrefix, int depth) {
    for (const auto& property : reader.properties(structAddress)) {
        QString name = QString::fromStdString(property.name);
        if (property.arrayDim > 1) name += QStringLiteral("[%1]").arg(property.arrayDim);
        const quint32 offset = base + static_cast<quint32>(property.offset);
        QString offsetText = QStringLiteral("0x%1").arg(offset, 4, 16, QLatin1Char('0'));
        if (property.bit >= 0) offsetText += tr(" bit %1").arg(property.bit);
        const QString type = QString::fromStdString(property.type);
        const bool showOwner = depth == 0 && !property.owner.empty();
        const QString holds = property.inner.empty() && property.target.empty() ? QString()
                                                                                : QString::fromStdString(property.displayType());
        auto* item = new QTreeWidgetItem(parent, {name + (showOwner ? "  (" + QString::fromStdString(property.owner) + ")" : QString()),
                                                  offsetText, type, holds});
        item->setData(0, kKindRole, "prop");
        item->setData(0, kOffsetRole, offset);
        item->setData(0, kNameRole, top.isEmpty() ? QString::fromStdString(property.name) : top);
        item->setData(0, kInnerRole, top.isEmpty() ? 0u : offset - item->parent()->data(0, kOffsetRole).toUInt() +
                                                           item->parent()->data(0, kInnerRole).toUInt());
        item->setData(0, kDepthRole, depth);
        item->setData(0, kTypeRole, static_cast<int>(unrealTypeToValueType(type, property.elementSize)));
        const QString label = (labelPrefix.isEmpty() ? QString::fromStdString(property.owner) : labelPrefix) + "." +
                              QString::fromStdString(property.name);
        item->setData(0, kLabelRole, label + (property.bit >= 0 ? tr(" (bit %1)").arg(property.bit) : QString()));
        item->setToolTip(0, tr("Double-click to add it to the address list"));
        // A struct (Vector, a game's own FItemSlot): its fields, one level at a time.
        if (property.type == "StructProperty" && property.targetAddress && property.arrayDim == 1 && depth < 4) {
            item->setData(0, kAddressRole, QVariant::fromValue<quint64>(property.targetAddress));
            item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
            item->setToolTip(0, tr("Expand for the fields of %1; double-click to add the whole struct's start")
                                    .arg(QString::fromStdString(property.target)));
        }
    }
}

void UnrealBrowserWindow::expandStruct(QTreeWidgetItem* item) {
    if (!globals_ || !item || item->data(0, kFilledRole).toBool()) return;
    const uintptr_t structAddress = item->data(0, kAddressRole).toULongLong();
    if (!structAddress) return;
    item->setData(0, kFilledRole, true);
    ce::UnrealReader reader(*proc_, globals_->names, globals_->objects, globals_->layout);
    // Inner offsets are relative to the top property: the item's own inner
    // offset plus each field's. addProperties reads them from the parent.
    addProperties(item, reader, structAddress, item->data(0, kOffsetRole).toUInt(), item->data(0, kNameRole).toString(),
                  item->data(0, kLabelRole).toString(), item->data(0, kDepthRole).toInt() + 1);
    if (item->childCount() == 0) item->setChildIndicatorPolicy(QTreeWidgetItem::DontShowIndicator);
}

void UnrealBrowserWindow::registerSymbol(QTreeWidgetItem* classItem) {
    if (!classItem) return;
    bool ok = false;
    const QString suggested = classItem->text(0).contains("Player", Qt::CaseInsensitive) ? QStringLiteral("player")
                                                                                          : classItem->text(0).section('_', 0, 0).toLower();
    const QString symbol = QInputDialog::getText(this, tr("Register as symbol"),
        tr("Symbol for the live %1 (its properties become symbol.Property):").arg(classItem->text(0)),
        QLineEdit::Normal, suggested, &ok).trimmed();
    if (!ok || symbol.isEmpty()) return;
    if (!QRegularExpression(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$")).match(symbol).hasMatch()) {
        status_->setText(tr("A symbol is letters, digits and _, starting with a letter."));
        return;
    }
    classItem->setData(0, kSymbolRole, symbol);
    const QString cls = classItem->text(0);
    const QString script = QStringLiteral(
        "[ENABLE]\n{$lua}\n-- The live %1 as \"%2\", and each property as \"%2.<Property>\".\n"
        "if not unrealRegister(\"%1\", \"%2\") then\n  error(\"no live %1 yet: load into the game first\")\nend\n"
        "[DISABLE]\n{$lua}\nunrealUnregister(\"%2\")\n").arg(cls, symbol);
    emit addScriptRequested(tr("Unreal: %1 as %2").arg(cls, symbol), script);
    status_->setText(tr("Enable the script \"%1\" in the table; properties added from %2 now use %3.<Property>.")
                         .arg(tr("Unreal: %1 as %2").arg(cls, symbol), cls, symbol));
}

void UnrealBrowserWindow::showContextMenu(const QPoint& position) {
    QTreeWidgetItem* item = tree_->itemAt(position);
    QTreeWidgetItem* cls = classItemOf(item);
    if (!cls) return;
    QMenu menu(this);
    menu.addAction(tr("Register as symbol..."), this, [this, cls] { registerSymbol(cls); });
    menu.addAction(tr("Refresh live objects"), this, [this, cls] {
        cls->setData(0, kFilledRole, false);
        qDeleteAll(cls->takeChildren());
        expandClass(cls);
        cls->setExpanded(true);
    });
    menu.exec(tree_->viewport()->mapToGlobal(position));
}

} // namespace ce::gui
