#include "gui/unitybrowser.hpp"
#include "analysis/coreclr_dac.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/unity_player.hpp"
#include "gui/theme.hpp"
#include "analysis/il2cpp_binary.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/il2cpp_instances.hpp"
#include "platform/linux/wine_mono.hpp"

#include <QApplication>

#include <unordered_map>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QRegularExpression>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <map>

namespace ce::gui {

namespace { constexpr int kShownClasses = 200; }

UnityBrowserWindow::~UnityBrowserWindow() = default;

namespace {

constexpr int kKindRole = Qt::UserRole + 1;      // "cls", "fields", "field", "objects", "obj"
constexpr int kAddressRole = Qt::UserRole + 2;   // an object's address
constexpr int kOffsetRole = Qt::UserRole + 3;
constexpr int kTypeRole = Qt::UserRole + 4;
constexpr int kLabelRole = Qt::UserRole + 5;
constexpr int kChosenRole = Qt::UserRole + 6;    // a class item's chosen live object
constexpr int kSymbolRole = Qt::UserRole + 7;    // a class item's registered symbol
constexpr int kFilledRole = Qt::UserRole + 8;
constexpr int kNameRole = Qt::UserRole + 9;      // a field's own name; a class item's full name
constexpr int kImageRole = Qt::UserRole + 10;    // Mono: a class item's image
constexpr int kRowRole = Qt::UserRole + 11;      // Mono: its TypeDef row

QTreeWidgetItem* classItemOf(QTreeWidgetItem* item) {
    for (; item; item = item->parent())
        if (item->data(0, kKindRole).toString() == "cls") return item;
    return nullptr;
}

QString hex(quint64 value) { return QStringLiteral("0x%1").arg(value, 0, 16); }

// A field's type for the Type column, from its MonoTypeEnum (the same codes
// IL2CPP uses).
QString monoTypeName(uint32_t code) {
    switch (code) {
    case 0x02: return QStringLiteral("bool");
    case 0x03: return QStringLiteral("char");
    case 0x04: return QStringLiteral("sbyte");
    case 0x05: return QStringLiteral("byte");
    case 0x06: return QStringLiteral("short");
    case 0x07: return QStringLiteral("ushort");
    case 0x08: return QStringLiteral("int");
    case 0x09: return QStringLiteral("uint");
    case 0x0a: return QStringLiteral("long");
    case 0x0b: return QStringLiteral("ulong");
    case 0x0c: return QStringLiteral("float");
    case 0x0d: return QStringLiteral("double");
    case 0x0e: return QStringLiteral("string");
    case 0x11: return QStringLiteral("struct");
    case 0x12: return QStringLiteral("class");
    case 0x14: case 0x1d: return QStringLiteral("array");
    case 0x15: return QStringLiteral("generic");
    case 0x18: return QStringLiteral("IntPtr");
    case 0x19: return QStringLiteral("UIntPtr");
    case 0x1c: return QStringLiteral("object");
    default: return QStringLiteral("type 0x%1").arg(code, 0, 16);
    }
}

// The runtime's own assemblies: their classes are rarely what a table wants.
bool isRuntimeImage(const std::string& name) {
    for (const char* prefix : {"mscorlib", "System", "Mono.", "netstandard", "Microsoft.", "UnityEngine", "Unity.", "nunit"})
        if (name.rfind(prefix, 0) == 0) return true;
    return false;
}

} // namespace

UnityBrowserWindow::UnityBrowserWindow(ce::ProcessHandle* proc, QWidget* parent) : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Unity Browser"));
    resize(820, 680);

    auto* bar = new QToolBar;
    bar->setMovable(false);
    auto* connectAct = bar->addAction(tr("Read the game's classes"));
    connectAct->setToolTip(tr("IL2CPP: read the class layout from the game's files (global-metadata.dat and GameAssembly). "
                              "Mono: ask Mono, through a small helper in the game"));
    connect(connectAct, &QAction::triggered, this, [this] { connectToGame(); });
    bar->addSeparator();
    bar->addWidget(new QLabel(QStringLiteral(" ") + tr("Class:") + QStringLiteral(" ")));
    search_ = new QLineEdit;
    search_->setPlaceholderText(tr("part of a class name, then Enter…"));
    search_->setClearButtonEnabled(true);
    connect(search_, &QLineEdit::returnPressed, this, [this] { searchClasses(search_->text()); });
    bar->addWidget(search_);
    auto* playerAct = bar->addAction(tr("Find the player"));
    playerAct->setToolTip(tr("List the classes most likely to hold the player's values (Player, PlayerData, "
                             "Hero...), best first, and open the first one"));
    connect(playerAct, &QAction::triggered, this, [this] { findPlayer(); });
    addToolBar(bar);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setColumnCount(4);
    tree_->setHeaderLabels({tr("Name"), tr("Offset / address"), tr("Type"), tr("Declared in")});
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->resizeColumnToContents(1);   // room for the whole title "Offset / address"
    tree_->setAlternatingRowColors(true);
    tree_->setProperty("monospace", true);
    setEmptyHint(tree_, tr("Read the game's classes, then search for a class by part of its name."));
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &UnityBrowserWindow::showContextMenu);
    connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) {
        if (item->data(0, kKindRole).toString() == "cls") expandClass(item);
    });
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString kind = item->data(0, kKindRole).toString();
        QTreeWidgetItem* cls = classItemOf(item);
        if (kind == "obj" && cls) {
            // The object becomes the base of the fields added from here.
            cls->setData(0, kChosenRole, item->data(0, kAddressRole));
            for (int i = 0; i < item->parent()->childCount(); ++i) {
                QFont font = item->parent()->child(i)->font(0);
                font.setBold(item->parent()->child(i) == item);
                item->parent()->child(i)->setFont(0, font);
            }
            status_->setText(tr("Fields of %1 are now added at %2.").arg(cls->text(0), hex(item->data(0, kAddressRole).toULongLong())));
            emit objectActivated(item->data(0, kAddressRole).toULongLong());
            return;
        }
        if (kind == "static" && cls) {
            emit addFieldRequested(hex(item->data(0, kAddressRole).toULongLong()), 0, item->data(0, kTypeRole).toInt(),
                                   item->data(0, kLabelRole).toString());
            return;
        }
        if (kind != "field" || !cls) return;
        const quint32 offset = item->data(0, kOffsetRole).toUInt();
        const QString symbol = cls->data(0, kSymbolRole).toString();
        const quint64 chosen = cls->data(0, kChosenRole).toULongLong();
        QString expression;
        if (!symbol.isEmpty()) expression = symbol + "." + item->data(0, kNameRole).toString();
        else if (chosen) expression = QStringLiteral("%1+0x%2").arg(hex(chosen)).arg(offset, 0, 16);
        emit addFieldRequested(expression, offset, item->data(0, kTypeRole).toInt(), item->data(0, kLabelRole).toString());
    });
    v->addWidget(tree_);
    status_ = new QLabel(tr("Not connected."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
}

bool UnityBrowserWindow::connectToGame() {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    if (!ce::coreClrRuntimePath(proc_->pid()).empty()) return connectToDotNet();
    status_->setText(tr("Reading the game's IL2CPP classes…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QApplication::processEvents();
    auto bridge = ce::il2cppBridgeFor(*proc_);
    QApplication::restoreOverrideCursor();
    if (!bridge) {
        il2cpp_.reset();
        const QString why = QString::fromStdString(bridge.error());
        if (why.contains(QStringLiteral("no Mono or IL2CPP")) || why.contains(QStringLiteral("not an IL2CPP"))) {
            // Perhaps a Mono game: Mono answers on a helper thread in the game.
            const auto answer = QMessageBox::question(this, tr("Unity Browser"),
                tr("This is not an IL2CPP game. If it is a Mono game, Wolf CE reads its classes by asking Mono, "
                   "through a small helper it starts in the game (the same one tables' mono_* functions use).\n\n"
                   "Start the helper?"));
            if (answer == QMessageBox::Yes) return connectToMono();
        } else {
            // An IL2CPP game whose files cannot be read (an encrypted or
            // changed global-metadata.dat): its runtime knows the classes.
            const auto answer = QMessageBox::question(this, tr("Unity Browser"),
                tr("Wolf CE cannot read this IL2CPP game's class files (%1).\n\n"
                   "It can ask the game's IL2CPP runtime for its classes and fields instead, through a small "
                   "helper it starts in the game (the same kind tables' mono_* functions use).\n\n"
                   "Start the helper?").arg(why));
            if (answer == QMessageBox::Yes) return connectToIl2CppRuntime();
        }
        status_->setText(tr("Not a Unity game Wolf CE can read: %1").arg(why));
        return false;
    }
    il2cpp_ = *bridge;
    mono_.reset();
    dac_.reset();
    status_->setText(tr("%n class(es) in %1. Search for a class.", nullptr, static_cast<int>(il2cpp_->layout().classes.size()))
                         .arg(QString::fromStdString(il2cpp_->moduleName())));
    search_->setFocus();
    return true;
}

bool UnityBrowserWindow::connectToMono() { return connectToRuntime(false); }
bool UnityBrowserWindow::connectToIl2CppRuntime() { return connectToRuntime(true); }

bool UnityBrowserWindow::connectToRuntime(bool il2cpp) {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    status_->setText(il2cpp ? tr("Asking the game's IL2CPP runtime for its classes…") : tr("Asking the game's Mono for its classes…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QApplication::processEvents();
    auto mono = il2cpp ? ce::os::wineIl2CppAttach(proc_->pid()) : ce::os::wineMonoAttach(proc_->pid());
    std::vector<MonoClassRow> rows;
    QString problem;
    if (mono) {
        auto images = (*mono)->enumImages();
        if (!images) problem = QString::fromStdString(images.error());
        for (const auto& image : images ? *images : std::vector<ce::os::WineMono::Named>{}) {
            if (isRuntimeImage(image.name)) continue;
            auto table = (*mono)->typeDefTable(image.handle);
            if (!table) { problem = QString::fromStdString(table.error()); continue; }
            for (const auto& e : *table) {
                if (e.name.empty() || e.name.front() == '<') continue;   // <Module>, compiler-made classes
                rows.push_back({image.handle, e.row, QString::fromStdString(e.ns), QString::fromStdString(e.name),
                                QString::fromStdString(image.name), (e.flags & 0x7) >= 2});
            }
        }
    }
    QApplication::restoreOverrideCursor();
    if (!mono) {
        mono_.reset();
        status_->setText(il2cpp ? tr("The game's IL2CPP runtime cannot be reached: %1").arg(QString::fromStdString(mono.error()))
                                : tr("Not a Unity Mono game, or Mono cannot be reached: %1").arg(QString::fromStdString(mono.error())));
        return false;
    }
    il2cpp_.reset();
    dac_.reset();
    mono_ = *mono;
    monoClasses_ = std::move(rows);
    status_->setText(monoClasses_.empty() && !problem.isEmpty()
                         ? tr("The runtime answered, but its classes could not be read: %1").arg(problem)
                         : tr("%n class(es) in the game's own assemblies (%1, %2). Search for a class.", nullptr,
                              static_cast<int>(monoClasses_.size()))
                               .arg(il2cpp ? tr("IL2CPP runtime") : tr("Mono"), QString::fromStdString(mono_->monoModuleName())));
    search_->setFocus();
    return !monoClasses_.empty();
}

// The runtime's and the framework's own assemblies: not the game's classes.
static bool isDotNetFrameworkModule(const QString& name) {
    return name.startsWith(QStringLiteral("System")) || name.startsWith(QStringLiteral("Microsoft.")) ||
           name == QStringLiteral("mscorlib") || name == QStringLiteral("netstandard") ||
           name == QStringLiteral("WindowsBase");
}

bool UnityBrowserWindow::connectToDotNet() {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    status_->setText(tr("Reading the game's .NET classes…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QApplication::processEvents();
    struct Restore { ~Restore() { QApplication::restoreOverrideCursor(); } } restore;
    auto dac = ce::CoreClrDac::start(*proc_);
    if (!dac) { status_->setText(tr("This .NET game cannot be read: %1").arg(QString::fromStdString(dac.error()))); return false; }
    auto modules = (*dac)->command("modules");
    if (!modules || !modules->isArray()) {
        status_->setText(tr("The game's .NET runtime did not list its modules: %1")
                             .arg(modules ? tr("no list") : QString::fromStdString(modules.error())));
        return false;
    }
    std::vector<MonoClassRow> rows;
    QString problem;
    for (const auto& m : modules->arrayValue) {
        const QString name = QString::fromStdString(m.getString("name").value_or(""));
        const auto handle = std::strtoull(m.get("handle") ? m.get("handle")->stringValue.c_str() : "0", nullptr, 10);
        if (!handle || isDotNetFrameworkModule(name)) continue;
        char command[64];
        std::snprintf(command, sizeof command, "types %llx", static_cast<unsigned long long>(handle));
        auto types = (*dac)->command(command);
        if (!types || !types->isArray()) { problem = types ? QString() : QString::fromStdString(types.error()); continue; }
        for (const auto& t : types->arrayValue) {
            const QString full = QString::fromStdString(t.getString("name").value_or(""));
            if (full.isEmpty() || full.contains(QLatin1Char('<'))) continue;   // compiler-made classes
            const auto token = static_cast<quint32>(std::strtoul(t.get("token") ? t.get("token")->stringValue.c_str() : "0", nullptr, 10));
            const bool nested = full.contains(QLatin1Char('+'));
            const qsizetype dot = nested ? -1 : full.lastIndexOf(QLatin1Char('.'));
            rows.push_back({handle, token, dot > 0 ? full.left(dot) : QString(), dot > 0 ? full.mid(dot + 1) : full, name, nested});
        }
    }
    il2cpp_.reset();
    mono_.reset();
    dac_ = std::move(*dac);
    monoClasses_ = std::move(rows);
    setWindowTitle(tr(".NET Browser"));
    status_->setText(monoClasses_.empty()
                         ? tr("The .NET runtime answered, but no game class was found%1").arg(problem.isEmpty() ? QString() : ": " + problem)
                         : tr("%n class(es) in the game's own .NET assemblies. Search for a class.", nullptr,
                              static_cast<int>(monoClasses_.size())));
    search_->setFocus();
    return !monoClasses_.empty();
}

// A .NET class: its fields (the parents' too) from the runtime, its statics'
// addresses, and its live objects (an object starts with its MethodTable).
void UnityBrowserWindow::expandDotNetClass(QTreeWidgetItem* classItem) {
    classItem->setData(0, kFilledRole, true);
    const QString full = classItem->data(0, kNameRole).toString();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    struct Restore { ~Restore() { QApplication::restoreOverrideCursor(); } } restore;
    char command[96];
    std::snprintf(command, sizeof command, "fields %llx %x", classItem->data(0, kImageRole).toULongLong(),
                  classItem->data(0, kRowRole).toUInt());
    auto type = dac_->command(command);
    if (!type || !type->isObject()) {
        status_->setText(tr("%1: %2").arg(full, type ? tr("no answer") : QString::fromStdString(type.error())));
        return;
    }
    auto number = [](const ce::json::Value* v) -> quint64 { return v ? std::strtoull(v->stringValue.c_str(), nullptr, 10) : 0; };
    auto* fields = new QTreeWidgetItem(classItem, {tr("Fields")});
    fields->setData(0, kKindRole, "fields");
    std::vector<const ce::json::Value*> ordered;
    if (const auto* list = type->get("fields"); list && list->isArray())
        for (const auto& f : list->arrayValue) ordered.push_back(&f);
    std::stable_sort(ordered.begin(), ordered.end(), [&](const auto* a, const auto* b) {
        const bool sa = a->getBool("static").value_or(false), sb = b->getBool("static").value_or(false);
        return sa != sb ? !sa : (!sa && number(a->get("offset")) < number(b->get("offset")));
    });
    for (const auto* f : ordered) {
        if (f->getBool("threadStatic").value_or(false)) continue;
        const QString name = QString::fromStdString(f->getString("name").value_or(""));
        const bool isStatic = f->getBool("static").value_or(false);
        const quint64 offset = number(f->get("offset")), address = number(f->get("address"));
        const uint32_t code = static_cast<uint32_t>(number(f->get("type")));
        const QString where = isStatic ? (address ? hex(address) : tr("static"))
                                       : QStringLiteral("0x%1").arg(offset, 4, 16, QLatin1Char('0'));
        auto* item = new QTreeWidgetItem(fields, {name, where, monoTypeName(code), full});
        item->setData(0, kNameRole, name);
        item->setData(0, kTypeRole, static_cast<int>(ce::il2cppTypeEnumToValueType(static_cast<uint8_t>(code))));
        item->setData(0, kLabelRole, full + "." + name);
        if (isStatic) {
            if (!address) {
                item->setDisabled(true);
                item->setToolTip(0, tr("A static field whose class has no statics yet"));
                continue;
            }
            item->setData(0, kKindRole, "static");
            item->setData(0, kAddressRole, QVariant::fromValue<quint64>(address));
            item->setToolTip(0, tr("A static field: double-click to add its address to the address list"));
            continue;
        }
        item->setData(0, kKindRole, "field");
        item->setData(0, kOffsetRole, static_cast<quint32>(offset));
        item->setToolTip(0, tr("Double-click to add it to the address list"));
    }
    fields->setText(0, tr("Fields (%1)").arg(fields->childCount()));

    auto* objects = new QTreeWidgetItem(classItem, {tr("Live objects")});
    objects->setData(0, kKindRole, "objects");
    const quint64 methodTable = number(type->get("mt"));
    // Words holding the MethodTable in the game's writable memory (the
    // three-argument search: there is no Mono class to check here).
    using HeaderSearch = std::vector<uintptr_t> (*)(ce::ProcessHandle&, uintptr_t, size_t);
    const auto live = methodTable ? static_cast<HeaderSearch>(&ce::findMonoInstances)(*proc_, static_cast<uintptr_t>(methodTable), 64)
                                  : std::vector<uintptr_t>{};
    for (uintptr_t address : live) {
        auto* item = new QTreeWidgetItem(objects, {classItem->text(0), hex(address), full, QString()});
        item->setData(0, kKindRole, "obj");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(address));
        item->setToolTip(0, tr("Double-click to add this object's fields"));
    }
    objects->setText(0, tr("Live objects (%1)").arg(live.size()));
    if (!live.empty()) {
        classItem->setData(0, kChosenRole, QVariant::fromValue<quint64>(live.front()));
        QFont bold = objects->child(0)->font(0);
        bold.setBold(true);
        objects->child(0)->setFont(0, bold);
        status_->setText(live.size() > 1
            ? tr("%1: the first live object is chosen; double-click a field to add it, or another object to use that one.").arg(full)
            : tr("%1: its live object is chosen; double-click a field to add it.").arg(full));
    }
    fields->setExpanded(true);
}

void UnityBrowserWindow::showFound(const QString& wanted, int shown, int total) {
    if (shown == 0) status_->setText(tr("No class with \"%1\" in its name.").arg(wanted));
    else if (total > shown)
        status_->setText(tr("Showing the first %1 of %2 classes: type more of the name to narrow it.").arg(shown).arg(total));
    else status_->setText(tr("Found %n class(es); expand one for its fields and live objects.", nullptr, shown));
}

QTreeWidgetItem* UnityBrowserWindow::addMonoClassItem(const MonoClassRow& c) {
    const QString full = c.ns.isEmpty() ? c.name : c.ns + "." + c.name;
    auto* item = new QTreeWidgetItem(tree_, {c.name, QString(), c.nested ? tr("(nested)") : c.ns, c.imageName});
    item->setData(0, kKindRole, "cls");
    item->setData(0, kNameRole, full);
    item->setData(0, kImageRole, QVariant::fromValue<quint64>(c.image));
    item->setData(0, kRowRole, c.row);
    item->setToolTip(0, full + " (" + c.imageName + ")");
    item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
    return item;
}

QTreeWidgetItem* UnityBrowserWindow::addIl2CppClassItem(size_t index) {
    const auto& c = il2cpp_->layout().classes[index];
    const QString full = QString::fromStdString(c.fullName());
    auto* item = new QTreeWidgetItem(tree_, {QString::fromStdString(c.name), QString(),
                                             QString::fromStdString(c.namespaceName),
                                             QString::fromStdString(c.parentName)});
    item->setData(0, kKindRole, "cls");
    item->setData(0, kNameRole, full);
    item->setToolTip(0, full);
    item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
    return item;
}

void UnityBrowserWindow::findPlayer() {
    if (!il2cpp_ && !rowsMode() && !connectToGame()) return;
    tree_->clear();
    std::vector<std::string> names;
    if (rowsMode())
        for (const auto& c : monoClasses_) names.push_back((c.ns.isEmpty() ? c.name : c.ns + "." + c.name).toStdString());
    else
        for (const auto& c : il2cpp_->layout().classes) names.push_back(c.canHaveObjects ? c.fullName() : std::string());
    const auto ranked = ce::likelyPlayerClasses(names, 20);
    for (size_t index : ranked) {
        if (rowsMode()) addMonoClassItem(monoClasses_[index]);
        else addIl2CppClassItem(index);
    }
    if (ranked.empty()) {
        status_->setText(tr("No class name points at the player. Search for a class instead (Health, Stats, Inventory)."));
        return;
    }
    status_->setText(tr("%n class(es) likely to hold the player's values, best first. The first is open; "
                        "double-click a live object, then a field, to add it.", nullptr, static_cast<int>(ranked.size())));
    QTreeWidgetItem* first = tree_->topLevelItem(0);
    tree_->setCurrentItem(first);
    first->setExpanded(true);   // fills it through itemExpanded
}

void UnityBrowserWindow::searchMonoClasses(const QString& wanted) {
    int shown = 0;
    for (const auto& c : monoClasses_) {
        const QString full = c.ns.isEmpty() ? c.name : c.ns + "." + c.name;
        if (!full.contains(wanted, Qt::CaseInsensitive)) continue;
        addMonoClassItem(c);
        if (++shown >= kShownClasses) break;
    }
    int total = shown;
    if (shown >= kShownClasses) {
        total = 0;
        for (const auto& c : monoClasses_)
            if ((c.ns.isEmpty() ? c.name : c.ns + "." + c.name).contains(wanted, Qt::CaseInsensitive)) ++total;
    }
    showFound(wanted, shown, total);
}

void UnityBrowserWindow::expandMonoClass(QTreeWidgetItem* classItem) {
    classItem->setData(0, kFilledRole, true);
    const QString full = classItem->data(0, kNameRole).toString();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    struct Restore { ~Restore() { QApplication::restoreOverrideCursor(); } } restore;
    auto klass = mono_->classOfRow(classItem->data(0, kImageRole).toULongLong(), classItem->data(0, kRowRole).toUInt());
    if (!klass || !*klass) {
        status_->setText(tr("Mono could not load %1: %2").arg(full, klass ? tr("no such class") : QString::fromStdString(klass.error())));
        return;
    }
    auto fieldList = mono_->enumFields(*klass, true);
    if (!fieldList) {
        status_->setText(tr("Mono could not list the fields of %1: %2").arg(full, QString::fromStdString(fieldList.error())));
        return;
    }
    auto* fields = new QTreeWidgetItem(classItem, {tr("Fields")});
    fields->setData(0, kKindRole, "fields");
    std::map<uintptr_t, QString> owners;
    // Base classes' fields first, as in the object.
    std::vector<ce::os::WineMono::Field> ordered = *fieldList;
    std::stable_sort(ordered.begin(), ordered.end(), [&](const auto& a, const auto& b) {
        return a.isStatic != b.isStatic ? !a.isStatic : (!a.isStatic && a.offset < b.offset);
    });
    for (const auto& field : ordered) {
        if (field.isConst) continue;
        if (!owners.contains(field.klass)) {
            const std::string ns = mono_->classNamespace(field.klass), name = mono_->className(field.klass);
            owners[field.klass] = QString::fromStdString(ns.empty() ? name : ns + "." + name);
        }
        const QString name = QString::fromStdString(field.name);
        const QString where = field.isStatic ? (field.staticAddress ? hex(field.staticAddress) : tr("static"))
                                             : QStringLiteral("0x%1").arg(field.offset, 4, 16, QLatin1Char('0'));
        auto* item = new QTreeWidgetItem(fields, {name, where, monoTypeName(field.monotype), owners[field.klass]});
        item->setData(0, kNameRole, name);
        item->setData(0, kTypeRole, static_cast<int>(ce::il2cppTypeEnumToValueType(static_cast<uint8_t>(field.monotype))));
        item->setData(0, kLabelRole, full + "." + name);
        if (field.isStatic) {
            if (!field.staticAddress) {
                item->setDisabled(true);
                item->setToolTip(0, tr("A static field whose class has no statics yet"));
                continue;
            }
            item->setData(0, kKindRole, "static");
            item->setData(0, kAddressRole, QVariant::fromValue<quint64>(field.staticAddress));
            item->setToolTip(0, tr("A static field: double-click to add its address to the address list"));
            continue;
        }
        item->setData(0, kKindRole, "field");
        item->setData(0, kOffsetRole, field.offset);
        item->setToolTip(0, tr("Double-click to add it to the address list"));
    }
    fields->setText(0, tr("Fields (%1)").arg(fields->childCount()));

    auto* objects = new QTreeWidgetItem(classItem, {tr("Live objects")});
    objects->setData(0, kKindRole, "objects");
    std::vector<uintptr_t> live;
    if (mono_->isIl2Cpp()) live = ce::findIl2CppInstances(*proc_, *klass, 64);   // an object starts with its class
    else if (auto vtable = mono_->classVTable(*klass); vtable && *vtable) live = ce::findMonoInstances(*proc_, *vtable, *klass, 64);
    for (uintptr_t address : live) {
        auto* item = new QTreeWidgetItem(objects, {classItem->text(0), hex(address), full, QString()});
        item->setData(0, kKindRole, "obj");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(address));
        item->setToolTip(0, tr("Double-click to add this object's fields"));
    }
    objects->setText(0, tr("Live objects (%1)").arg(live.size()));
    // Mono's live objects come most referenced first: the first is the one
    // the game uses (Hollow Knight's PlayerData), so it is the base at once;
    // double-clicking another object picks that one instead.
    if (!live.empty()) {
        classItem->setData(0, kChosenRole, QVariant::fromValue<quint64>(live.front()));
        QFont bold = objects->child(0)->font(0);
        bold.setBold(true);
        objects->child(0)->setFont(0, bold);
        if (live.size() > 1)
            status_->setText(tr("%1: the first live object (the most used) is chosen; double-click a field to add it, "
                                "or another object to use that one.").arg(full));
    }
    fields->setExpanded(true);
}

void UnityBrowserWindow::searchClasses(const QString& text) {
    if (!il2cpp_ && !rowsMode() && !connectToGame()) return;
    tree_->clear();
    const QString wanted = text.trimmed();
    if (wanted.isEmpty()) return;
    if (rowsMode()) { searchMonoClasses(wanted); return; }
    int shown = 0;
    for (const auto& c : il2cpp_->layout().classes) {
        const QString full = QString::fromStdString(c.fullName());
        if (!full.contains(wanted, Qt::CaseInsensitive)) continue;
        addIl2CppClassItem(static_cast<size_t>(&c - il2cpp_->layout().classes.data()));
        if (++shown >= kShownClasses) break;
    }
    int total = shown;
    if (shown >= kShownClasses) {
        total = 0;
        for (const auto& c : il2cpp_->layout().classes)
            if (QString::fromStdString(c.fullName()).contains(wanted, Qt::CaseInsensitive)) ++total;
    }
    showFound(wanted, shown, total);
}

void UnityBrowserWindow::expandClass(QTreeWidgetItem* classItem) {
    if (!classItem || classItem->data(0, kFilledRole).toBool()) return;
    if (dac_) { expandDotNetClass(classItem); return; }
    if (mono_) { expandMonoClass(classItem); return; }
    if (!il2cpp_) return;
    classItem->setData(0, kFilledRole, true);
    const std::string full = classItem->data(0, kNameRole).toString().toStdString();

    auto* fields = new QTreeWidgetItem(classItem, {tr("Fields")});
    fields->setData(0, kKindRole, "fields");
    // The object's fields (base classes first), then the class's own statics.
    auto layoutFields = ce::il2cppObjectFieldLayout(il2cpp_->layout(), full);
    for (const auto& c : il2cpp_->layout().classes)
        if (c.fullName() == full)
            for (auto field : c.fields)
                if (field.isStatic && !field.isConst) { field.declaringType = full; layoutFields.push_back(field); }
    for (const auto& field : layoutFields) {
        if (field.isConst) continue;
        const QString name = QString::fromStdString(field.name);
        const QString offset = field.isStatic ? tr("static") : QStringLiteral("0x%1").arg(field.offset, 4, 16, QLatin1Char('0'));
        auto* item = new QTreeWidgetItem(fields, {name, offset, QString::fromStdString(field.typeName),
                                                  QString::fromStdString(field.declaringType)});
        if (field.isStatic) {   // statics live in the runtime's class data, not in the object
            item->setDisabled(true);
            item->setToolTip(0, tr("A static field: not part of the object"));
            continue;
        }
        item->setData(0, kKindRole, "field");
        item->setData(0, kOffsetRole, field.offset);
        item->setData(0, kNameRole, name);
        item->setData(0, kTypeRole, static_cast<int>(ce::il2cppTypeEnumToValueType(field.typeEnum)));
        item->setData(0, kLabelRole, QString::fromStdString(full) + "." + name);
        item->setToolTip(0, tr("Double-click to add it to the address list"));
    }
    fields->setText(0, tr("Fields (%1)").arg(fields->childCount()));

    auto* objects = new QTreeWidgetItem(classItem, {tr("Live objects")});
    objects->setData(0, kKindRole, "objects");
    QApplication::setOverrideCursor(Qt::WaitCursor);
    // Objects cannot be closer together than their fields reach, and their
    // reference fields point at objects: the runtime's records that also point
    // at the class do neither.
    const auto [minSize, references] = ce::il2cppObjectShape(ce::il2cppObjectFieldLayout(il2cpp_->layout(), full));
    // The classes derived from this one (a game's CharacterControllerArengijus
    // and so on): their objects are this class's too.
    std::vector<std::string> derived;
    {
        std::unordered_map<std::string, std::string> parentOf;
        for (const auto& c : il2cpp_->layout().classes) parentOf[c.fullName()] = c.parentName;
        for (const auto& [name, parent] : parentOf) {
            std::string up = parent;
            for (int depth = 0; depth < 16 && !up.empty(); ++depth) {
                if (up == full) { derived.push_back(name); break; }
                auto it = parentOf.find(up);
                up = it == parentOf.end() ? std::string() : it->second;
            }
        }
    }
    // An abstract or static class has no objects of its own: only its
    // subclasses' (a static helper class gave a few junk "objects").
    bool ownObjects = true;
    for (const auto& c : il2cpp_->layout().classes)
        if (c.fullName() == full) { ownObjects = c.canHaveObjects; break; }
    const auto live = ce::findIl2CppInstancesWithSubclasses(*proc_, full, derived, 64, minSize, references, ownObjects);
    QApplication::restoreOverrideCursor();
    for (const auto& object : live) {
        const QString className = QString::fromStdString(object.className);
        auto* item = new QTreeWidgetItem(objects, {className.section('.', -1), hex(object.address), className, QString()});
        item->setData(0, kKindRole, "obj");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(object.address));
        item->setToolTip(0, object.className == full ? tr("Double-click to add this object's fields")
                                                      : tr("A %1 (derived from %2). Double-click to add its fields")
                                                            .arg(className, QString::fromStdString(full)));
    }
    objects->setText(0, tr("Live objects (%1)").arg(live.size()));
    // With one live object (a player, a game manager), it is the base right away.
    if (live.size() == 1) classItem->setData(0, kChosenRole, QVariant::fromValue<quint64>(live.front().address));
    fields->setExpanded(true);
}

void UnityBrowserWindow::registerSymbol(QTreeWidgetItem* classItem) {
    if (!classItem) return;
    bool ok = false;
    const QString suggested = classItem->text(0).contains("Player", Qt::CaseInsensitive) ? QStringLiteral("player")
                                                                                          : classItem->text(0).toLower();
    const QString symbol = QInputDialog::getText(this, tr("Register as symbol"),
        tr("Symbol for the live %1 (its fields become symbol.field):").arg(classItem->text(0)),
        QLineEdit::Normal, suggested, &ok).trimmed();
    if (!ok || symbol.isEmpty()) return;
    if (!QRegularExpression(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$")).match(symbol).hasMatch()) {
        status_->setText(tr("A symbol is letters, digits and _, starting with a letter."));
        return;
    }
    classItem->setData(0, kSymbolRole, symbol);
    const QString cls = classItem->data(0, kNameRole).toString();
    const QString script = QStringLiteral(
        "[ENABLE]\n{$lua}\n-- The live %1 as \"%2\", and each field as \"%2.<field>\".\n"
        "if not unityRegister(\"%1\", \"%2\") then\n  error(\"no live %1 yet: load into the game first\")\nend\n"
        "[DISABLE]\n{$lua}\nunityUnregister(\"%2\")\n").arg(cls, symbol);
    const QString name = tr("Unity: %1 as %2").arg(classItem->text(0), symbol);
    emit addScriptRequested(name, script);
    status_->setText(tr("Enable the script \"%1\" in the table; fields added from %2 now use %3.<field>.")
                         .arg(name, classItem->text(0), symbol));
}

void UnityBrowserWindow::showContextMenu(const QPoint& position) {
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
