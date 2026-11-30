#include "gui/godotbrowser.hpp"
#include "gui/theme.hpp"
#include "analysis/rtti.hpp"
#include "analysis/unreal_finder.hpp"
#include "core/types.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QRegularExpression>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>
#include <unordered_map>

namespace ce::gui {

namespace {

constexpr int kKindRole = Qt::UserRole + 1;      // "obj" or "var"
constexpr int kAddressRole = Qt::UserRole + 2;   // the object's or the value's address
constexpr int kTypeRole = Qt::UserRole + 3;      // a variable's ce::ValueType, -1 when it cannot be added
constexpr int kNameRole = Qt::UserRole + 4;      // a variable's name; an object's node name
constexpr int kSymbolRole = Qt::UserRole + 5;    // an object's registered symbol
constexpr int kFilledRole = Qt::UserRole + 6;

QString hex(quint64 value) { return QStringLiteral("0x%1").arg(value, 0, 16); }

// The address list type of a Variant's value, or -1.
int valueTypeOf(uint32_t variantType) {
    switch (variantType) {
    case 1: return static_cast<int>(ce::ValueType::Byte);     // bool
    case 2: return static_cast<int>(ce::ValueType::Int64);    // int
    case 3: return static_cast<int>(ce::ValueType::Double);   // float
    case 5: case 9: case 20: return static_cast<int>(ce::ValueType::Float);   // Vector2, Vector3, Color: the first component
    default: return -1;
    }
}

} // namespace

GodotBrowserWindow::GodotBrowserWindow(ce::ProcessHandle* proc, QWidget* parent) : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Godot Browser"));
    resize(820, 680);

    auto* bar = new QToolBar;
    bar->setMovable(false);
    auto* connectAct = bar->addAction(tr("Read the game's objects"));
    connectAct->setToolTip(tr("Find Godot's object list (ObjectDB) in the game's memory and read every object"));
    connect(connectAct, &QAction::triggered, this, [this] { if (connectToGame()) filter(search_->text()); });
    bar->addSeparator();
    bar->addWidget(new QLabel(QStringLiteral(" ") + tr("Filter:") + QStringLiteral(" ")));
    search_ = new QLineEdit;
    search_->setPlaceholderText(tr("part of a node name or class, then Enter…"));
    search_->setClearButtonEnabled(true);
    connect(search_, &QLineEdit::returnPressed, this, [this] { filter(search_->text()); });
    bar->addWidget(search_);
    all_ = new QCheckBox(tr("All objects"));
    all_->setToolTip(tr("Also show objects that are not nodes (resources, scripts, the engine's own)"));
    connect(all_, &QCheckBox::toggled, this, [this] { filter(search_->text()); });
    bar->addWidget(all_);
    addToolBar(bar);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setColumnCount(4);
    tree_->setHeaderLabels({tr("Name"), tr("Address"), tr("Class / type"), tr("Value")});
    // Addresses and classes are shown whole; the value takes the rest.
    tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    tree_->header()->setStretchLastSection(true);
    tree_->setColumnWidth(0, 240);
    tree_->setAlternatingRowColors(true);
    tree_->setProperty("monospace", true);
    setEmptyHint(tree_, tr("Read the game's objects; its nodes are listed here. Expand a node for its script variables."));
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &GodotBrowserWindow::showContextMenu);
    connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) {
        if (item->data(0, kKindRole).toString() == "obj") expandObject(item);
    });
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (!item) return;
        const QString kind = item->data(0, kKindRole).toString();
        if (kind == "obj") { emit objectActivated(item->data(0, kAddressRole).toULongLong()); return; }
        if (kind != "var") return;
        const int type = item->data(0, kTypeRole).toInt();
        if (type < 0) { status_->setText(tr("A %1 cannot be added to the address list yet.").arg(item->text(2))); return; }
        QTreeWidgetItem* owner = item->parent();
        while (owner && owner->data(0, kKindRole).toString() != "obj") owner = owner->parent();
        const bool element = item->parent() && item->parent()->data(0, kKindRole).toString() == "var";
        const QString symbol = owner && !element ? owner->data(0, kSymbolRole).toString() : QString();
        const QString name = item->data(0, kNameRole).toString();
        const QString expression = symbol.isEmpty() ? hex(item->data(0, kAddressRole).toULongLong()) : symbol + "." + name;
        const QString label = (owner ? owner->data(0, kNameRole).toString() : QString()) + "." + name;
        emit addFieldRequested(expression, type, label);
    });
    v->addWidget(tree_);
    status_ = new QLabel(tr("Not connected."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
}

bool GodotBrowserWindow::connectToGame() {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    status_->setText(tr("Looking for Godot's object list…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QApplication::processEvents();
    ce::GodotFindOptions options;
    options.ranges = ce::unrealModuleRanges(*proc_);
    db_ = ce::findGodotObjectDb(*proc_, options);
    if (!db_ && !options.ranges.empty()) {
        options.ranges.clear();
        db_ = ce::findGodotObjectDb(*proc_, options);
    }
    if (db_) {
        ce::RttiReader rtti(*proc_);
        objects_ = ce::godotObjects(*proc_, *db_, rtti);
        layout_ = ce::learnGodotLayout(*proc_, objects_, db_->major);
    } else {
        objects_.clear();
    }
    QApplication::restoreOverrideCursor();
    if (!db_) {
        status_->setText(tr("No Godot 3 or 4 object list in this process. If it is a Godot game, read again once it shows its first scene."));
        return false;
    }
    size_t nodes = 0;
    for (const auto& o : objects_) nodes += o.isNode ? 1 : 0;
    QString text = tr("Godot %1: %2 objects, %3 nodes.").arg(db_->major).arg(objects_.size()).arg(nodes);
    if (!layout_.instanceMembers) text += QStringLiteral(" ") + tr("No GDScript variables found yet (a game with C# scripts, or none loaded).");
    status_->setText(text);
    search_->setFocus();
    return true;
}

void GodotBrowserWindow::filter(const QString& text) {
    if (!db_ && !connectToGame()) return;
    tree_->clear();
    const QString wanted = text.trimmed();
    int shown = 0, matched = 0;
    for (const auto& o : objects_) {
        if (!o.isNode && !all_->isChecked()) continue;
        QString name;
        if (o.isNode)
            if (auto n = ce::godotNodeName(*proc_, layout_, o.address)) name = QString::fromStdString(*n);
        const QString cls = QString::fromStdString(o.className);
        if (!wanted.isEmpty() && !name.contains(wanted, Qt::CaseInsensitive) && !cls.contains(wanted, Qt::CaseInsensitive)) continue;
        ++matched;
        if (shown >= 500) continue;
        auto* item = new QTreeWidgetItem(tree_, {name.isEmpty() ? QStringLiteral("(%1)").arg(o.slot) : name, hex(o.address),
                                                 cls.isEmpty() ? QStringLiteral("?") : cls, QString()});
        item->setData(0, kKindRole, "obj");
        item->setData(0, kAddressRole, QVariant::fromValue<quint64>(o.address));
        item->setData(0, kNameRole, name);
        item->setToolTip(0, tr("ObjectID %1").arg(o.id));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        ++shown;
    }
    if (matched == 0) status_->setText(wanted.isEmpty() ? tr("No nodes yet: load into the game, then read again.")
                                                        : tr("Nothing with \"%1\" in its name or class.").arg(wanted));
    else if (matched > shown) status_->setText(tr("Showing %1 of %2; narrow the filter.").arg(shown).arg(matched));
    else status_->setText(tr("%n object(s). Expand one for its script variables.", nullptr, shown));
}

void GodotBrowserWindow::expandObject(QTreeWidgetItem* item) {
    if (!db_ || !item || item->data(0, kFilledRole).toBool()) return;
    item->setData(0, kFilledRole, true);
    auto members = ce::godotScriptMembers(*proc_, layout_, static_cast<uintptr_t>(item->data(0, kAddressRole).toULongLong()));
    ce::nameGodotObjectMembers(*proc_, layout_, objects_, members);
    // A variable, then an Array's items or a Dictionary's values under it.
    // Only top-level variables get symbol names; elements are added at
    // their address (an Array's storage moves when it grows).
    std::function<void(QTreeWidgetItem*, const ce::GodotMember&, const QString&)> add =
        [&](QTreeWidgetItem* parent, const ce::GodotMember& m, const QString& path) {
        // An Object value is another object in ObjectDB (nameGodotObjectMembers
        // named it): it expands like a node.
        if (m.object) {
            auto* ref = new QTreeWidgetItem(parent, {QString::fromStdString(m.name), hex(m.object),
                                                     QStringLiteral("Object"), QString::fromStdString(m.value)});
            ref->setData(0, kKindRole, "obj");
            ref->setData(0, kAddressRole, QVariant::fromValue<quint64>(m.object));
            ref->setToolTip(0, tr("Expand for its script variables"));
            ref->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
            return;
        }
        auto* child = new QTreeWidgetItem(parent, {QString::fromStdString(m.name), hex(m.address),
                                                   QString::fromStdString(m.typeName), QString::fromStdString(m.value)});
        child->setData(0, kKindRole, "var");
        child->setData(0, kAddressRole, QVariant::fromValue<quint64>(m.address));
        child->setData(0, kNameRole, path);
        child->setData(0, kTypeRole, valueTypeOf(m.type));
        const bool addable = valueTypeOf(m.type) >= 0;
        child->setToolTip(0, addable ? tr("Double-click to add it to the address list")
                                     : m.elements.empty() ? tr("Shown only: this type cannot be added yet")
                                                          : tr("Expand for its elements"));
        if (!addable && m.elements.empty()) child->setDisabled(true);
        for (const auto& e : m.elements) add(child, e, path + QString::fromStdString(e.name));
    };
    for (const auto& m : members) add(item, m, QString::fromStdString(m.name));
    if (members.empty()) item->setChildIndicatorPolicy(QTreeWidgetItem::DontShowIndicator);
}

void GodotBrowserWindow::registerSymbol(QTreeWidgetItem* item) {
    const QString node = item->data(0, kNameRole).toString();
    if (node.isEmpty()) { status_->setText(tr("Only a named node can be registered.")); return; }
    bool ok = false;
    const QString symbol = QInputDialog::getText(this, tr("Register as symbol"),
        tr("Symbol for the node %1 (its variables become symbol.variable):").arg(node),
        QLineEdit::Normal, node.toLower(), &ok).trimmed();
    if (!ok || symbol.isEmpty()) return;
    if (!QRegularExpression(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$")).match(symbol).hasMatch()) {
        status_->setText(tr("A symbol is letters, digits and _, starting with a letter."));
        return;
    }
    item->setData(0, kSymbolRole, symbol);
    QString quoted = node;
    quoted.replace(QStringLiteral("\\"), QStringLiteral("\\\\")).replace(QStringLiteral("\""), QStringLiteral("\\\""));
    const QString script = QStringLiteral(
        "[ENABLE]\n{$lua}\n-- The Godot node %1 as \"%2\", and each script variable as \"%2.<variable>\".\n"
        "if not godotRegister(\"%1\", \"%2\") then\n  error(\"no node %1 yet: load into the game first\")\nend\n"
        "[DISABLE]\n{$lua}\ngodotUnregister(\"%2\")\n").arg(quoted, symbol);
    const QString name = tr("Godot: %1 as %2").arg(node, symbol);
    emit addScriptRequested(name, script);
    status_->setText(tr("Enable the script \"%1\" in the table; variables added from %2 now use %3.<variable>.")
                         .arg(name, node, symbol));
}

void GodotBrowserWindow::showContextMenu(const QPoint& position) {
    QTreeWidgetItem* item = tree_->itemAt(position);
    while (item && item->data(0, kKindRole).toString() == "var") item = item->parent();
    if (!item) return;
    QMenu menu(this);
    menu.addAction(tr("Register as symbol..."), this, [this, item] { registerSymbol(item); });
    menu.addAction(tr("Refresh variables"), this, [this, item] {
        item->setData(0, kFilledRole, false);
        qDeleteAll(item->takeChildren());
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        expandObject(item);
        item->setExpanded(true);
    });
    menu.exec(tree_->viewport()->mapToGlobal(position));
}

} // namespace ce::gui
