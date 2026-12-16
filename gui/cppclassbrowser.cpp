#include "gui/cppclassbrowser.hpp"
#include <cstdio>
#include "gui/theme.hpp"
#include "analysis/red4_types.hpp"
#include "analysis/unity_player.hpp"
#include "core/value_io.hpp"
#include "analysis/unreal_finder.hpp"

#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <cstring>
#include <map>

namespace ce::gui {

namespace {
constexpr int kKindRole = Qt::UserRole + 1;      // "class" or "object"
constexpr int kAddressRole = Qt::UserRole + 2;   // a class's vtable; an object's address
constexpr int kFilledRole = Qt::UserRole + 3;
constexpr int kTypeRole = Qt::UserRole + 5;      // a found value's ce::ValueType
constexpr int kStaticRole = Qt::UserRole + 4;    // an object's "game.exe+3D5DF38": where the game keeps its pointer
constexpr int kMaxShown = 500, kMaxObjects = 200;

QString hex(quint64 value) { return QStringLiteral("0x%1").arg(value, 0, 16); }
} // namespace

CppClassBrowserWindow::CppClassBrowserWindow(ce::ProcessHandle* proc, QWidget* parent) : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("C++ Classes"));
    resize(860, 680);

    auto* bar = new QToolBar;
    bar->setMovable(false);
    auto* readAct = bar->addAction(tr("Read the game's classes"));
    readAct->setToolTip(tr("Read the class names the game's program keeps (its RTTI)"));
    connect(readAct, &QAction::triggered, this, [this] { if (readClasses()) filter(search_->text()); });
    bar->addSeparator();
    auto* label = new QLabel(QStringLiteral(" ") + tr("Filter:") + QStringLiteral(" "));
    bar->addWidget(label);
    search_ = new QLineEdit;
    search_->setPlaceholderText(tr("part of a class name (player, inventory), then Enter…"));
    search_->setClearButtonEnabled(true);
    search_->setAccessibleName(tr("Filter classes by name"));
    label->setBuddy(search_);
    connect(search_, &QLineEdit::returnPressed, this, [this] { filter(search_->text()); });
    bar->addWidget(search_);
    bar->addSeparator();
    // A number the player sees, looked for in the selected class's objects.
    auto* valueAct = bar->addAction(tr("Find a value..."));
    valueAct->setToolTip(tr("Look for a number you see in the game (health, money) inside the objects of the selected class"));
    connect(valueAct, &QAction::triggered, this, [this] {
        QTreeWidgetItem* item = tree_->currentItem();
        while (item && item->data(0, kKindRole).toString() != "class") item = item->parent();
        if (!item && scripts_) { status_->setText(tr("These classes come from the game's script file, which holds names and types but no addresses. Find the value with a scan, then compare the object around it with the fields listed here.")); return; }
        if (!item) { status_->setText(tr("Select a class first: the one that should hold the value, such as the player's.")); return; }
        bool ok = false;
        const QString number = QInputDialog::getText(this, tr("Find a value"),
            tr("A number you see in the game (health, money, ammo), in the objects of %1:").arg(item->text(0)), QLineEdit::Normal, QString(), &ok);
        if (ok && !number.trimmed().isEmpty()) findValue(item, number);
    });
    addToolBar(bar);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    tree_ = new QTreeWidget;
    tree_->setColumnCount(3);
    tree_->setHeaderLabels({tr("Class / object"), tr("Address"), tr("Base classes / where the game points to it")});
    tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree_->header()->setStretchLastSection(true);
    tree_->setColumnWidth(0, 380);
    tree_->setAlternatingRowColors(true);
    tree_->setProperty("monospace", true);
    tree_->setAccessibleName(tr("Classes and their objects"));
    setEmptyHint(tree_, tr("Read the game's classes, then type part of a name. Expand a class for its live objects."));
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested, this, &CppClassBrowserWindow::showContextMenu);
    connect(tree_, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* item) {
        if (item->data(0, kKindRole).toString() == "class") expandClass(item);
        else if (item->data(0, kKindRole).toString() == "script-class") expandScriptClass(item);
    });
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (item && item->data(0, kKindRole).toString() == "object") emit objectActivated(item->data(0, kAddressRole).toULongLong());
    });
    v->addWidget(tree_);
    status_ = new QLabel(tr("Not read yet."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    setCentralWidget(central);
}

bool CppClassBrowserWindow::readClasses() {
    classes_.clear();
    tree_->clear();
    if (!proc_) { status_->setText(tr("No process is open.")); return false; }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto ranges = ce::unrealModuleRanges(*proc_);
    if (!ranges.empty()) classes_ = ce::listRttiClasses(*proc_, ranges);
    QApplication::restoreOverrideCursor();
    if (ranges.empty()) { status_->setText(tr("The game's program was not found among its mappings.")); return false; }
    scripts_.reset();
    if (classes_.empty()) {
        // REDengine 4 (Cyberpunk 2077) is built without class names, but the
        // game's folder has them in its compiled scripts.
        for (const auto& module : proc_->modules()) {
            if (module.path.empty() || module.path[0] != '/') continue;
            const std::string file = ce::redscriptsFileNear(module.path);
            if (!file.empty()) return readScriptClasses(QString::fromStdString(file));
        }
        status_->setText(tr("No class names in this program: it is built without them (RTTI), or it is not C++. "
                            "Games on Unity, Unreal or Godot have their own browsers in this menu."));
        return false;
    }
    tree_->setHeaderLabels({tr("Class / object"), tr("Address"), tr("Base classes / where the game points to it")});
    // Decima (Horizon Zero Dawn): the fields of its classes are in the type
    // records of the program's file.
    decima_.reset();
    idtech_.reset();
    const bool isDecima = std::any_of(classes_.begin(), classes_.end(), [](const ce::RttiClass& c) { return c.name == "RTTIRefObject"; });
    const bool isIdTech = std::any_of(classes_.begin(), classes_.end(), [](const ce::RttiClass& c) { return c.name.rfind("idDecl", 0) == 0; });
    if (isDecima || isIdTech) {
        std::map<std::string, size_t> sizes;
        for (const auto& region : proc_->queryRegions()) {
            const QString path = QString::fromStdString(region.path);
            if (path.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) sizes[region.path] += region.size;
        }
        std::string program;
        size_t best = 0;
        for (const auto& [path, size] : sizes) if (size > best) { best = size; program = path; }
        if (!program.empty()) {
            QApplication::setOverrideCursor(Qt::WaitCursor);
            if (isDecima) {
                auto types = ce::readDecimaTypesInPE(program);
                if (types.withTables) decima_ = std::make_shared<const ce::DecimaTypes>(std::move(types));
            } else {
                auto types = ce::readIdTechTypesInPE(program);
                if (!types.classes.empty()) idtech_ = std::make_shared<const ce::IdTechTypes>(std::move(types));
            }
            QApplication::restoreOverrideCursor();
        }
    }
    status_->setText(decima_
        ? tr("%n class(es) read; the fields of %1 Decima classes from the game's program. Expand a class for its objects and fields.", nullptr,
             static_cast<int>(classes_.size())).arg(decima_->withTables)
        : idtech_
        ? tr("%n class(es) read; the variables of %1 id Tech classes from the game's program. Expand a class for its objects and variables.", nullptr,
             static_cast<int>(classes_.size())).arg(idtech_->classes.size())
        : tr("%n class(es) read.", nullptr, static_cast<int>(classes_.size())));
    return true;
}

QString CppClassBrowserWindow::statusText() const { return status_->text(); }

bool CppClassBrowserWindow::readScriptClasses(const QString& file) {
    classes_.clear();
    scripts_.reset();
    tree_->clear();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto bundle = ce::readRedscriptsFile(file.toStdString());
    QApplication::restoreOverrideCursor();
    if (!bundle) { status_->setText(tr("%1: %2").arg(file, QString::fromStdString(bundle.error()))); return false; }
    if (bundle->classes.empty()) { status_->setText(tr("%1 holds no classes.").arg(file)); return false; }
    scripts_ = std::make_shared<const ce::RedscriptBundle>(std::move(*bundle));
    tree_->setHeaderLabels({tr("Class / field"), tr("Fields / offset, inherited from"), tr("Base class / type")});
    status_->setText(tr("%n class(es) read from the game's script file.", nullptr, static_cast<int>(scripts_->classes.size())));
    return true;
}

void CppClassBrowserWindow::filterScriptClasses(const QString& text) {
    const QString want = text.trimmed();
    std::vector<const ce::RedscriptClass*> matches;
    for (const auto& cls : scripts_->classes)
        if (want.isEmpty() || QString::fromStdString(cls.name).contains(want, Qt::CaseInsensitive)) matches.push_back(&cls);
    size_t likelyCount = 0;
    if (!want.isEmpty()) {
        std::stable_sort(matches.begin(), matches.end(), [](const ce::RedscriptClass* a, const ce::RedscriptClass* b) { return a->name.size() < b->name.size(); });
    } else {
        std::vector<std::string> names;
        for (const auto& cls : scripts_->classes) names.push_back(cls.name);
        std::vector<const ce::RedscriptClass*> first;
        for (size_t index : ce::likelyCppPlayerClasses(names, 12)) first.push_back(&scripts_->classes[index]);
        likelyCount = first.size();
        for (const ce::RedscriptClass* cls : matches)
            if (std::find(first.begin(), first.end(), cls) == first.end()) first.push_back(cls);
        matches = std::move(first);
    }
    const int shown = static_cast<int>(std::min<size_t>(matches.size(), kMaxShown));
    for (int i = 0; i < shown; ++i) {
        const auto& cls = *matches[static_cast<size_t>(i)];
        auto* item = new QTreeWidgetItem(tree_, {QString::fromStdString(cls.name), QString::number(cls.fields.size()), QString::fromStdString(cls.base)});
        item->setData(0, kKindRole, QStringLiteral("script-class"));
        item->setToolTip(0, QString::fromStdString(cls.name));
        item->setToolTip(1, tr("Its own fields, without the inherited ones"));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        if (static_cast<size_t>(i) < likelyCount) {
            QFont bold = item->font(0);
            bold.setBold(true);
            item->setFont(0, bold);
        }
    }
    const QString note = tr("From the game's script file: names and types, not addresses.");
    if (likelyCount)
        status_->setText(tr("%1 classes. The first %2 (bold) are likely to hold the player's state, by their names. %3")
                             .arg(scripts_->classes.size()).arg(likelyCount).arg(note));
    else
        status_->setText(static_cast<int>(matches.size()) > shown
            ? tr("%1 of %2 classes match; the first %3 are shown. %4").arg(matches.size()).arg(scripts_->classes.size()).arg(shown).arg(note)
            : tr("%1 of %2 classes match. Expand a class for its fields. %3").arg(matches.size()).arg(scripts_->classes.size()).arg(note));
}

void CppClassBrowserWindow::expandScriptClass(QTreeWidgetItem* item) {
    if (!item || !scripts_ || item->data(0, kFilledRole).toBool()) return;
    item->setData(0, kFilledRole, true);
    const ce::RedscriptClass* cls = ce::findRedscriptClass(*scripts_, item->text(0).toStdString());
    if (!cls) return;
    // With the game running, its own records say where each field sits in
    // an object (analysis/red4_types): the fields by offset.
    if (proc_ && !cls->fields.empty()) {
        QApplication::setOverrideCursor(Qt::WaitCursor);
        const auto layout = ce::readRed4ClassLayout(*proc_, *scripts_, cls->name);
        QApplication::restoreOverrideCursor();
        if (layout && !layout->fields.empty()) {
            // The class's objects first (live ones at the top), each with the
            // values of its number fields where the game keeps them.
            QApplication::setOverrideCursor(Qt::WaitCursor);
            const auto objects = ce::findRed4Objects(*proc_, layout->classAddress, ce::unrealModuleRanges(*proc_), 20);
            int live = 0, withValues = 0;
            for (const auto& object : objects.objects) {
                live += object.live ? 1 : 0;
                auto* row = new QTreeWidgetItem(item, {object.live ? tr("live object") : tr("object, not live"), hex(object.address),
                                                       object.holder ? tr("values at %1").arg(hex(object.holder)) : tr("no values")});
                row->setData(0, kKindRole, QStringLiteral("object"));
                row->setData(0, kAddressRole, static_cast<quint64>(object.address));
                row->setToolTip(0, object.live ? tr("In use by the game: it points to itself")
                                               : tr("The class's default object, or one not in use"));
                if (!object.holder || withValues >= 3) continue;
                ++withValues;
                int values = 0;
                for (const auto& field : layout->fields) {
                    if (values >= 40) break;
                    const bool isFloat = field.type == "Float", isBool = field.type == "Bool";
                    if (!isFloat && !isBool && field.type != "Int32" && field.type != "Uint32") continue;
                    const uintptr_t at = ce::red4FieldAddress(object, field.offset);
                    uint32_t raw = 0;
                    if (!at || proc_->read(at, &raw, 4).value_or(0) != 4) continue;
                    float asFloat;
                    std::memcpy(&asFloat, &raw, 4);
                    const QString text = isFloat ? QString::number(static_cast<double>(asFloat))
                                         : isBool ? QString::number(raw & 0xFF)
                                         : field.type == "Int32" ? QString::number(static_cast<int32_t>(raw)) : QString::number(raw);
                    auto* value = new QTreeWidgetItem(row, {QStringLiteral("%1 = %2").arg(QString::fromStdString(field.name), text), hex(at),
                                                            QString::fromStdString(field.type)});
                    value->setData(0, kKindRole, QStringLiteral("value"));
                    value->setData(0, kAddressRole, static_cast<quint64>(at));
                    value->setData(0, kStaticRole, hex(at));
                    value->setData(0, kTypeRole, static_cast<int>(isFloat ? ce::ValueType::Float : isBool ? ce::ValueType::Byte : ce::ValueType::Int32));
                    ++values;
                }
                if (object.live) row->setExpanded(true);
            }
            int shown = 0;
            for (const auto& field : layout->fields) {
                if (++shown > 2000) break;
                const QString offset = QStringLiteral("+%1").arg(field.offset, 0, 16).toUpper();
                auto* child = new QTreeWidgetItem(item, {QString::fromStdString(field.name),
                    field.owner == layout->name ? offset : QStringLiteral("%1  %2").arg(offset, QString::fromStdString(field.owner)),
                    QString::fromStdString(field.type)});
                child->setData(0, kKindRole, QStringLiteral("script-field"));
                child->setToolTip(1, tr("Where the field sits in an object of the class, from the running game's own records"));
            }
            const QString objectsText = objects.objects.empty()
                ? tr("No object of it now (is a save loaded?).")
                : tr("%n object(s), %1 live, listed first; right-click a value to add it to the address list.", nullptr,
                     static_cast<int>(objects.objects.size())).arg(live);
            status_->setText(layout->basesNotFound.empty()
                ? tr("%1: %2 fields with their offsets, read from the running game. %3").arg(item->text(0)).arg(layout->fields.size()).arg(objectsText)
                : tr("%1: %2 fields with their offsets, read from the running game. Not found there: the fields of %3. %4")
                      .arg(item->text(0)).arg(layout->fields.size()).arg(QString::fromStdString(layout->basesNotFound.front()), objectsText));
            return;
        }
        status_->setText(tr("%1: fields by name; their offsets were not read from the game (%2).")
                             .arg(item->text(0), QString::fromStdString(layout ? std::string("no fields") : layout.error())));
    }
    // Its own fields first, then each base class's, named.
    int count = 0;
    for (const ce::RedscriptClass* part : ce::redscriptClassChain(*scripts_, *cls))
        for (const auto& field : part->fields) {
            if (++count > 2000) return;
            auto* child = new QTreeWidgetItem(item, {QString::fromStdString(field.name), part == cls ? QString() : QString::fromStdString(part->name),
                                                     QString::fromStdString(field.type)});
            child->setData(0, kKindRole, QStringLiteral("script-field"));
            if (part != cls) child->setToolTip(1, tr("Inherited from %1").arg(QString::fromStdString(part->name)));
            if (field.native) child->setToolTip(0, tr("%1: declared by the game's program").arg(QString::fromStdString(field.name)));
        }
    if (!count) new QTreeWidgetItem(item, {tr("no fields"), QString(), QString()});
}

void CppClassBrowserWindow::filter(const QString& text) {
    tree_->clear();
    if (scripts_) { filterScriptClasses(text); return; }
    const QString want = text.trimmed();
    std::vector<const ce::RttiClass*> matches;
    for (const auto& cls : classes_)
        if (want.isEmpty() || QString::fromStdString(cls.name).contains(want, Qt::CaseInsensitive)) matches.push_back(&cls);
    // With a text, the shortest names first: the class itself before the
    // templates that only mention it.
    if (!want.isEmpty())
        std::stable_sort(matches.begin(), matches.end(), [](const ce::RttiClass* a, const ce::RttiClass* b) { return a->name.size() < b->name.size(); });
    // Without a text: the classes most likely to hold the player's state come
    // first (by their names), then all by name.
    size_t likelyCount = 0;
    if (want.isEmpty()) {
        std::vector<std::string> names;
        for (const auto& cls : classes_) names.push_back(cls.name);
        std::vector<const ce::RttiClass*> first;
        for (size_t index : ce::likelyCppPlayerClasses(names, 12)) first.push_back(&classes_[index]);
        likelyCount = first.size();
        for (const ce::RttiClass* cls : matches)
            if (std::find(first.begin(), first.end(), cls) == first.end()) first.push_back(cls);
        matches = std::move(first);
    }
    const int shown = static_cast<int>(std::min<size_t>(matches.size(), kMaxShown));
    for (int i = 0; i < shown; ++i) {
        const auto& cls = *matches[static_cast<size_t>(i)];
        QStringList bases;
        for (const auto& base : cls.bases) bases << QString::fromStdString(base);
        auto* item = new QTreeWidgetItem(tree_, {QString::fromStdString(cls.name), hex(cls.vtable), bases.join(QStringLiteral(", "))});
        item->setData(0, kKindRole, QStringLiteral("class"));
        item->setData(0, kAddressRole, static_cast<quint64>(cls.vtable));
        item->setToolTip(0, QString::fromStdString(cls.name));
        item->setToolTip(1, tr("The class's vtable"));
        item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        if (static_cast<size_t>(i) < likelyCount) {
            QFont bold = item->font(0);
            bold.setBold(true);
            item->setFont(0, bold);
            item->setToolTip(0, tr("%1: likely to hold the player's state, by its name").arg(item->text(0)));
        }
    }
    if (classes_.empty()) return;
    if (likelyCount) {
        status_->setText(tr("%1 classes. The first %2 (bold) are likely to hold the player's state, by their names. Type part of a name to search.")
                             .arg(classes_.size()).arg(likelyCount));
        return;
    }
    status_->setText(static_cast<int>(matches.size()) > shown
        ? tr("%1 of %2 classes match; the first %3 are shown. Type more of the name.").arg(matches.size()).arg(classes_.size()).arg(shown)
        : tr("%1 of %2 classes match. Expand a class for its live objects.").arg(matches.size()).arg(classes_.size()));
}

// The objects to show or search for a class row: the class's own, those the
// game points to first (among words that merely equal the class's address
// they are the real ones); when it has none, the objects of the classes
// built on it, each with its class.
static ce::RttiObjectSet objectSetOf(ce::ProcessHandle& process, const std::vector<ce::RttiClass>& classes, QTreeWidgetItem* item, size_t limit) {
    const auto vtable = static_cast<uintptr_t>(item->data(0, kAddressRole).toULongLong());
    const auto ranges = ce::unrealModuleRanges(process);
    for (const auto& cls : classes)
        if (cls.vtable == vtable) return ce::rttiObjectsOfClass(process, classes, cls, ranges, limit);
    ce::RttiClass plain;
    plain.vtable = vtable;
    return ce::rttiObjectsOfClass(process, {}, plain, ranges, limit);
}

void CppClassBrowserWindow::addEngineFields(QTreeWidgetItem* item, uintptr_t firstObject) {
    const std::string name = item->text(0).toStdString();
    std::vector<ce::DecimaField> fields;
    if (decima_ && ce::findDecimaClass(*decima_, name)) fields = ce::decimaAllFields(*decima_, name);
    if (idtech_ && ce::findIdTechClass(*idtech_, name))
        for (const auto& f : ce::idTechAllFields(*idtech_, name))
            if (!f.bitField) fields.push_back({f.name, f.type, f.offset});   // a bit field has no place to read
    if (fields.empty()) return;
    std::stable_sort(fields.begin(), fields.end(), [](const ce::DecimaField& a, const ce::DecimaField& b) { return a.offset < b.offset; });
    auto* group = new QTreeWidgetItem(item, {tr("fields (%1), from the game's program").arg(fields.size()),
                                             firstObject ? tr("values of %1").arg(hex(firstObject)) : QString(), QString()});
    group->setToolTip(0, tr("The fields the engine saves or shows in its editor, each at its offset in an object"));
    int shown = 0;
    for (const auto& field : fields) {
        if (++shown > 2000) break;
        QString label = QString::fromStdString(field.name);
        const uintptr_t at = firstObject ? firstObject + field.offset : 0;
        int valueType = -1;
        if (at) {
            uint32_t raw = 0;
            const std::string& t = field.type;
            const size_t width = (t == "bool" || t == "uint8" || t == "int8") ? 1 : (t == "int16" || t == "uint16") ? 2 : 4;
            if ((t == "float" || t == "int" || t == "int32" || t == "uint32" || t == "uint" || width < 4) &&
                proc_->read(at, &raw, width).value_or(0) == width) {
                float asFloat;
                std::memcpy(&asFloat, &raw, 4);
                label += QStringLiteral(" = ") + (t == "float" ? QString::number(static_cast<double>(asFloat))
                                                 : t == "int" || t == "int32" ? QString::number(static_cast<int32_t>(raw))
                                                 : t == "int16" ? QString::number(static_cast<int16_t>(raw))
                                                 : t == "int8" ? QString::number(static_cast<int8_t>(raw)) : QString::number(raw));
                valueType = static_cast<int>(t == "float" ? ce::ValueType::Float : width == 1 ? ce::ValueType::Byte
                                             : width == 2 ? ce::ValueType::Int16 : ce::ValueType::Int32);
            }
        }
        auto* row = new QTreeWidgetItem(group, {label, QStringLiteral("+%1").arg(field.offset, 0, 16).toUpper(), QString::fromStdString(field.type)});
        if (valueType >= 0) {
            row->setData(0, kKindRole, QStringLiteral("value"));
            row->setData(0, kAddressRole, static_cast<quint64>(at));
            row->setData(0, kStaticRole, hex(at));
            row->setData(0, kTypeRole, valueType);
            row->setText(1, QStringLiteral("+%1  %2").arg(field.offset, 0, 16).toUpper().arg(hex(at)));
        }
    }
}

void CppClassBrowserWindow::expandClass(QTreeWidgetItem* item) {
    if (!item || !proc_ || item->data(0, kFilledRole).toBool()) return;
    item->setData(0, kFilledRole, true);
    // With each object, where the game itself keeps a pointer to it: the
    // place that is the same after a restart, which a table needs.
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const ce::RttiObjectSet set = objectSetOf(*proc_, classes_, item, kMaxObjects);
    QApplication::restoreOverrideCursor();
    const auto& objects = set.objects;
    const auto& statics = set.statics;
    for (size_t at = 0; at < objects.size(); ++at) {
        const uintptr_t address = objects[at];
        QStringList places;
        for (const auto& pointer : statics) {
            if (pointer.object != address || places.size() >= 3) continue;
            places << (pointer.module.empty() ? hex(pointer.address)
                                              : QStringLiteral("%1+%2").arg(QString::fromStdString(pointer.module)).arg(pointer.offset, 0, 16).toUpper()
                                                    .replace(QString::fromStdString(pointer.module).toUpper(), QString::fromStdString(pointer.module)));
        }
        // No direct pointer: where a holder the program points to keeps it.
        bool viaHolder = false;
        if (places.isEmpty())
            for (const auto& path : set.paths) {
                if (path.object != address || places.size() >= 3) continue;
                places << QString::fromStdString(ce::rttiPathText(path));
                viaHolder = true;
            }
        // An object of a class built on this one says which.
        const QString what = set.classNames[at].empty() ? tr("object") : tr("object of %1").arg(QString::fromStdString(set.classNames[at]));
        auto* child = new QTreeWidgetItem(item, {what, hex(address),
                                                 places.isEmpty() ? QString() : tr("the game points to it at %1").arg(places.join(QStringLiteral(", ")))});
        child->setData(0, kKindRole, QStringLiteral("object"));
        child->setData(0, kAddressRole, static_cast<quint64>(address));
        if (!places.isEmpty()) {
            child->setData(0, kStaticRole, places.first());
            child->setToolTip(2, viaHolder
                ? tr("The game's program points to an object that holds this object's address at that offset. It stays right after "
                     "a restart while the game keeps the same layout.")
                : tr("A place in the game's program that holds this object's address. It stays the same when the game restarts."));
        }
    }
    if (objects.empty()) {
        auto* none = new QTreeWidgetItem(item, {tr("no live object now"), QString(), QString()});
        none->setDisabled(true);
    }
    if (decima_ || idtech_) addEngineFields(item, objects.empty() ? 0 : objects.front());
    status_->setText(objects.size() >= static_cast<size_t>(kMaxObjects)
        ? tr("%1: the first %2 objects are shown.").arg(item->text(0)).arg(kMaxObjects)
        : set.fromDerived
        ? tr("%1 has no object of its own; %n object(s) of the classes built on it are shown. Double-click one for its memory.", nullptr,
             static_cast<int>(objects.size())).arg(item->text(0))
        : tr("%1: %n object(s). Double-click one for its memory; right-click to dissect it.", nullptr, static_cast<int>(objects.size())).arg(item->text(0)));
}

int CppClassBrowserWindow::findValue(QTreeWidgetItem* classItem, const QString& number) {
    if (!classItem || !proc_ || classItem->data(0, kKindRole).toString() != "class") return 0;
    const QString text = number.trimmed();
    // A whole number is looked for as an integer and as every float a game
    // would show as it (99.6 is shown as 100).
    const ce::RttiValueQuery query = ce::rttiValueQuery(text.toStdString());
    if (query.encodings.empty() && !query.roundedFloat) { status_->setText(tr("\"%1\" is not a number.").arg(text)); return 0; }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const ce::RttiObjectSet set = objectSetOf(*proc_, classes_, classItem, 50);
    const auto& objects = set.objects;
    const auto& statics = set.statics;
    auto hits = ce::findValueInObjects(*proc_, objects, query.encodings, 0x2000, 0x800, 400, query.roundedFloat);
    QApplication::restoreOverrideCursor();
    // Narrowing: a place that held the old number before and holds the new
    // one now is the value that changed in the game.
    const quint64 key = classItem->data(0, kAddressRole).toULongLong();
    const QSet<quint64> before = lastValuePlaces_.value(key);
    const QString lastValueTextBefore = lastValueText_.value(key);
    size_t all = hits.size();
    bool narrowed = false;
    // No place followed from the last number to this one: the game may keep
    // what it shows as a base and a change beside it (Skyrim's health is 100
    // and a damage of -20), so the places that hold the change are listed.
    std::vector<ce::RttiValueHit> changeHits;
    QString changeText;
    if (!before.isEmpty()) {
        std::vector<ce::RttiValueHit> same;
        for (const auto& hit : hits) if (before.contains(static_cast<quint64>(hit.address()))) same.push_back(hit);
        if (!same.empty() && same.size() < hits.size()) { hits = std::move(same); narrowed = true; }
        else if (same.empty()) {
            if (const auto change = ce::rttiValueChange(lastValueText_.value(key).toStdString(), text.toStdString())) {
                changeText = QString::fromStdString(*change);
                const ce::RttiValueQuery changeQuery = ce::rttiValueQuery(*change);
                QApplication::setOverrideCursor(Qt::WaitCursor);
                changeHits = ce::findValueInObjects(*proc_, objects, changeQuery.encodings, 0x2000, 0x800, 60, changeQuery.roundedFloat);
                QApplication::restoreOverrideCursor();
            }
        }
    }
    QSet<quint64> now;
    for (const auto& hit : hits) now.insert(static_cast<quint64>(hit.address()));
    lastValuePlaces_.insert(key, now);
    lastValueText_.insert(key, text);
    if (hits.size() > 100) hits.resize(100);
    // Earlier results of a search under this class go away.
    for (int i = classItem->childCount() - 1; i >= 0; --i)
        if (classItem->child(i)->data(0, kKindRole).toString() == "value") delete classItem->takeChild(i);
    auto addRows = [&](const std::vector<ce::RttiValueHit>& list, const QString& shown) {
    for (const auto& hit : list) {
        QString base;
        for (const auto& pointer : statics)
            if (pointer.object == hit.object && !pointer.module.empty()) {
                base = QStringLiteral("[%1+%2]").arg(QString::fromStdString(pointer.module), QString::number(pointer.offset, 16).toUpper());
                break;
            }
        if (base.isEmpty())
            for (const auto& path : set.paths)
                if (path.object == hit.object) { base = QStringLiteral("[%1]").arg(QString::fromStdString(ce::rttiPathText(path))); break; }
        const bool kept = !base.isEmpty();
        if (!kept) base = hex(hit.object);
        const QString path = hit.inner
            ? QStringLiteral("[%1+%2]+%3").arg(base, QString::number(hit.offset, 16).toUpper(), QString::number(hit.innerOffset, 16).toUpper())
            : QStringLiteral("%1+%2").arg(base, QString::number(hit.offset, 16).toUpper());
        const QString where = hit.inner ? tr("in its %1").arg(QString::fromStdString(hit.innerClass)) : tr("in the object");
        auto* item = new QTreeWidgetItem(classItem, {shown.arg(QString::fromStdString(hit.type)), hex(hit.address()),
                                                     QStringLiteral("%1   %2").arg(path, where)});
        item->setData(0, kKindRole, QStringLiteral("value"));
        item->setData(0, kAddressRole, static_cast<quint64>(hit.address()));
        item->setData(0, kStaticRole, kept ? path : hex(hit.address()));
        item->setData(0, kTypeRole, static_cast<int>(hit.type == "float" ? ce::ValueType::Float : ce::ValueType::Int32));
        item->setToolTip(2, kept ? tr("This path starts where the game's program points to the object: it stays right after the game restarts.")
                                 : tr("The address as it is now; the game does not point to this object from its program."));
    }
    };
    // The places that hold the change come first: they are the news.
    if (!changeHits.empty()) addRows(changeHits, tr("the change %1 as %2").arg(changeText));
    addRows(hits, tr("%1 as %2").arg(text));
    classItem->setExpanded(true);
    status_->setText(objects.empty()
        ? tr("%1 has no live object now.").arg(classItem->text(0))
        : !changeHits.empty()
        ? tr("%1: no place went from %2 to %3. The game may keep the value as a base and a change beside it: %n place(s) hold the "
             "change %4 (listed first). Change the value again and search once more to see which follows.", nullptr,
             static_cast<int>(changeHits.size())).arg(classItem->text(0), lastValueTextBefore, text, changeText)
        : narrowed
        ? tr("%1: %n place(s) held the number of the last search and hold %2 now (of %3 that hold %2). "
             "Right-click one to add it to the address list.", nullptr, static_cast<int>(hits.size()))
              .arg(classItem->text(0), text).arg(all)
        : tr("%1: %n place(s) hold %2. Change the value in the game and search again with the new number: only the places "
             "that follow stay. Right-click a place to add it to the address list.", nullptr, static_cast<int>(hits.size())).arg(classItem->text(0), text));
    return static_cast<int>(hits.size() + changeHits.size());
}

void CppClassBrowserWindow::showContextMenu(const QPoint& position) {
    QTreeWidgetItem* item = tree_->itemAt(position);
    if (!item) return;
    const QString kind = item->data(0, kKindRole).toString();
    if (kind.isEmpty()) return;
    const quint64 address = item->data(0, kAddressRole).toULongLong();
    QMenu menu(this);
    if (kind == "value") {
        const QString expression = item->data(0, kStaticRole).toString();
        const int type = item->data(0, kTypeRole).toInt();
        const QString label = (item->parent() ? item->parent()->text(0) : QString()) + QStringLiteral(": ") + item->text(0);
        menu.addAction(tr("Add to the address list"), this, [this, expression, type, label] { emit addValueRequested(expression, type, label); });
        menu.addAction(tr("Show in the memory viewer"), this, [this, address] { emit objectActivated(address); });
        menu.addSeparator();
        menu.addAction(tr("Copy path"), this, [expression] { QApplication::clipboard()->setText(expression); });
    } else if (kind == "object") {
        const QString className = item->parent() ? item->parent()->text(0) : QString();
        menu.addAction(tr("Dissect structure..."), this, [this, address] { emit dissectRequested(address); });
        menu.addAction(tr("Show in the memory viewer"), this, [this, address] { emit objectActivated(address); });
        menu.addAction(tr("Add to the address list"), this, [this, address, className] { emit addAddressRequested(address, className); });
        if (const QString place = item->data(0, kStaticRole).toString(); !place.isEmpty())
            menu.addAction(tr("Add the game's pointer to it (%1)").arg(place), this,
                           [this, place, className] { emit addPointerRequested(place, tr("pointer to %1").arg(className)); });
        else
            // The program does not point to it directly (The Witcher 3 keeps
            // its player behind other objects): a pointer scan looks for a
            // path of several steps from the program to this object.
            menu.addAction(tr("Find a path to it from the game's program..."), this, [this, address] { emit pointerScanRequested(address); });
        menu.addSeparator();
        menu.addAction(tr("Copy address"), this, [address] { QApplication::clipboard()->setText(hex(address)); });
    } else if (kind == "script-class") {
        menu.addAction(tr("Copy class name"), this, [item] { QApplication::clipboard()->setText(item->text(0)); });
    } else if (kind == "script-field") {
        menu.addAction(tr("Copy field name"), this, [item] { QApplication::clipboard()->setText(item->text(0)); });
        menu.addAction(tr("Copy type"), this, [item] { QApplication::clipboard()->setText(item->text(2)); });
    } else if (kind == "class") {
        menu.addAction(tr("Find its live objects"), this, [this, item] { item->setExpanded(true); });
        menu.addAction(tr("Find a value in its objects..."), this, [this, item] {
            bool ok = false;
            const QString number = QInputDialog::getText(this, tr("Find a value"),
                tr("A number you see in the game (health, money, ammo):"), QLineEdit::Normal, QString(), &ok);
            if (ok && !number.trimmed().isEmpty()) findValue(item, number);
        });
        menu.addAction(tr("Look for objects again"), this, [this, item] {
            qDeleteAll(item->takeChildren());
            item->setData(0, kFilledRole, false);
            expandClass(item);
            item->setExpanded(true);
        });
        menu.addSeparator();
        menu.addAction(tr("Copy class name"), this, [item] { QApplication::clipboard()->setText(item->text(0)); });
    } else {
        return;
    }
    menu.exec(tree_->viewport()->mapToGlobal(position));
}

} // namespace ce::gui
