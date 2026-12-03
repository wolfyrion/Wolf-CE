#include "gui/appearancefinder.hpp"
#include "gui/theme.hpp"

#include "analysis/il2cpp_binary.hpp"
#include "analysis/look_changes.hpp"
#include "analysis/il2cpp_bridge.hpp"
#include "analysis/coreclr_dac.hpp"
#include "analysis/mono_dissector.hpp"
#include "analysis/python_reader.hpp"
#include "platform/linux/wine_mono.hpp"
#include "analysis/unreal_finder.hpp"
#include "analysis/unreal_reader.hpp"
#include "scripting/lua_long_call.hpp"

#include <QApplication>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTabWidget>
#include <QTableWidget>
#include <QVBoxLayout>

namespace ce::gui {

namespace {

enum Column { kPart, kField, kClass, kValue, kType, kAddress, kColumns };

QString partLabel(ce::LookPart part) {
    switch (part) {
        case ce::LookPart::Hair: return QObject::tr("Hair");
        case ce::LookPart::Skin: return QObject::tr("Skin");
        case ce::LookPart::Eyes: return QObject::tr("Eyes");
        case ce::LookPart::Face: return QObject::tr("Face");
        case ce::LookPart::Body: return QObject::tr("Body");
        case ce::LookPart::Outfit: return QObject::tr("Outfit");
        case ce::LookPart::Color: return QObject::tr("Colour");
        case ce::LookPart::Preset: return QObject::tr("Look");
    }
    return {};
}

QString typeLabel(const ce::LookField& field) {
    const bool bytes = field.type == ce::ValueType::Byte;
    switch (field.shape) {
        case ce::LookShape::Color: return QObject::tr("colour (r, g, b, a: 0 to 1)");
        case ce::LookShape::Color32:
        case ce::LookShape::ColorBgra: return QObject::tr("colour (r, g, b, a: 0 to 255)");
        case ce::LookShape::Vector: return QObject::tr("vector (x, y, z)");
        case ce::LookShape::Scalar: break;
    }
    (void)bytes;
    return QString::fromUtf8(ce::valueTypeName(field.type));
}

QString shortClass(const std::string& name) {
    const QString full = QString::fromStdString(name);
    const int cut = std::max({full.lastIndexOf('.'), full.lastIndexOf('/'), full.lastIndexOf('+')});
    return cut < 0 ? full : full.mid(cut + 1);
}

} // namespace

AppearanceFinderWindow::AppearanceFinderWindow(ce::ProcessHandle* proc, QWidget* parent)
    : QMainWindow(parent), proc_(proc) {
    setWindowTitle(tr("Appearance Finder"));
    resize(860, 560);

    auto* central = new QWidget;
    auto* v = new QVBoxLayout(central);
    auto* intro = new QLabel(tr("Finds the fields that hold how a character looks (hair, skin, eyes, face, body, outfit, "
                                "colours) in the game's live objects, by their names: Unity (IL2CPP, Mono), .NET, Unreal Engine 4 and 5, Godot. "
                                "Load your character first; edit a value in place, or add it to the table."));
    intro->setWordWrap(true);
    v->addWidget(intro);

    auto* row = new QHBoxLayout;
    auto* findButton = new QPushButton(tr("Find"));
    findButton->setProperty("primary", true);
    findButton->setToolTip(tr("Read the game's live objects and list the fields that hold the character's look"));
    connect(findButton, &QPushButton::clicked, this, [this] { find(); });
    row->addWidget(findButton);
    auto* refreshButton = new QPushButton(tr("Read Again"));
    refreshButton->setToolTip(tr("Read the listed values again; the ones that changed since turn bold"));
    connect(refreshButton, &QPushButton::clicked, this, &AppearanceFinderWindow::refresh);
    row->addWidget(refreshButton);
    row->addWidget(new QLabel(tr("Show:")));
    part_ = new QComboBox;
    part_->addItem(tr("Every part"), QString());
    for (ce::LookPart part : {ce::LookPart::Hair, ce::LookPart::Skin, ce::LookPart::Eyes, ce::LookPart::Face,
                              ce::LookPart::Body, ce::LookPart::Outfit, ce::LookPart::Color, ce::LookPart::Preset})
        part_->addItem(partLabel(part), QString::fromUtf8(ce::lookPartName(part)));
    connect(part_, &QComboBox::currentIndexChanged, this, &AppearanceFinderWindow::applyFilter);
    row->addWidget(part_);
    row->addStretch();
    auto* saveButton = new QPushButton(tr("Save to Profile"));
    saveButton->setToolTip(tr("Keep the selected fields in this game's profile, by class and field name, to find them "
                              "again after an update or to share them"));
    connect(saveButton, &QPushButton::clicked, this, [this] { saveToProfile(); });
    row->addWidget(saveButton);
    auto* addButton = new QPushButton(tr("Add to Table"));
    addButton->setToolTip(tr("Add the selected fields to the cheat table, one record per colour component"));
    connect(addButton, &QPushButton::clicked, this, &AppearanceFinderWindow::addSelected);
    row->addWidget(addButton);
    v->addLayout(row);

    table_ = new QTableWidget(0, kColumns);
    table_->setAccessibleName(tr("Look fields"));
    table_->setHorizontalHeaderLabels({tr("Part"), tr("Field"), tr("Class"), tr("Value"), tr("Type"), tr("Address")});
    styleDataTable(table_);
    table_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    // Only the Value column is edited, in place.
    table_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed |
                            QAbstractItemView::AnyKeyPressed);
    table_->horizontalHeader()->setSectionResizeMode(kClass, QHeaderView::Stretch);
    setEmptyHint(table_, tr("Load your character in the game, then click Find."));
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (filling_ || item->column() != kValue) return;
        setValue(item->row(), item->text());
    });
    v->addWidget(table_);
    status_ = new QLabel(proc_ ? tr("Click Find.") : tr("Open a process first."));
    status_->setWordWrap(true);
    v->addWidget(status_);
    auto* tabs = new QTabWidget;
    tabs->addTab(central, tr("By Name"));
    tabs->addTab(buildChangesPage(), tr("Spot What Changed"));
    // The game's profile, above both tabs: its anti-cheat warning first.
    auto* outer = new QWidget;
    auto* layout = new QVBoxLayout(outer);
    layout->setContentsMargins(0, 0, 0, 0);
    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setVisible(false);
    banner_->setTextFormat(Qt::PlainText);
    layout->addWidget(banner_);
    layout->addWidget(tabs);
    setCentralWidget(outer);
    profilesFolder_ = QString::fromStdString(ce::defaultProfilesFolder());
    // The list must outlive the match, which points into it.
    if (proc_) {
        const auto profiles = ce::allGameProfiles(profilesFolder_.toStdString());
        if (const auto* match = ce::matchGameProfile(profiles, *proc_)) setProfile(*match);
    }
}

void AppearanceFinderWindow::setProfile(const ce::GameProfile& profile) {
    profile_ = profile;
    QStringList lines;
    const std::string warning = ce::antiCheatWarning(profile);
    if (!warning.empty()) lines << tr("Warning: %1").arg(QString::fromStdString(warning));
    QString head = QString::fromStdString(profile.name);
    if (!profile.tested()) head += tr(" (untested profile)");
    if (!profile.whereToChange.empty()) head += QStringLiteral(": ") + QString::fromStdString(profile.whereToChange);
    lines << head;
    if (profile.finder == "changes") lines << tr("This game's engine keeps no field names Wolf CE reads: use Spot What Changed.");
    if (!profile.looks.empty()) lines << tr("%n look field(s) from the profile are searched first.", nullptr, static_cast<int>(profile.looks.size()));
    banner_->setText(lines.join('\n'));
    banner_->setProperty("warning", !warning.empty());
    banner_->setStyleSheet(warning.empty() ? QString() : QStringLiteral("QLabel { font-weight: bold; }"));
    banner_->setVisible(true);
}

QString AppearanceFinderWindow::bannerText() const { return banner_->isHidden() ? QString() : banner_->text(); }

QString AppearanceFinderWindow::saveToProfile(bool selectedOnly) {
    std::vector<int> rows;
    if (selectedOnly) {
        for (const auto& range : table_->selectedRanges())
            for (int row = range.topRow(); row <= range.bottomRow(); ++row) rows.push_back(row);
    } else {
        for (int row = 0; row < static_cast<int>(fields_.size()); ++row) rows.push_back(row);
    }
    std::vector<ce::ProfileLook> looks;
    for (int row : rows)
        if (row >= 0 && row < static_cast<int>(fields_.size())) looks.push_back(ce::profileLookOf(fields_[static_cast<size_t>(row)]));
    if (looks.empty()) { status_->setText(tr("Select the fields to save first.")); return {}; }
    ce::GameProfile profile;
    if (profile_) {
        profile = *profile_;
    } else {
        std::string exe;
        if (proc_) {
            const auto modules = proc_->modules();
            if (!modules.empty()) exe = modules.front().path.substr(modules.front().path.find_last_of('/') + 1);
        }
        profile.name = exe.empty() ? "Game" : exe;
        if (!exe.empty()) profile.executables = {exe};
        if (!fields_.empty()) profile.engine = fields_.front().engine;
        profile.finder = "names";
    }
    ce::mergeProfileLooks(profile, looks);
    auto saved = ce::saveGameProfile(profilesFolder_.toStdString(), profile);
    if (!saved) { status_->setText(tr("Not saved: %1").arg(QString::fromStdString(saved.error()))); return {}; }
    profile_ = profile;
    status_->setText(tr("%n field(s) saved to %1. Share the file; Game Profiles... imports it.", nullptr,
                        static_cast<int>(looks.size())).arg(QString::fromStdString(*saved)));
    return QString::fromStdString(*saved);
}

QWidget* AppearanceFinderWindow::buildChangesPage() {
    auto* page = new QWidget;
    auto* v = new QVBoxLayout(page);
    auto* intro = new QLabel(tr("For any game, whatever its engine: change the look in the game and Wolf CE spots the "
                                "memory that changed with it, read as colours, sliders and style numbers. Repeat the "
                                "steps until a few places are left."));
    intro->setWordWrap(true);
    v->addWidget(intro);
    auto* row = new QHBoxLayout;
    auto button = [&](const QString& text, ChangeStep step, const QString& tip, bool primary = false) {
        auto* b = new QPushButton(text);
        b->setToolTip(tip);
        if (primary) b->setProperty("primary", true);
        connect(b, &QPushButton::clicked, this, [this, step] { changeStep(step); });
        row->addWidget(b);
    };
    button(tr("Start"), ChangeStep::Start, tr("Take the first picture of the game's memory (on the character screen)"), true);
    button(tr("Nothing Changed"), ChangeStep::Nothing, tr("Nothing was changed in the game: leave out what moved on its own"));
    button(tr("Changed"), ChangeStep::Changed, tr("You changed one thing in the look: keep only what changed"));
    button(tr("Changed Back"), ChangeStep::Back, tr("You set it back as it was at Start: keep what returned to its first value"));
    row->addStretch();
    auto* add = new QPushButton(tr("Add to Table"));
    add->setToolTip(tr("Add the selected places to the cheat table"));
    connect(add, &QPushButton::clicked, this, &AppearanceFinderWindow::addSelectedChanges);
    row->addWidget(add);
    v->addLayout(row);
    changeTable_ = new QTableWidget(0, 5);
    changeTable_->setAccessibleName(tr("Values that changed"));
    changeTable_->setHorizontalHeaderLabels({tr("Kind"), tr("Value"), tr("At the start"), tr("Changes"), tr("Address")});
    styleDataTable(changeTable_);
    changeTable_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    changeTable_->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed |
                                  QAbstractItemView::AnyKeyPressed);
    changeTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    setEmptyHint(changeTable_, tr("Open the game's character screen and click Start."));
    connect(changeTable_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (filling_ || item->column() != 1) return;
        setChangeValue(item->row(), item->text());
    });
    v->addWidget(changeTable_);
    changeStatus_ = new QLabel(proc_ ? tr("Open the game's character screen, then click Start.") : tr("Open a process first."));
    changeStatus_->setWordWrap(true);
    v->addWidget(changeStatus_);
    return page;
}

bool AppearanceFinderWindow::changeStep(ChangeStep step) {
    if (!proc_) { changeStatus_->setText(tr("Open a process first.")); return false; }
    if (step == ChangeStep::Start || !changes_) changes_ = std::make_unique<ce::LookChangeFinder>(*proc_);
    ce::LookChangeFinder& finder = *changes_;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    changeStatus_->setText(tr("Reading the game's memory…"));
    std::expected<size_t, std::string> result;
    if (step == ChangeStep::Start) {
        auto started = ce::runPumped([&] { return finder.start(); });
        result = started ? std::expected<size_t, std::string>(size_t(0)) : std::unexpected(started.error());
    } else if (step == ChangeStep::Nothing) {
        result = ce::runPumped([&] { return finder.unchanged(); });
    } else if (step == ChangeStep::Changed) {
        result = ce::runPumped([&] { return finder.changed(); });
    } else {
        result = ce::runPumped([&] { return finder.changedBack(); });
    }
    changeList_ = ce::runPumped([&] { return finder.candidates(200); });
    QApplication::restoreOverrideCursor();
    showChanges();
    if (!result) {
        changeStatus_->setText(QString::fromStdString(result.error()));
        return false;
    }
    QString count;
    if (finder.count() || step == ChangeStep::Changed || step == ChangeStep::Back)
        count = tr("%n place(s) left. ", nullptr, static_cast<int>(finder.count()));
    changeStatus_->setText(count + QString::fromStdString(finder.nextStep()));
    return true;
}

void AppearanceFinderWindow::showChanges() {
    filling_ = true;
    changeTable_->setRowCount(0);
    changeTable_->setRowCount(static_cast<int>(changeList_.size()));
    for (int row = 0; row < static_cast<int>(changeList_.size()); ++row) {
        const auto& change = changeList_[static_cast<size_t>(row)];
        auto cell = [&](int column, const QString& text, bool editable = false) {
            auto* item = new QTableWidgetItem(text);
            Qt::ItemFlags flags = Qt::ItemIsSelectable | Qt::ItemIsEnabled;
            if (editable) flags |= Qt::ItemIsEditable;
            item->setFlags(flags);
            changeTable_->setItem(row, column, item);
        };
        cell(0, QString::fromStdString(change.field.name));
        cell(1, QString::fromStdString(change.field.value), true);
        cell(2, QString::fromStdString(change.first));
        cell(3, QString::number(change.changes));
        cell(4, QStringLiteral("0x%1").arg(static_cast<quint64>(change.field.address), 0, 16));
    }
    filling_ = false;
}

bool AppearanceFinderWindow::setChangeValue(int row, const QString& text) {
    if (!proc_ || row < 0 || row >= static_cast<int>(changeList_.size())) return false;
    auto& field = changeList_[static_cast<size_t>(row)].field;
    auto written = ce::writeLookValue(*proc_, field, text.toStdString());
    if (auto value = ce::readLookValue(*proc_, field)) field.value = *value;
    filling_ = true;
    if (auto* item = changeTable_->item(row, 1)) item->setText(QString::fromStdString(field.value));
    filling_ = false;
    changeStatus_->setText(written ? tr("Set to %1: look at the game to see what it changed.").arg(QString::fromStdString(field.value))
                                   : tr("Not changed: %1").arg(QString::fromStdString(written.error())));
    return written.has_value();
}

void AppearanceFinderWindow::addSelectedChanges() {
    QList<int> rows;
    for (const auto& range : changeTable_->selectedRanges())
        for (int row = range.topRow(); row <= range.bottomRow(); ++row)
            if (!rows.contains(row)) rows.push_back(row);
    int added = 0;
    for (int row : rows) {
        if (row >= static_cast<int>(changeList_.size())) continue;
        for (const auto& record : ce::lookRecords(changeList_[static_cast<size_t>(row)].field)) {
            emit addRecordRequested(record.address, static_cast<int>(record.type), QString::fromStdString(record.description));
            ++added;
        }
    }
    changeStatus_->setText(added ? tr("%n record(s) added to the table.", nullptr, added) : tr("Select the places to add first."));
}

QString AppearanceFinderWindow::changeStatusText() const { return changeStatus_->text(); }

AppearanceFinderWindow::~AppearanceFinderWindow() = default;

QString AppearanceFinderWindow::statusText() const { return status_->text(); }

bool AppearanceFinderWindow::askForHelper(bool il2cpp) {
    if (helperAnswer_ >= 0) return helperAnswer_ == 1;
    const QString what = il2cpp ? tr("This IL2CPP game's class files cannot be read, but its IL2CPP runtime knows the classes.")
                                : tr("This is a Unity Mono game: its classes and fields come from Mono itself.");
    return QMessageBox::question(this, tr("Appearance Finder"),
               what + QStringLiteral("\n\n") +
               tr("Wolf CE can ask through a small helper it starts in the game (the same kind tables' mono_* functions "
                  "use). Start the helper?")) == QMessageBox::Yes;
}

std::unique_ptr<ce::LookSource> AppearanceFinderWindow::gameSource(QString& error) {
    ce::ProcessHandle& proc = *proc_;
    if (mono_) return ce::monoLookSource(proc, mono_);
    if (dac_) return ce::dotNetLookSource(proc, *dac_);
    if (python_) return ce::pythonLookSource(proc, *python_);
    if (luajit_) return ce::luajitLookSource(proc, *luajit_);
    if (godotDb_) {
        // Nodes come and go, and the slot array moves when it grows: read them again.
        uint64_t array = 0;
        if (auto r = proc.read(godotDb_->slotsPointer, &array, sizeof array); r && *r == sizeof array)
            godotDb_->slotArray = static_cast<uintptr_t>(array);
        ce::RttiReader rtti(proc);
        auto objects = ce::runPumped([&] { return ce::godotObjects(proc, *godotDb_, rtti); });
        return ce::godotLookSource(proc, godotLayout_, std::move(objects));
    }
    std::vector<std::string> paths;
    for (const auto& module : proc.modules()) paths.push_back(module.path);
    bool runtime = false, il2cppRuntime = false;
    QString why;
    if (!ce::findGameAssemblyPath(paths).empty()) {
        if (!il2cpp_) {
            status_->setText(tr("Reading the Unity game's files…"));
            auto bridge = ce::runPumped([&] { return ce::il2cppBridgeFor(proc); });
            if (bridge) il2cpp_ = *bridge;
            else { runtime = il2cppRuntime = true; why = QString::fromStdString(bridge.error()); }
        }
        if (il2cpp_) return ce::il2cppLookSource(proc, il2cpp_->layout());
    } else if (ce::detectManagedKind(proc) == ce::ManagedKind::Mono) {
        runtime = true;
    }
    if (runtime) {
        if (!askForHelper(il2cppRuntime)) {
            error = il2cppRuntime ? tr("This Unity IL2CPP game's files cannot be read (%1), and the helper was not started.").arg(why)
                                  : tr("A Unity Mono game: its fields need the helper in the game, which was not started.");
            return nullptr;
        }
        status_->setText(tr("Starting the helper in the game…"));
        auto mono = ce::runPumped([&] { return il2cppRuntime ? ce::os::wineIl2CppAttach(proc.pid()) : ce::os::wineMonoAttach(proc.pid()); });
        if (!mono) { error = tr("The game's runtime cannot be reached: %1").arg(QString::fromStdString(mono.error())); return nullptr; }
        mono_ = *mono;
        return ce::monoLookSource(proc, mono_);
    }
    if (!ce::coreClrRuntimePath(proc.pid()).empty()) {
        status_->setText(tr("Reading the game's .NET runtime…"));
        auto dac = ce::runPumped([&] { return ce::CoreClrDac::start(proc); });
        if (!dac) { error = tr("This .NET game cannot be read: %1").arg(QString::fromStdString(dac.error())); return nullptr; }
        dac_ = std::move(*dac);
        return ce::dotNetLookSource(proc, *dac_);
    }
    if (!unreal_) {
        status_->setText(tr("Looking for Unreal Engine's name table and object list…"));
        auto globals = ce::runPumped([&] { return ce::findUnrealGlobalsInGame(proc); });
        if (globals) unreal_ = std::make_unique<ce::UnrealReader>(proc, globals->names, globals->objects, globals->layout);
    }
    if (unreal_) return ce::unrealLookSource(proc, *unreal_);
    status_->setText(tr("Looking for Godot's object list…"));
    ce::GodotFindOptions options;
    options.ranges = ce::unrealModuleRanges(proc);
    auto db = ce::runPumped([&] { return ce::findGodotObjectDb(proc, options); });
    if (db) {
        ce::RttiReader rtti(proc);
        auto objects = ce::runPumped([&] { return ce::godotObjects(proc, *db, rtti); });
        godotLayout_ = ce::learnGodotLayout(proc, objects, db->major);
        godotDb_ = *db;
        return ce::godotLookSource(proc, godotLayout_, std::move(objects));
    }
    status_->setText(tr("Looking for a Python interpreter (Ren'Py, Pygame) or a LuaJIT state (LÖVE, Defold)…"));
    if (auto python = ce::runPumped([&] { return ce::findPythonRuntime(proc); })) {
        python_ = *python;
        return ce::pythonLookSource(proc, *python_);
    }
    if (auto states = ce::runPumped([&] { return ce::findLuaJitStates(proc); }); !states.empty()) {
        luajit_ = states.front();
        return ce::luajitLookSource(proc, *luajit_);
    }
    error = tr("The Appearance Finder reads Unity (IL2CPP and Mono), .NET, Unreal Engine 4 and 5, Godot, Ren'Py, Pygame, LÖVE and Defold games by name, "
               "and found none of them here (an Unreal game may still be in its first menus). Spot What Changed works "
               "in any game.");
    return nullptr;
}

bool AppearanceFinderWindow::find() {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    QString error;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto source = gameSource(error);
    QApplication::restoreOverrideCursor();
    if (!source) { status_->setText(error); return false; }
    return findIn(*source);
}

bool AppearanceFinderWindow::findIn(ce::LookSource& source) {
    if (!proc_) { status_->setText(tr("Open a process first.")); return false; }
    status_->setText(tr("Searching the game's live objects for look fields…"));
    QApplication::setOverrideCursor(Qt::WaitCursor);
    ce::ProcessHandle& proc = *proc_;
    ce::LookOptions options;
    if (profile_) options.hints = ce::profileHints(*profile_);
    fields_ = ce::runPumped([&] { return ce::findLooks(proc, source, options); });
    QApplication::restoreOverrideCursor();
    showFields(QString::fromStdString(source.engine()));
    return !fields_.empty();
}

void AppearanceFinderWindow::showFields(const QString& engine) {
    filling_ = true;
    table_->setRowCount(0);
    table_->setRowCount(static_cast<int>(fields_.size()));
    for (int row = 0; row < static_cast<int>(fields_.size()); ++row) {
        const auto& field = fields_[static_cast<size_t>(row)];
        auto cell = [&](int column, const QString& text, bool editable = false) {
            auto* item = new QTableWidgetItem(text);
            Qt::ItemFlags flags = Qt::ItemIsSelectable | Qt::ItemIsEnabled;
            if (editable) flags |= Qt::ItemIsEditable;
            item->setFlags(flags);
            table_->setItem(row, column, item);
            return item;
        };
        cell(kPart, partLabel(field.part));
        cell(kField, QString::fromStdString(field.name));
        auto* cls = cell(kClass, shortClass(field.className));
        cls->setToolTip(QString::fromStdString(field.className) +
                        (field.objectLabel.empty() ? QString() : QStringLiteral(" (%1)").arg(QString::fromStdString(field.objectLabel))));
        cell(kValue, QString::fromStdString(field.value), true)->setToolTip(tr("Double-click to change it in the game"));
        cell(kType, typeLabel(field));
        cell(kAddress, QStringLiteral("0x%1").arg(static_cast<quint64>(field.address), 0, 16));
    }
    filling_ = false;
    applyFilter();
    if (fields_.empty())
        status_->setText(tr("%1: no look field in the live objects now. Load your character (or open the game's character "
                            "creator) and click Find again.").arg(engine));
    else
        status_->setText(tr("%1: %n look field(s), the likeliest first. Change one in the game and click Read Again to see "
                            "which moved; double-click a value to set it.", nullptr, static_cast<int>(fields_.size())).arg(engine));
}

void AppearanceFinderWindow::applyFilter() {
    const QString wanted = part_->currentData().toString();
    const auto part = ce::parseLookPart(wanted.toStdString());
    for (int row = 0; row < table_->rowCount() && row < static_cast<int>(fields_.size()); ++row)
        table_->setRowHidden(row, part && fields_[static_cast<size_t>(row)].part != *part);
}

void AppearanceFinderWindow::refresh() {
    if (!proc_) return;
    filling_ = true;
    int changed = 0;
    for (int row = 0; row < static_cast<int>(fields_.size()); ++row) {
        auto& field = fields_[static_cast<size_t>(row)];
        auto value = ce::readLookValue(*proc_, field);
        const std::string now = value ? *value : std::string("?");
        auto* item = table_->item(row, kValue);
        QFont font = item->font();
        font.setBold(now != field.value);
        if (now != field.value) ++changed;
        item->setFont(font);
        item->setText(QString::fromStdString(now));
    }
    filling_ = false;
    status_->setText(changed ? tr("%n value(s) changed since the last read; they are in bold.", nullptr, changed)
                             : tr("No value changed since the last read."));
    for (auto& field : fields_)
        if (auto value = ce::readLookValue(*proc_, field)) field.value = *value;
}

bool AppearanceFinderWindow::setValue(int row, const QString& text) {
    if (!proc_ || row < 0 || row >= static_cast<int>(fields_.size())) return false;
    auto& field = fields_[static_cast<size_t>(row)];
    auto written = ce::writeLookValue(*proc_, field, text.toStdString());
    auto value = ce::readLookValue(*proc_, field);
    if (value) field.value = *value;
    filling_ = true;
    if (auto* item = table_->item(row, kValue)) item->setText(QString::fromStdString(field.value));
    filling_ = false;
    if (!written) {
        status_->setText(tr("%1 was not changed: %2").arg(QString::fromStdString(field.name), QString::fromStdString(written.error())));
        return false;
    }
    status_->setText(tr("%1 is now %2.").arg(QString::fromStdString(field.name), QString::fromStdString(field.value)));
    return true;
}

void AppearanceFinderWindow::addSelected() {
    QList<int> rows;
    for (const auto& range : table_->selectedRanges())
        for (int row = range.topRow(); row <= range.bottomRow(); ++row)
            if (!table_->isRowHidden(row) && !rows.contains(row)) rows.push_back(row);
    if (rows.isEmpty()) { status_->setText(tr("Select the fields to add first.")); return; }
    int added = 0;
    for (int row : rows) {
        if (row >= static_cast<int>(fields_.size())) continue;
        for (const auto& record : ce::lookRecords(fields_[static_cast<size_t>(row)])) {
            emit addRecordRequested(record.address, static_cast<int>(record.type), QString::fromStdString(record.description));
            ++added;
        }
    }
    status_->setText(tr("%n record(s) added to the table.", nullptr, added));
}

} // namespace ce::gui
