// MainWindow: building, saving and loading cheat tables.
#include "scripting/table_check.hpp"
#include "core/proton_patterns.hpp"
#include "core/autoasm.hpp"
#include <QProgressDialog>
#include <QTableWidget>
#include <QHeaderView>
#include <QDialogButtonBox>
#include <QDialog>
#include <QDir>
#include <QFontMetrics>
#include <QVBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QApplication>
#include <bit>
#include "core/target_capabilities.hpp"
#include "arch/target_arch.hpp"
#include <csignal>
#include "gui/mainwindow.hpp"
#include "core/wce_file.hpp"
#include "gui/table_updates_dialog.hpp"
#include "gui/code_editor.hpp"
#include "core/local_target.hpp"
#include "gui/gdbconnectiondialog.hpp"
#include "gui/theme.hpp"
#include "gui/i18n.hpp"
#include "core/expression.hpp"
#include "core/value_io.hpp"
#include "core/memview_nav.hpp"
#include "gui/processlistdialog.hpp"
#include "gui/registereditor.hpp"
#include "gui/debuggerwindow.hpp"
#include "gui/memorybrowser.hpp"
#include "gui/advancedoptions.hpp"
#include "gui/changeaddressdialog.hpp"
#include "gui/graphicalmemoryview.hpp"
#include "scanner/pointer_scanner.hpp"
#include "gui/scripteditor.hpp"
#include "gui/pointerscan_dialog.hpp"
#include "gui/guest_scan_dialog.hpp"
#include "gui/structuredissector.hpp"
#include "gui/monodissector.hpp"
#include "gui/luaconsole.hpp"
#include "gui/breakpointlist.hpp"
#include "gui/codefinder.hpp"
#include "debug/instruction_access.hpp"
#include "gui/codereferences.hpp"
#include "gui/heapregions.hpp"
#include "gui/memoryregions.hpp"
#include "gui/modulelist.hpp"
#include "gui/overlay.hpp"
#include "gui/stackview.hpp"
#include "gui/threadlist.hpp"
#include "gui/settingsdialog.hpp"
#include "gui/tracerwindow.hpp"
#include "gui/filepatcher.hpp"
#include "gui/branchmapper.hpp"
#include "gui/elfinspector.hpp"
#include "gui/formdesigner.hpp"
#include "gui/findstaticswindow.hpp"
#include "platform/linux/ceserver_process.hpp"
#include "platform/linux/ceserver_debugger.hpp"
#include "scripting/lua_gui.hpp"
#include "core/ct_file.hpp"
#include "core/ct_file_stream.hpp"
#include <QSaveFile>
#include <streambuf>
#include <sstream>
#include <limits>
#include <unordered_set>
#include <stdexcept>
#include "core/target_profile.hpp"
#include "core/trainer.hpp"
#include "analysis/managed_runtime.hpp"
#include "analysis/mono_dissector.hpp"
#include <dlfcn.h>

#include "gui/autoasmoperation.hpp"
#include <thread>
#include <sys/utsname.h>
#include <atomic>
#include <QCoreApplication>
#include <fstream>
#include "platform/linux/injector.hpp"
#include <QMessageBox>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <QFile>
#include <QFileInfo>

#include "gui/agent_panel.hpp"
#include <cerrno>
#include <QMenu>
#include <QInputDialog>
#include <QSettings>
#include <QStatusBar>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <QFileDialog>
#include <cstdio>
#include <cstring>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QStringList>
#include <cmath>
#include <charconv>
#include <exception>

#include "gui/mainwindow_internal.hpp"
#include <QAction>
namespace ce::gui {
using namespace mainwindow_detail;

ce::CheatTable MainWindow::buildCheatTable() const {
    ce::CheatTable table=tableMetadata_;
    if (auto sections = luaEngine_.changedTableSections()) table.rawSectionsXml = *sections;   // createTableFile
    if (auto forms = luaEngine_.changedTableForms()) table.rawFormsXml = *forms;   // saveCurrentStateAsDesign
    if (table.gameName.empty()) table.gameName = (currentProcessName_.isEmpty() ? processLabel_->text() : currentProcessName_).toStdString();
    table.comment = tableComment_.toStdString();   // table notes (Comments window)
    table.luaScript = tableLuaScript_.toStdString();  // table-level Lua (CE <LuaScript>)
    auto json = addressListModel_->toJson();
    int saveIdx = 0;
    int skipBelow = -1;   // the indent of a DontSave record whose subtree is left out
    for (auto val : json) {
        auto obj = val.toObject();
        // CE DontSave: records a script made (the Expedition 33 table's
        // per-character stats) are not written, nor anything under them.
        const int indent = obj["indent"].toInt();
        if (skipBelow >= 0 && indent > skipBelow) { ++saveIdx; continue; }
        skipBelow = -1;
        if (obj["dontSave"].toBool()) { skipBelow = indent; ++saveIdx; continue; }
        ce::CheatEntry e;
        // Keep stable record IDs; translate the GUI parent row to its ID below.
        e.id = obj.value("id").toInt(saveIdx++);
        e.description = obj["description"].toString().toStdString();
        e.address = obj["address"].toString().toULongLong(nullptr, 16);
        auto exprStr = obj["addressExpr"].toString();
        if (!exprStr.isEmpty()) e.addressString = exprStr.toStdString();
        // A loaded pointer path is shown as one expression ("[[game.exe+1C]+8]+10");
        // a table keeps it as a base and offsets. Split back only what
        // buildPointerExpression made, so a hand-written expression stays as typed.
        // A script record's table entry has an address but no offsets.
        if (auto chain = ce::parsePointerExpression(e.addressString);
            chain && obj["asm"].toString().isEmpty() &&
            ce::buildPointerExpression(chain->base, chain->offsets) == e.addressString) {
            e.addressString = chain->base;
            e.offsets = chain->offsets;
            // A numeric base is written the way Cheat Engine writes addresses.
            QString base = QString::fromStdString(chain->base);
            bool plain = false;
            if (base.startsWith("0x")) (void)base.mid(2).toULongLong(&plain, 16);
            if (plain) e.addressString = base.mid(2).toStdString();
        }
        auto typeStr = obj["type"].toString().toStdString();
        if (typeStr == "byte") e.type = ce::ValueType::Byte;
        else if (typeStr == "i16") e.type = ce::ValueType::Int16;
        else if (typeStr == "i32") e.type = ce::ValueType::Int32;
        else if (typeStr == "i64") e.type = ce::ValueType::Int64;
        else if (typeStr == "pointer") e.type = ce::ValueType::Pointer;
        else if (typeStr == "float") e.type = ce::ValueType::Float;
        else if (typeStr == "double") e.type = ce::ValueType::Double;
        else if (typeStr == "string") e.type = ce::ValueType::String;
        else if (typeStr == "unicode") e.type = ce::ValueType::UnicodeString;
        else if (typeStr == "aob") e.type = ce::ValueType::ByteArray;
        else if (typeStr == "binary") e.type = ce::ValueType::Binary;
        else if (typeStr == "grouped") e.type = ce::ValueType::Grouped;
        else if (typeStr == "custom") e.type = ce::ValueType::Custom;
        else e.type = ce::ValueType::Int32;
        e.length = obj["byteCount"].toInt(0);   // String/AoB element length -> CE <Length>
        e.value = obj["value"].toString().toStdString();
        e.active = obj["active"].toBool();
        e.showAsHex = obj["showAsHex"].toBool();
        e.showAsSigned = obj["showAsSigned"].toBool(true);
        e.bitStart = std::clamp(obj["bitStart"].toInt(0), 0, 7);
        e.bitLength = std::clamp(obj["bitLength"].toInt(1), 1, 56);
        e.showAsBinary = obj["showAsBinary"].toBool(true);
        const auto order = obj["dataByteOrder"].toString();
        e.dataByteOrder = order == "big" || (order.isEmpty() && obj["bigEndian"].toBool()) ? ByteOrder::Big : order == "little" ? ByteOrder::Little : ByteOrder::Unknown;
        e.pointerWidth = static_cast<uint8_t>(obj["pointerWidth"].toInt());
        e.freezeMode = (ce::FreezeMode)obj["freezeMode"].toInt();
        e.autoAsmScript = obj["asm"].toString().toStdString();
        e.color = obj["color"].toString().toStdString();
        e.dropdownList = obj["dropdown"].toString().toStdString();
        e.hotkeyKeys = obj["hotkeys"].toString().toStdString();
        e.increaseHotkeyKeys = obj["increaseHotkey"].toString().toStdString();
        e.setValueHotkeyKeys = obj["setValueHotkey"].toString().toStdString();
        e.setValueHotkeyValue = obj["setValueHotkeyValue"].toString().toStdString();
        e.decreaseHotkeyKeys = obj["decreaseHotkey"].toString().toStdString();
        e.hotkeyStep = obj["hotkeyStep"].toString().toStdString();
        e.isGroup = obj["group"].toBool();
        e.collapsed = obj["collapsed"].toBool();
        e.activateChildren = obj["activateChildren"].toBool(true);
        e.deactivateChildren = obj["deactivateChildren"].toBool(true);
        e.optionsXml = obj["optionsXml"].toString().toStdString();
        e.luaScript = obj["lua"].toString().toStdString();
        e.customTypeName = obj["customType"].toString().toStdString();
        e.asyncScript = obj["async"].toBool();
        e.dropdownAttributes = obj["dropdownAttributes"].toString().toStdString();
        e.unparsedAddress = obj["unparsedAddress"].toString().toStdString();
        for (const auto& text : obj["unparsedOffsets"].toArray())
            e.unparsedOffsets.push_back(text.toString().toStdString());
        e.extraHotkeysXml = obj["extraHotkeys"].toString().toStdString();
        e.extraXml = obj["extraXml"].toString().toStdString();
        e.entryAttributes = obj["entryAttributes"].toString().toStdString();
        const int parentRow=obj["parent"].toInt(-1);
        e.parentId=parentRow>=0 && parentRow<json.size()
            ? json[parentRow].toObject().value("id").toInt(parentRow) : -1;
        table.entries.push_back(e);
    }
    table.disassemblerComments = disasmAnnotations_;
    return table;
}

namespace {
class TableDeviceBuffer : public std::streambuf {
    QIODevice& device_;
protected:
    std::streamsize xsputn(const char* bytes,std::streamsize size) override {
        auto written=device_.write(bytes,static_cast<qint64>(size));
        return written<0 ? 0 : static_cast<std::streamsize>(written);
    }
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c,traits_type::eof())) return traits_type::not_eof(c);
        char byte=traits_type::to_char_type(c);
        return device_.write(&byte,1)==1 ? c : traits_type::eof();
    }
public:
    explicit TableDeviceBuffer(QIODevice& device) : device_(device) {}
};
}

void MainWindow::onSaveTable() {
    // A deleted file is simply written again; saveTableToPath reports real errors.
    if (currentTablePath_.isEmpty()) { onSaveTableAs(); return; }
    // The saver picks the format from the name (.ct: XML, otherwise JSON). A
    // table loaded from something else (a password-protected .CETRAINER, CE
    // XML without .ct) would be replaced by a different format, a protected
    // one in plain text: ask where to save instead.
    const auto onDisk = ce::detectTableFormat(currentTablePath_.toStdString());
    const bool ct = currentTablePath_.endsWith(".ct", Qt::CaseInsensitive);
    // A PINCE table is read, not written: its own format is PINCE's.
    const bool pince = currentTablePath_.endsWith(".pct", Qt::CaseInsensitive);
    if (onDisk == ce::TableFormat::Protected || (onDisk == ce::TableFormat::Xml && !ct) ||
        (onDisk == ce::TableFormat::Json && ct) || pince) {
        onSaveTableAs();
        return;
    }
    saveTableToPath(currentTablePath_);
}

// Cheat Engine writes ".CT"; GTK's file chooser matches patterns case-sensitively,
// so list both spellings or a user's existing tables would be hidden.
static QString tableFileFilter() {
    return QCoreApplication::translate("MainWindow",
        "Wolf CE Tables (*.wce *.WCE);;Cheat Tables (*.ct *.CT);;JSON Tables (*.json *.JSON);;PINCE tables (*.pct);;All Files (*)");
}

// Opening: every kind of table first, so a folder of Cheat Engine .CT files
// does not look empty under the .wce filter.
static QString tableOpenFilter() {
    return QCoreApplication::translate("MainWindow", "All Tables (*.wce *.WCE *.ct *.CT *.json *.JSON *.pct *.PCT);;") +
           tableFileFilter();
}

// A .wce carries the table's favorites and source page: they become this
// table's (by its path), as if chosen here.
QString tableSettingsKey(const QString& path);   // gui/wolf_auto.cpp

void MainWindow::applyWceExtras(const QString& path, const ce::WceExtras& extras) {
    for (int id : extras.favorites) setFavoriteCheat(path, id, true);
    if (!extras.presets.empty() && tablePresets(path).empty()) setTablePresets(path, extras.presets);
    // Game version results that came with the table: kept for its next save,
    // never in place of a check made here (the build ids differ between machines).
    QSettings s;
    for (const auto& c : extras.checks) {
        const QString key = "tables/" + tableSettingsKey(path) + "/build/" + QString::fromStdString(c.program);
        if (s.contains(key + "/id")) continue;
        auto list = [](const std::vector<std::string>& v) { QStringList l; for (const auto& x : v) l << QString::fromStdString(x); return l; };
        s.setValue(key + "/id", QString::fromStdString(c.build));
        s.setValue(key + "/patterns", c.patterns);
        s.setValue(key + "/broken", list(c.broken));
        s.setValue(key + "/wrongRestore", list(c.wrongRestore));
        s.setValue(key + "/checked", QString::fromStdString(c.checked));
        if (!c.version.empty()) s.setValue(key + "/label", QString::fromStdString(c.version));
        // Made on another PC: its build id can never equal one of this PC, so a
        // difference is not a game update (checkTableForGameBuild reads this).
        s.setValue(key + "/shared", true);
    }
    if (!extras.source.empty()) {
        TableUpdateChecker checker{QString()};
        auto& sources = checker.sources();
        const std::string name = QFileInfo(path).fileName().toStdString();
        if (!sources.count(name)) {
            sources[name].url = extras.source;
            checker.save();
        }
    }
}

ce::WceExtras MainWindow::wceExtrasFor(const QString& path) const {
    ce::WceExtras extras;
    // The favorites and source of the table as it is open (Save As keeps them).
    const QString from = currentTablePath_.isEmpty() ? path : currentTablePath_;
    for (const QString& id : favoriteCheats(from)) {
        bool ok = false;
        const int v = id.toInt(&ok);
        if (ok) extras.favorites.push_back(v);
    }
    extras.presets = tablePresets(from);
    // The game version results kept for this table, one per game program.
    {
        QSettings s;
        s.beginGroup("tables/" + tableSettingsKey(from) + "/build");
        for (const QString& program : s.childGroups()) {
            ce::WceGameCheck c;
            c.program = program.toStdString();
            c.build = s.value(program + "/id").toString().toStdString();
            c.checked = s.value(program + "/checked").toString().toStdString();
            c.version = s.value(program + "/label").toString().toStdString();
            c.patterns = s.value(program + "/patterns").toInt();
            for (const QString& n : s.value(program + "/broken").toStringList()) c.broken.push_back(n.toStdString());
            for (const QString& n : s.value(program + "/wrongRestore").toStringList()) c.wrongRestore.push_back(n.toStdString());
            if (!c.build.empty()) extras.checks.push_back(std::move(c));
        }
    }
    TableUpdateChecker checker{QString()};
    if (auto it = checker.sources().find(QFileInfo(from).fileName().toStdString()); it != checker.sources().end())
        extras.source = it->second.url;
    return extras;
}

void MainWindow::onSaveTableAs() {
    QString filter;
    auto path=QFileDialog::getSaveFileName(this,tr("Save Cheat Table"),currentTablePath_,tableFileFilter(),&filter);
    if (path.isEmpty()) return;
    // Native choosers don't add an extension; take it from the chosen file type,
    // since saveTableToPath picks the format from the name.
    if (QFileInfo(path).suffix().isEmpty())
        path += filter.contains("*.json") ? ".json" : filter.contains("*.ct") ? ".CT" : ".wce";
    saveTableToPath(path);
}

bool MainWindow::saveTableToPath(const QString& path) {
    auto fail=[&](const QString& reason) {
        QMessageBox::critical(this,tr("Save Cheat Table"),QString(tr("Could not save %1:\n%2")).arg(path,reason));
        return false;
    };
    try {
        QSaveFile file(path);
        // Never fall back to truncating the previous table if staging fails.
        file.setDirectWriteFallback(false);
        if (!file.open(QIODevice::WriteOnly)) return fail(file.errorString());
        if (path.endsWith(".wce",Qt::CaseInsensitive)) {
            auto table=buildCheatTable();
            std::string text, error;
            if (!ce::writeWce(table, wceExtrasFor(path), text, &error)) {
                file.cancelWriting();
                return fail(error.empty() ? tr("Invalid table data.") : QString::fromStdString(error));
            }
            const QByteArray bytes = QByteArray::fromStdString(text);
            if (file.write(bytes)!=bytes.size()) {const auto error=file.errorString();file.cancelWriting();return fail(error);}
        } else if (path.endsWith(".ct",Qt::CaseInsensitive)) {
            auto table=buildCheatTable();
            TableDeviceBuffer buffer(file);std::ostream output(&buffer);
            if (!ce::writeTableXml(table,output)) {file.cancelWriting();return fail(tr("Invalid table data or incomplete write."));}
        } else {
            // Keep the GUI's richer native records (including codecs), while
            // serializing shared table metadata through the core JSON writer.
            auto metadata=tableMetadata_;
            if (metadata.gameName.empty()) metadata.gameName=(currentProcessName_.isEmpty() ? processLabel_->text() : currentProcessName_).toStdString();
            metadata.comment=tableComment_.toStdString();metadata.luaScript=tableLuaScript_.toStdString();
            metadata.disassemblerComments=disasmAnnotations_;
            if (auto sections=luaEngine_.changedTableSections()) metadata.rawSectionsXml=*sections;
            if (auto forms=luaEngine_.changedTableForms()) metadata.rawFormsXml=*forms;
            std::ostringstream output;
            if (!ce::writeTableJson(metadata,output)) {file.cancelWriting();return fail(tr("Invalid table metadata."));}
            auto root=QJsonDocument::fromJson(QByteArray::fromStdString(output.str())).object();
            root["process"]=processLabel_->text();root["entries"]=addressListModel_->toJson();
            const auto bytes=QJsonDocument(root).toJson();
            if (file.write(bytes)!=bytes.size()) {const auto error=file.errorString();file.cancelWriting();return fail(error);}
        }
        // Older Qt can commit a partial buffered write without reporting its
        // flush error. Check the device flush before replacing the old table.
        if (!file.flush()) {const auto error=file.errorString();file.cancelWriting();return fail(error);}
        if (!file.commit()) return fail(file.errorString());
        addRecentTable(path);
        statusBar()->showMessage(QString(tr("Saved table to %1")).arg(QFileInfo(path).fileName()),4000);
        return true;
    } catch (const std::exception& ex) {return fail(QString::fromUtf8(ex.what()));}
      catch (...) {return fail(tr("Unknown save error."));}
}

// File > Convert to Wolf CE Table (.wce)...: what a .wce keeps that a Cheat
// Engine table cannot, then one button. The .wce is written beside the .CT,
// which stays as it is, and becomes the open table.
QString MainWindow::wceConversionExplanation() {
    return tr("<p><b>Cheat Engine table (.CT)</b>: the format Cheat Engine and its community use. "
              "Keep it when you want to open the table in Cheat Engine or hand it on as it is.</p>"
              "<p><b>Wolf CE table (.wce)</b>: Wolf CE's own format, one readable file. It holds everything "
              "the .CT holds (cheats, groups, scripts, symbols) and also:</p>"
              "<ul><li>your presets and favorites, inside the file, so they move with it to another PC</li>"
              "<li>which game program each cheat needs, and the game versions it was checked against</li>"
              "<li>the page the table came from, for update checks</li></ul>"
              "<p>Cheat Engine cannot open a .wce. Converting keeps your .CT untouched, and File &gt; Save As "
              "can write a .CT again at any time without losing a cheat.</p>");
}

bool MainWindow::convertTableToWce(QString* written, QString* why) {
    auto refuse = [&](const QString& reason) { if (why) *why = reason; return false; };
    if (currentTablePath_.isEmpty()) return refuse(tr("Save the table first: there is no file to convert yet."));
    const QFileInfo from(currentTablePath_);
    if (from.suffix().compare("wce", Qt::CaseInsensitive) == 0) return refuse(tr("This table is already a Wolf CE table."));
    const QString target = from.dir().filePath(from.completeBaseName() + ".wce");
    // The presets and favorites of the .CT live in Wolf CE's settings: they go
    // into the file, and the settings of the new file get them too.
    const ce::WceExtras extras = wceExtrasFor(currentTablePath_);
    if (!saveTableToPath(target)) return refuse(QString());   // saveTableToPath said why
    applyWceExtras(QFileInfo(target).absoluteFilePath(), extras);
    if (written) *written = target;
    return true;
}

void MainWindow::onConvertToWce() {
    QString why;
    const QFileInfo from(currentTablePath_);
    const bool convertible = !currentTablePath_.isEmpty() && from.suffix().compare("wce", Qt::CaseInsensitive) != 0;
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Convert to Wolf CE Table"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* text = new QLabel(wceConversionExplanation());
    text->setObjectName("wceExplanation");
    text->setWordWrap(true);
    text->setTextFormat(Qt::RichText);
    layout->addWidget(text);
    const QString target = convertible ? from.dir().filePath(from.completeBaseName() + ".wce") : QString();
    auto* note = new QLabel(currentTablePath_.isEmpty() ? tr("Save the table first: there is no file to convert yet.")
                            : !convertible ? tr("This table is already a Wolf CE table.")
                            : QFileInfo::exists(target) ? tr("%1 is already there and will be replaced.").arg(QFileInfo(target).fileName())
                            : tr("The new file: %1").arg(target));
    note->setWordWrap(true);
    layout->addWidget(note);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* convert = buttons->addButton(tr("Convert"), QDialogButtonBox::AcceptRole);
    convert->setObjectName("convertToWce");
    convert->setProperty("primary", true);
    convert->setDefault(true);
    convert->setEnabled(convertible);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(QFontMetrics(font()).averageCharWidth() * 80, dialog.sizeHint().height());
    if (dialog.exec() != QDialog::Accepted) return;
    QString written;
    if (convertTableToWce(&written, &why)) {
        statusBar()->showMessage(tr("Converted: %1 is now the open table; %2 is unchanged")
                                     .arg(QFileInfo(written).fileName(), from.fileName()), 8000);
    } else if (!why.isEmpty()) {
        QMessageBox::information(this, tr("Convert to Wolf CE Table"), why);
    }
}

void MainWindow::onLoadTable() {
    if (!maybeSaveTable()) return;
    auto path = QFileDialog::getOpenFileName(this, tr("Load Cheat Table"),
        currentTablePath_.isEmpty() ? QString() : QFileInfo(currentTablePath_).absolutePath(), tableOpenFilter());
    if (path.isEmpty()) return;
    loadTableFromPath(path);
}

namespace mainwindow_detail {
// Load a cheat table from a path (no dialog). Shared by onLoadTable and the
// command-line "cheatengine <table.ct>" entry point.
// Convert a parsed CheatTable's records into the address-list JSON schema
// (the same shape AddressListModel::toJson emits), computing each record's indent
// from the parentId tree. Shared by full-table load (replace) and clipboard paste
// of CE XML (append).
QJsonArray cheatEntriesToJson(const ce::CheatTable& table) {
    QJsonArray arr;
    // Compute each entry's nesting level from the parentId tree (entries are in
    // document order, parents before children) so imported groups indent in the
    // address list, which tracks hierarchy by indent depth.
    std::unordered_map<int, int> indentById;
    for (const auto& e : table.entries) {
        QJsonObject obj;
        obj["id"]=e.id;
        int indent = 0;
        if (e.parentId != -1) {
            auto it = indentById.find(e.parentId);
            if (it != indentById.end()) indent = it->second + 1;
        }
        indentById[e.id] = indent;
        obj["indent"] = indent;
        obj["description"] = QString::fromStdString(e.description);
        obj["address"] = QString("0x%1").arg(e.address, 0, 16);
        // Preserve CE symbolic bases ("game.exe+1C") and pointer offset chains
        // as an address expression that is re-evaluated each refresh.
        if (!e.addressString.empty() || !e.offsets.empty()) {
            std::string base = e.addressString.empty()
                ? "0x" + QString::number(e.address, 16).toStdString()
                : e.addressString;
            obj["addressExpr"] = QString::fromStdString(ce::buildPointerExpression(base, e.offsets));
        }
        obj["type"] = QString::number((int)e.type);
        obj["value"] = QString::fromStdString(e.value);
        // CE <Length> for String / Array-of-byte elements; without it the record
        // reads/displays at the 64-byte default and a re-save drops the length.
        if (e.length > 0) obj["byteCount"] = (int)e.length;
        obj["active"] = e.active;
        obj["showAsHex"] = e.showAsHex;
        obj["showAsSigned"] = e.showAsSigned;
        if (e.type == ce::ValueType::Binary) {
            obj["bitStart"] = e.bitStart; obj["bitLength"] = e.bitLength; obj["showAsBinary"] = e.showAsBinary;
        }
        if (e.dataByteOrder != ByteOrder::Unknown) obj["dataByteOrder"] = e.dataByteOrder == ByteOrder::Big ? "big" : "little";
        if (e.pointerWidth) obj["pointerWidth"] = e.pointerWidth;
        obj["freezeMode"] = (int)e.freezeMode;
        obj["asm"] = QString::fromStdString(e.autoAsmScript);
        obj["color"] = QString::fromStdString(e.color);
        obj["dropdown"] = QString::fromStdString(e.dropdownList);
        obj["hotkeys"] = QString::fromStdString(e.hotkeyKeys);
        obj["increaseHotkey"] = QString::fromStdString(e.increaseHotkeyKeys);
        obj["setValueHotkey"] = QString::fromStdString(e.setValueHotkeyKeys);
        obj["setValueHotkeyValue"] = QString::fromStdString(e.setValueHotkeyValue);
        obj["decreaseHotkey"] = QString::fromStdString(e.decreaseHotkeyKeys);
        obj["hotkeyStep"] = QString::fromStdString(e.hotkeyStep);
        obj["group"] = e.isGroup;
        obj["collapsed"] = e.collapsed;
        obj["activateChildren"] = e.activateChildren;
        obj["deactivateChildren"] = e.deactivateChildren;
        obj["optionsXml"] = QString::fromStdString(e.optionsXml);
        obj["lua"] = QString::fromStdString(e.luaScript);
        // Fields the list only keeps for the save, under the table JSON names.
        if (!e.customTypeName.empty()) obj["customType"] = QString::fromStdString(e.customTypeName);
        if (e.asyncScript) obj["async"] = true;
        if (!e.dropdownAttributes.empty()) obj["dropdownAttributes"] = QString::fromStdString(e.dropdownAttributes);
        if (!e.unparsedOffsets.empty()) {
            QJsonArray texts;
            for (const auto& text : e.unparsedOffsets) texts.append(QString::fromStdString(text));
            obj["unparsedAddress"] = QString::fromStdString(e.unparsedAddress);
            obj["unparsedOffsets"] = texts;
        }
        if (!e.extraHotkeysXml.empty()) obj["extraHotkeys"] = QString::fromStdString(e.extraHotkeysXml);
        if (!e.extraXml.empty()) obj["extraXml"] = QString::fromStdString(e.extraXml);
        if (!e.entryAttributes.empty()) obj["entryAttributes"] = QString::fromStdString(e.entryAttributes);
        obj["parent"] = e.parentId;
        arr.append(obj);
    }
    return arr;
}
} // namespace mainwindow_detail

// Populate the address list (and table comment / disassembler annotations / table
// Lua) from a parsed CheatTable. Shared by every load path that yields a
// CheatTable model (CE XML .CT and password-protected .CETRAINER), so they behave
// identically. JSON may add codec/presentation settings to the common records.
bool MainWindow::loadCheatTableModel(const ce::CheatTable& table,const QJsonArray* originalJson) {
    QJsonArray arr = cheatEntriesToJson(table);
    if (originalJson && originalJson->size()==arr.size()) {
        for (qsizetype i=0;i<arr.size();++i) {
            auto record=arr[i].toObject();const auto original=(*originalJson)[i].toObject();
            for (const auto* field:{"codec","indent"})
                if (original.contains(field)) record[field]=original[field];
            arr[i]=record;
        }
    }
    // A table's saved <Activated> is not acted on: enabling a record writes to
    // the game or runs its script (and the script's {$lua}) before the user was
    // asked anything. Records load switched off, as paste does.
    for (qsizetype i=0;i<arr.size();++i) {
        auto record=arr[i].toObject();
        record["active"]=false;
        arr[i]=record;
    }
    if (!loadAddressEntries(arr)) return false;
    tableMetadata_.gameName=table.gameName;tableMetadata_.gameVersion=table.gameVersion;
    tableMetadata_.author=table.author;tableMetadata_.structures=table.structures;
    tableMetadata_.rawFormsXml=table.rawFormsXml;tableMetadata_.rawSectionsXml=table.rawSectionsXml;
    luaEngine_.setTableSections(table.rawSectionsXml);   // findTableFile, before the table's Lua runs
    luaEngine_.setTableForms(table.rawFormsXml);         // a form's saveCurrentStateAsDesign
    // The table's own forms (UDF1, a trainer's CETrainer), hidden, as Lua
    // globals before its Lua runs; the previous table's forms go.
    std::string formProblems;
    ce::createTableForms(luaEngine_.state(), table.rawFormsXml, &formProblems);
    if (!formProblems.empty())
        statusBar()->showMessage(tr("A form of this table could not be read: %1")
                                     .arg(QString::fromStdString(formProblems).section('\n', 0, 0)), 8000);
    // An open Comments or Lua Script window holds the previous table's text,
    // and its next edit would overwrite the loaded table's.
    for (auto& window : tableTextWindows_) if (window) window->close();
    tableTextWindows_.clear();
    tableComment_ = QString::fromStdString(table.comment);
    // Retain the table-level Lua script so it can be viewed/edited (Table > Show
    // Cheat Table Lua Script) and re-saved, not just run once on load.
    tableLuaScript_ = QString::fromStdString(table.luaScript);
    // Run the table-level Lua script (CE's <LuaScript>) after the records are
    // loaded, so it can define trainer functions/hooks and reference records.
    if (!table.luaScript.empty()) {
        // CE asktorunluascript: never auto-run an untrusted table's Lua, ask first.
        // A table the user trusts for automatic loading runs its script without asking.
        auto answer = autoTrustedLoad_ ? QMessageBox::Yes : QMessageBox::question(this, tr("Execute this lua script?"),
            tr("This cheat table contains a Lua script.\n\n"
            "Only execute scripts from tables you trust, a table's Lua can hook "
            "and manipulate the target. Execute it?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer == QMessageBox::Yes) {
            luaEngine_.setProcess(process_.get());
            luaEngine_.setAddressList(addressListModel_);
            auto res = luaEngine_.evalToString(table.luaScript, "=Table Lua Script");
            if (!res.has_value())
                statusBar()->showMessage(
                    QString(tr("Table Lua error: %1")).arg(QString::fromStdString(res.error())), 8000);
        }
    }
    // Open Memory Viewers hold the previous table's comments and labels; their
    // next save would write those over the loaded table's.
    for (auto& viewer : memoryViewers_)
        if (viewer) viewer->replaceAnnotations(disasmAnnotations_, table.disassemblerComments);
    disasmAnnotations_ = table.disassemblerComments;
    // Say right away when something in the table will not work here, instead
    // of when a cheat is clicked (the check only reads; nothing runs).
    const auto check = ce::checkTable(table, luaEngine_.state());
    lastTableCheckProblems_ = (int)check.issues.size();
    if (!check.ok())
        statusBar()->showMessage(tr("Table check: %n problem(s) found, such as functions this build lacks. "
                                    "See Table > Check Table Compatibility...", nullptr, (int)check.issues.size()), 15000);
    ensureConsoleRam();
    return true;
}

bool MainWindow::closeTable() {
    if (!maybeSaveTable()) return false;
    if (!loadCheatTableModel(ce::CheatTable{}, nullptr)) return false;
    currentTablePath_.clear();
    tableComment_.clear();
    tableLuaScript_.clear();
    markTableSaved();
    updateWindowTitle();
    rebuildGamePage();
    return true;
}

void MainWindow::addRecentTable(const QString& path) {
    QString abs = QFileInfo(path).absoluteFilePath();
    if (abs.isEmpty()) return;
    QSettings s;
    QStringList recent = s.value("recentTables").toStringList();
    noteTableUsed(abs);           // Start page > Your tables, recently used first
    applyRememberedHotkeys(abs);  // the keys given on the Game page
    recent.removeAll(abs);        // de-dup, then promote to the front (most recent)
    recent.prepend(abs);
    recent = withoutDuplicateTables(recent);   // one entry per table, wherever its copies are
    while (recent.size() > 10) recent.removeLast();
    s.setValue("recentTables", recent);
    rebuildRecentMenu();
    // Every successful load and save lands here: that file is now the table's own,
    // so File > Save writes back to it and the title names it.
    currentTablePath_ = abs;
    markTableSaved();   // what this file holds is now the unchanged state
    updateWindowTitle();
}

// "Wolf CE - Game (1234) - table.ct": the process, then the table's file.
void MainWindow::updateWindowTitle() {
    // Called at every attach and when the game is gone: the cheat keys are
    // held only in between, so they stay with other programs otherwise.
    if (globalHotkeys_) globalHotkeys_->setKeysHeld(process_ != nullptr);
    QString title = "Wolf CE";
    if (process_ && !currentProcessName_.isEmpty())
        title += currentPid_ > 0 ? QString(" - %1 (%2)").arg(currentProcessName_).arg(currentPid_)
                                 : " - " + currentProcessName_;
    if (!currentTablePath_.isEmpty()) title += " - " + QFileInfo(currentTablePath_).fileName();
    if (trainer_.active) title = trainer_.title + tr(" Trainer") + (process_ ? QString(" - %1").arg(currentProcessName_) : QString());
    updateWolfHeader();
    if (process_) rememberGameTable();
    setWindowTitle(title);
    syncAgentTarget();   // every change of target ends here
    if (process_) {
        // Script editors opened before any target take this one.
        for (auto& editor : unboundEditors_)
            if (editor) { editor->attachProcess(process_.get()); trackTargetWindow(editor); }
        unboundEditors_.clear();
    }
}

void MainWindow::syncAgentTarget() {
    if (!agentPanel_) return;
    // The agent tools work on local processes only: a ceserver PID belongs to
    // another machine, and a GDB target has none.
    const bool local = process_ && !ceserverClient_ && currentPid_ > 0;
    agentPanel_->setTarget(local ? currentPid_ : 0, process_ ? currentProcessName_ : QString());
}

void MainWindow::rebuildRecentMenu() {
    if (!recentMenu_) return;
    recentMenu_->clear();
    const QStringList recent = QSettings().value("recentTables").toStringList();
    if (recent.isEmpty()) {
        recentMenu_->addAction(tr("(no recent tables)"))->setEnabled(false);
        return;
    }
    for (const QString& p : recent) {
        // Basename in the menu, full path in the tooltip; a missing file is greyed
        // (it stays listed so the user can see what went away, like CE).
        const bool exists = QFileInfo::exists(p);
        auto* a = recentMenu_->addAction(QFileInfo(p).fileName());
        a->setToolTip(exists ? p : p + "  " + tr("(missing)"));
        a->setEnabled(exists);
        if (exists) connect(a, &QAction::triggered, this, [this, p]() { if (maybeSaveTable()) loadTableFromPath(p); });
    }
    recentMenu_->addSeparator();
    connect(recentMenu_->addAction(tr("Clear list")), &QAction::triggered, this, [this]() {
        QSettings().remove("recentTables");
        rebuildRecentMenu();
    });
}

void MainWindow::loadTableFromPath(const QString& path) {
  try {
    // Detect the format from the file's contents, not its extension: CE tables are
    // commonly `.CT` (uppercase) or extensionless when downloaded, which a
    // case-sensitive ".ct" check silently rejected.
    const ce::TableFormat fmt = ce::detectTableFormat(path.toStdString());
    if (fmt == ce::TableFormat::Protected) {
        bool ok = false;
        QString pw = QInputDialog::getText(this, tr("Protected Cheat Table"),
            tr("This table is password-protected (.CETRAINER).\nEnter its password:"),
            QLineEdit::Password, QString(), &ok);
        if (!ok) return;
        CheatTable table;
        if (!table.loadProtected(path.toStdString(), pw.toStdString())) {
            QMessageBox::warning(this, tr("Load Cheat Table"),
                tr("Could not decrypt the table (wrong password or corrupt file)."));
            return;
        }
        if (!loadCheatTableModel(table)) return;
        addRecentTable(path);
        return;
    }
    if (fmt != ce::TableFormat::Json) {
        // CE XML .CT format (Xml, or Unknown which load() self-validates).
        CheatTable table;
        if (!table.load(path.toStdString())) {QMessageBox::warning(this,tr("Load Cheat Table"),tr("Could not read a valid cheat table."));return;}
        if (!loadCheatTableModel(table)) return;
        addRecentTable(path);
    } else {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) {QMessageBox::warning(this,tr("Load Cheat Table"),f.errorString());return;}
        const auto bytes=f.readAll();
        if (f.error()!=QFileDevice::NoError) {QMessageBox::warning(this,tr("Load Cheat Table"),f.errorString());return;}
        // Wolf CE's own table (.wce), with its favorites and source page.
        if (ce::looksLikeWce(bytes.left(4096).toStdString())) {
            CheatTable wce;
            ce::WceExtras extras;
            std::string error;
            if (!ce::readWce(bytes.toStdString(), wce, extras, &error)) {
                QMessageBox::warning(this, tr("Load Cheat Table"), tr("Could not read the Wolf CE table: %1").arg(QString::fromStdString(error)));
                return;
            }
            if (!loadCheatTableModel(wce)) return;
            addRecentTable(path);
            applyWceExtras(path, extras);
            return;
        }
        // A PINCE table (.pct): its address list, notes and bookmarks.
        if (CheatTable pince; pince.loadPinceFromString(bytes.toStdString())) {
            int scripts = 0;
            for (const auto& e : pince.entries) if (e.description.ends_with("(PINCE script: not imported)")) ++scripts;
            if (!loadCheatTableModel(pince)) return;
            addRecentTable(path);
            statusBar()->showMessage(scripts ? tr("PINCE table loaded; %n PINCE script(s) (Python) cannot run here and came in as groups.", nullptr, scripts)
                                             : tr("PINCE table loaded."), 8000);
            return;
        }
        QJsonParseError parseError;auto doc=QJsonDocument::fromJson(bytes,&parseError);
        if (!doc.isObject() || !doc.object()["entries"].isArray()) {
            QMessageBox::warning(this,tr("Load Cheat Table"),tr("Invalid JSON cheat table."));return;
        }
        for (const auto& value:doc.object()["entries"].toArray()) if (!value.isObject()) {
            QMessageBox::warning(this,tr("Load Cheat Table"),tr("Invalid JSON record."));return;
        }
        CheatTable parsed;
        if (!parsed.loadJsonFromString(bytes.toStdString())) {QMessageBox::warning(this,tr("Load Cheat Table"),tr("Invalid JSON record data."));return;}
        // Use the exact validated common fields for either JSON schema. Only
        // GUI codec/presentation settings come from Qt's parsed representation.
        const auto original=doc.object()["entries"].toArray();
        if (!loadCheatTableModel(parsed,&original)) return;
        addRecentTable(path);
    }
  } catch (const std::exception& ex) {
    // A parse/load path (e.g. ct_file) may throw; never let it escape the slot
    // into std::terminate.
    QMessageBox::critical(this, tr("Load Cheat Table"),
        QString(tr("Failed to load table:\n%1")).arg(ex.what()));
  } catch (...) {
    QMessageBox::critical(this, tr("Load Cheat Table"), tr("Failed to load table (unknown error)."));
  }
}

namespace mainwindow_detail {
bool validRecordFormats(const QJsonArray& entries) {
    for (const auto& value : entries) {
        const auto object = value.toObject();
        const auto order = object.value("dataByteOrder"), width = object.value("pointerWidth");
        if ((!order.isUndefined() && (!order.isString() ||
             (order.toString() != "auto" && order.toString() != "little" && order.toString() != "big"))) ||
            (!width.isUndefined() && (!width.isDouble() ||
             (width.toDouble() != 0 && width.toDouble() != 4 && width.toDouble() != 8)))) return false;
    }
    return true;
}
} // namespace mainwindow_detail

bool MainWindow::loadAddressEntries(const QJsonArray& entries) {
    // The model owns both activation and its resulting undo state.
    return addressListModel_->fromJson(entries);
}
void MainWindow::makeProtonCopy() {
    const QString title = tr("Make a Proton Copy");
    const QString path = currentTablePath_;
    if (path.isEmpty()) {
        QMessageBox::information(this, title, tr("Load the table first: its patterns are checked against the running game."));
        return;
    }
    if (!process_) {
        QMessageBox::information(this, title, tr("Open the game first (Ctrl+O): the table's patterns are checked in its memory."));
        return;
    }
    if (ce::detectTableFormat(path.toStdString()) != ce::TableFormat::Xml) {
        QMessageBox::information(this, title, tr("Only a Cheat Engine table file (.CT) can be copied this way."));
        return;
    }
    ce::CheatTable table;
    if (!table.load(path.toStdString())) {
        QMessageBox::warning(this, title, tr("Could not read %1.").arg(path));
        return;
    }
    QProgressDialog progress(tr("Checking the table's patterns in the game..."), tr("Cancel"), 0, 1, this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(300);
    auto checks = ce::checkTablePatterns(*process_, table, [&](size_t done, size_t total) {
        progress.setMaximum(static_cast<int>(std::max<size_t>(total, 1)));
        progress.setValue(static_cast<int>(done));
        QApplication::processEvents();
        return !progress.wasCanceled();
    });
    if (progress.wasCanceled()) return;
    progress.close();
    if (checks.empty()) {
        QMessageBox::information(this, title, tr("This table has no aobscan patterns: there is nothing to adjust."));
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(title);
    auto* v = new QVBoxLayout(&dialog);
    int failing = 0;
    for (const auto& c : checks)
        if (c.matches == 0) ++failing;
    const QString copyPath = QString::fromStdString(ce::protonCopyPath(path.toStdString()));
    auto* intro = new QLabel(failing == 0
        ? tr("All %n pattern(s) of this table are found in the game: it needs no Proton copy.", nullptr, (int)checks.size())
        : tr("%1 of %2 patterns find nothing in the game. A Proton form that matches exactly once is ticked; "
             "the ticked ones go into %3. The original table is not changed.")
              .arg(failing).arg(checks.size()).arg(QFileInfo(copyPath).fileName()));
    intro->setWordWrap(true);
    v->addWidget(intro);

    auto* view = new QTableWidget(static_cast<int>(checks.size()), 5);
    view->setHorizontalHeaderLabels({tr("Script"), tr("Matches"), tr("Proton form"), tr("Matches"), tr("Pattern")});
    styleDataTable(view, false);
    for (int row = 0; row < view->rowCount(); ++row) {
        const auto& c = checks[static_cast<size_t>(row)];
        auto* script = new QTableWidgetItem(QString::fromStdString(c.description + "  (" + c.symbol + ")"));
        const bool canFix = c.matches == 0 && !c.proton.pattern.empty();
        if (canFix) {
            script->setFlags(script->flags() | Qt::ItemIsUserCheckable);
            script->setCheckState(c.protonMatches == 1 ? Qt::Checked : Qt::Unchecked);
        }
        view->setItem(row, 0, script);
        view->setItem(row, 1, new QTableWidgetItem(c.matches < 0 ? tr("invalid") : QString::number(c.matches)));
        auto* form = new QTableWidgetItem(canFix ? QString::fromStdString(c.proton.pattern)
                                                 : c.matches == 0 ? tr("no Proton form (compare it with the game's code)") : QString());
        QStringList changes;
        for (const auto& change : c.proton.changes) changes << QString::fromStdString(change);
        form->setToolTip(changes.join('\n'));
        view->setItem(row, 2, form);
        view->setItem(row, 3, new QTableWidgetItem(canFix ? QString::number(c.protonMatches) : QString()));
        view->setItem(row, 4, new QTableWidgetItem(QString::fromStdString(c.pattern)));
        for (int col = 1; col < 5; ++col) view->item(row, col)->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    }
    view->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    view->horizontalHeader()->setStretchLastSection(true);
    v->addWidget(view, 1);

    if (failing) {
        QString notes = tr("Jump distances inside a pattern (E9 26 01 00 00) and fixed offsets in a script (INJECT+183) "
                           "change too and are not guessed: check them with the Memory Viewer.");
        const std::string hint = ce::uncompiledCodeHint(process_->pid());
        if (!hint.empty()) notes += "\n" + QString::fromStdString(hint).trimmed();
        auto* note = new QLabel(notes);
        note->setWordWrap(true);
        note->setProperty("secondary", true);
        v->addWidget(note);
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    auto* write = buttons->addButton(tr("Write %1").arg(QFileInfo(copyPath).fileName()), QDialogButtonBox::AcceptRole);
    write->setProperty("primary", true);
    auto updateWrite = [view, write]() {
        bool any = false;
        for (int row = 0; row < view->rowCount(); ++row)
            if (view->item(row, 0)->checkState() == Qt::Checked) any = true;
        write->setEnabled(any);
    };
    updateWrite();
    connect(view, &QTableWidget::itemChanged, &dialog, [updateWrite](QTableWidgetItem*) { updateWrite(); });
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    v->addWidget(buttons);
    dialog.resize(fontMetrics().averageCharWidth() * 150, fontMetrics().height() * 28);
    if (dialog.exec() != QDialog::Accepted) return;

    std::vector<std::pair<std::string, std::string>> replacements;
    for (int row = 0; row < view->rowCount(); ++row)
        if (view->item(row, 0)->checkState() == Qt::Checked) {
            const auto& c = checks[static_cast<size_t>(row)];
            replacements.emplace_back(c.pattern, c.proton.pattern);
        }
    QFile in(path);
    if (!in.open(QIODevice::ReadOnly)) { QMessageBox::warning(this, title, tr("Could not read %1.").arg(path)); return; }
    size_t replaced = 0;
    const std::string text = ce::rewriteTablePatterns(in.readAll().toStdString(), replacements, &replaced);
    in.close();
    if (!replaced) { QMessageBox::information(this, title, tr("None of the ticked patterns was found as written in the file.")); return; }
    if (copyPath != path && QFileInfo::exists(copyPath) &&
        QMessageBox::question(this, title, tr("%1 already exists. Replace it?").arg(QFileInfo(copyPath).fileName())) != QMessageBox::Yes)
        return;
    QSaveFile out(copyPath);
    if (!out.open(QIODevice::WriteOnly) || out.write(text.data(), static_cast<qint64>(text.size())) != static_cast<qint64>(text.size()) ||
        !out.commit()) {
        QMessageBox::warning(this, title, tr("Could not write %1.").arg(copyPath));
        return;
    }
    if (copyPath == path) {
        QMessageBox::information(this, title, tr("%n pattern(s) updated in %1. Load it again to use them.", nullptr, (int)replaced)
                                                  .arg(QFileInfo(path).fileName()));
        return;
    }
    if (QMessageBox::question(this, title, tr("Wrote %1 with %n Proton pattern(s). Load it now?", nullptr, (int)replaced)
                                               .arg(QFileInfo(copyPath).fileName())) == QMessageBox::Yes)
        loadTableFromPath(copyPath);
}

} // namespace ce::gui

