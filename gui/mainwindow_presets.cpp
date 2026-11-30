// MainWindow: cheat presets. A preset is a named set of cheats to have on
// and values to hold ("Boss fight", "Farming"), kept per table in the
// settings and in a .wce file. Applying one turns exactly its cheats on.
#include "gui/mainwindow.hpp"

#include "core/wce_file.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>
#include <QStatusBar>

#include <algorithm>

namespace ce::gui {

QString tableSettingsKey(const QString& path);   // gui/wolf_auto.cpp

std::vector<ce::WcePreset> MainWindow::tablePresets(const QString& path) const {
    std::vector<ce::WcePreset> out;
    if (path.isEmpty()) return out;
    const QJsonArray list = QJsonDocument::fromJson(
        QSettings().value("tables/" + tableSettingsKey(path) + "/presets").toByteArray()).array();
    for (const auto& item : list) {
        const QJsonObject o = item.toObject();
        ce::WcePreset p;
        p.name = o.value("name").toString().toStdString();
        if (p.name.empty()) continue;
        for (const auto& id : o.value("on").toArray()) p.on.push_back(id.toInt());
        const QJsonObject values = o.value("values").toObject();
        for (auto it = values.begin(); it != values.end(); ++it)
            p.values.emplace_back(it.key().toInt(), it.value().toString().toStdString());
        out.push_back(std::move(p));
    }
    return out;
}

void MainWindow::setTablePresets(const QString& path, const std::vector<ce::WcePreset>& presets) {
    if (path.isEmpty()) return;
    QJsonArray list;
    for (const auto& p : presets) {
        QJsonArray on;
        for (int id : p.on) on.append(id);
        QJsonObject values;
        for (const auto& [id, v] : p.values) values.insert(QString::number(id), QString::fromStdString(v));
        list.append(QJsonObject{{"name", QString::fromStdString(p.name)}, {"on", on}, {"values", values}});
    }
    QSettings().setValue("tables/" + tableSettingsKey(path) + "/presets", QJsonDocument(list).toJson(QJsonDocument::Compact));
}

bool MainWindow::saveCurrentAsPreset(const QString& name) {
    const QString trimmed = name.trimmed();
    if (currentTablePath_.isEmpty() || trimmed.isEmpty()) return false;
    ce::WcePreset preset;
    preset.name = trimmed.toStdString();
    for (const auto& e : addressListModel_->entries()) {
        if (!e.active) continue;
        preset.on.push_back(e.id);
        // A value held on (frozen) is part of the preset.
        if (!e.isGroup && e.autoAsmScript.isEmpty() && !e.frozenValue.isEmpty())
            preset.values.emplace_back(e.id, e.frozenValue.toStdString());
    }
    auto presets = tablePresets(currentTablePath_);
    std::erase_if(presets, [&](const ce::WcePreset& p) { return p.name == preset.name; });   // same name: replaced
    presets.push_back(std::move(preset));
    setTablePresets(currentTablePath_, presets);
    return true;
}

bool MainWindow::deletePreset(const QString& name) {
    auto presets = tablePresets(currentTablePath_);
    const size_t before = presets.size();
    std::erase_if(presets, [&](const ce::WcePreset& p) { return QString::fromStdString(p.name) == name; });
    if (presets.size() == before) return false;
    setTablePresets(currentTablePath_, presets);
    return true;
}

bool MainWindow::applyPreset(const QString& name) {
    const auto presets = tablePresets(currentTablePath_);
    auto it = std::find_if(presets.begin(), presets.end(), [&](const ce::WcePreset& p) { return QString::fromStdString(p.name) == name; });
    if (it == presets.end()) return false;
    const std::vector<int> on = it->on;
    // Values first, so a cheat that turns on holds the preset's value.
    for (const auto& [id, value] : it->values) {
        const int row = addressListModel_->rowOfId(id);
        if (row >= 0) addressListModel_->setData(addressListModel_->index(row, 4), QString::fromStdString(value), Qt::EditRole);
    }
    // Off what the preset does not have (children first), then on what it has
    // (parents first, as the table lists them).
    const auto entries = addressListModel_->entries();
    for (auto e = entries.rbegin(); e != entries.rend(); ++e)
        if (e->active && std::find(on.begin(), on.end(), e->id) == on.end()) addressListModel_->setActive(e->id, false);
    for (const auto& e : entries)
        if (std::find(on.begin(), on.end(), e.id) != on.end()) {
            const int row = addressListModel_->rowOfId(e.id);
            if (row >= 0 && !addressListModel_->entries()[row].active) addressListModel_->setActive(e.id, true);
        }
    lastPreset_ = name;
    statusBar()->showMessage(tr("Preset: %1").arg(name), 4000);
    showOverlayMessage(tr("Preset: %1").arg(name));
    return true;
}

bool MainWindow::applyNextPreset(int step) {
    const auto presets = tablePresets(currentTablePath_);
    if (presets.empty()) return false;
    int at = -1;
    for (size_t i = 0; i < presets.size(); ++i)
        if (QString::fromStdString(presets[i].name) == lastPreset_) at = static_cast<int>(i);
    const int n = static_cast<int>(presets.size());
    const int next = at < 0 ? (step > 0 ? 0 : n - 1) : ((at + step) % n + n) % n;
    return applyPreset(QString::fromStdString(presets[static_cast<size_t>(next)].name));
}

} // namespace ce::gui
