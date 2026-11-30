#pragma once
/// Modding Guide (Game Engines menu): core/modding_guide's sections (mod
/// loaders, asset tools, emulator texture packs, ROM patches) and Apply a
/// ROM Patch..., which writes a patched copy (core/rom_patch).

#include <QMainWindow>

class QLabel;
class QListWidget;
class QTextBrowser;

namespace ce::gui {

class ModdingGuideWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit ModdingGuideWindow(QWidget* parent = nullptr);

    /// Shows the section with this id ("unity", "rom-patches"); false when there is none.
    bool showSection(const QString& id);
    /// Applies `patch` to a copy of `rom` at `output`; the status line says what happened.
    bool applyPatch(const QString& rom, const QString& patch, const QString& output, bool ignoreSourceChecksum = false);

    QString text() const;
    QString statusText() const;

private:
    void applyPatchDialog();

    QListWidget* sections_;
    QTextBrowser* page_;
    QLabel* status_;
};

} // namespace ce::gui
