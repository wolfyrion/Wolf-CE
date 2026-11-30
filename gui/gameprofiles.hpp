#pragma once
/// Game Profiles (Game Engines menu): what Wolf CE knows about modding a
/// game's look (core/game_profile), the built-in profiles and the user's
/// folder, with Import... and Export... for sharing a profile file. The
/// attached game's profile is chosen first; Open Appearance Finder opens the
/// finder with it.

#include "core/game_profile.hpp"

#include <QMainWindow>

#include <vector>

class QLabel;
class QListWidget;
class QTextBrowser;

namespace ce { class ProcessHandle; }

namespace ce::gui {

class GameProfilesWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit GameProfilesWindow(ce::ProcessHandle* proc, const QString& folder, QWidget* parent = nullptr);

    /// Reads the profiles again (built-in and the folder's).
    void reload();
    /// Copies a profile file into the folder after checking it. False when
    /// it is not a profile (the status line says why).
    bool importFile(const QString& path);
    /// Writes the chosen profile to `path`.
    bool exportTo(const QString& path);
    /// A new profile for the open game, from the names of its files, saved
    /// to the folder and chosen. False without a game, or when it has one already.
    bool newFromGame();
    /// The chosen profile as text, for a message or a forum post.
    QString currentAsText() const;
    /// Checks and adds a profile someone sent as text.
    bool importText(const QString& text);
    /// Chooses the profile with this id; false when there is none.
    bool select(const QString& id);

    QListWidget* list() const { return list_; }
    QString detailsText() const;
    QString statusText() const;
    const ce::GameProfile* current() const;

signals:
    void openFinderRequested(const ce::GameProfile& profile);

private:
    void showCurrent();

    ce::ProcessHandle* proc_;
    QString folder_;
    std::vector<ce::GameProfile> profiles_;
    QListWidget* list_;
    QTextBrowser* details_;
    QLabel* status_;
};

} // namespace ce::gui
