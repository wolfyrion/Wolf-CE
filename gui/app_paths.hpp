#pragma once
/// Wolf CE's own folders: ~/.local/share/WolfCE (tables) and ~/.config/WolfCE
/// (autorun scripts; settings are ~/.config/WolfCE/WolfCE.conf), named after
/// the organization the application sets (tests set their own, so they never
/// touch the user's folders). migrateOldFolders() copies the tables, autorun
/// scripts and settings of the builds that were still called Cheat Engine.

#include <QProcessEnvironment>
#include <QString>

namespace ce::gui {

QString wolfDataFolder();     // created when missing
QString wolfConfigFolder();   // created when missing
QString wolfAutorunFolder();  // wolfConfigFolder() + "/autorun" (not created)
/// Once, before the first QSettings use: copies ~/.local/share/cecore/Cheat
/// Engine/tables, ~/.config/cecore/Cheat Engine/autorun and ~/.config/cecore/
/// Cheat Engine.conf to the Wolf CE folders when those do not exist yet, with
/// table paths in the settings pointed at the new tables folder. The old
/// folders stay as they are. Returns what was copied, for the log.
QString migrateOldFolders();
/// The environment for a game Wolf CE starts: its own, without the C++
/// library folder the AppImage puts first on LD_LIBRARY_PATH on an older
/// system (WOLFCE_BUNDLED_LIBSTDCXX, set by its AppRun). The game keeps the
/// system's library, as it would without Wolf CE.
QProcessEnvironment gameEnvironment(QProcessEnvironment env = QProcessEnvironment::systemEnvironment());

} // namespace ce::gui
