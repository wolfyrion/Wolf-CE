#pragma once
/// The keys Wolf CE gives to cheats by itself: ten "slots", 1 to 9 for
/// starred cheats and 0 for showing and hiding the overlay. Which keys they
/// are is a setting (Settings > Hotkeys, `hotkeys/cheatKeys`):
///
///   ctrl+alt+shift   Ctrl+Alt+Shift+0 to 9: three keys held, which no desktop
///                    and hardly any program uses (the default since 2.1.7)
///   ctrl+shift       Ctrl+Shift+0 to 9 (the default before)
///   ctrl+f           Ctrl+F1 to F9, and Ctrl+F10 for the overlay
///
/// A cheat's key stays an ordinary hotkey that "Hotkey..." changes; these
/// are only what is suggested and what the desktop is asked for in advance.

#include <QCoreApplication>
#include <QKeySequence>
#include <QSettings>
#include <QString>
#include <QStringList>

namespace ce::gui {

inline QStringList cheatKeySchemes() {
    return {QStringLiteral("ctrl+alt+shift"), QStringLiteral("ctrl+shift"), QStringLiteral("ctrl+f")};
}

inline QString cheatKeyScheme() {
    const QString chosen = QSettings().value(QStringLiteral("hotkeys/cheatKeys")).toString();
    return cheatKeySchemes().contains(chosen) ? chosen : cheatKeySchemes().first();
}

/// The key of `slot` (0 to 9) as Qt writes key sequences; "" outside that.
inline QString cheatKey(int slot, const QString& scheme) {
    if (slot < 0 || slot > 9) return {};
    if (scheme == QLatin1String("ctrl+shift")) return QStringLiteral("Ctrl+Shift+%1").arg(slot);
    if (scheme == QLatin1String("ctrl+f")) return QStringLiteral("Ctrl+F%1").arg(slot == 0 ? 10 : slot);
    return QStringLiteral("Ctrl+Alt+Shift+%1").arg(slot);
}
inline QString cheatKey(int slot) { return cheatKey(slot, cheatKeyScheme()); }

/// The slot `key` is in some scheme (and which), or -1.
inline int cheatKeySlot(const QString& key, QString* scheme = nullptr) {
    const QString wanted = QKeySequence(key).toString(QKeySequence::PortableText);
    if (wanted.isEmpty()) return -1;
    for (const QString& candidate : cheatKeySchemes())
        for (int slot = 0; slot <= 9; ++slot)
            if (QKeySequence(cheatKey(slot, candidate)).toString(QKeySequence::PortableText) == wanted) {
                if (scheme) *scheme = candidate;
                return slot;
            }
    return -1;
}

/// "Ctrl + Alt + Shift + 0 to 9", for labels.
inline QString cheatKeySchemeName(const QString& scheme) {
    if (scheme == QLatin1String("ctrl+shift")) return QCoreApplication::translate("ce::gui::CheatKeys", "Ctrl + Shift + 0 to 9");
    if (scheme == QLatin1String("ctrl+f")) return QCoreApplication::translate("ce::gui::CheatKeys", "Ctrl + F1 to F10");
    return QCoreApplication::translate("ce::gui::CheatKeys", "Ctrl + Alt + Shift + 0 to 9");
}

} // namespace ce::gui
