// The keyboard and screen-reader review (`gui_lifecycle_smoke --a11y`): in
// the main window's pages and the main dialogs, every control a keyboard
// reaches has a name a screen reader can say (its text, a buddy label, or an
// accessible name), and no two enabled actions of one window share a shortcut.
#include "gui/appearancefinder.hpp"
#include "gui/engine_windows.hpp"
#include "gui/gameprofiles.hpp"
#include "gui/moddingguide.hpp"
#include "gui/pointerscan_dialog.hpp"
#include "gui/settingsdialog.hpp"
#include <QAccessible>
#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractSlider>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QLineEdit>
#include <QListWidget>
#include <QTemporaryDir>
#include <QMap>
#include <QPlainTextEdit>
#include <QTextEdit>

namespace a11y_test {

static QString describe(QWidget* w) {
    QString path;
    for (QWidget* p = w; p; p = p->parentWidget())
        if (!p->objectName().isEmpty()) { path = p->objectName(); break; }
    QString near;
    if (auto* edit = qobject_cast<QLineEdit*>(w)) near = edit->placeholderText();
    if (auto* button = qobject_cast<QAbstractButton*>(w)) near = button->text();
    return QString("%1 %2 (in %3)%4").arg(w->metaObject()->className(), w->objectName(), path,
                                           near.isEmpty() ? QString() : " placeholder \"" + near + "\"");
}

// Controls reached by Tab that have no spoken name.
static QStringList unnamed(QWidget* window) {
    QStringList out;
    for (QWidget* w : window->findChildren<QWidget*>()) {
        if (!w->isVisibleTo(window) || !(w->focusPolicy() & Qt::TabFocus) || !w->isEnabled()) continue;
        const bool control = qobject_cast<QLineEdit*>(w) || qobject_cast<QComboBox*>(w) || qobject_cast<QAbstractSpinBox*>(w) ||
                             qobject_cast<QAbstractButton*>(w) || qobject_cast<QAbstractItemView*>(w) ||
                             qobject_cast<QAbstractSlider*>(w) || qobject_cast<QPlainTextEdit*>(w) || qobject_cast<QTextEdit*>(w);
        if (!control) continue;
        if (qobject_cast<QLineEdit*>(w) && qobject_cast<QAbstractSpinBox*>(w->parentWidget())) continue;   // the spin box's own edit
        if (qobject_cast<QLineEdit*>(w) && qobject_cast<QComboBox*>(w->parentWidget())) continue;
        QAccessibleInterface* face = QAccessible::queryAccessibleInterface(w);
        const QString name = face ? face->text(QAccessible::Name).trimmed() : QString();
        if (name.isEmpty()) out << describe(w);
    }
    return out;
}

// Shortcuts that two enabled actions of the same window share.
static QStringList clashes(QWidget* window) {
    QMap<QString, QStringList> byKey;
    for (QAction* a : window->findChildren<QAction*>()) {
        if (!a->isEnabled()) continue;
        for (const QKeySequence& key : a->shortcuts()) {
            if (key.isEmpty()) continue;
            const QString text = a->text().remove('&');
            if (!byKey[key.toString()].contains(text)) byKey[key.toString()] << text;
        }
    }
    QStringList out;
    for (auto it = byKey.begin(); it != byKey.end(); ++it)
        if (it.value().size() > 1) out << it.key() + ": " + it.value().join(" / ");
    return out;
}

// The Tab order: the controls in the order Tab visits them, where one is
// well above the one before it (the order jumps back up the window).
static QStringList tabJumps(QWidget* window) {
    QStringList out;
    QList<QWidget*> chain;
    QWidget* w = window;
    for (int guard = 0; guard < 2000; ++guard) {
        w = w->nextInFocusChain();
        if (!w || w == window) break;
        if (w->isVisibleTo(window) && w->isEnabled() && (w->focusPolicy() & Qt::TabFocus) && w->window() == window &&
            !(qobject_cast<QLineEdit*>(w) && (qobject_cast<QAbstractSpinBox*>(w->parentWidget()) || qobject_cast<QComboBox*>(w->parentWidget()))))
            chain << w;
    }
    for (int i = 1; i < chain.size(); ++i) {
        const QPoint a = chain[i - 1]->mapTo(window, QPoint(0, 0)), b = chain[i]->mapTo(window, QPoint(0, 0));
        // Up by more than a row, and not a move on to the next column to the
        // right (the sidebar, then the page).
        if (b.y() < a.y() - 24 && b.x() <= a.x() + 100)
            out << QString("%1 -> %2").arg(describe(chain[i - 1]), describe(chain[i]));
    }
    return out;
}

static int run() {
    int problems = 0;
    auto report = [&](const QString& where, QWidget* window) {
        window->resize(1280, 800);
        window->show();
        QApplication::processEvents();
        const QStringList names = unnamed(window), keys = clashes(window), jumps = tabJumps(window);
        for (const QString& j : jumps) std::printf("A11Y tab order jumps up: %s: %s\n", qPrintable(where), qPrintable(j));
        for (const QString& n : names) std::printf("A11Y unnamed: %s: %s\n", qPrintable(where), qPrintable(n));
        for (const QString& k : keys) std::printf("A11Y shortcut clash: %s: %s\n", qPrintable(where), qPrintable(k));
        problems += names.size() + keys.size() + jumps.size();
    };
    ce::gui::MainWindow main;
    for (const char* page : {"start", "game", "hunt", "pointers", "inspect", "lua", "classic"}) {
        main.showPage(page);
        report(QString("main window, page %1").arg(page), &main);
    }
    ce::gui::SettingsDialog settings;
    if (auto* nav = settings.findChild<QListWidget*>("settingsNav"))
        for (int row = 0; row < nav->count(); ++row) {
            nav->setCurrentRow(row);
            report("Settings, " + nav->item(row)->text(), &settings);
        }
    ce::os::LinuxProcessHandle self(getpid());
    QTemporaryDir profiles;
    ce::gui::AppearanceFinderWindow finder(&self);
    report("Appearance Finder", &finder);
    ce::gui::GameProfilesWindow gameProfiles(&self, profiles.path());
    report("Game Profiles", &gameProfiles);
    ce::gui::ModdingGuideWindow guide;
    report("Modding Guide", &guide);
    ce::gui::RenpyBrowserWindow renpy(&self);
    report("Ren'Py / Python browser", &renpy);
    ce::gui::LuaBrowserWindow luaBrowser(&self);
    report("LÖVE / Lua browser", &luaBrowser);
    ce::gui::PointerScanDialog pointers(&self);
    report("Pointer scan", &pointers);
    ce::gui::RpgMakerSaveWindow rpgmaker;
    report("RPG Maker save editor", &rpgmaker);
    ce::gui::GameMakerDataWindow gamemaker;
    report("GameMaker data", &gamemaker);
    std::printf("A11Y_RESULT problems=%d\n", problems);
    return problems ? 1 : 0;
}

}  // namespace a11y_test
