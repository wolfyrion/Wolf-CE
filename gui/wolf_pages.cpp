// Wolf CE's page-based window: a labeled sidebar and a stack of pages
// (Start, Game, Hunt a value, Pointers, Inspect, Lua studio, Classic). The
// pages drive the same scanner, table model and tools as the Classic page,
// which is the original window, so tables and scripts behave the same.
#include "core/game_profile.hpp"
#include "core/game_build.hpp"
#include "gui/app_paths.hpp"
#include "gui/mainwindow.hpp"
#include "gui/cheat_keys.hpp"
#include "gui/flow_layout.hpp"
#include "core/wce_file.hpp"
#include "gui/luaconsole.hpp"
#include "gui/mainwindow_internal.hpp"
#include "gui/memorybrowser.hpp"
#include <functional>
#include <QUrl>
#include <QFileDialog>
#include <QHash>
#include <QImageReader>
#include <QDesktopServices>
#include <QCheckBox>
#include <QSet>
#include <QDialog>
#include <QDialogButtonBox>
#include <QKeySequenceEdit>
#include <QClipboard>
#include <QDockWidget>
#include "gui/theme.hpp"
#include "platform/linux/game_detect.hpp"
#include "core/table_search.hpp"
#include "core/cheat_creator.hpp"
#include "gui/agent_panel.hpp"
#include "platform/linux/linux_process.hpp"
#include "scripting/table_check.hpp"

#include <QAbstractButton>
#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QMenuBar>
#include <QSignalBlocker>
#include <QProcess>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QScrollArea>
#include <QElapsedTimer>
#include <QPointer>
#include <QScrollBar>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QMenu>
#include <QCursor>
#include <QShortcut>
#include <QTimer>
#include <QToolButton>
#include <QMessageBox>
#include <QKeyEvent>
#include <QListWidget>
#include <QRegularExpression>
#include <QDateTime>
#include <QVBoxLayout>

#include <cmath>
#include <fstream>
#include <map>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace ce::gui {

namespace {

QColor accent() { return qApp->palette().color(QPalette::Link); }

// A small on/off switch button.
class Switch : public QAbstractButton {
public:
    explicit Switch(QWidget* parent = nullptr) : QAbstractButton(parent) {
        setCheckable(true);
        setCursor(Qt::PointingHandCursor);
        setFixedSize(34, 19);
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const QRectF r = rect().adjusted(1, 1, -1, -1);
        p.setPen(Qt::NoPen);
        p.setBrush(isChecked() ? accent() : palette().color(QPalette::Mid));
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2);
        const double k = r.height() - 4;
        p.setBrush(QColor("#f3e3e6"));
        p.drawEllipse(QRectF(isChecked() ? r.right() - k - 2 : r.left() + 2, r.top() + 2, k, k));
    }
};

// Line icons for cards and the sidebar, in a given color.
QPixmap lineIcon(const QString& kind, const QColor& color, int px = 18) {
    const int s = 64;
    QPixmap pm(s, s);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(color, 5.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.setBrush(Qt::NoBrush);
    if (kind == "shield") {
        QPainterPath path(QPointF(32, 8));
        path.lineTo(52, 16); path.cubicTo(52, 38, 44, 50, 32, 56); path.cubicTo(20, 50, 12, 38, 12, 16); path.closeSubpath();
        p.drawPath(path);
    } else if (kind == "bolt") {
        p.drawPolygon(QPolygonF({QPointF(36, 8), QPointF(16, 36), QPointF(30, 36), QPointF(26, 56), QPointF(48, 26), QPointF(34, 26)}));
    } else if (kind == "flame") {
        QPainterPath path(QPointF(32, 56));
        path.cubicTo(16, 56, 12, 40, 20, 30); path.cubicTo(22, 38, 28, 38, 28, 32);
        path.cubicTo(28, 22, 34, 14, 36, 8); path.cubicTo(48, 20, 52, 32, 48, 44); path.cubicTo(46, 52, 40, 56, 32, 56);
        p.drawPath(path);
    } else if (kind == "heart") {
        QPainterPath path(QPointF(32, 54));
        path.cubicTo(8, 38, 8, 16, 22, 14); path.cubicTo(28, 13, 31, 18, 32, 22);
        path.cubicTo(33, 18, 36, 13, 42, 14); path.cubicTo(56, 16, 56, 38, 32, 54);
        p.drawPath(path);
    } else if (kind == "coin") {
        p.drawEllipse(QPointF(32, 32), 22, 22);
        p.drawLine(QPointF(32, 20), QPointF(32, 44));
    } else if (kind == "eye") {
        QPainterPath path(QPointF(8, 32));
        path.cubicTo(20, 14, 44, 14, 56, 32); path.cubicTo(44, 50, 20, 50, 8, 32);
        p.drawPath(path);
        p.drawEllipse(QPointF(32, 32), 7, 7);
    } else if (kind == "map") {
        p.drawPolygon(QPolygonF({QPointF(8, 14), QPointF(24, 8), QPointF(40, 14), QPointF(56, 8), QPointF(56, 50), QPointF(40, 56), QPointF(24, 50), QPointF(8, 56)}));
        p.drawLine(QPointF(24, 8), QPointF(24, 50)); p.drawLine(QPointF(40, 14), QPointF(40, 56));
    } else if (kind == "game") {
        p.drawRoundedRect(QRectF(6, 18, 52, 30), 12, 12);
        p.drawLine(QPointF(18, 28), QPointF(18, 38)); p.drawLine(QPointF(13, 33), QPointF(23, 33));
        p.drawPoint(QPointF(44, 30)); p.drawPoint(QPointF(48, 36));
    } else if (kind == "home") {
        p.drawPolyline(QPolygonF({QPointF(8, 30), QPointF(32, 10), QPointF(56, 30)}));
        p.drawPolyline(QPolygonF({QPointF(16, 24), QPointF(16, 54), QPointF(48, 54), QPointF(48, 24)}));
    } else if (kind == "target") {
        p.drawEllipse(QPointF(32, 32), 22, 22); p.drawEllipse(QPointF(32, 32), 10, 10);
        p.drawPoint(QPointF(32, 32));
    } else if (kind == "wand") {
        p.drawLine(QPointF(12, 52), QPointF(42, 22));
        for (auto [x, y] : {std::pair{48.0, 10.0}, {54.0, 22.0}, {38.0, 8.0}}) p.drawPoint(QPointF(x, y));
    } else if (kind == "route") {
        p.drawEllipse(QPointF(16, 46), 6, 6); p.drawEllipse(QPointF(48, 18), 6, 6);
        QPainterPath path(QPointF(22, 46)); path.cubicTo(QPointF(44, 46), QPointF(20, 18), QPointF(42, 18)); p.drawPath(path);
    } else if (kind == "cpu") {
        p.drawRoundedRect(QRectF(16, 16, 32, 32), 4, 4); p.drawRect(QRectF(26, 26, 12, 12));
        for (double t : {24.0, 32.0, 40.0}) { p.drawLine(QPointF(t, 8), QPointF(t, 16)); p.drawLine(QPointF(t, 48), QPointF(t, 56));
                                             p.drawLine(QPointF(8, t), QPointF(16, t)); p.drawLine(QPointF(48, t), QPointF(56, t)); }
    } else if (kind == "terminal") {
        p.drawRoundedRect(QRectF(8, 12, 48, 40), 5, 5);
        p.drawPolyline(QPolygonF({QPointF(18, 26), QPointF(26, 32), QPointF(18, 38)})); p.drawLine(QPointF(30, 40), QPointF(44, 40));
    } else if (kind == "layout") {
        p.drawRoundedRect(QRectF(8, 10, 48, 44), 5, 5); p.drawLine(QPointF(8, 22), QPointF(56, 22)); p.drawLine(QPointF(24, 22), QPointF(24, 54));
    } else if (kind == "settings") {
        p.drawEllipse(QPointF(32, 32), 9, 9);
        for (int i = 0; i < 8; ++i) { const double a = i * M_PI / 4;
            p.drawLine(QPointF(32 + 15 * std::cos(a), 32 + 15 * std::sin(a)), QPointF(32 + 22 * std::cos(a), 32 + 22 * std::sin(a))); }
    } else if (kind == "gift") {
        p.drawRect(QRectF(10, 26, 44, 28)); p.drawRect(QRectF(6, 16, 52, 10));
        p.drawLine(QPointF(32, 16), QPointF(32, 54));
        QPainterPath bow(QPointF(32, 16)); bow.cubicTo(20, 2, 12, 12, 32, 16); bow.cubicTo(52, 12, 44, 2, 32, 16); p.drawPath(bow);
    } else if (kind == "trash") {
        p.drawLine(QPointF(10, 16), QPointF(54, 16)); p.drawLine(QPointF(24, 16), QPointF(26, 8)); p.drawLine(QPointF(26, 8), QPointF(38, 8));
        p.drawLine(QPointF(38, 8), QPointF(40, 16));
        p.drawPolyline(QPolygonF({QPointF(14, 16), QPointF(18, 56), QPointF(46, 56), QPointF(50, 16)}));
        p.drawLine(QPointF(27, 26), QPointF(28, 46)); p.drawLine(QPointF(37, 26), QPointF(36, 46));
    } else if (kind == "key") {
        p.drawEllipse(QPointF(20, 44), 11, 11);
        p.drawLine(QPointF(28, 36), QPointF(54, 10)); p.drawLine(QPointF(46, 18), QPointF(54, 26)); p.drawLine(QPointF(38, 26), QPointF(44, 32));
    } else if (kind == "sword") {
        p.drawLine(QPointF(54, 10), QPointF(24, 40)); p.drawLine(QPointF(16, 34), QPointF(30, 48));
        p.drawLine(QPointF(20, 44), QPointF(10, 54)); p.drawLine(QPointF(54, 10), QPointF(44, 12)); p.drawLine(QPointF(54, 10), QPointF(52, 20));
    } else if (kind == "clock") {
        p.drawEllipse(QPointF(32, 32), 23, 23);
        p.drawPolyline(QPolygonF({QPointF(32, 18), QPointF(32, 32), QPointF(42, 38)}));
    } else if (kind == "flask") {
        p.drawLine(QPointF(24, 8), QPointF(40, 8));
        p.drawPolyline(QPolygonF({QPointF(27, 8), QPointF(27, 24), QPointF(12, 52), QPointF(16, 56), QPointF(48, 56), QPointF(52, 52), QPointF(37, 24), QPointF(37, 8)}));
        p.drawLine(QPointF(20, 42), QPointF(44, 42));
    } else if (kind == "gem") {
        p.drawPolygon(QPolygonF({QPointF(20, 12), QPointF(44, 12), QPointF(56, 26), QPointF(32, 54), QPointF(8, 26)}));
        p.drawLine(QPointF(8, 26), QPointF(56, 26)); p.drawLine(QPointF(20, 12), QPointF(26, 26)); p.drawLine(QPointF(44, 12), QPointF(38, 26));
        p.drawLine(QPointF(26, 26), QPointF(32, 54)); p.drawLine(QPointF(38, 26), QPointF(32, 54));
    } else if (kind == "user") {
        p.drawEllipse(QPointF(32, 22), 11, 11);
        QPainterPath body(QPointF(10, 56)); body.cubicTo(10, 36, 54, 36, 54, 56); p.drawPath(body);
    } else if (kind == "play") {
        p.drawPolygon(QPolygonF({QPointF(20, 12), QPointF(50, 32), QPointF(20, 52)}));
    } else if (kind == "folder") {
        p.drawPolyline(QPolygonF({QPointF(8, 50), QPointF(8, 14), QPointF(26, 14), QPointF(32, 22), QPointF(56, 22), QPointF(56, 50), QPointF(8, 50)}));
    } else if (kind == "plus") {
        p.drawLine(QPointF(32, 12), QPointF(32, 52)); p.drawLine(QPointF(12, 32), QPointF(52, 32));
    } else if (kind == "save") {
        p.drawPolyline(QPolygonF({QPointF(10, 10), QPointF(44, 10), QPointF(54, 20), QPointF(54, 54), QPointF(10, 54), QPointF(10, 10)}));
        p.drawRect(QRectF(20, 36, 24, 18)); p.drawLine(QPointF(22, 10), QPointF(22, 22)); p.drawLine(QPointF(22, 22), QPointF(38, 22)); p.drawLine(QPointF(38, 22), QPointF(38, 10));
    } else if (kind == "search") {
        p.drawEllipse(QPointF(28, 28), 16, 16); p.drawLine(QPointF(40, 40), QPointF(54, 54));
    } else if (kind == "import") {   // an arrow into a tray
        p.drawLine(QPointF(32, 8), QPointF(32, 38)); p.drawPolyline(QPolygonF({QPointF(20, 28), QPointF(32, 40), QPointF(44, 28)}));
        p.drawPolyline(QPolygonF({QPointF(10, 40), QPointF(10, 54), QPointF(54, 54), QPointF(54, 40)}));
    } else if (kind == "export") {   // an arrow out of a tray
        p.drawLine(QPointF(32, 40), QPointF(32, 10)); p.drawPolyline(QPolygonF({QPointF(20, 20), QPointF(32, 8), QPointF(44, 20)}));
        p.drawPolyline(QPolygonF({QPointF(10, 40), QPointF(10, 54), QPointF(54, 54), QPointF(54, 40)}));
    } else if (kind == "help") {
        p.drawEllipse(QPointF(32, 32), 24, 24);
        QPainterPath q(QPointF(24, 26)); q.cubicTo(24, 14, 42, 14, 42, 25); q.cubicTo(42, 31, 32, 31, 32, 38); p.drawPath(q);
        p.drawPoint(QPointF(32, 46));
    } else if (kind == "exit") {   // a door and an arrow out
        p.drawPolyline(QPolygonF({QPointF(30, 10), QPointF(10, 10), QPointF(10, 54), QPointF(30, 54)}));
        p.drawLine(QPointF(24, 32), QPointF(54, 32)); p.drawPolyline(QPolygonF({QPointF(44, 22), QPointF(54, 32), QPointF(44, 42)}));
    } else if (kind == "book") {
        p.drawPolyline(QPolygonF({QPointF(32, 16), QPointF(10, 12), QPointF(10, 48), QPointF(32, 54), QPointF(54, 48), QPointF(54, 12), QPointF(32, 16)}));
        p.drawLine(QPointF(32, 16), QPointF(32, 54));
    } else if (kind == "pencil") {
        p.drawPolygon(QPolygonF({QPointF(12, 52), QPointF(14, 40), QPointF(42, 12), QPointF(52, 22), QPointF(24, 50)}));
        p.drawLine(QPointF(36, 18), QPointF(46, 28));
    } else if (kind == "list") {
        for (double y : {18.0, 32.0, 46.0}) { p.drawPoint(QPointF(12, y)); p.drawLine(QPointF(22, y), QPointF(54, y)); }
    } else if (kind == "share") {
        p.drawEllipse(QPointF(16, 32), 6, 6); p.drawEllipse(QPointF(48, 14), 6, 6); p.drawEllipse(QPointF(48, 50), 6, 6);
        p.drawLine(QPointF(22, 29), QPointF(42, 17)); p.drawLine(QPointF(22, 35), QPointF(42, 47));
    } else if (kind == "link") {   // two machines, connected
        p.drawRect(QRectF(8, 14, 20, 16)); p.drawRect(QRectF(36, 34, 20, 16)); p.drawPolyline(QPolygonF({QPointF(18, 30), QPointF(18, 42), QPointF(36, 42)}));
    } else if (kind == "close") {
        p.drawLine(QPointF(16, 16), QPointF(48, 48)); p.drawLine(QPointF(48, 16), QPointF(16, 48));
    } else if (kind == "info") {
        p.drawEllipse(QPointF(32, 32), 24, 24); p.drawLine(QPointF(32, 30), QPointF(32, 46)); p.drawPoint(QPointF(32, 20));
    } else {   // star
        QPolygonF star;
        for (int i = 0; i < 10; ++i) { const double a = -M_PI / 2 + i * M_PI / 5; const double r = i % 2 ? 10 : 24;
            star << QPointF(32 + r * std::cos(a), 32 + r * std::sin(a)); }
        p.drawPolygon(star);
    }
    p.end();
    return pm.scaled(px * 2, px * 2, Qt::KeepAspectRatio, Qt::SmoothTransformation).copy();
}

// A button's or a menu item's icon in the line style: the kind is kept on
// the object, so MainWindow::refreshLineIcons() can draw it again in the
// colours of another theme.
void applyLineIcon(QObject* target) {
    const QString kind = target->property("lineIcon").toString();
    if (kind.isEmpty()) return;
    if (auto* button = qobject_cast<QAbstractButton*>(target)) {
        button->ensurePolished();
        // The colour the style sheet gives the button's text (white on a primary button).
        QPixmap pm = lineIcon(kind, button->palette().color(button->isEnabled() ? QPalette::Active : QPalette::Disabled, QPalette::ButtonText), 16);
        pm.setDevicePixelRatio(2.0);
        button->setIcon(QIcon(pm));
    } else if (auto* action = qobject_cast<QAction*>(target)) {
        QIcon icon;
        QPixmap normal = lineIcon(kind, QApplication::palette().color(QPalette::Active, QPalette::WindowText), 16);
        QPixmap off = lineIcon(kind, QApplication::palette().color(QPalette::Disabled, QPalette::WindowText), 16);
        normal.setDevicePixelRatio(2.0); off.setDevicePixelRatio(2.0);
        icon.addPixmap(normal, QIcon::Normal); icon.addPixmap(off, QIcon::Disabled);
        action->setIcon(icon);
        action->setIconVisibleInMenu(true);
    }
}

QLabel* iconLabel(const QString& kind, const QColor& color, int px = 18) {
    auto* l = new QLabel;
    QPixmap pm = lineIcon(kind, color, px);
    pm.setDevicePixelRatio(2.0);
    l->setPixmap(pm);
    l->setFixedSize(px, px);
    return l;
}

// An icon for a cheat from words in its name.
QString cheatIcon(const QString& name) {
    const QString n = name.toLower();
    auto has = [&](std::initializer_list<const char*> words) {
        for (const char* w : words) if (n.contains(QLatin1String(w))) return true;
        return false;
    };
    // What a cheat does to things comes before what the things are.
    if (has({"remove all", "remove ", "delete", "clear "})) return "trash";
    if (has({"give all", "give ", "unlock", "add all", "receive"})) return "gift";
    if (has({"god", "invinc", "no damage", "no dead", "immortal", "armor", "armour", "defen"})) return "shield";
    if (has({"stamina", "energy", "speed", "fast", "mana"})) return "bolt";
    if (has({"damage", "kill", "attack", "exterminat", "multiplier", "strength"})) return "flame";
    if (has({"health", "hp", "life", "heal", "vitality", "blood"})) return "heart";
    if (has({"money", "gold", "coin", "echo", "souls", "cash", "item", "ammo", "arrow"})) return "coin";
    if (has({"hide", "silence", "invisible", "stealth"})) return "eye";
    if (has({"level", "stat", "attribute", "skill", "arcane", "endurance", "bloodtinge", "insight", "experience"})) return "user";
    if (has({"weapon", "sword", "blade", "saw", "axe", "gun", "pistol", "rifle", "cannon", "whip", "cane", "hammer", "spear"})) return "sword";
    if (has({"key", "badge", "quest"})) return "key";
    if (has({"time", "timer", "clock", "freeze", "cooldown", "day", "night"})) return "clock";
    if (has({"vial", "potion", "flask", "elixir", "pill", "antidote", "sedative", "consum", "pellet"})) return "flask";
    if (has({"gem", "stone", "shard", "chunk", "rock", "chalice", "material", "rune", "crystal"})) return "gem";
    if (has({"teleport", "coordinate", "position", "lamp", "travel", "map"})) return "map";
    return "wand";   // not a star: the star beside every cheat marks a favourite
}

// A page's content at most `maxWidth` wide, on the left beside the sidebar
// (the user's choice over centred): the title and first buttons stay in the
// same place on 1080p, 2K and 4K screens.
// The content is placed by hand on every resize, so it can neither drift
// to one side nor run past the edge.
class CenteredHost : public QWidget {
public:
    CenteredHost(QWidget* child, int maxWidth) : child_(child), max_(maxWidth) { child_->setParent(this); }
    /// Called with the width the child gets, when it changes.
    std::function<void(int)> onWidth;
    int childWidth() const { return std::min(width(), max_); }
    QSize sizeHint() const override { const QSize s = child_->sizeHint(); return {std::min(s.width(), max_), neededHeight()}; }
    QSize minimumSizeHint() const override {
        const QSize m = child_->minimumSizeHint();
        return {std::min(m.width(), max_), std::max(m.height(), neededHeight())};
    }
protected:
    bool event(QEvent* e) override {
        if (e->type() == QEvent::LayoutRequest) { updateGeometry(); place(); }
        return QWidget::event(e);
    }
    void resizeEvent(QResizeEvent* e) override {
        QWidget::resizeEvent(e);
        place();
        if (onWidth && e->oldSize().width() != e->size().width()) onWidth(childWidth());
    }
private:
    // The height the child needs at the width it gets: wrapped text (a
    // table's notes between its cheats) is taller in a narrow column than
    // its size hint says, and a page that asked for too little was squeezed
    // into the window with every row a few pixels high.
    int neededHeight() const {
        const int hint = child_->sizeHint().height();
        if (!child_->hasHeightForWidth() || width() <= 0) return hint;
        return std::max(hint, child_->heightForWidth(childWidth()));
    }
    void place() {
        const int width = std::max(std::min(this->width(), max_), std::min(child_->minimumSizeHint().width(), this->width()));
        child_->setGeometry(0, 0, width, height());   // left, beside the sidebar
    }
    QWidget* child_;
    int max_;
};

QFrame* card() {
    auto* f = new QFrame;
    f->setObjectName("wolfCard");
    return f;
}

// "God Mode (player)" -> "God Mode", "player".
std::pair<QString, QString> splitName(const QString& description) {
    QString d = description.trimmed();
    const int open = d.lastIndexOf('(');
    if (open > 0 && d.endsWith(')')) return {d.left(open).trimmed(), d.mid(open + 1, d.size() - open - 2).trimmed()};
    return {d, QString()};
}

} // namespace

// ── Cover art from the local Steam cache ──
QString MainWindow::steamCoverPath(const QString& appId) {
    if (appId.isEmpty()) return {};
    for (const QString& root : {QDir::homePath() + "/.local/share/Steam", QDir::homePath() + "/.steam/steam"}) {
        const QString cache = root + "/appcache/librarycache/";
        for (const QString& name : {appId + "/header.jpg", appId + "_header.jpg", appId + "/library_header.jpg",
                                    appId + "/library_hero.jpg", appId + "_library_hero.jpg"})
            if (QFileInfo::exists(cache + name)) return cache + name;
    }
    return {};
}

// A cover file as a picture: of an icon file with several sizes, the largest.
static QPixmap coverPixmapOf(const QString& path) {
    QImageReader reader(path);
    const int count = reader.imageCount();
    if (count <= 1) return QPixmap(path);
    QImage best;
    for (int i = 0; i < count && i < 32; ++i) {
        if (!reader.jumpToImage(i)) break;
        const QImage frame = reader.read();
        if (!frame.isNull() && frame.width() > best.width()) best = frame;
    }
    return best.isNull() ? QPixmap(path) : QPixmap::fromImage(best);
}

QString MainWindow::gameCoverPath(const QString& key) {
    if (key.startsWith("steam-")) return steamCoverPath(key.mid(6));
    QSettings s;
    const QString chosen = s.value("games/" + key + "/cover").toString();
    if (!chosen.isEmpty()) return QFileInfo::exists(chosen) ? chosen : QString();
    // Looked for once per start command: this runs with every refresh of Home.
    const QString command = s.value("games/" + key + "/seenCommand").toString();
    const QString dir = s.value("games/" + key + "/seenDir").toString();
    static QHash<QString, QString> found;
    const QString cacheKey = key + "\n" + command + "\n" + dir;
    if (auto it = found.constFind(cacheKey); it != found.constEnd()) return it.value();
    // The program's folder, the one above it, the folders the command names, where it ran.
    std::vector<std::string> folders;
    auto add = [&](const QString& path) {
        const std::string text = path.toStdString();
        if (!path.isEmpty() && QFileInfo(path).isDir() && std::find(folders.begin(), folders.end(), text) == folders.end()) folders.push_back(text);
    };
    const QStringList parts = QProcess::splitCommand(command);
    QString program;
    if (!parts.isEmpty()) {
        program = QFileInfo(parts.first()).fileName();
        add(QFileInfo(parts.first()).absolutePath());
        for (int i = 1; i < parts.size() && i < 32; ++i)
            if (parts[i].startsWith('/')) { add(parts[i]); add(QFileInfo(parts[i]).absolutePath()); }
        add(QFileInfo(QFileInfo(parts.first()).absolutePath()).absolutePath());
    }
    add(dir);
    if (program.isEmpty()) program = s.value("games/" + key + "/process").toString();
    const QString path = QString::fromStdString(ce::gameFolderPicture(folders, program.toStdString()));
    found.insert(cacheKey, path);
    return path;
}

void MainWindow::chooseGameCover(const QString& key, const QString& title) {
    const QString start = QSettings().value("games/" + key + "/seenDir", QDir::homePath()).toString();
    const QString path = QFileDialog::getOpenFileName(this, tr("A picture for %1").arg(title), start,
                                                      tr("Pictures (*.png *.jpg *.jpeg *.webp *.ico)"));
    if (path.isEmpty()) return;
    if (coverPixmapOf(path).isNull()) { statusBar()->showMessage(tr("That file is not a picture Wolf CE can show."), 6000); return; }
    QSettings().setValue("games/" + key + "/cover", path);
    gamesSignature_.clear();
    refreshStartPage();
}

void MainWindow::setLineIcon(QObject* target, const char* kind) {
    if (!target) return;
    target->setProperty("lineIcon", QString::fromLatin1(kind));
    applyLineIcon(target);
}

void MainWindow::refreshLineIcons() {
    for (QAction* action : findChildren<QAction*>()) applyLineIcon(action);
    for (QAbstractButton* button : findChildren<QAbstractButton*>()) applyLineIcon(button);
}

// ── The shell: sidebar and page stack ──
QWidget* MainWindow::buildPagedShell(QWidget* header, QWidget* classic) {
    auto* root = new QWidget;
    auto* h = new QHBoxLayout(root);
    h->setContentsMargins(0, 0, 0, 0);
    h->setSpacing(0);

    auto* nav = new QFrame;
    nav->setObjectName("wolfNav");
    auto* nv = new QVBoxLayout(nav);
    nv->setContentsMargins(6, 8, 6, 8);
    nv->setSpacing(2);
    if (brand_) nv->addWidget(brand_);   // the logo, top left
    pages_ = new QStackedWidget;
    pages_->setObjectName("wolfPages");

    auto addPage = [&](const QString& id, const QString& icon, const QString& title, QWidget* page) {
        pages_->addWidget(page);
        page->setObjectName("page-" + id);
        auto* b = new QToolButton;
        b->setObjectName("nav-" + id);
        b->setText(title);
        b->setCheckable(true);
        b->setAutoExclusive(true);
        b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        b->setProperty("wolfIcon", icon);
        connect(b, &QToolButton::clicked, this, [this, id]() { showPage(id); });
        // Alt+1 to Alt+7 go to the pages in sidebar order, from anywhere in the window.
        const int number = static_cast<int>(navButtons_.size()) + 1;
        if (number <= 9) {
            const QKeySequence key(QStringLiteral("Alt+%1").arg(number));
            auto* shortcut = new QShortcut(key, this);
            connect(shortcut, &QShortcut::activated, this, [this, id]() { showPage(id); });
            b->setToolTip(QStringLiteral("%1 (%2)").arg(title, key.toString(QKeySequence::NativeText)));
        }
        navButtons_[id] = b;
        nv->addWidget(b);
    };
    addPage("start", "home", tr("Home"), buildStartPage());
    addPage("game", "game", tr("Game"), buildGamePage());
    const int pageWidth = fontMetrics().averageCharWidth() * 150;
    addPage("hunt", "target", tr("Hunt a value"), new CenteredHost(buildHuntPage(), pageWidth));
    addPage("pointers", "route", tr("Pointers"), new CenteredHost(buildToolPage("pointers"), pageWidth));
    addPage("inspect", "cpu", tr("Inspect"), new CenteredHost(buildToolPage("inspect"), pageWidth));
    addPage("lua", "terminal", tr("Lua studio"), new CenteredHost(buildToolPage("lua"), pageWidth));
    // The table editor (the classic, Cheat Engine-like screen): opened from
    // the Game page and View > Table editor, not a sidebar page of its own.
    addPage("classic", "layout", tr("Table editor"), classic);
    // Back in the sidebar at the user's request (Edit table, View > Table
    // Editor and Ctrl+Shift+L open it too).
    nv->addStretch(1);

    pinnedTitle_ = new QLabel(tr("Watching"));
    auto* pinnedTitle = pinnedTitle_;
    pinnedTitle->setProperty("secondary", true);
    pinnedBox_ = new QVBoxLayout;
    pinnedBox_->setSpacing(2);
    nv->addWidget(pinnedTitle);
    nv->addLayout(pinnedBox_);
    pinnedHint_ = new QLabel(tr("Values you Watch on the Game page show here"));
    pinnedHint_->setProperty("secondary", true);
    pinnedHint_->setWordWrap(true);
    nv->addWidget(pinnedHint_);
    pinnedTitle_->setVisible(false);   // shown once something is pinned
    pinnedHint_->setVisible(false);
    nv->addSpacing(8);
    // Off: Home, Game and Hunt a value only (simple mode). On: everything.
    advancedSwitch_ = new Switch;
    advancedSwitch_->setObjectName("nav-advanced");
    advancedSwitch_->setAccessibleName(tr("Advanced"));
    advancedSwitch_->setFocusPolicy(Qt::TabFocus);
    advancedSwitch_->setToolTip(tr("Show every page and menu: pointers, the debugger, Lua, the table editor"));
    advancedSwitch_->setChecked(!QSettings().value("ui/simple", false).toBool());
    connect(advancedSwitch_, &QAbstractButton::toggled, this, [this](bool on) { setSimpleMode(!on); });
    {
        auto* row = new QHBoxLayout;
        row->setContentsMargins(8, 0, 4, 0);
        auto* label = new QLabel(tr("Advanced"));
        label->setProperty("secondary", true);
        label->setToolTip(advancedSwitch_->toolTip());
        row->addWidget(label, 1);
        row->addWidget(advancedSwitch_);
        nv->addLayout(row);
        nv->addSpacing(4);
    }
    auto* settings = new QToolButton;
    settings->setObjectName("nav-settings");
    settings->setText(tr("Settings"));
    settings->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    settings->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    settings->setProperty("wolfIcon", QStringLiteral("settings"));
    connect(settings, &QToolButton::clicked, this, [this]() { openSettingsDialog(); });
    auto* settingsKey = new QShortcut(QKeySequence(QStringLiteral("Ctrl+,")), this);
    connect(settingsKey, &QShortcut::activated, this, [this]() { openSettingsDialog(); });
    settings->setToolTip(tr("Settings (%1)").arg(QKeySequence(QStringLiteral("Ctrl+,")).toString(QKeySequence::NativeText)));
    nv->addWidget(settings);
    navButtons_["settings"] = settings;
    nav->setFixedWidth(std::max(150, fontMetrics().horizontalAdvance(tr("Hunt a value")) + 64));

    auto* right = new QWidget;
    auto* rv = new QVBoxLayout(right);
    rv->setContentsMargins(0, 0, 0, 0);
    rv->setSpacing(0);
    rv->addWidget(header);
    rv->addWidget(pages_, 1);

    h->addWidget(nav);
    h->addWidget(right, 1);

    auto restyle = [this, nav]() {
        const QColor text = palette().color(QPalette::WindowText);
        const QColor sub = palette().color(QPalette::PlaceholderText);
        for (auto& [id, b] : navButtons_) {
            const bool on = b->isChecked();
            QPixmap pm = lineIcon(b->property("wolfIcon").toString(), on ? accent() : sub, 18);
            pm.setDevicePixelRatio(2.0);
            b->setIcon(QIcon(pm));
        }
        // Lines between surfaces: a quiet step from the window colour, not Qt's
        // default mid grey (which is bright on the dark themes).
        const QColor window = palette().color(QPalette::Window);
        auto toward = [](const QColor& a, const QColor& b, double t) {
            return QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t), int(a.blue() + (b.blue() - a.blue()) * t));
        };
        const QString line = toward(window, text, 0.16).name();
        nav->setStyleSheet(QString(
            "QFrame#wolfNav { background: palette(base); border-right: 1px solid %3; }"
            "QFrame#wolfNav QToolButton { border: none; background: transparent; border-radius: 7px; padding: 6px 8px; text-align: left; color: %1; }"
            "QFrame#wolfNav QToolButton:hover { background: palette(alternate-base); }"
            "QFrame#wolfNav QToolButton:checked { background: palette(highlight); color: %2; }")
            .arg(sub.name(), text.name(), line));
        // Cards on the pages.
        pages_->setStyleSheet(QString(
            "QFrame#wolfCard { background: palette(alternate-base); border: 1px solid %4; border-radius: 10px; }"
            "QFrame#wolfCard:hover { border-color: %1; }"
            "QFrame#wolfCard QLabel { background: transparent; }"
            "QLabel[cardTitle=\"true\"] { font-weight: 600; }"
            "QLabel#pageTitle { font-size: %2pt; font-weight: 600; }"
            "QToolButton#pinButton { border: none; background: transparent; color: palette(placeholder-text); padding: 2px 4px; }"
            "QToolButton#pinButton:hover { color: %1; }"
            "QToolButton#favoriteStar { border: none; background: transparent; color: palette(placeholder-text); "
            "padding: 0 2px; font-size: %3pt; min-width: 0; min-height: 0; }"
            "QToolButton#favoriteStar:hover, QToolButton#favoriteStar:checked { color: %1; }"
            "QPushButton#valueButton { border: none; background: transparent; text-align: left; padding: 2px 0; }"
            "QPushButton#valueButton:hover { color: %1; }")
            .arg(accent().name()).arg(QApplication::font().pointSizeF() * 1.35, 0, 'f', 1)
            .arg(QApplication::font().pointSizeF() * 1.3, 0, 'f', 1).arg(line));
    };
    for (auto& [id, b] : navButtons_) connect(b, &QToolButton::toggled, this, restyle);
    restyle();
    onApplicationPaletteChange(this, restyle);
    onApplicationPaletteChange(this, [this]() { refreshLineIcons(); });

    auto* pinTimer = new QTimer(this);
    connect(pinTimer, &QTimer::timeout, this, &MainWindow::updatePinned);
    pinTimer->start(500);
    auto* stateTimer = new QTimer(this);
    connect(stateTimer, &QTimer::timeout, this, &MainWindow::updateGameState);
    stateTimer->start(2000);

    showPage(QSettings().value("ui/startInEditor", false).toBool() ? "classic" : process_ ? "game" : "start");
    startAutomation();
    applySimpleMode();
    return root;
}

void MainWindow::setSimpleMode(bool on) {
    QSettings().setValue("ui/simple", on);
    applySimpleMode();
}

// Simple mode hides the pages and menus for making cheats; the ones for
// using them stay. Nothing is turned off: Edit table on the Game page and
// the search (Ctrl+K) still reach everything.
void MainWindow::applySimpleMode() {
    const bool simple = QSettings().value("ui/simple", false).toBool();
    for (const char* id : {"pointers", "inspect", "lua", "classic"})
        if (auto it = navButtons_.find(id); it != navButtons_.end()) it->second->setVisible(!simple);
    for (QAction* top : menuBar()->actions())
        if (top->property("advancedOnly").toBool()) {
            top->setVisible(!simple);
            // A hidden menu takes its shortcuts with it (Ctrl+O): the window
            // holds those actions too, so the keys work in simple mode.
            if (!top->property("shortcutsKept").toBool() && top->menu()) {
                top->setProperty("shortcutsKept", true);
                std::function<void(QMenu*)> keep = [&](QMenu* menu) {
                    for (QAction* action : menu->actions()) {
                        if (action->menu()) keep(action->menu());
                        else if (!action->shortcut().isEmpty()) addAction(action);
                    }
                };
                keep(top->menu());
            }
        }
    if (simpleModeAction_ && simpleModeAction_->isChecked() != simple) {
        const QSignalBlocker block(simpleModeAction_);
        simpleModeAction_->setChecked(simple);
    }
    if (advancedSwitch_ && advancedSwitch_->isChecked() == simple) {
        const QSignalBlocker block(advancedSwitch_);
        advancedSwitch_->setChecked(!simple);
    }
    if (simpleOffer_) simpleOffer_->setVisible(!QSettings().contains("ui/simple"));
    // A hidden page is left for Home.
    if (simple && QStringList({"pointers", "inspect", "lua"}).contains(currentPageId())) showPage(process_ ? "game" : "start");
}

void MainWindow::showPage(const QString& id) {
    if (!pages_) return;
    QWidget* page = pages_->findChild<QWidget*>("page-" + id, Qt::FindDirectChildrenOnly);
    if (!page) return;
    pages_->setCurrentWidget(page);
    if (auto it = navButtons_.find(id); it != navButtons_.end() && it->second->isCheckable()) it->second->setChecked(true);
    if (id == "start") refreshStartPage();
    if (id == "game") rebuildGamePage();
    if (id == "hunt") refreshHuntResults();
    if (id == "lua") hostLuaConsole();
}

QString MainWindow::currentPageId() const {
    if (!pages_ || !pages_->currentWidget()) return {};
    return pages_->currentWidget()->objectName().mid(5);
}

// ── Start ──
QWidget* MainWindow::buildStartPage() {
    auto* scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* page = new QWidget;
    auto* v = new QVBoxLayout(page);
    v->setContentsMargins(18, 14, 18, 14);
    v->setSpacing(10);
    auto* title = new QLabel(tr("Pick a game"));
    title->setObjectName("pageTitle");
    auto* sub = new QLabel(tr("Running games are found automatically. Steam and Proton games show by name."));
    sub->setProperty("secondary", true);
    v->addWidget(title);
    v->addWidget(sub);
    // Asked once, on a new installation: simple mode or everything.
    simpleOffer_ = card();
    {
        auto* row = new QHBoxLayout(simpleOffer_);
        auto* text = new QLabel(tr("New to this? Simple mode shows only what you need to use cheats: your games, their cheats and a value search. "
                                   "The Advanced switch in the sidebar brings everything back."));
        text->setWordWrap(true);
        auto* yes = new QPushButton(tr("Use simple mode"));
        setLineIcon(yes, "wand");
        yes->setProperty("primary", true);
        auto* no = new QPushButton(tr("Show everything"));
        connect(yes, &QPushButton::clicked, this, [this]() { setSimpleMode(true); });
        connect(no, &QPushButton::clicked, this, [this]() { setSimpleMode(false); });
        row->addWidget(text, 1);
        row->addWidget(yes);
        row->addWidget(no);
    }
    simpleOffer_->setVisible(!QSettings().contains("ui/simple"));
    v->addWidget(simpleOffer_);

    auto section = [&](const QString& icon, const QString& text) {
        auto* row = new QHBoxLayout;
        row->addWidget(iconLabel(icon, accent(), 16));
        auto* l = new QLabel(text);
        l->setProperty("cardTitle", true);
        row->addWidget(l);
        row->addStretch();
        v->addSpacing(6);
        v->addLayout(row);
    };
    section("game", tr("Running now"));
    runningGrid_ = new QGridLayout;
    runningGrid_->setSpacing(8);
    for (int c = 0; c < 3; ++c) runningGrid_->setColumnStretch(c, 1);   // cards, not full-width bars
    v->addLayout(runningGrid_);
    // Games used before that are not running: one click starts a Steam game
    // and Wolf CE attaches and loads its table when it is up.
    gamesSection_ = new QWidget;
    {
        auto* gv = new QVBoxLayout(gamesSection_);
        gv->setContentsMargins(0, 6, 0, 0);
        gv->setSpacing(10);
        auto* row = new QHBoxLayout;
        row->addWidget(iconLabel("star", accent(), 16));
        auto* l = new QLabel(tr("Your games"));
        l->setProperty("cardTitle", true);
        row->addWidget(l);
        row->addStretch();
        // With more than six games: a search, and a button for all of them.
        gamesSearch_ = new QLineEdit;
        gamesSearch_->setPlaceholderText(tr("Search your games..."));
        gamesSearch_->setAccessibleName(tr("Search your games"));
        gamesSearch_->setClearButtonEnabled(true);
        gamesSearch_->setMaximumWidth(fontMetrics().averageCharWidth() * 36);
        gamesSearch_->setVisible(false);
        connect(gamesSearch_, &QLineEdit::textChanged, this, [this]() { gamesSignature_.clear(); runningSignature_.clear(); refreshStartPage(); });
        gamesMore_ = new QPushButton;
        gamesMore_->setVisible(false);
        connect(gamesMore_, &QPushButton::clicked, this, [this]() {
            showAllGames_ = !showAllGames_;
            gamesSignature_.clear(); runningSignature_.clear();
            refreshStartPage();
        });
        row->addWidget(gamesSearch_);
        row->addWidget(gamesMore_);
        gv->addLayout(row);
        gamesGrid_ = new QGridLayout;
        gamesGrid_->setSpacing(8);
        for (int c = 0; c < 3; ++c) gamesGrid_->setColumnStretch(c, 1);
        gv->addLayout(gamesGrid_);
    }
    gamesSection_->setVisible(false);
    v->addWidget(gamesSection_);
    // One list: the tables folder and the tables opened from elsewhere,
    // recently used first (the old "Recent cheat tables" repeated them).
    section("layout", tr("Your tables"));
    {
        // A picker, not a list: the page stays the same size with 5 tables or
        // 500. The field opens a floating search popup; + imports, - removes
        // the selected table; the last five used are one click away.
        auto* head = new QHBoxLayout;
        head->setSpacing(6);
        tablePicker_ = new QPushButton;
        tablePicker_->setObjectName("tablePicker");
        tablePicker_->setStyleSheet("QPushButton#tablePicker { text-align: left; padding: 6px 10px; }");
        tablePicker_->setToolTip(tr("Search your tables and open one"));
        connect(tablePicker_, &QPushButton::clicked, this, &MainWindow::openTablePicker);
        // Says what it does: a bare "+" was not found when looking for import.
        auto* add = new QPushButton(tr("+ Import"));
        add->setObjectName("importTables");
        add->setToolTip(tr("Copy cheat tables (.CT, .wce, ...) into your tables folder"));
        connect(add, &QPushButton::clicked, this, [this]() { importTablesInteractive(); });
        auto* remove = new QPushButton(QStringLiteral("\u2212"));
        remove->setToolTip(tr("Remove the selected table from your tables"));
        connect(remove, &QPushButton::clicked, this, &MainWindow::removeSelectedTable);
        remove->setFixedWidth(tablePicker_->sizeHint().height() + 12);
        yourTablesCount_ = new QLabel;
        yourTablesCount_->setProperty("secondary", true);
        auto* folder = new QPushButton(tr("Open tables folder"));
        setLineIcon(folder, "folder");
        connect(folder, &QPushButton::clicked, this, []() { QDesktopServices::openUrl(QUrl::fromLocalFile(tablesFolder())); });
        head->addWidget(tablePicker_, 1);
        head->addWidget(add);
        head->addWidget(remove);
        head->addWidget(yourTablesCount_);
        head->addWidget(folder);
        v->addLayout(head);
        auto* recentTitle = new QLabel(tr("Recently used"));
        recentTitle->setProperty("secondary", true);
        v->addWidget(recentTitle);
        yourTablesBox_ = new QHBoxLayout;
        yourTablesBox_->setSpacing(6);
        v->addLayout(yourTablesBox_);
        tableCheckTimer_ = new QTimer(this);
        tableCheckTimer_->setInterval(30);
        connect(tableCheckTimer_, &QTimer::timeout, this, &MainWindow::checkNextTable);
    }
    section("eye", tr("Automation"));
    {
        // One line saying what is on; Change... opens the switches.
        auto* summaryRow = new QHBoxLayout;
        automationSummary_ = new QLabel;
        automationSummary_->setProperty("secondary", true);
        auto* changeAutomation = new QPushButton(tr("Change..."));
        summaryRow->addWidget(automationSummary_);
        summaryRow->addWidget(changeAutomation);
        summaryRow->addStretch(1);   // the button stays beside the summary
        v->addLayout(summaryRow);
        auto* boxWidget = new QWidget;
        auto* box = new QVBoxLayout(boxWidget);
        box->setContentsMargins(0, 0, 0, 0);
        box->setSpacing(4);
        boxWidget->setVisible(false);
        connect(changeAutomation, &QPushButton::clicked, this, [boxWidget, changeAutomation]() {
            boxWidget->setVisible(!boxWidget->isVisible());
            changeAutomation->setText(boxWidget->isVisible() ? QObject::tr("Done") : QObject::tr("Change..."));
        });
        auto* tray = new QCheckBox(tr("Keep Wolf CE running in the system tray when the window is closed"));
        tray->setChecked(QSettings().value("auto/tray", false).toBool());
        connect(tray, &QCheckBox::toggled, this, [this](bool on) { setTrayEnabled(on); });
        auto* login = new QCheckBox(tr("Start Wolf CE in the tray when I log in"));
        login->setChecked(startsAtLogin());
        connect(login, &QCheckBox::toggled, this, [this, tray](bool on) {
            setStartAtLogin(on);
            if (on && !tray->isChecked()) tray->setChecked(true);
        });
        auto* watch = new QCheckBox(tr("Watch for my games: attach and load their table when they start"));
        watch->setChecked(QSettings().value("auto/watch", false).toBool());
        connect(watch, &QCheckBox::toggled, this, [](bool on) { QSettings().setValue("auto/watch", on); });
        auto* hint = new QLabel(tr("A game is yours once you have used a table with it. Tables you trust also get your cheats back. "
                                   "For Steam games without extra permissions, use the launch option:  %1 --launch %command%")
                                    .arg(launcherPath()));
        hint->setProperty("secondary", true);
        hint->setWordWrap(true);
        hint->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto* editorFirst = new QCheckBox(tr("Open the table editor when Wolf CE starts (the classic layout)"));
        editorFirst->setChecked(QSettings().value("ui/startInEditor", false).toBool());
        connect(editorFirst, &QCheckBox::toggled, this, [](bool on) { QSettings().setValue("ui/startInEditor", on); });
        for (auto* check : {tray, login, watch})
            connect(check, &QCheckBox::toggled, this, [this]() { updateAutomationSummary(); });
        box->addWidget(tray);
        box->addWidget(login);
        box->addWidget(watch);
        box->addWidget(editorFirst);
        box->addWidget(hint);
        v->addWidget(boxWidget);
    }
    updateAutomationSummary();
    section("bolt", tr("Quick start"));
    auto* quick = new QHBoxLayout;
    auto addQuick = [&](const QString& text, const char* icon, std::function<void()> run) {
        auto* b = new QPushButton(text);
        setLineIcon(b, icon);
        connect(b, &QPushButton::clicked, this, run);
        quick->addWidget(b);
    };
    addQuick(tr("Load a table..."), "folder", [this]() { onLoadTable(); });
    addQuick(tr("All processes..."), "list", [this]() { onOpenProcess(); });
    addQuick(tr("Tutorial game"), "book", [this]() {
        for (const auto& [label, action] : commandList())
            if (label.contains("Wolf CE Tutorial...")) { action->trigger(); return; }
    });
    addQuick(tr("Table editor"), "layout", [this]() { showPage("classic"); });
    quick->addStretch();
    v->addLayout(quick);
    v->addStretch(1);
    // Centred with a maximum width: the same look in a small window and on a
    // wide monitor (buttons and cards do not stretch across 2000 pixels).
    scroll->setWidget(new CenteredHost(page, fontMetrics().averageCharWidth() * 150));

    auto* timer = new QTimer(scroll);
    connect(timer, &QTimer::timeout, this, [this]() { if (currentPageId() == "start") refreshStartPage(); });
    timer->start(3000);
    return scroll;
}

static void clearLayout(QLayout* layout) {
    while (auto* item = layout->takeAt(0)) {
        // Hidden now, deleted later: an old row must not show beside its
        // replacement until the event loop runs.
        if (auto* w = item->widget()) { w->hide(); w->deleteLater(); }
        else if (auto* l = item->layout()) { clearLayout(l); }
        delete item;
    }
}

void MainWindow::refreshStartPage() {
    if (!runningGrid_) return;
    // Running games: own processes with a Steam, Proton or Wine environment,
    // one per game (the largest process, usually the game itself).
    // Native games count when a table in the tables folder names them.
    struct Running { pid_t pid; QString name; ce::os::GameInfo game; uint64_t rss; QString table; };
    static QHash<int, QString> nativeChecked;   // pid to name|table, looked up once

    std::map<std::string, Running> games;
    os::LinuxProcessEnumerator enumerator;
    const uid_t me = geteuid();
    for (const auto& p : enumerator.list()) {
        struct stat st{};
        if (::stat(("/proc/" + std::to_string(p.pid)).c_str(), &st) != 0 || st.st_uid != me) continue;
        std::ifstream statm("/proc/" + std::to_string(p.pid) + "/statm");
        unsigned long size = 0, resident = 0;
        statm >> size >> resident;
        const uint64_t rss = (uint64_t)resident * (uint64_t)sysconf(_SC_PAGESIZE);
        if (rss < (64u << 20)) continue;   // launchers and helpers, not the game
        const QString pname = QString::fromStdString(p.name);
        if (ce::isGameHelperProcess(p.name)) continue;   // a crash reporter or Proton helper, not the game
        auto game = ce::os::detectGame(p.pid);
        QString table;
        if (!game) {
            auto checked = nativeChecked.find(p.pid);
            if (checked == nativeChecked.end() || !checked->startsWith(pname + "|"))
                checked = nativeChecked.insert(p.pid, pname + "|" + tableNamingProcess(pname));
            table = checked->section('|', 1);
            if (table.isEmpty()) continue;
            game = ce::os::GameInfo{};
        }
        const std::string key = !game->appId.empty() ? game->appId : !game->prefix.empty() ? game->prefix : "exe-" + p.name;
        auto it = games.find(key);
        if (it == games.end() || rss > it->second.rss) games[key] = {p.pid, pname, *game, rss, table};
    }
    QString signature;
    QStringList runningKeys;
    for (const auto& [key, r] : games) {
        signature += QString::number(r.pid) + ",";
        runningKeys << (!r.game.appId.empty() ? "steam-" + QString::fromStdString(r.game.appId) : "exe-" + r.name.toLower());
    }
    refreshYourGames(runningKeys);
    if (signature == runningSignature_ && runningGrid_->count() > 0) { refreshRecentTables(); refreshYourTables(); return; }
    runningSignature_ = signature;
    clearLayout(runningGrid_);
    int column = 0, row = 0;
    const int columns = 3;
    auto place = [&](QWidget* w) {
        // Three equal columns, whatever the cards hold.
        w->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        w->setMinimumWidth(fontMetrics().averageCharWidth() * 28);
        runningGrid_->addWidget(w, row, column);
        if (++column == columns) { column = 0; ++row; }
    };
    for (const auto& [key, r] : games) {
        auto* c = card();
        c->setCursor(Qt::PointingHandCursor);
        auto* cv = new QVBoxLayout(c);
        const QString coverPath = steamCoverPath(QString::fromStdString(r.game.appId));
        QLabel* cover = coverPath.isEmpty() ? iconLabel("game", palette().color(QPalette::PlaceholderText), 40) : new QLabel;
        cover->setFixedHeight(64);
        cover->setAlignment(Qt::AlignCenter);
        if (!coverPath.isEmpty()) cover->setPixmap(QPixmap(coverPath).scaledToHeight(64, Qt::SmoothTransformation));
        cv->addWidget(cover, 0, coverPath.isEmpty() ? Qt::AlignHCenter : Qt::Alignment());
        auto* name = new QLabel(r.game.title.empty() ? r.name : QString::fromStdString(r.game.title));
        name->setProperty("cardTitle", true);
        cv->addWidget(name);
        const QString label = r.game.label().empty() ? tr("Native · %1").arg(QFileInfo(r.table).completeBaseName())
                                                     : QString::fromStdString(r.game.label());
        auto* meta = new QLabel(label + "  ·  " + r.name + "  ·  " + formatByteSize(r.rss));
        meta->setProperty("secondary", true);
        cv->addWidget(meta);
        auto* open = new QPushButton(tr("Attach"));
        open->setProperty("primary", true);
        const pid_t pid = r.pid;
        const QString pname = r.name;
        connect(open, &QPushButton::clicked, this, [this, pid, pname]() { attachToPid(pid, pname); showPage("game"); });
        cv->addWidget(open);
        place(c);
    }
    auto* all = card();
    auto* av = new QVBoxLayout(all);
    av->addStretch();
    auto* allBtn = new QPushButton(tr("All processes...  Ctrl+O"));
    setLineIcon(allBtn, "list");
    connect(allBtn, &QPushButton::clicked, this, &MainWindow::onOpenProcess);
    av->addWidget(allBtn);
    auto* note = new QLabel(games.empty() ? tr("No game is running: Steam, Proton and Wine games, and games a table in your tables folder names.") : tr("Native games and everything else."));
    note->setProperty("secondary", true);
    note->setWordWrap(true);
    av->addWidget(note);
    av->addStretch();
    place(all);
    refreshRecentTables();
    refreshYourTables();
    // The rebuilt cards come last in the Tab order: put the page back in reading order once laid out.
    QTimer::singleShot(0, this, [this]() {
        if (pages_) tabInReadingOrder(pages_->findChild<QWidget*>("page-start", Qt::FindDirectChildrenOnly));
    });
}

// "3 days ago" for a time in seconds since the epoch.
static QString agoText(qint64 when) {
    const qint64 seconds = QDateTime::currentSecsSinceEpoch() - when;
    if (when <= 0) return {};
    if (seconds < 3600) return QObject::tr("just now");
    if (seconds < 86400) return QObject::tr("%n hour(s) ago", nullptr, (int)(seconds / 3600));
    if (seconds < 86400 * 60) return QObject::tr("%n day(s) ago", nullptr, (int)(seconds / 86400));
    return QDateTime::fromSecsSinceEpoch(when).date().toString(Qt::ISODate);
}

// Home > Your games: the games a table was used with, most recent first,
// without the ones running now (those are under Running now).
void MainWindow::refreshYourGames(const QStringList& runningKeys) {
    if (!gamesGrid_) return;
    struct Known { QString key, name, table; qint64 when; };
    QList<Known> known;
    QSettings s;
    s.beginGroup("games");
    const QStringList keys = s.childGroups();
    s.endGroup();
    for (const QString& key : keys) {
        if (runningKeys.contains(key)) continue;
        const QString table = s.value("games/" + key + "/table").toString();
        if (table.isEmpty() || !QFileInfo::exists(table)) continue;
        QString name = s.value("games/" + key + "/name").toString();
        if (name.isEmpty() && key.startsWith("steam-"))
            name = QString::fromStdString(ce::os::steamGameName(key.mid(6).toStdString()));
        if (name.isEmpty()) name = s.value("games/" + key + "/process").toString();
        if (name.isEmpty()) name = key.startsWith("exe-") ? key.mid(4) : QFileInfo(table).completeBaseName();
        qint64 when = s.value("games/" + key + "/lastPlayed", 0).toLongLong();
        if (when <= 0) when = tableLastUsed(table);
        known.append({key, name, table, when});
    }
    std::sort(known.begin(), known.end(), [](const Known& a, const Known& b) { return a.when != b.when ? a.when > b.when : a.name < b.name; });
    // Six most recent; all of them (sixty at most) on request; a search over every one.
    const int total = known.size();
    const QString filter = gamesSearch_ ? gamesSearch_->text().trimmed() : QString();
    if (!filter.isEmpty())
        known.erase(std::remove_if(known.begin(), known.end(), [&](const Known& g) {
            return !g.name.contains(filter, Qt::CaseInsensitive) && !QFileInfo(g.table).completeBaseName().contains(filter, Qt::CaseInsensitive);
        }), known.end());
    const int limit = !filter.isEmpty() || showAllGames_ ? 60 : 6;
    if (known.size() > limit) known.resize(limit);
    if (gamesSearch_) gamesSearch_->setVisible(total > 6);
    if (gamesMore_) {
        gamesMore_->setVisible(total > 6 && filter.isEmpty());
        gamesMore_->setText(showAllGames_ ? tr("Show the last six") : tr("Show all %1").arg(total));
    }
    QString signature = wantedGameKey_ + "#" + filter + "#" + QString::number(limit) + "#";
    for (const Known& g : known)
        signature += g.key + "@" + QString::number(g.when / 3600) + "|" + g.table + "|" + s.value("games/" + g.key + "/command").toString() + ",";
    if (signature == gamesSignature_) return;
    gamesSignature_ = signature;
    clearLayout(gamesGrid_);
    gamesSection_->setVisible(total > 0);
    int index = 0;
    for (const Known& g : known) {
        auto* c = card();
        auto* cv = new QVBoxLayout(c);
        const bool steam = g.key.startsWith("steam-");
        QString coverPath = gameCoverPath(g.key);
        QPixmap coverPixmap = coverPath.isEmpty() ? QPixmap() : coverPixmapOf(coverPath);
        if (coverPixmap.isNull()) coverPath.clear();   // a file that is no picture after all
        QLabel* cover = coverPath.isEmpty() ? iconLabel("game", palette().color(QPalette::PlaceholderText), 40) : new QLabel;
        cover->setFixedHeight(64);
        cover->setAlignment(Qt::AlignCenter);
        if (!coverPath.isEmpty()) cover->setPixmap(coverPixmap.scaledToHeight(64, Qt::SmoothTransformation));
        cv->addWidget(cover, 0, coverPath.isEmpty() || !steam ? Qt::AlignHCenter : Qt::Alignment());
        auto* name = new QLabel(g.name);
        name->setProperty("cardTitle", true);
        cv->addWidget(name);
        const QString ago = agoText(g.when);
        auto* meta = new QLabel(QFileInfo(g.table).completeBaseName() + (ago.isEmpty() ? QString() : "  ·  " + ago));
        meta->setProperty("secondary", true);
        meta->setToolTip(g.table);
        // A long table name must not widen the card.
        meta->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        cv->addWidget(meta);
        // What comes back by itself: the favourites, else what was on in a trusted table.
        int comeBack = favoriteCheats(g.table).size();
        if (comeBack == 0 && tableTrusted(g.table)) comeBack = savedActiveCheats(g.table).size();
        // Always a line, so the cards of a row keep one height.
        auto* cheats = new QLabel(comeBack > 0 ? tr("%n cheat(s) turn on by themselves", nullptr, comeBack) : QString());
        cheats->setProperty("secondary", true);
        cheats->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        cv->addWidget(cheats);
        auto* buttons = new QHBoxLayout;
        const QString key = g.key, table = g.table, title = g.name;
        const bool canPlay = steam || !QSettings().value("games/" + key + "/command").toString().isEmpty();
        if (canPlay) {
            const bool waiting = wantedGameKey_ == key;
            auto* play = new QPushButton(waiting ? tr("Starting...") : tr("Play"));
            play->setProperty("primary", true);
            play->setEnabled(!waiting);
            setLineIcon(play, "play");
            play->setAccessibleName(tr("Play %1").arg(title));
            play->setToolTip(steam ? tr("Start the game with Steam. Wolf CE attaches and loads its table when it is running.")
                                   : tr("Start the game with your command. Wolf CE attaches and loads its table when it is running."));
            connect(play, &QPushButton::clicked, this, [this, key]() { playGame(key); });
            buttons->addWidget(play, 1);
        } else {
            auto* setup = new QPushButton(tr("Set up Play..."));
            setup->setAccessibleName(tr("Set up Play for %1").arg(title));
            setup->setToolTip(tr("Tell Wolf CE the command that starts this game, to start it from here."));
            connect(setup, &QPushButton::clicked, this, [this, key, title]() { setGameCommand(key, title); });
            buttons->addWidget(setup, 1);
        }
        auto* open = new QPushButton(tr("Open table"));
        open->setAccessibleName(tr("Open the table of %1").arg(title));
        connect(open, &QPushButton::clicked, this, [this, table]() { loadTableFromPath(table); showPage(process_ ? "game" : "classic"); });
        buttons->addWidget(open);
        auto* more = new QToolButton;
        more->setText(QStringLiteral("\u22EF"));
        more->setAccessibleName(tr("More for %1").arg(title));
        more->setPopupMode(QToolButton::InstantPopup);
        more->setStyleSheet("QToolButton::menu-indicator { image: none; }");
        auto* menu = new QMenu(more);
        if (!steam) menu->addAction(tr("Start command..."), this, [this, key, title]() { setGameCommand(key, title); });
        if (!steam) {
            menu->addAction(tr("Picture..."), this, [this, key, title]() { chooseGameCover(key, title); });
            if (!QSettings().value("games/" + key + "/cover").toString().isEmpty())
                menu->addAction(tr("Use the game's own picture"), this, [this, key]() {
                    QSettings().remove("games/" + key + "/cover");
                    gamesSignature_.clear();
                    refreshStartPage();
                });
        }
        menu->addAction(tr("Forget this game"), this, [this, key]() {
            QSettings().remove("games/" + key);
            gamesSignature_.clear();
            runningSignature_.clear();
            refreshStartPage();
        });
        more->setMenu(menu);
        buttons->addWidget(more);
        cv->addLayout(buttons);
        c->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        c->setMinimumWidth(fontMetrics().averageCharWidth() * 28);
        gamesGrid_->addWidget(c, index / 3, index % 3);
        ++index;
    }
}

// Starts a Steam game from Home; watchGames attaches when it shows up.
void MainWindow::playGame(const QString& key) {
    const bool steam = key.startsWith("steam-");
    if (steam) {
        if (!QDesktopServices::openUrl(QUrl("steam://rungameid/" + key.mid(6)))) {
            notify(tr("Could not start the game"), tr("Steam did not take the request."));
            return;
        }
    } else {
        // The owner's own command, run as written (no shell).
        QSettings s;
        const QStringList command = QProcess::splitCommand(s.value("games/" + key + "/command").toString());
        if (command.isEmpty()) return;
        const QString dir = s.value("games/" + key + "/dir").toString();
        // With the overlay's environment, so the layer can draw in the game.
        QProcess game;
        game.setProgram(command.first());
        game.setArguments(command.mid(1));
        if (QDir(dir).exists()) game.setWorkingDirectory(dir);
        QProcessEnvironment env = ce::gui::gameEnvironment();
        addOverlayEnvironment(env);
        game.setProcessEnvironment(env);
        if (!game.startDetached()) {
            notify(tr("Could not start the game"), command.join(' '));
            return;
        }
    }
    wantedGameKey_ = key;
    wantedGameSince_ = QDateTime::currentSecsSinceEpoch();
    gamesSignature_.clear();
    refreshStartPage();
    statusBar()->showMessage(steam ? tr("Starting the game with Steam. Wolf CE attaches when it is running.")
                                   : tr("Starting the game. Wolf CE attaches when it is running."), 8000);
}

// The command that starts a game outside Steam, typed by the owner; the
// command line it last ran with is the suggestion.
void MainWindow::setGameCommand(const QString& key, const QString& title) {
    QSettings s;
    QString current = s.value("games/" + key + "/command").toString();
    const bool fresh = current.isEmpty();
    if (fresh) current = s.value("games/" + key + "/seenCommand").toString();
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Start command"),
        tr("The command that starts %1 (a launcher or script works too).\nLeave it empty to remove Play.").arg(title),
        QLineEdit::Normal, current, &ok).trimmed();
    if (!ok) return;
    if (text.isEmpty()) { s.remove("games/" + key + "/command"); s.remove("games/" + key + "/dir"); }
    else {
        s.setValue("games/" + key + "/command", text);
        // Started where it ran last time when the command is the one seen then.
        if (text == s.value("games/" + key + "/seenCommand").toString()) s.setValue("games/" + key + "/dir", s.value("games/" + key + "/seenDir"));
        else if (fresh) s.remove("games/" + key + "/dir");
    }
    gamesSignature_.clear();
    runningSignature_.clear();
    refreshStartPage();
}

void MainWindow::refreshRecentTables() {
    if (!recentBox_) return;
    QStringList recent = QSettings().value("recentTables").toStringList();
    if (const QStringList unique = withoutDuplicateTables(recent); unique != recent) {
        recent = unique;
        QSettings().setValue("recentTables", recent);
        rebuildRecentMenu();
    }
    QString signature = recent.join('|');
    for (const QString& path : recent) signature += QString::number(QFileInfo(path).lastModified().toSecsSinceEpoch());
    if (signature == recentSignature_ && recentBox_->count() > 0) return;
    recentSignature_ = signature;
    clearLayout(recentBox_);
    if (recent.isEmpty()) {
        auto* l = new QLabel(tr("Tables you open appear here, with their compatibility check."));
        l->setProperty("secondary", true);
        recentBox_->addWidget(l);
        return;
    }
    for (const QString& path : recent.mid(0, 6)) {
        if (!QFileInfo::exists(path)) continue;
        // The check reads the table without running it; cached by file time.
        const QString key = path + "@" + QString::number(QFileInfo(path).lastModified().toSecsSinceEpoch());
        auto cached = tableCheckCache_.find(key);
        int problems = 0, records = 0;
        if (cached != tableCheckCache_.end()) { problems = cached->second.first; records = cached->second.second; }
        else {
            ce::CheatTable table;
            if (table.loadAuto(path.toStdString())) {
                const auto report = ce::checkTable(table, luaEngine_.state());
                problems = (int)report.issues.size();
                records = (int)report.records;
            } else problems = -1;
            tableCheckCache_[key] = {problems, records};
        }
        auto* c = card();
        auto* row = new QHBoxLayout(c);
        row->addWidget(iconLabel(problems == 0 ? "shield" : "eye", problems == 0 ? QColor("#639922") : QColor("#EF9F27"), 18));
        auto* text = new QVBoxLayout;
        auto* name = new QLabel(QFileInfo(path).completeBaseName());
        name->setProperty("cardTitle", true);
        auto* meta = new QLabel(problems < 0 ? tr("Could not be read")
            : problems == 0 ? tr("%n record(s) · checked, no problems", nullptr, records)
                            : tr("%n record(s) · ", nullptr, records) + tr("%n problem(s) found", nullptr, problems));
        meta->setProperty("secondary", true);
        text->addWidget(name);
        text->addWidget(meta);
        row->addLayout(text, 1);
        auto* open = new QPushButton(tr("Open"));
        connect(open, &QPushButton::clicked, this, [this, path]() { loadTableFromPath(path); showPage(process_ ? "game" : "start"); });
        row->addWidget(open);
        recentBox_->addWidget(c);
    }
}

// The check line of a table ("12 records · checked, no problems"), from the
// cache keyed by file time; empty when not checked yet and compute is false.
QString MainWindow::tableCheckText(const QString& path, bool compute) {
    const QString key = path + "@" + QString::number(QFileInfo(path).lastModified().toSecsSinceEpoch());
    auto cached = tableCheckCache_.find(key);
    int problems = 0, records = 0;
    if (cached != tableCheckCache_.end()) { problems = cached->second.first; records = cached->second.second; }
    else if (!compute) return {};
    else {
        ce::CheatTable table;
        if (table.loadAuto(path.toStdString())) {
            const auto report = ce::checkTable(table, luaEngine_.state());
            problems = (int)report.issues.size();
            records = (int)report.records;
        } else problems = -1;
        tableCheckCache_[key] = {problems, records};
    }
    return problems < 0 ? tr("Could not be read")
         : problems == 0 ? tr("%n record(s) · checked, no problems", nullptr, records)
                         : tr("%n record(s) · ", nullptr, records) + tr("%n problem(s) found", nullptr, problems);
}

void MainWindow::refreshYourTables() {
    if (!yourTablesBox_) return;
    // The tables folder and the tables opened from elsewhere (the recent
    // list), each table once.
    QStringList paths;
    for (const auto& f : QDir(tablesFolder()).entryInfoList({"*.wce", "*.WCE", "*.CT", "*.ct", "*.cetrainer", "*.CETRAINER", "*.pct"}, QDir::Files))
        paths << f.absoluteFilePath();
    const QStringList recent = QSettings().value("recentTables").toStringList();
    for (const QString& r : recent)
        if (QFileInfo::exists(r) && !paths.contains(QFileInfo(r).absoluteFilePath())) paths << QFileInfo(r).absoluteFilePath();
    QStringList ordered = recent;   // recently used first, in that order
    for (const QString& p : paths) if (!ordered.contains(p)) ordered << p;
    paths = withoutDuplicateTables(ordered.filter(QRegularExpression(".")));
    paths.erase(std::remove_if(paths.begin(), paths.end(), [](const QString& p) { return !QFileInfo::exists(p); }), paths.end());
    const int sortMode = 0;   // last used first
    auto byName = [](const QString& a, const QString& b) {
        return QString::compare(QFileInfo(a).completeBaseName(), QFileInfo(b).completeBaseName(), Qt::CaseInsensitive) < 0;
    };
    if (sortMode == 0) {
        // Used tables by their last use, the rest by name (so a table comes
        // before its Proton copy).
        std::stable_sort(paths.begin(), paths.end(), [&](const QString& a, const QString& b) {
            const qint64 ua = tableLastUsed(a), ub = tableLastUsed(b);
            if (ua != ub) return ua > ub;
            return byName(a, b);
        });
    } else if (sortMode == 1) {
        std::stable_sort(paths.begin(), paths.end(), byName);
    } else {
        auto problems = [this](const QString& p) {
            const QString text = tableCheckText(p, false);
            return text.isEmpty() || text.contains(tr("no problems")) ? 0 : 1;
        };
        std::stable_sort(paths.begin(), paths.end(), [&](const QString& a, const QString& b) {
            const int pa = problems(a), pb = problems(b);
            if (pa != pb) return pa > pb;
            return byName(a, b);
        });
    }
    QFileInfoList files;
    for (const QString& p : paths) files << QFileInfo(p);
    QString signature = QString::number(sortMode) + "|";
    for (const auto& f : files) signature += f.absoluteFilePath() + QString::number(f.lastModified().toSecsSinceEpoch()) + "|";
    for (const auto& f : files) signature += QString::number(tableLastUsed(f.absoluteFilePath())) + ",";
    signature += "|" + currentTablePath_;
    if (signature == yourTablesSignature_ && tablePicker_ && !tablePicker_->text().isEmpty()) return;
    yourTablesSignature_ = signature;
    tablePaths_.clear();
    for (const auto& f : files) tablePaths_ << f.absoluteFilePath();
    yourTablesCount_->setText(tablePaths_.isEmpty() ? QString() : tr("%n table(s)", nullptr, (int)tablePaths_.size()));
    // The picker shows the loaded table.
    const QString current = currentTablePath_.isEmpty() ? QString() : QFileInfo(currentTablePath_).completeBaseName();
    tablePicker_->setText((current.isEmpty() ? (tablePaths_.isEmpty() ? tr("No tables yet: import some with +") : tr("Pick a table..."))
                                             : current) + QStringLiteral("   ▾"));
    // The last five used, one click each.
    clearLayout(yourTablesBox_);
    int shown = 0;
    for (const QString& path : tablePaths_) {
        if (shown >= 5 || !tableLastUsed(path)) break;
        QString name = QFileInfo(path).completeBaseName();
        if (name.size() > 34) name = name.left(32) + QStringLiteral("…");
        auto* chip = new QPushButton(name);
        chip->setObjectName("recentTable");
        const QString check = tableCheckText(path, false);
        chip->setToolTip(QDir::toNativeSeparators(path) + (check.isEmpty() ? QString() : "\n" + check));
        connect(chip, &QPushButton::clicked, this, [this, path]() { loadTableFromPath(path); showPage(process_ ? "game" : "start"); });
        yourTablesBox_->addWidget(chip);
        ++shown;
    }
    if (!shown) {
        auto* l = new QLabel(tablePaths_.isEmpty() ? tr("Import tables with +: Wolf CE keeps them in its tables folder and finds the one for your game.")
                                                   : tr("Tables you open appear here."));
        l->setProperty("secondary", true);
        l->setWordWrap(true);
        yourTablesBox_->addWidget(l, 1);
    }
    yourTablesBox_->addStretch(1);
    if (tableCheckTimer_) tableCheckTimer_->start();
}

// The floating table picker: a search box, how many match, and the tables
// with their check, last used first. Enter or a click opens one; Escape or a
// click outside closes it.
void MainWindow::openTablePicker() {
    yourTablesSignature_.clear();
    refreshYourTables();
    auto* popup = new QFrame(this, Qt::Popup);
    popup->setObjectName("tablePickerPopup");
    popup->setAttribute(Qt::WA_DeleteOnClose);
    popup->setStyleSheet(QString("QFrame#tablePickerPopup { background: palette(base); border: 1px solid %1; border-radius: 8px; }"
                                 "QListWidget { border: none; background: transparent; }"
                                 "QListWidget::item { border-radius: 6px; }"
                                 "QListWidget::item:selected { background: palette(highlight); }")
                             .arg(accent().name()));
    auto* v = new QVBoxLayout(popup);
    v->setContentsMargins(10, 10, 10, 10);
    v->setSpacing(6);
    auto* search = new QLineEdit;
    search->setObjectName("tablePickerSearch");
    search->setPlaceholderText(tr("Search by name..."));
    search->setClearButtonEnabled(true);
    auto* count = new QLabel;
    count->setProperty("secondary", true);
    auto* list = new QListWidget;
    list->setObjectName("tablePickerList");
    list->setSelectionMode(QAbstractItemView::SingleSelection);
    list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    v->addWidget(search);
    v->addWidget(count);
    v->addWidget(list, 1);
    auto* hint = new QLabel(tr("Enter opens the highlighted table · Esc closes"));
    hint->setProperty("secondary", true);
    v->addWidget(hint);

    std::vector<std::pair<QString, QLabel*>> metas;
    for (const QString& path : tablePaths_) {
        auto* item = new QListWidgetItem(list);
        item->setData(Qt::UserRole, path);
        auto* row = new QWidget;
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(8, 4, 8, 4);
        h->setSpacing(8);
        const QString check = tableCheckText(path, false);
        const bool clean = check.contains(tr("no problems"));
        h->addWidget(iconLabel(check.isEmpty() ? "layout" : clean ? "shield" : "eye",
                               check.isEmpty() ? palette().color(QPalette::PlaceholderText) : clean ? QColor("#639922") : QColor("#EF9F27"), 16));
        auto* name = new QLabel(QFileInfo(path).completeBaseName());
        name->setProperty("cardTitle", true);
        h->addWidget(name);
        if (QFileInfo(path).fileName().contains("proton", Qt::CaseInsensitive)) {
            auto* tag = new QLabel(tr("Proton"));
            tag->setStyleSheet(QString("QLabel { color: %1; border: 1px solid %1; border-radius: 6px; padding: 0 5px; }").arg(accent().name()));
            h->addWidget(tag);
        }
        auto* meta = new QLabel(check.isEmpty() ? tr("checking...") : check);
        meta->setProperty("secondary", true);
        h->addWidget(meta, 1);
        if (const qint64 used = tableLastUsed(path)) {
            const qint64 days = QDateTime::fromSecsSinceEpoch(used).date().daysTo(QDate::currentDate());
            auto* when = new QLabel(days <= 0 ? tr("today") : days == 1 ? tr("yesterday")
                                    : days < 7 ? tr("%n day(s) ago", nullptr, (int)days)
                                               : QDateTime::fromSecsSinceEpoch(used).date().toString(QLocale().dateFormat(QLocale::ShortFormat)));
            when->setProperty("secondary", true);
            h->addWidget(when);
        }
        if (QFileInfo(path).absoluteFilePath() == QFileInfo(currentTablePath_).absoluteFilePath()) {
            auto* selected = new QLabel(tr("Selected"));
            selected->setStyleSheet(QString("QLabel { color: white; background: %1; border-radius: 6px; padding: 1px 6px; }").arg(accent().name()));
            h->addWidget(selected);
        }
        row->setToolTip(QDir::toNativeSeparators(path));
        item->setSizeHint(row->sizeHint());
        list->setItemWidget(item, row);
        metas.push_back({path, meta});
    }
    const qsizetype total = tablePaths_.size();
    auto filter = [list, count, total](const QString& text) {
        int visible = 0;
        QListWidgetItem* first = nullptr;
        for (int i = 0; i < list->count(); ++i) {
            auto* item = list->item(i);
            const bool match = text.isEmpty() ||
                QFileInfo(item->data(Qt::UserRole).toString()).completeBaseName().contains(text, Qt::CaseInsensitive);
            item->setHidden(!match);
            if (match) { ++visible; if (!first) first = item; }
        }
        count->setText(MainWindow::tr("%1 of %2 tables").arg(visible).arg(total));
        if (first) list->setCurrentItem(first);
    };
    connect(search, &QLineEdit::textChanged, popup, filter);
    filter(QString());
    auto open = [this, popup](QListWidgetItem* item) {
        if (!item || item->isHidden()) return;
        const QString path = item->data(Qt::UserRole).toString();
        popup->close();
        loadTableFromPath(path);
        showPage(process_ ? "game" : "start");
    };
    connect(list, &QListWidget::itemClicked, popup, open);
    connect(search, &QLineEdit::returnPressed, popup, [list, open]() { open(list->currentItem()); });
    // Up and Down move through the list while typing.
    struct Keys : QObject {
        QListWidget* list;
        Keys(QListWidget* l, QObject* parent) : QObject(parent), list(l) {}
        bool eventFilter(QObject*, QEvent* e) override {
            if (e->type() != QEvent::KeyPress) return false;
            const int key = static_cast<QKeyEvent*>(e)->key();
            if (key != Qt::Key_Up && key != Qt::Key_Down && key != Qt::Key_PageUp && key != Qt::Key_PageDown) return false;
            QApplication::sendEvent(list, e);
            return true;
        }
    };
    search->installEventFilter(new Keys(list, popup));
    // Checks still running fill in while the popup is open.
    auto* checks = new QTimer(popup);
    connect(checks, &QTimer::timeout, popup, [this, metas, checks]() {
        for (const auto& [path, meta] : metas) {
            if (!meta->text().endsWith("...")) continue;
            meta->setText(tableCheckText(path, true));
            return;
        }
        checks->stop();
    });
    checks->start(20);

    const int rowHeight = list->count() ? list->sizeHintForRow(0) : fontMetrics().height() * 2;
    list->setFixedHeight(std::min(10, std::max(3, list->count())) * (rowHeight + 2) + 4);
    popup->resize(std::max(560, tablePicker_->width() + 140), popup->sizeHint().height());
    popup->move(tablePicker_->mapToGlobal(QPoint(0, tablePicker_->height() + 4)));
    popup->show();
    search->setFocus();
}

// "-": the selected (loaded) table leaves Your tables. Its copy in the
// tables folder is deleted after asking; a table elsewhere only leaves the list.
void MainWindow::removeSelectedTable() {
    if (currentTablePath_.isEmpty()) {
        statusBar()->showMessage(tr("Open a table first: - removes the selected table from your tables."), 6000);
        return;
    }
    const QString path = QFileInfo(currentTablePath_).absoluteFilePath();
    const bool inFolder = path.startsWith(QFileInfo(tablesFolder()).absoluteFilePath() + "/");
    const QString name = QFileInfo(path).completeBaseName();
    const auto answer = QMessageBox::question(this, tr("Remove table"),
        inFolder ? tr("Remove %1 from your tables?\n\nIts copy in the tables folder is deleted.").arg(name)
                 : tr("Remove %1 from your tables?\n\nThe file itself stays where it is:\n%2").arg(name, QDir::toNativeSeparators(path)));
    if (answer != QMessageBox::Yes) return;
    if (inFolder && !QFile::remove(path)) {
        statusBar()->showMessage(tr("Could not delete %1").arg(path), 6000);
        return;
    }
    QSettings s;
    QStringList recent = s.value("recentTables").toStringList();
    recent.removeAll(path);
    s.setValue("recentTables", recent);
    rebuildRecentMenu();
    yourTablesSignature_.clear();
    refreshYourTables();
    statusBar()->showMessage(tr("%1 removed from your tables").arg(name), 6000);
}

// The Automation line: what is on, in one sentence.
void MainWindow::updateAutomationSummary() {
    if (!automationSummary_) return;
    QSettings s;
    auto state = [](bool on) { return on ? tr("on") : tr("off"); };
    automationSummary_->setText(tr("Tray %1 · Watching for games %2 · Start at login %3")
                                    .arg(state(s.value("auto/tray", false).toBool()), state(s.value("auto/watch", false).toBool()),
                                         state(startsAtLogin())));
}

// Import tables...: one or many. One table is opened as well; several are
// only added to the folder, where Your tables lists them.
void MainWindow::importTablesInteractive() {
    const QStringList files = QFileDialog::getOpenFileNames(this, tr("Import Cheat Tables"), QString(),
        tr("Cheat tables (*.wce *.CT *.ct *.cetrainer *.CETRAINER *.pct);;All files (*)"));
    if (files.isEmpty()) return;
    QStringList imported, failed;
    for (const QString& file : files) {
        const QString copied = importTable(file);
        if (copied.isEmpty()) failed << QFileInfo(file).fileName(); else imported << copied;
    }
    if (imported.size() == 1 && failed.isEmpty()) {
        loadTableFromPath(imported.first());
        statusBar()->showMessage(tr("Imported to %1").arg(imported.first()), 6000);
    } else {
        statusBar()->showMessage(failed.isEmpty() ? tr("%n table(s) imported", nullptr, (int)imported.size())
                                                  : tr("%n table(s) imported; could not copy: %1", nullptr, (int)imported.size())
                                                        .arg(failed.join(", ")), 8000);
    }
    yourTablesSignature_.clear();
    refreshYourTables();
}

// One unchecked table per tick, so a large folder never blocks the window
// (the picker then shows every result at once).
void MainWindow::checkNextTable() {
    for (const QString& path : tablePaths_) {
        if (!tableCheckText(path, false).isEmpty()) continue;
        tableCheckText(path, true);
        return;
    }
    if (tableCheckTimer_) tableCheckTimer_->stop();
}

// ── Game ──
QWidget* MainWindow::buildGamePage() {
    auto* page = new QWidget;
    auto* v = new QVBoxLayout(page);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(0);
    auto* banner = new QFrame;
    banner->setObjectName("gameBanner");
    banner->setStyleSheet("QFrame#gameBanner { border-bottom: 1px solid palette(mid); }");
    auto* bh = new QHBoxLayout(banner);
    bh->setContentsMargins(14, 10, 14, 10);
    gameCover_ = new QLabel;
    gameCover_->setFixedSize(124, 58);
    gameCover_->setAlignment(Qt::AlignCenter);
    bh->addWidget(gameCover_);
    auto* titles = new QVBoxLayout;
    gameTitle_ = new QLabel(tr("No game attached"));
    gameTitle_->setObjectName("pageTitle");
    gameTitle_->setWordWrap(true);
    gameMeta_ = new QLabel;
    gameMeta_->setProperty("secondary", true);
    gameMeta_->setWordWrap(true);   // "Attached · SandFall-Win64-Shipping.exe · PID ... · Steam · Proton" is long
    titles->addWidget(gameTitle_);
    titles->addWidget(gameMeta_);
    bh->addLayout(titles, 1);
    auto* edit = new QPushButton(tr("Edit table"));
    setLineIcon(edit, "pencil");
    edit->setToolTip(tr("The table editor: addresses, pointers, groups, hotkeys and scripts (Ctrl+Shift+L)"));
    connect(edit, &QPushButton::clicked, this, [this]() { showPage("classic"); });
    bh->addWidget(edit);
    auto* find = new QPushButton(tr("Find tables online"));
    setLineIcon(find, "search");
    find->setObjectName("findTablesOnline");
    find->setToolTip(tr("Search the sites where people share Cheat Engine tables for this game, in your browser"));
    connect(find, &QPushButton::clicked, this, [this, find]() { showTableSearchMenu(find); });
    bh->addWidget(find);
    auto* change = new QPushButton(tr("Change game"));
    setLineIcon(change, "game");
    connect(change, &QPushButton::clicked, this, [this]() { showPage("start"); });
    bh->addWidget(change);

    // The header, its line and the cards share one column with a maximum
    // width beside the sidebar, so the buttons and the line end where the
    // cards do on a 2K or 4K window.
    auto* scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* column = new QWidget;
    auto* cv = new QVBoxLayout(column);
    cv->setContentsMargins(0, 0, 0, 0);
    cv->setSpacing(0);
    cv->addWidget(banner);
    auto* body = new QWidget;
    gameBody_ = new QVBoxLayout(body);
    gameBody_->setContentsMargins(14, 10, 14, 14);
    gameBody_->setSpacing(8);
    cv->addWidget(body, 1);
    auto* host = new CenteredHost(column, fontMetrics().averageCharWidth() * 260);
    gameHost_ = host;
    scroll->setWidget(host);
    v->addWidget(scroll, 1);

    // Rebuild when the table changes; switches follow activation changes.
    auto schedule = [this]() {
        if (gameRebuildQueued_) return;
        gameRebuildQueued_ = true;
        QTimer::singleShot(0, this, [this]() { gameRebuildQueued_ = false; if (currentPageId() == "game") rebuildGamePage(); });
    };
    // A wider or narrower window that fits another number of card columns.
    host->onWidth = [this, schedule](int width) {
        if (gameColumns_ && gameCardColumns(width) != gameColumns_) schedule();
    };
    connect(addressListModel_, &QAbstractItemModel::modelReset, this, schedule);
    connect(addressListModel_, &QAbstractItemModel::rowsInserted, this, schedule);
    connect(addressListModel_, &QAbstractItemModel::rowsRemoved, this, schedule);
    connect(addressListModel_, &QAbstractItemModel::dataChanged, this,
            [this, schedule](const QModelIndex& topLeft, const QModelIndex& bottomRight) {
                if (topLeft.column() == 0) {
                    // A switch changed: visibility under moHideChildren may change too.
                    for (int r = topLeft.row(); r <= bottomRight.row(); ++r) {
                        if (r < 0 || r >= (int)addressListModel_->entries().size()) continue;
                        const auto& e = addressListModel_->entries()[r];
                        if (auto it = cardSwitches_.find(e.id); it != cardSwitches_.end() && it->second) {
                            QSignalBlocker block(it->second);
                            it->second->setChecked(e.active);
                        }
                        // In the game: what just changed ("God Mode ON", "Echoes: done").
                        if (!e.autoAsmScript.isEmpty() && !restoringCheats_ && inGameOverlayEnabled()) {
                            auto seen = overlaySeenActive_.find(e.id);
                            const bool was = seen != overlaySeenActive_.end() && seen->second;
                            if (was != e.active) {
                                overlaySeenActive_[e.id] = e.active;
                                QString name = e.description;
                                name.remove(QRegularExpression(QStringLiteral("^[\u25BA\u25B6\u25B8\u2192>]+\\s*")));
                                if (cheatRunsOnce(e.autoAsmScript, e.id)) { if (e.active) showOverlayMessage(tr("%1: done").arg(name)); }
                                else showOverlayMessage(e.active ? tr("%1 ON").arg(name) : tr("%1 OFF").arg(name));
                            }
                        }
                    }
                    updateGameCheatCount();
                    if (childHidingFlags() != gameHiding_) schedule();
                }
                // Values: update the value cards in place.
                for (int r = topLeft.row(); r <= bottomRight.row(); ++r) {
                    if (r < 0 || r >= (int)addressListModel_->entries().size()) continue;
                    const auto& e = addressListModel_->entries()[r];
                    if (auto it = cardValues_.find(e.id); it != cardValues_.end() && it->second)
                        it->second->setText(e.currentValue.isEmpty() ? QStringLiteral("?") : e.currentValue);
                }
            });
    return page;
}

QString MainWindow::tableSearchGameName() const {
    if (process_ && currentPid_ > 0)
        if (auto game = ce::os::detectGame((pid_t)currentPid_); game && !game->title.empty())
            return QString::fromStdString(game->title);
    if (!currentTablePath_.isEmpty()) return QString::fromStdString(ce::tableSearchName(QFileInfo(currentTablePath_).completeBaseName().toStdString()));
    if (process_) return QString::fromStdString(ce::tableSearchName(currentProcessName_.toStdString()));
    return {};
}

void MainWindow::showTableSearchMenu(QWidget* anchor) {
    const QString game = tableSearchGameName();
    if (game.isEmpty()) {
        statusBar()->showMessage(tr("Attach to a game first: the search uses its name."), 5000);
        return;
    }
    QMenu menu(this);
    // Wolf CE's own list first: checked tables, downloaded here.
    menu.addAction(tr("Wolf CE's Shared Tables..."), this, &MainWindow::onBrowseSharedTables);
    menu.addSeparator();
    menu.addAction(tr("Tables for %1:").arg(game))->setEnabled(false);
    for (const auto& link : ce::tableSearchLinks(game.toStdString())) {
        const QUrl url(QString::fromStdString(link.url));
        menu.addAction(QString::fromStdString(link.site), this, [url]() { QDesktopServices::openUrl(url); });
    }
    menu.addSeparator();
    menu.addAction(tr("Download a table, then import it with + Import on the Start page"))->setEnabled(false);
    menu.exec(anchor ? anchor->mapToGlobal(QPoint(0, anchor->height())) : QCursor::pos());
}

bool MainWindow::deckView() const {
    const QString chosen = QSettings().value("ui/deckView").toString();
    if (chosen == "on") return true;
    if (chosen == "off") return false;
    return qEnvironmentVariable("SteamDeck") == "1" || !qEnvironmentVariable("GAMESCOPE_WAYLAND_DISPLAY").isEmpty();
}

void MainWindow::setDeckView(bool on) {
    QSettings().setValue("ui/deckView", on ? "on" : "off");
    rebuildGamePage();
}

int MainWindow::gameCardColumns(int width) const {
    // Cards of about 38 characters: three in a 1000 px window, five or six
    // on a 1920 px or wider screen.
    return std::clamp(width / std::max(1, fontMetrics().averageCharWidth() * 38), 3, 6);
}

void MainWindow::rebuildGamePage() {
    if (!gameBody_) return;
    QElapsedTimer rebuildTimer; rebuildTimer.start();
    struct TimeLog { QElapsedTimer& t; ~TimeLog() { if (qEnvironmentVariableIsSet("WOLFCE_TIME_GAME_PAGE")) std::fprintf(stderr, "rebuildGamePage %lld ms\n", (long long)t.elapsed()); } } timeLog{rebuildTimer};
    // Banner.
    std::optional<ce::os::GameInfo> game;
    if (process_ && currentPid_ > 0) game = ce::os::detectGame((pid_t)currentPid_);
    const QString title = game && !game->title.empty() ? QString::fromStdString(game->title)
                        : process_ && !currentTablePath_.isEmpty() ? QFileInfo(currentTablePath_).completeBaseName()
                        : process_ ? currentProcessName_ : tr("No game attached");
    gameTitle_->setText(title);
    QString meta = process_ ? tr("Attached · %1 · PID %2").arg(currentProcessName_).arg(currentPid_) : tr("Pick a game on the Start page");
    if (game && !game->label().empty()) meta += "  ·  " + QString::fromStdString(game->label());
    gameState_ = gameStateNow();
    if (gameState_ == 1) meta += "  ·  " + tr("In the menu: load your save and the values appear");
    else if (gameState_ == 2) meta += "  ·  " + tr("In game");
    gameMeta_->setText(meta);
    QString cover = game ? steamCoverPath(QString::fromStdString(game->appId)) : QString();
    if (cover.isEmpty() && !currentGameKey_.isEmpty()) cover = gameCoverPath(currentGameKey_);
    const QPixmap coverPicture = cover.isEmpty() ? QPixmap() : coverPixmapOf(cover);
    if (coverPicture.isNull()) cover.clear();
    if (!cover.isEmpty()) gameCover_->setPixmap(coverPicture.scaled(gameCover_->size(), Qt::KeepAspectRatio, Qt::SmoothTransformation));
    else { QPixmap pm = lineIcon("game", accent(), 40); pm.setDevicePixelRatio(2.0); gameCover_->setPixmap(pm); }

    // The page is built again whenever a cheat is switched (its children may
    // appear), so where the person had scrolled to, and the switch they had
    // just used, must survive it: without this the list jumped back to the
    // top under the pointer on every click.
    QScrollArea* scrollArea = nullptr;
    for (QWidget* w = gameHost_ ? gameHost_->parentWidget() : nullptr; w && !scrollArea; w = w->parentWidget())
        scrollArea = qobject_cast<QScrollArea*>(w);
    const QString scrollKey = currentTablePath_ + QLatin1Char('|') + QString::number(currentPid_);
    const int keepScroll = scrollArea && scrollKey == gameScrollKey_ ? scrollArea->verticalScrollBar()->value() : 0;
    gameScrollKey_ = scrollKey;
    int focusedCheat = -1;
    for (const auto& [id, sw] : cardSwitches_)
        if (sw && sw->hasFocus()) focusedCheat = id;
    // Nothing is drawn until the new page is complete and in place.
    struct PaintFreeze {
        QPointer<QWidget> w;
        explicit PaintFreeze(QWidget* widget) : w(widget) { if (w) w->setUpdatesEnabled(false); }
        ~PaintFreeze() { if (w) w->setUpdatesEnabled(true); }
    } freeze(scrollArea);
    // The new widgets are made inside a hidden parent and shown once. Added
    // to a visible one, each widget becoming visible ran the whole page's
    // layout again, and a layout with wrapped text measures every line of
    // it: a table with 500 cheats held the window for a second per switch.
    QWidget* bodyWidget = gameBody_->parentWidget();
    if (bodyWidget) bodyWidget->hide();
    struct ShowAgain { QWidget* w; ~ShowAgain() { if (w && !w->isVisibleTo(w->parentWidget())) w->show(); } } showAgain{bodyWidget};

    clearLayout(gameBody_);
    // The Steam Deck view keeps the banner, the table line, warnings and the
    // cheats: the rest (Create with AI, options, presets) is for a desktop.
    const bool deck = deckView();
    cardSwitches_.clear();
    cardValues_.clear();
    const auto& ents = addressListModel_->entries();
    gameHiding_ = childHidingFlags();
    std::vector<int> indents;
    for (const auto& e : ents) indents.push_back(e.indent);
    const auto hidden = ce::hiddenByCollapse(indents, gameHiding_);

    // Trainer mode: what it waits for, and the way to the rest of Wolf CE.
    if (trainer_.active) {
        auto* row = new QHBoxLayout;
        auto* label = new QLabel(process_ ? tr("Trainer: %1. Switch cheats on here or with their hotkeys.").arg(trainer_.title)
                                 : trainer_.programs.isEmpty() ? tr("Trainer: %1. Open the game with the full Wolf CE.").arg(trainer_.title)
                                 : tr("Trainer: %1. Waiting for %2 to start...").arg(trainer_.title, trainer_.programs.join(", ")));
        label->setWordWrap(true);
        label->setObjectName("trainerStatus");
        auto* text = new QVBoxLayout;
        text->addWidget(label);
        auto* signer = new QLabel(trainer_.signer);
        signer->setObjectName("trainerSigner");
        signer->setWordWrap(true);
        if (trainer_.warn) signer->setStyleSheet(QStringLiteral("color: #EF9F27;"));
        else signer->setProperty("secondary", true);
        text->addWidget(signer);
        row->addLayout(text, 1);
        auto* full = new QPushButton(tr("Open Full Wolf CE"));
        full->setObjectName("leaveTrainer");
        connect(full, &QPushButton::clicked, this, [this]() { leaveTrainerMode(); });
        row->addWidget(full);
        gameBody_->addLayout(row);
    }
    // Cheats of an earlier Wolf CE are still in this run of the game.
    if (cheatsLeftInGame_ && process_) {
        auto* warn = new QLabel(tr("Cheats from last time are still in this game: Wolf CE did not close normally then. Switching them on "
                                   "again here would put them in twice and can crash the game. Restart the game to use cheats safely."));
        warn->setWordWrap(true);
        warn->setStyleSheet(QStringLiteral("color: #EF9F27;"));
        gameBody_->addWidget(warn);
    }
    // Table line.
    auto* tableRow = new QHBoxLayout;
    const bool clean = lastTableCheckProblems_ == 0;
    tableRow->addWidget(iconLabel(clean ? "shield" : "eye", clean ? QColor("#639922") : QColor("#EF9F27"), 16));
    auto* tableLabel = new QLabel(currentTablePath_.isEmpty()
        ? (ents.empty() ? tr("No cheat table loaded: load one, or find values on Hunt a value")
                        : tr("Unsaved cheat table (File > Save to keep it)"))
        : QFileInfo(currentTablePath_).completeBaseName() + "  ·  " +
          (clean ? tr("checked, no problems") : tr("%n problem(s) found", nullptr, lastTableCheckProblems_)));
    tableLabel->setProperty("secondary", true);
    // "3 problem(s) found" opens the report, as Table > Check Table
    // Compatibility does.
    if (!currentTablePath_.isEmpty() && !clean) {
        tableLabel->setTextFormat(Qt::RichText);
        tableLabel->setText(QFileInfo(currentTablePath_).completeBaseName().toHtmlEscaped() + "  ·  <a href=\"check\">" +
                            tr("%n problem(s) found", nullptr, lastTableCheckProblems_).toHtmlEscaped() + "</a>");
        tableLabel->setToolTip(tr("Show what in this table would not work here"));
        connect(tableLabel, &QLabel::linkActivated, this, [this](const QString&) {
            if (!currentTablePath_.isEmpty()) showTableCheckReport(tableCheckReport(currentTablePath_));
        });
    }
    tableRow->addWidget(tableLabel);
    // The count follows the table line instead of floating at the far edge.
    auto* count = new QLabel;
    count->setProperty("secondary", true);
    gameCountLabel_ = count;
    updateGameCheatCount();
    tableRow->addWidget(count);
    tableRow->addStretch(1);
    gameBody_->addLayout(tableRow);
    // The tools around the table (Create with AI, the build check, the
    // options, presets) fold away so the cheats start near the top of the
    // window. Closed once the table is trusted or has favourites; a warning
    // of the build check opens it.
    QBoxLayout* top = gameBody_;
    if (!deck && !trainer_.active && process_ && !currentTablePath_.isEmpty()) {
        const bool warns = buildCheck_.table == currentTablePath_ && !buildCheck_.running &&
                           (!buildCheck_.broken.isEmpty() || !buildCheck_.wrongRestore.isEmpty());
        const bool settled = tableTrusted(currentTablePath_) || !favoriteCheats(currentTablePath_).isEmpty();
        const bool open = warns || QSettings().value("ui/gameToolsOpen", !settled).toBool();
        auto* fold = new QToolButton;
        fold->setObjectName("sectionFold");
        fold->setCursor(Qt::PointingHandCursor);
        fold->setText((open ? QStringLiteral("\u25BE  ") : QStringLiteral("\u25B8  ")) + tr("Table tools: create with AI, checks, options, presets"));
        fold->setAccessibleName(open ? tr("Table tools, open") : tr("Table tools, closed"));
        fold->setStyleSheet(QStringLiteral("QToolButton#sectionFold { border: none; background: transparent; color: palette(placeholder-text); "
                                           "padding: 2px 0; text-align: left; }"
                                           "QToolButton#sectionFold:focus { text-decoration: underline; }"));
        connect(fold, &QToolButton::clicked, this, [this, open]() {
            QSettings().setValue("ui/gameToolsOpen", !open);
            QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
        });
        gameBody_->addWidget(fold, 0, Qt::AlignLeft);
        auto* box = new QWidget;
        auto* boxLayout = new QVBoxLayout(box);
        boxLayout->setContentsMargins(0, 0, 0, 0);
        boxLayout->setSpacing(gameBody_->spacing());
        box->setVisible(open);
        gameBody_->addWidget(box);
        top = boxLayout;
    }
    // The one-box cheat creator: describe a cheat, the AI Assistant makes it.
    if (process_ && currentPid_ > 0 && !deck) {
        auto* create = new QHBoxLayout;
        create->addWidget(iconLabel("bolt", accent(), 16));
        auto* wish = new QLineEdit;
        wish->setObjectName("cheatWish");
        wish->setPlaceholderText(tr("Describe a cheat and the AI Assistant makes it: infinite health, 9999 gold..."));
        wish->setClearButtonEnabled(true);
        create->addWidget(wish, 1);
        auto* go = new QPushButton(tr("Create with AI"));
        go->setObjectName("createCheatWithAi");
        go->setToolTip(tr("The AI Assistant finds the value with you step by step and adds the cheat to the table; "
                          "every change to the game asks you first"));
        auto start = [this, wish](const QString& text) {
            const QString chosen = text.trimmed();
            if (chosen.isEmpty()) { wish->setFocus(); return; }
            AgentPanel* panel = showAgentPanel();
            if (!panel->startCheatCreator(chosen, tableSearchGameName()))
                statusBar()->showMessage(panel->busy() ? tr("The AI Assistant is still working; wait for it or press Stop.")
                                                       : tr("Describe the cheat first."), 5000);
        };
        connect(go, &QPushButton::clicked, this, [start, wish]() { start(wish->text()); });
        connect(wish, &QLineEdit::returnPressed, this, [start, wish]() { start(wish->text()); });
        create->addWidget(go);
        top->addLayout(create);
        auto* picks = new FlowLayout(6);
        picks->setObjectName("cheatPicks");
        picks->setContentsMargins(22, 0, 0, 0);
        for (const auto& suggestion : ce::cheatCreatorSuggestions()) {
            const QString text = QString::fromStdString(suggestion);
            auto* chip = new QPushButton(text);
            chip->setFlat(true);
            chip->setProperty("secondary", true);
            connect(chip, &QPushButton::clicked, this, [start, text]() { start(text); });
            picks->addWidget(chip);
        }
        top->addLayout(picks);
    }
    // The table against this game version: which cheats an update broke.
    if (process_ && !currentTablePath_.isEmpty() && buildCheck_.table == currentTablePath_ &&
        (buildCheck_.running || !buildCheck_.buildId.isEmpty()) &&
        !(deck && (buildCheck_.running || (buildCheck_.broken.isEmpty() && buildCheck_.wrongRestore.isEmpty())))) {
        auto* row = new QHBoxLayout;
        // "eldenring.exe (version 2.7.2.0, built 2024-06-20)" where the program says so.
        const QString program = buildCheck_.label.isEmpty() ? buildCheck_.program
                                                            : QStringLiteral("%1 (%2)").arg(buildCheck_.program, buildCheck_.label);
        QString text;
        if (buildCheck_.running)
            text = tr("Checking the table's code patterns in this version of %1...").arg(program);
        else if (buildCheck_.broken.isEmpty())
            text = buildCheck_.patterns > 0
                ? tr("Checked against this version of %1: all %n code pattern(s) found.", nullptr, buildCheck_.patterns).arg(program)
                : tr("This table finds its code by its own script, so there is nothing to check against this version of %1.").arg(program);
        else
            text = (!buildCheck_.updated ? QString()
                    : !buildCheck_.before.isEmpty() && buildCheck_.before != buildCheck_.label
                        ? tr("The game was updated (the table was last checked on %1). ").arg(buildCheck_.before)
                        : tr("The game was updated. ")) +
                   tr("%n cheat(s) do not find their code in this version of %1: %2", nullptr, static_cast<int>(buildCheck_.broken.size()))
                       .arg(program, buildCheck_.broken.mid(0, 6).join(", ") + (buildCheck_.broken.size() > 6 ? ", ..." : ""));
        // Before anything is pressed: what a repaired copy would fix.
        if (!buildCheck_.running && !buildCheck_.broken.isEmpty() && buildCheck_.repairable >= 0)
            text += QStringLiteral(" ") + (buildCheck_.repairable > 0
                ? tr("Repair a Copy can fix %n of them.", nullptr, buildCheck_.repairable)
                : tr("None of them can be repaired automatically: the game's code changed too much."));
        auto* label = new QLabel(text);
        label->setWordWrap(true);
        label->setProperty("secondary", buildCheck_.broken.isEmpty());
        if (!buildCheck_.broken.isEmpty()) label->setStyleSheet(QStringLiteral("color: #EF9F27;"));
        row->addWidget(iconLabel(buildCheck_.broken.isEmpty() ? "shield" : "eye",
                                 buildCheck_.broken.isEmpty() ? QColor("#639922") : QColor("#EF9F27"), 16));
        row->addWidget(label, 1);
        if (!buildCheck_.running && (!buildCheck_.broken.isEmpty() || !buildCheck_.wrongRestore.isEmpty())) {
            auto* repair = new QPushButton(tr("Repair a Copy..."));
            repair->setObjectName("repairTableCopy");
            repair->setToolTip(tr("Find the closest code of each broken cheat in this game version and save a repaired "
                                  "copy of the table, after showing every change"));
            connect(repair, &QPushButton::clicked, this, [this]() { repairTableForGame(); });
            row->addWidget(repair);
        }
        if (!buildCheck_.running) {
            auto* again = new QPushButton(tr("Check again"));
            connect(again, &QPushButton::clicked, this, [this]() { checkTableForGameBuild(true); });
            row->addWidget(again);
        }
        top->addLayout(row);
        if (!buildCheck_.running) {
            const QStringList lost = unresolvedPointerRecords();
            // In the menu most values cannot be read, as expected: the header
            // says so, and the list of them would only alarm.
            if (!lost.isEmpty() && gameState_ != 1) {
                auto* note = new QLabel(tr("%n value(s) cannot be read now: %1. Some only resolve after their cheat is "
                                           "switched on; after a game update their pointer paths may need finding again "
                                           "(Pointers page).", nullptr, static_cast<int>(lost.size()))
                                            .arg(lost.mid(0, 6).join(", ") + (lost.size() > 6 ? ", ..." : "")));
                note->setWordWrap(true);
                note->setProperty("secondary", true);
                top->addWidget(note);
                // Pointer records only (the code patterns all found): Repair a Copy... looks for their moved bases.
                if (buildCheck_.broken.isEmpty() && buildCheck_.wrongRestore.isEmpty() && !buildCheck_.running) {
                    auto* repairPointers = new QPushButton(tr("Repair a Copy..."));
                    repairPointers->setObjectName("repairPointerCopy");
                    repairPointers->setToolTip(tr("Look for the moved base of each pointer record that does not read and save "
                                                  "a repaired copy of the table, after showing every change"));
                    connect(repairPointers, &QPushButton::clicked, this, [this]() { repairTableForGame(); });
                    auto* row = new QHBoxLayout;
                    row->addStretch(1);
                    row->addWidget(repairPointers);
                    top->addLayout(row);
                }
            }
        }
        if (!buildCheck_.running && !buildCheck_.wrongRestore.isEmpty()) {
            auto* warn = new QLabel(tr("Switching these off would write back other bytes than the game's own, so the game's "
                                       "code would stay changed: %1. Restart the game after using them.")
                                        .arg(buildCheck_.wrongRestore.join(", ")));
            warn->setWordWrap(true);
            warn->setStyleSheet(QStringLiteral("color: #EF9F27;"));
            top->addWidget(warn);
        }
    }
    // A table made for another game, still open after switching games (this
    // game has no table of its own): say so, and offer to close it.
    if (process_ && !currentTablePath_.isEmpty() &&
        tableIsForAnotherGame(currentTablePath_, currentGameKey_.isEmpty() ? gameKeyFor((pid_t)currentPid_, currentProcessName_)
                                                                           : currentGameKey_)) {
        auto* row = new QHBoxLayout;
        auto* note = new QLabel(tr("%1 was made for another game, not %2.")
                                    .arg(QFileInfo(currentTablePath_).completeBaseName(), currentProcessName_));
        note->setWordWrap(true);
        note->setObjectName("tableForAnotherGame");
        note->setStyleSheet(QStringLiteral("color: #EF9F27;"));
        auto* close = new QPushButton(tr("Close table"));
        close->setObjectName("closeTableButton");
        connect(close, &QPushButton::clicked, this, [this]() { closeTable(); });
        row->addWidget(note, 1);
        row->addWidget(close);
        gameBody_->addLayout(row);
    }
    // Per game and table: load it automatically, and trust it to restore cheats.
    if (process_ && !currentTablePath_.isEmpty() && !deck) {
        const QString key = currentGameKey_.isEmpty() ? gameKeyFor((pid_t)currentPid_, currentProcessName_) : currentGameKey_;
        auto* row = new FlowLayout(16);
        row->setObjectName("tableOptions");
        auto* autoLoad = new QCheckBox(tr("Load this table automatically for this game"));
        autoLoad->setChecked(gameAutoLoad(key));
        connect(autoLoad, &QCheckBox::toggled, this, [this, key](bool on) { setGameAutoLoad(key, on); });
        auto* trust = new QCheckBox(tr("I trust this table: turn my cheats back on automatically"));
        trust->setChecked(tableTrusted(currentTablePath_));
        trust->setToolTip(tr("Its scripts then run without asking when it loads, and the cheats you had on come back."));
        const QString path = currentTablePath_;
        connect(trust, &QCheckBox::toggled, this, [this, path](bool on) {
            setTableTrusted(path, on);
            if (on) saveActiveCheats();
        });
        row->addWidget(autoLoad);
        row->addWidget(trust);
        top->addLayout(row);
    }
    // The in-game overlay: one switch, whether this game shows it, and the
    // line Steam needs when it does not.
    if (process_ && currentPid_ > 0 && !deck && !trainer_.active) {
        auto* row = new QHBoxLayout;
        row->setSpacing(8);
        QHBoxLayout* stateRow = nullptr;
        auto* overlaySwitch = new Switch;
        overlaySwitch->setChecked(inGameOverlayEnabled());
        overlaySwitch->setAccessibleName(tr("Show my cheats inside the game"));
        connect(overlaySwitch, &QAbstractButton::toggled, this, [this](bool on) {
            setInGameOverlayEnabled(on);
            applyOverlaySettings();
            rebuildValueHotkeys();   // the overlay's own key comes and goes with it
            QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
        });
        row->addWidget(overlaySwitch);
        auto* label = new QLabel(tr("Show my cheats inside the game"));
        row->addWidget(label);
        if (inGameOverlayEnabled()) {
            // Where the box sits: top centre keeps off most games' own bars.
            auto* where = new QComboBox;
            where->setAccessibleName(tr("Where the overlay sits"));
            where->addItem(tr("Top centre"), "top-center");
            where->addItem(tr("Top left"), "top-left");
            where->addItem(tr("Top right"), "top-right");
            where->addItem(tr("Bottom left"), "bottom-left");
            where->addItem(tr("Bottom right"), "bottom-right");
            where->setCurrentIndex(std::max(0, where->findData(QSettings().value("overlay/position", "top-center").toString())));
            connect(where, &QComboBox::currentIndexChanged, this, [this, where]() {
                QSettings().setValue("overlay/position", where->currentData().toString());
                overlayTextWritten_.clear();
                updateGameOverlay();
                updateOverlayStatus();
            });
            row->addWidget(where);
            auto* size = new QComboBox;
            size->setAccessibleName(tr("The overlay's text size"));
            size->addItem(tr("Small"), "small");
            size->addItem(tr("Medium"), "medium");
            size->addItem(tr("Large"), "large");
            size->setCurrentIndex(std::max(0, size->findData(QSettings().value("overlay/size", "medium").toString())));
            connect(size, &QComboBox::currentIndexChanged, this, [this, size]() {
                QSettings().setValue("overlay/size", size->currentData().toString());
                overlayTextWritten_.clear();
                updateGameOverlay();
                updateOverlayStatus();
            });
            row->addWidget(size);
            auto* count = new QComboBox;
            count->setAccessibleName(tr("How many cheats the overlay lists"));
            for (int n : {3, 5, 8, 12}) count->addItem(tr("%n cheat(s)", nullptr, n), n);
            count->setCurrentIndex(std::max(0, count->findData(QSettings().value("overlay/maxCheats", 8).toInt())));
            connect(count, &QComboBox::currentIndexChanged, this, [this, count]() {
                QSettings().setValue("overlay/maxCheats", count->currentData().toInt());
                overlayTextWritten_.clear();
                updateGameOverlay();
                updateOverlayStatus();
            });
            row->addWidget(count);
            // Hidden completely and back, also with its key from inside the game.
            const QString toggleKey = QSettings().value("overlay/toggleKey", cheatKey(0)).toString();
            auto* tag = new QCheckBox(tr("Hidden (%1)").arg(toggleKey));
            tag->setToolTip(tr("Hide the overlay completely. %1 does the same from inside the game, and brings it back.").arg(toggleKey));
            tag->setChecked(QSettings().value("overlay/collapsed", false).toBool());
            connect(tag, &QCheckBox::toggled, this, [this](bool on) {
                QSettings().setValue("overlay/collapsed", on);
                overlayTextWritten_.clear();
                updateGameOverlay();
                updateOverlayStatus();
            });
            row->addWidget(tag);
        }
        if (inGameOverlayEnabled()) {
            // Drawn by the game itself when the layer is in it (a game started
            // through Wolf CE), else by a window over the game.
            const bool inGame = overlayLayerInGame();
            auto* state = new QLabel(inGame ? tr("Drawn inside this game: cheats that are on, pinned values, hotkeys")
                                            : tr("Shown over the game in a window. In exclusive fullscreen, start the game through Wolf CE instead"));
            state->setProperty("secondary", true);
            state->setWordWrap(true);
            // Its own line under the choices: beside them it was pressed into
            // a column a few letters wide when the AI panel took room.
            stateRow = new QHBoxLayout;
            stateRow->addWidget(state, 1);
            row->addStretch(1);
            if (!inGame) {
                const QString line = launcherPath() + QStringLiteral(" --launch %command%");
                auto* copy = new QPushButton(tr("Copy the Steam launch option"));
                copy->setToolTip(tr("Paste it into the game's Properties > Launch Options in Steam: %1").arg(line));
                connect(copy, &QPushButton::clicked, this, [this, line, copy]() {
                    QGuiApplication::clipboard()->setText(line);
                    copy->setText(tr("Copied"));
                    statusBar()->showMessage(tr("Paste it into the game's Properties > Launch Options in Steam, then start the game from Steam."), 10000);
                });
                stateRow->addWidget(copy);
            }
        } else {
            row->addStretch(1);
        }
        top->addLayout(row);
        if (stateRow) top->addLayout(stateRow);
    }
    if (ents.empty()) {
        auto* load = new QPushButton(tr("Load a table..."));
        setLineIcon(load, "folder");
        connect(load, &QPushButton::clicked, this, [this]() { onLoadTable(); });
        auto* hunt = new QPushButton(tr("Hunt a value"));
        setLineIcon(hunt, "target");
        hunt->setProperty("primary", true);
        connect(hunt, &QPushButton::clicked, this, [this]() { showPage("hunt"); });
        auto* row = new QHBoxLayout;
        row->addWidget(load);
        row->addWidget(hunt);
        row->addStretch();
        gameBody_->addLayout(row);
        gameBody_->addStretch(1);
        return;
    }

    // Favorites: a star on each cheat; starred cheats turn on when the game
    // starts (with the script that sets them up).
    const QString favPath = currentTablePath_;
    const QStringList favorites = favoriteCheats(favPath);
    auto makeStar = [&](int id, const QString& cheatName) -> QWidget* {
        auto* star = new QToolButton;
        star->setObjectName("favoriteStar");
        star->setAutoRaise(true);
        star->setCheckable(true);
        star->setChecked(favorites.contains(QString::number(id)));
        star->setText(star->isChecked() ? QStringLiteral("\u2605") : QStringLiteral("\u2606"));
        star->setToolTip(tr("Favorite: turn this on by itself when the game starts"));
        star->setAccessibleName(tr("Favorite: %1").arg(cheatName));
        star->setEnabled(!favPath.isEmpty());
        connect(star, &QToolButton::toggled, this, [this, favPath, id, star](bool on) {
            star->setText(on ? QStringLiteral("\u2605") : QStringLiteral("\u2606"));
            setFavoriteCheat(favPath, id, on);
            // A favourite gets its key by itself: the next free one.
            if (on) {
                const int r = addressListModel_->rowOfId(id);
                if (r >= 0 && addressListModel_->entries()[r].hotkeyKeys.isEmpty() && !addressListModel_->entries()[r].autoAsmScript.isEmpty())
                    QTimer::singleShot(0, this, [this]() { giveFavoritesHotkeys(); });
            }
        });
        return star;
    };
    // Presets: named sets of cheats and values, one click (or Back+LT/RT on a gamepad).
    if (!favPath.isEmpty() && !deck) {
        auto* row = new QHBoxLayout;
        row->setSpacing(6);
        auto* title = new QLabel(tr("Presets:"));
        title->setProperty("secondary", true);
        row->addWidget(title);
        for (const auto& preset : tablePresets(favPath)) {
            const QString name = QString::fromStdString(preset.name);
            auto* b = new QPushButton(name);
            b->setToolTip(tr("%n cheat(s) on. Right-click to delete.", nullptr, static_cast<int>(preset.on.size())));
            b->setContextMenuPolicy(Qt::CustomContextMenu);
            connect(b, &QPushButton::clicked, this, [this, name]() { applyPreset(name); });
            connect(b, &QWidget::customContextMenuRequested, this, [this, name]() {
                if (QMessageBox::question(this, tr("Delete preset"), tr("Delete the preset \"%1\"?").arg(name)) == QMessageBox::Yes) {
                    deletePreset(name);
                    QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
                }
            });
            row->addWidget(b);
        }
        auto* save = new QPushButton(tr("Save as preset..."));
        save->setToolTip(tr("Keep the cheats that are on now, and the values they hold, under a name"));
        connect(save, &QPushButton::clicked, this, [this]() {
            bool ok = false;
            const QString name = QInputDialog::getText(this, tr("Save as preset"), tr("Name (for example Boss fight):"),
                                                       QLineEdit::Normal, QString(), &ok);
            if (ok && saveCurrentAsPreset(name)) QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
        });
        row->addWidget(save);
        row->addStretch(1);
        top->addLayout(row);
    }
    if (!favPath.isEmpty() && !deck) {
        auto* hint = new QLabel(favorites.isEmpty()
            ? tr("Star the cheats you always use: they turn on by themselves when the game starts.")
            : tr("%n favorite(s): they turn on by themselves when the game starts.", nullptr, (int)favorites.size()));
        hint->setProperty("secondary", true);
        auto* hintRow = new QHBoxLayout;
        hintRow->addWidget(hint);
        // Favourites without a key: give each a free one in one click.
        bool missing = false;
        for (const QString& idText : favorites) {
            const int r = addressListModel_->rowOfId(idText.toInt());
            if (r >= 0 && addressListModel_->entries()[r].hotkeyKeys.isEmpty()) { missing = true; break; }
        }
        if (missing) {
            auto* give = new QPushButton(tr("Give my favourites hotkeys"));
            give->setToolTip(tr("A free key from %1 to %2 for each favourite without one").arg(cheatKey(1), cheatKey(9)));
            connect(give, &QPushButton::clicked, this, [this]() { giveFavoritesHotkeys(); });
            hintRow->addWidget(give);
        }
        hintRow->addStretch(1);
        gameBody_->addLayout(hintRow);
    }

    // Sections: each visible group or parent entry heads the records under it.
    QGridLayout* grid = nullptr;
    int gridCount = 0, sectionCards = 0;
    // Three card columns, more on wide screens, from the width the page has
    // now; a resize that changes the count builds the page again.
    const int available = gameHost_ ? static_cast<CenteredHost*>(gameHost_)->childWidth() : 0;
    gameColumns_ = gameCardColumns(available);
    const int columns = deck ? 2 : gameColumns_;
    // Deck tiles: big text, a highlighted face when on, room for a thumb.
    const double deckPoint = QApplication::font().pointSizeF() * 1.35;
    const QString deckStyle = QString("QPushButton#deckTile { font-size: %1pt; padding: 14px; text-align: left; min-height: %2px; }"
                                      "QPushButton#deckTile:checked { background: %3; color: white; }")
                                  .arg(deckPoint, 0, 'f', 1).arg(fontMetrics().height() * 3).arg(accent().name());
    // How many records sit under entry `row` (deeper ones that follow it).
    auto childrenOf = [&](int row) {
        int n = 0;
        for (size_t j = row + 1; row >= 0 && j < ents.size() && ents[j].indent > ents[row].indent; ++j) ++n;
        return n;
    };
    // A heading for the records under it. A script that heads others keeps
    // its switch (it is a cheat: "Open", "Enable"). A plain group whose
    // records the table hides until it is "activated" is a part of the list
    // to open and close, so it gets an arrow and the number of records in
    // it, not a switch: a page of switches that only unfold more switches
    // read as cheats that do nothing (a Bloodborne table with 30 groups).
    auto startSection = [&](const QString& name, const AddressEntry* head, int row) {
        auto* h = new QHBoxLayout;
        h->setSpacing(10);
        const int depth = row >= 0 ? std::min(ents[row].indent, 4) : 0;
        if (depth > 0) h->addSpacing(depth * 16);
        const bool script = head && !head->autoAsmScript.isEmpty();
        if (head && script) {
            auto* sw = new Switch;
            sw->setChecked(head->active);
            sw->setAccessibleName(name);
            const int id = head->id;
            connect(sw, &QAbstractButton::toggled, this, [this, id](bool checked) {
                const int r = addressListModel_->rowOfId(id);
                if (r < 0) return;
                const bool done = addressListModel_->setData(addressListModel_->index(r, 0), checked ? Qt::Checked : Qt::Unchecked, Qt::CheckStateRole);
                if (!checked || !done) return;
                // Turned on and off again by itself a moment later, with nothing
                // to undo: an action. From now on it has a Run button.
                QTimer::singleShot(1200, this, [this, id]() {
                    const int row = addressListModel_->rowOfId(id);
                    if (row < 0) return;
                    const auto& entry = addressListModel_->entries()[row];
                    ce::CheatEntry record;
                    record.autoAsmScript = entry.autoAsmScript.toStdString();
                    if (entry.active || !ce::recordHasNothingToUndo(record)) return;
                    if (ranOnce_.insert(currentTablePath_ + "#" + QString::number(id)).second) {
                        statusBar()->showMessage(tr("Done: %1 runs once, so it has a Run button now.").arg(entry.description), 6000);
                        rebuildGamePage();
                    }
                });
            });
            cardSwitches_[id] = sw;
            h->addWidget(sw);
            auto* l = new QLabel(name);
            l->setProperty("cardTitle", true);
            h->addWidget(l, 1);   // the switch sits right before its name
            h->addWidget(makeStar(head->id, name));
        } else if (head) {
            const int count = childrenOf(row);
            auto* fold = new QToolButton;
            fold->setObjectName("sectionFold");
            fold->setCheckable(true);
            fold->setChecked(head->active);
            fold->setAutoRaise(true);
            fold->setCursor(Qt::PointingHandCursor);
            fold->setToolButtonStyle(Qt::ToolButtonTextOnly);
            fold->setText((head->active ? QStringLiteral("\u25BE  ") : QStringLiteral("\u25B8  ")) + QString(name).replace("&", "&&") +
                          (head->active ? QString() : QStringLiteral("  (%1)").arg(count)));
            fold->setAccessibleName(head->active ? tr("%1, open").arg(name) : tr("%1, closed, %n cheat(s)", nullptr, count).arg(name));
            fold->setToolTip(head->active ? tr("Close this part of the list") : tr("Open this part of the list"));
            fold->setStyleSheet(QStringLiteral("QToolButton#sectionFold { border: none; background: transparent; font-weight: 600; "
                                               "text-align: left; padding: 3px 6px 3px 0; }"
                                               "QToolButton#sectionFold:focus { text-decoration: underline; }"));
            const int id = head->id;
            connect(fold, &QAbstractButton::toggled, this, [this, id](bool checked) {
                const int r = addressListModel_->rowOfId(id);
                if (r >= 0) addressListModel_->setData(addressListModel_->index(r, 0), checked ? Qt::Checked : Qt::Unchecked, Qt::CheckStateRole);
            });
            cardSwitches_[id] = fold;
            h->addWidget(fold);
            h->addStretch(1);
        } else {
            auto* l = new QLabel(name);
            l->setProperty("cardTitle", true);
            h->addWidget(l, 1);
        }
        gameBody_->addSpacing(6);
        gameBody_->addLayout(h);
        // A script that must be on before the rest can be used: say so while it is off.
        if (script && !head->active && head->optionsXml.contains("moHideChildren") && childrenOf(row) > 0) {
            auto* hint = new QLabel(tr("Turn this on first: it prepares the game, and the other %n cheat(s) of the table appear.",
                                       nullptr, childrenOf(row)));
            hint->setProperty("secondary", true);
            hint->setWordWrap(true);
            gameBody_->addWidget(hint);
        }
        grid = new QGridLayout;
        grid->setSpacing(8);
        if (depth > 0) grid->setContentsMargins(depth * 16, 0, 0, 0);
        for (int c = 0; c < columns; ++c) grid->setColumnStretch(c, 1);
        gameBody_->addLayout(grid);
        gridCount = 0;
        sectionCards = 0;
    };
    // A group with nothing under it is a line of text the table's author
    // wrote between the cheats ("Journey 1 = NG, Journey 2 = NG+1 ...").
    auto addNote = [&](const QString& text, int row) {
        auto* note = new QLabel(text);
        note->setProperty("secondary", true);
        note->setWordWrap(true);
        note->setTextInteractionFlags(Qt::TextSelectableByMouse);
        const int depth = row >= 0 ? std::min(ents[row].indent, 4) : 0;
        note->setContentsMargins(depth * 16, 0, 0, 0);
        gameBody_->addWidget(note);
        // The cards after it start their own rows, under the same heading.
        grid = new QGridLayout;
        grid->setSpacing(8);
        if (depth > 0) grid->setContentsMargins(depth * 16, 0, 0, 0);
        for (int c = 0; c < columns; ++c) grid->setColumnStretch(c, 1);
        gameBody_->addLayout(grid);
        gridCount = 0;
    };
    auto addCard = [&](QWidget* w) {
        if (!grid) startSection(tr("Cheats"), nullptr, -1);
        grid->addWidget(w, gridCount / columns, gridCount % columns);
        ++gridCount;
        ++sectionCards;
    };
    QStringList otherPrograms;
    const std::set<int> otherGame = cheatsForOtherGames(&otherPrograms);
    for (size_t i = 0; i < ents.size(); ++i) {
        const auto& e = ents[i];
        if (hidden[i]) continue;
        if (!showOtherGameCheats_ && otherGame.count(e.id)) continue;   // for another game or version
        const bool parent = i + 1 < ents.size() && ents[i + 1].indent > e.indent;
        const bool script = !e.autoAsmScript.isEmpty();
        if (e.isGroup || (parent && script)) {
            if (!script && !parent && e.hotkeyKeys.isEmpty()) { addNote(e.description.trimmed().remove(QRegularExpression("^\"|\"$")), (int)i); continue; }
            startSection(splitName(e.description).first, e.isGroup && !e.optionsXml.contains("moHideChildren") && !script ? nullptr : &e, (int)i);
            continue;
        }
        if (sectionCards >= 60) continue;   // long lists (teleport points) stay in Classic
        auto [name, subtitle] = splitName(e.description);
        if (deck && (script || e.isGroup)) {
            // One tile per cheat: pressing it (A on a gamepad) switches it.
            auto* tile = new QPushButton(subtitle.isEmpty() ? name : name + "\n" + subtitle);
            tile->setObjectName("deckTile");
            tile->setCheckable(true);
            tile->setChecked(e.active);
            tile->setStyleSheet(deckStyle);
            tile->setFocusPolicy(Qt::StrongFocus);
            const int id = e.id;
            connect(tile, &QAbstractButton::toggled, this, [this, id](bool checked) {
                const int r = addressListModel_->rowOfId(id);
                if (r >= 0) addressListModel_->setData(addressListModel_->index(r, 0), checked ? Qt::Checked : Qt::Unchecked, Qt::CheckStateRole);
            });
            cardSwitches_[id] = tile;
            addCard(tile);
            continue;
        }
        auto* c = card();
        auto* cv = new QVBoxLayout(c);
        cv->setContentsMargins(10, 8, 10, 8);
        auto* top = new QHBoxLayout;
        top->setSpacing(8);
        const int id = e.id;
        const bool toggles = script || e.isGroup;
        const bool runsOnce = script && cheatRunsOnce(e.autoAsmScript, e.id);
        if (runsOnce) {
            // An action, not a switch: the script does its work and turns
            // itself off ("Echoes = 999,999,999"). As a switch it looked as
            // if it refused to stay on.
            name.remove(QRegularExpression(QStringLiteral("^[\u25BA\u25B6\u25B8\u2192>]+\\s*")));
            auto* run = new QPushButton(tr("Run"));
            run->setObjectName("runOnce");
            run->setToolTip(tr("Does this once. There is nothing to switch off afterwards."));
            run->setAccessibleName(tr("Run %1").arg(name));
            connect(run, &QPushButton::clicked, this, [this, id, run]() {
                const int r = addressListModel_->rowOfId(id);
                if (r < 0) return;
                // Still marked on from the last run (a script that does not
                // turn itself off): off first, there is nothing to undo.
                if (addressListModel_->entries()[r].active)
                    addressListModel_->setData(addressListModel_->index(r, 0), Qt::Unchecked, Qt::CheckStateRole);
                const bool ran = addressListModel_->setData(addressListModel_->index(r, 0), Qt::Checked, Qt::CheckStateRole);
                QPointer<QPushButton> button = run;
                run->setEnabled(false);
                run->setText(ran ? tr("Done") : tr("Failed"));
                QTimer::singleShot(1500, this, [button]() { if (button) { button->setText(MainWindow::tr("Run")); button->setEnabled(true); } });
            });
            top->addWidget(run);
        } else if (toggles || !e.isGroup) {
            // The switch first, beside the name it turns on. On a value it
            // freezes the value (the table editor's Active box), so the
            // simple view needs no trip to the table editor for that.
            auto* sw = new Switch;
            sw->setChecked(e.active);
            sw->setAccessibleName(toggles ? name : tr("Freeze %1").arg(name));   // a screen reader says which cheat the switch is
            if (!toggles) sw->setToolTip(tr("Freeze: the game cannot change this value while the switch is on"));
            connect(sw, &QAbstractButton::toggled, this, [this, id](bool checked) {
                const int r = addressListModel_->rowOfId(id);
                if (r >= 0) addressListModel_->setData(addressListModel_->index(r, 0), checked ? Qt::Checked : Qt::Unchecked, Qt::CheckStateRole);
            });
            cardSwitches_[id] = sw;
            top->addWidget(sw);
        }
        top->addWidget(iconLabel(cheatIcon(e.description), e.active ? accent() : palette().color(QPalette::PlaceholderText), 18));
        auto* nameLabel = new QLabel(name);
        nameLabel->setWordWrap(true);
        top->addWidget(nameLabel, 1);
        if (script && !deck) {
            // The cheat's key: shown when it has one, set in two clicks.
            auto* key = new QToolButton;
            key->setObjectName("pinButton");
            key->setAutoRaise(true);
            key->setText(e.hotkeyKeys.isEmpty() ? tr("Hotkey...") : e.hotkeyKeys);
            key->setAccessibleName(e.hotkeyKeys.isEmpty() ? tr("Set a hotkey for %1").arg(name) : tr("Hotkey of %1: %2").arg(name, e.hotkeyKeys));
            key->setToolTip(tr("The key that switches this cheat, also from inside the game"));
            connect(key, &QToolButton::clicked, this, [this, id]() { pickCheatHotkey(id); });
            top->addWidget(key);
            top->addWidget(makeStar(id, name));
        }
        if (toggles) {
            cv->addLayout(top);
            if (!subtitle.isEmpty()) { auto* s = new QLabel(subtitle); s->setProperty("secondary", true); s->setWordWrap(true); cv->addWidget(s); }
        } else {
            auto* pin = new QToolButton;
            pin->setObjectName("pinButton");
            // "Watch" shows the value in the sidebar on every page. It was
            // called "Pin", which the owner took for freezing (16 Dec 2026).
            pin->setText(pinned_.count(id) ? tr("Stop watching") : tr("Watch"));
            pin->setAutoRaise(true);
            pin->setAccessibleName(tr("Watch %1 in the sidebar").arg(name));
            pin->setToolTip(tr("Show this value in the sidebar on every page"));
            connect(pin, &QToolButton::clicked, this, [this, id, pin]() {
                if (pinned_.count(id)) pinned_.erase(id); else pinned_.insert(id);
                pin->setText(pinned_.count(id) ? tr("Stop watching") : tr("Watch"));
                updatePinned();
            });
            top->addWidget(pin);
            cv->addLayout(top);
            auto* value = new QPushButton(e.currentValue.isEmpty() ? QStringLiteral("?") : e.currentValue);
            value->setObjectName("valueButton");
            value->setFlat(true);
            value->setCursor(Qt::PointingHandCursor);
            value->setToolTip(tr("Click to change the value"));
            value->setStyleSheet(QString("QPushButton#valueButton { font-family: \"%1\"; font-size: %2pt; }")
                                     .arg(monospaceFont().family()).arg(QApplication::font().pointSizeF() * (deck ? 1.6 : 1.25), 0, 'f', 1));
            connect(value, &QPushButton::clicked, this, [this, id]() {
                const int r = addressListModel_->rowOfId(id);
                if (r < 0) return;
                bool ok = false;
                const QString text = QInputDialog::getText(this, tr("Change Value"), addressListModel_->entries()[r].description,
                                                           QLineEdit::Normal, addressListModel_->entries()[r].currentValue, &ok);
                if (ok) addressListModel_->setData(addressListModel_->index(r, 4), text, Qt::EditRole);
            });
            cardValues_[id] = value;
            cv->addWidget(value);
            if (!subtitle.isEmpty()) { auto* s = new QLabel(subtitle); s->setProperty("secondary", true); cv->addWidget(s); }
        }
        addCard(c);
    }
    if (!otherGame.empty()) {
        // Said once, with a way to see them: the table also has cheats for
        // programs this game does not have.
        auto* row = new QHBoxLayout;
        auto* note = new QLabel(tr("%n cheat(s) of this table are for another game or version: they need %1, which %2 does not have.",
                                   nullptr, static_cast<int>(otherGame.size()))
                                    .arg(otherPrograms.join(", "), currentProcessName_));
        note->setProperty("secondary", true);
        note->setWordWrap(true);
        auto* show = new QCheckBox(tr("Show them"));
        show->setChecked(showOtherGameCheats_);
        connect(show, &QCheckBox::toggled, this, [this](bool on) {
            showOtherGameCheats_ = on;
            QTimer::singleShot(0, this, [this]() { rebuildGamePage(); });
        });
        row->addWidget(note, 1);
        row->addWidget(show);
        gameBody_->addSpacing(8);
        gameBody_->addLayout(row);
    }
    gameBody_->addStretch(1);
    if (scrollArea) {
        // Give the page its new height now. Left to the event loop, the new
        // rows were first drawn squeezed into the old height (a flash of
        // thin lines after every switch), and the scroll position could not
        // be put back until the height was right.
        if (QWidget* host = scrollArea->widget()) {
            // Style every new widget before the layout asks for sizes: an
            // unstyled card reports the size of an empty frame.
            for (QWidget* w : host->findChildren<QWidget*>()) w->ensurePolished();
        }
        if (bodyWidget) bodyWidget->show();
        gameBody_->activate();
        if (QWidget* host = scrollArea->widget()) {
            if (host->layout()) host->layout()->activate();
            host->updateGeometry();
            const int needed = host->minimumSizeHint().height();
            if (needed > 0) host->resize(host->width(), std::max(needed, scrollArea->viewport()->height()));
        }
        QPointer<QScrollArea> area = scrollArea;
        auto restore = [area, keepScroll]() { if (area) area->verticalScrollBar()->setValue(keepScroll); };
        restore();
        QTimer::singleShot(0, this, restore);
    }
    if (focusedCheat >= 0)
        if (auto it = cardSwitches_.find(focusedCheat); it != cardSwitches_.end() && it->second) it->second->setFocus(Qt::OtherFocusReason);
}

QStringList MainWindow::unresolvedPointerRecords() const {
    QStringList out;
    if (!process_) return out;
    const std::set<int> other = cheatsForOtherGames();
    for (const auto& e : addressListModel_->entries()) {
        if (e.isGroup || !e.autoAsmScript.isEmpty() || e.addressExpr.isEmpty() || other.count(e.id)) continue;
        if (e.currentValue == QStringLiteral("??") && !out.contains(e.description)) out << e.description;
    }
    return out;
}

// "8 of 120 cheats on": the cheats are the table's scripts that stay on
// The values of the table tell a loaded save from the menu: a game's
// character data is not there before a save is loaded, so its pointers
// lead nowhere. Needs at least four such values to say anything.
int MainWindow::gameStateNow() const {
    if (!process_ || needsAccess_) return 0;
    const std::set<int> other = cheatsForOtherGames();
    int total = 0, readable = 0;
    for (const auto& e : addressListModel_->entries()) {
        if (e.isGroup || !e.autoAsmScript.isEmpty() || e.addressExpr.isEmpty() || other.count(e.id)) continue;
        ++total;
        if (e.currentValue != QStringLiteral("??") && !e.currentValue.isEmpty()) ++readable;
    }
    if (total < 4) return 0;
    return readable * 2 >= total ? 2 : 1;
}

// Every two seconds: the page and the favourites follow the game from the
// menu into a save and back.
void MainWindow::updateGameState() {
    if (!process_ || !pages_) { gameState_ = 0; return; }
    const int now = gameStateNow();
    if (now == gameState_) return;
    const int before = gameState_;
    gameState_ = now;
    if (currentPageId() == "game") rebuildGamePage();
    if (now == 2 && before == 1) {
        statusBar()->showMessage(tr("Save loaded: the values can be read now."), 6000);
        // The favourites that could not turn on in the menu.
        if (!currentTablePath_.isEmpty() && (tableTrusted(currentTablePath_) || !favoriteCheats(currentTablePath_).isEmpty())) {
            restoreAttempts_ = 0;
            QTimer::singleShot(1500, this, &MainWindow::restoreCheats);
        }
    }
}

// What a table's script says with showMessage. One box that does not block
// the game or the other cheats; further messages join it while it is open.
void MainWindow::showTableMessage(const QString& text) {
    if (text.trimmed().isEmpty()) return;
    statusBar()->showMessage(text.section('\n', 0, 0), 8000);
    if (!isVisible() || QGuiApplication::platformName() == QLatin1String("offscreen")) return;
    if (tableMessageBox_ && tableMessageBox_->isVisible()) {
        QString all = tableMessageBox_->text() + "\n\n" + text;
        if (all.size() > 4000) all = all.right(4000);
        tableMessageBox_->setText(all);
        return;
    }
    auto* box = new QMessageBox(QMessageBox::Information,
                                currentTablePath_.isEmpty() ? tr("Table") : QFileInfo(currentTablePath_).completeBaseName(),
                                text, QMessageBox::Ok, this);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setModal(false);
    box->setTextFormat(Qt::PlainText);
    tableMessageBox_ = box;
    box->show();
}

// One key for a cheat, asked in a small box; an empty key removes it. The
// record's other hotkeys (set a value, increase) stay as they are.
void MainWindow::pickCheatHotkey(int id) {
    int row = addressListModel_->rowOfId(id);
    if (row < 0) return;
    const QString name = addressListModel_->entries()[row].description;
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Hotkey"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* label = new QLabel(tr("Press the key (or keys) that switch \"%1\". It works inside the game too.").arg(name));
    label->setWordWrap(true);
    layout->addWidget(label);
    auto* edit = new QKeySequenceEdit(QKeySequence(addressListModel_->entries()[row].hotkeyKeys));
    edit->setAccessibleName(tr("The hotkey"));
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    edit->setMaximumSequenceLength(1);
#endif
    label->setBuddy(edit);
    layout->addWidget(edit);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    // A key the desktop leaves alone and no other cheat uses.
    auto* suggest = buttons->addButton(tr("Suggest"), QDialogButtonBox::ActionRole);
    suggest->setToolTip(tr("A free key from %1 to %2: GNOME and KDE do not use them").arg(cheatKey(1), cheatKey(9)));
    connect(suggest, &QPushButton::clicked, &dialog, [this, edit]() {
        const QString key = freeCheatHotkey();
        if (!key.isEmpty()) edit->setKeySequence(QKeySequence(key));
    });
    auto* none = buttons->addButton(tr("No hotkey"), QDialogButtonBox::ResetRole);
    connect(none, &QPushButton::clicked, edit, &QKeySequenceEdit::clear);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    edit->setFocus();
    if (dialog.exec() != QDialog::Accepted) return;
    row = addressListModel_->rowOfId(id);
    if (row < 0) return;
    const std::string keys = edit->keySequence().toString(QKeySequence::PortableText).toStdString();
    // The toggle is action 0 (the first of the Set/Change hotkeys list).
    std::vector<ce::CheatHotkey> hotkeys = addressListModel_->hotkeysOf(row);
    auto toggle = std::find_if(hotkeys.begin(), hotkeys.end(), [](const ce::CheatHotkey& h) { return h.action == 0; });
    if (keys.empty()) { if (toggle != hotkeys.end()) hotkeys.erase(toggle); }
    else if (toggle != hotkeys.end()) toggle->keys = keys;
    else hotkeys.insert(hotkeys.begin(), ce::CheatHotkey{0, keys, "", ""});
    addressListModel_->setHotkeys(row, hotkeys);
    rememberCheatHotkey(id, QString::fromStdString(keys));
    rebuildValueHotkeys();
    rebuildGamePage();
}

QString tableSettingsKey(const QString& path);   // gui/wolf_auto.cpp

void MainWindow::rememberCheatHotkey(int id, const QString& keys) {
    if (currentTablePath_.isEmpty()) return;
    const QString key = "tables/" + tableSettingsKey(currentTablePath_) + "/hotkeys/" + QString::number(id);
    if (keys.isEmpty()) QSettings().remove(key);
    else QSettings().setValue(key, keys);
}

void MainWindow::applyRememberedHotkeys(const QString& path) {
    if (path.isEmpty()) return;
    QSettings s;
    s.beginGroup("tables/" + tableSettingsKey(path) + "/hotkeys");
    bool changed = false;
    for (const QString& idText : s.childKeys()) {
        const int row = addressListModel_->rowOfId(idText.toInt());
        const QString keys = s.value(idText).toString();
        if (row < 0 || keys.isEmpty() || !addressListModel_->entries()[row].hotkeyKeys.isEmpty()) continue;
        std::vector<ce::CheatHotkey> hotkeys = addressListModel_->hotkeysOf(row);
        hotkeys.insert(hotkeys.begin(), ce::CheatHotkey{0, keys.toStdString(), "", ""});
        addressListModel_->setHotkeys(row, hotkeys);
        changed = true;
    }
    if (changed) rebuildValueHotkeys();
    renumberFavoriteHotkeys(path);
    moveCheatKeysToScheme();
}

// The cheat keys Wolf CE gave by itself in another scheme (Ctrl+Shift+1 from
// before 2.1.7, or after the setting was changed) move to the same slot of
// the chosen scheme, where that key is free. A key the user typed that is
// no slot of any scheme is left alone. The overlay's own key follows.
void MainWindow::moveCheatKeysToScheme() {
    const QString current = cheatKeyScheme();
    QSettings s;
    QString other;
    if (cheatKeySlot(s.value("overlay/toggleKey").toString(), &other) == 0 && other != current)
        s.remove("overlay/toggleKey");   // back to the default, slot 0 of the chosen scheme
    QSet<QString> taken;
    for (const auto& e : addressListModel_->entries())
        for (const QString& key : {e.hotkeyKeys, e.increaseHotkeyKeys, e.decreaseHotkeyKeys, e.setValueHotkeyKeys})
            if (!key.isEmpty()) taken.insert(QKeySequence(key).toString(QKeySequence::PortableText));
    bool changed = false;
    for (int row = 0; row < static_cast<int>(addressListModel_->entries().size()); ++row) {
        const int id = addressListModel_->entries()[row].id;
        std::vector<ce::CheatHotkey> hotkeys = addressListModel_->hotkeysOf(row);
        bool rowChanged = false;
        for (auto& h : hotkeys) {
            QString scheme;
            const QString old = QString::fromStdString(h.keys);
            const int slot = cheatKeySlot(old, &scheme);
            if (slot < 1 || scheme == current) continue;
            const QString moved = QKeySequence(cheatKey(slot, current)).toString(QKeySequence::PortableText);
            if (taken.contains(moved)) continue;
            taken.remove(QKeySequence(old).toString(QKeySequence::PortableText));
            taken.insert(moved);
            h.keys = moved.toStdString();
            if (h.action == 0 && !currentTablePath_.isEmpty()) {
                const QString remembered = "tables/" + tableSettingsKey(currentTablePath_) + "/hotkeys/" + QString::number(id);
                if (s.contains(remembered)) s.setValue(remembered, moved);
            }
            rowChanged = true;
        }
        if (rowChanged) { addressListModel_->setHotkeys(row, hotkeys); changed = true; }
    }
    if (changed) rebuildValueHotkeys();
}

void MainWindow::renumberFavoriteHotkeys(const QString& path) {
    const QString done = "tables/" + tableSettingsKey(path) + "/hotkeysDigits";
    QSettings s;
    const QStringList favorites = favoriteCheats(path);
    if (s.value(done, false).toBool() || favorites.isEmpty()) return;
    // The suggested keys of either kind: all of them are dealt again, in
    // table order, so the first favourite has 1. Nothing happens unless one
    // of them is an F key.
    static const QRegularExpression suggested(QStringLiteral("^Ctrl\\+Shift\\+F?\\d+$"));
    auto renumbered = [&](const auto& e) {
        return favorites.contains(QString::number(e.id)) && suggested.match(e.hotkeyKeys).hasMatch();
    };
    QSet<QString> taken;
    bool anyF = false;
    for (const auto& e : addressListModel_->entries()) {
        if (renumbered(e)) { anyF = anyF || e.hotkeyKeys.contains("+F"); continue; }   // its key is given up
        for (const QString& key : {e.hotkeyKeys, e.increaseHotkeyKeys, e.decreaseHotkeyKeys, e.setValueHotkeyKeys})
            if (!key.isEmpty()) taken.insert(key);
    }
    if (!anyF) { s.setValue(done, true); return; }
    bool changed = false;
    for (int row = 0; row < static_cast<int>(addressListModel_->entries().size()); ++row) {
        const auto e = addressListModel_->entries()[row];
        if (!renumbered(e)) continue;
        QString digit;
        for (int n = 1; n <= 9 && digit.isEmpty(); ++n)
            if (!taken.contains(QStringLiteral("Ctrl+Shift+%1").arg(n))) digit = QStringLiteral("Ctrl+Shift+%1").arg(n);
        if (digit.isEmpty()) break;
        taken.insert(digit);
        if (digit == e.hotkeyKeys) continue;
        std::vector<ce::CheatHotkey> hotkeys = addressListModel_->hotkeysOf(row);
        for (auto& h : hotkeys)
            if (h.action == 0 && QString::fromStdString(h.keys) == e.hotkeyKeys) { h.keys = digit.toStdString(); break; }
        addressListModel_->setHotkeys(row, hotkeys);
        s.setValue("tables/" + tableSettingsKey(path) + "/hotkeys/" + QString::number(e.id), digit);
        changed = true;
    }
    s.setValue(done, true);
    if (changed) rebuildValueHotkeys();
}

// The first of Ctrl+Shift+1..9, then Ctrl+Shift+F1..F12, that no record of the table uses. The
// desktops keep Alt+F keys (GNOME, KDE) and Ctrl+Alt+F keys (consoles) for
// themselves; Ctrl+Shift+F keys are free on both.
QString MainWindow::freeCheatHotkey(const QStringList& alsoTaken) const {
    QSet<QString> taken;
    for (const QString& key : alsoTaken) taken.insert(QKeySequence(key).toString(QKeySequence::PortableText));
    for (const auto& e : addressListModel_->entries())
        for (const QString& key : {e.hotkeyKeys, e.increaseHotkeyKeys, e.decreaseHotkeyKeys, e.setValueHotkeyKeys})
            if (!key.isEmpty()) taken.insert(QKeySequence(key).toString(QKeySequence::PortableText));
    // The nine cheat keys of the chosen scheme first (gui/cheat_keys.hpp), then the F keys.
    for (int n = 1; n <= 9; ++n) {
        const QString key = QKeySequence(cheatKey(n)).toString(QKeySequence::PortableText);
        if (!taken.contains(key)) return key;
    }
    for (int n = 1; n <= 12; ++n) {
        const QString key = QStringLiteral("Ctrl+Shift+F%1").arg(n);
        if (!taken.contains(key)) return key;
    }
    return {};
}

// Every favourite without a hotkey gets a free one.
void MainWindow::giveFavoritesHotkeys() {
    const QStringList favorites = favoriteCheats(currentTablePath_);
    int given = 0;
    for (const QString& idText : favorites) {
        const int row = addressListModel_->rowOfId(idText.toInt());
        if (row < 0 || !addressListModel_->entries()[row].hotkeyKeys.isEmpty()) continue;
        const QString key = freeCheatHotkey();
        if (key.isEmpty()) break;
        std::vector<ce::CheatHotkey> hotkeys = addressListModel_->hotkeysOf(row);
        hotkeys.insert(hotkeys.begin(), ce::CheatHotkey{0, key.toStdString(), "", ""});
        addressListModel_->setHotkeys(row, hotkeys);
        rememberCheatHotkey(idText.toInt(), key);
        ++given;
    }
    rebuildValueHotkeys();
    rebuildGamePage();
    statusBar()->showMessage(given ? tr("%n favourite(s) got a hotkey (%1, 2, ...).", nullptr, given).arg(cheatKey(1))
                                   : tr("Every favourite has a hotkey already."), 6000);
}

// A script that is an action: by its text, or seen to turn itself off here.
bool MainWindow::cheatRunsOnce(const QString& script, int id) const {
    if (script.isEmpty()) return false;
    if (ranOnce_.count(currentTablePath_ + "#" + QString::number(id))) return true;
    ce::CheatEntry record;
    record.autoAsmScript = script.toStdString();
    return ce::recordRunsOnce(record);
}

// (not its values, and not the scripts that run once).
void MainWindow::updateGameCheatCount() {
    if (!gameCountLabel_) return;
    int on = 0, cheats = 0;
    for (const auto& e : addressListModel_->entries()) {
        if (e.autoAsmScript.isEmpty()) continue;
        if (cheatRunsOnce(e.autoAsmScript, e.id)) continue;
        ++cheats;
        if (e.active) ++on;
    }
    gameCountLabel_->setText(cheats ? QStringLiteral("\u00b7  ") + tr("%1 of %n cheat(s) on", nullptr, cheats).arg(on) : QString());
}

std::set<int> MainWindow::cheatsForOtherGames(QStringList* missing) const {
    std::set<int> ids;
    if (!process_) return ids;
    QStringList loaded;
    for (const auto& m : process_->modules()) loaded << QString::fromStdString(m.name).toLower();
    // "libfoo.so" is loaded as "libfoo.so.6" too.
    // A native build of a program its table calls "game.exe" is loaded as
    // "game" (the Bloodborne port bb-probe).
    auto present = [&](const QString& program) {
        const QString p = program.toLower();
        const QString bare = p.endsWith(".exe") ? p.left(p.size() - 4) : QString();
        for (const QString& name : loaded)
            if (name == p || (p.endsWith(".so") && name.startsWith(p + ".")) || (!bare.isEmpty() && name == bare)) return true;
        return false;
    };
    const auto& ents = addressListModel_->entries();
    int hiddenIndent = -1;   // the records under a cheat for another game go with it
    for (const auto& e : ents) {
        if (hiddenIndent >= 0 && e.indent > hiddenIndent) { ids.insert(e.id); continue; }
        hiddenIndent = -1;
        ce::CheatEntry record;
        record.autoAsmScript = e.autoAsmScript.toStdString();
        record.luaScript = e.luaScript.toStdString();
        record.addressString = e.addressExpr.toStdString();
        const auto needs = ce::recordModules(record);
        if (needs.empty()) continue;
        if (std::any_of(needs.begin(), needs.end(), [&](const std::string& n) { return present(QString::fromStdString(n)); })) continue;
        ids.insert(e.id);
        hiddenIndent = e.indent;
        if (missing)
            for (const auto& n : needs)
                if (!missing->contains(QString::fromStdString(n))) *missing << QString::fromStdString(n);
    }
    return ids;
}

// ── Hunt a value ──
// The type to add an Any number result as, from the types that fit it there
// (bits: 0 byte, 1 2 bytes, 2 4 bytes, 3 8 bytes, 4 float, 5 double).
static ce::ValueType huntTypeOfCandidates(uint8_t candidates) {
    struct Pick { int bit; ce::ValueType type; };
    static const Pick order[] = {{2, ce::ValueType::Int32}, {4, ce::ValueType::Float}, {5, ce::ValueType::Double},
                                 {3, ce::ValueType::Int64}, {1, ce::ValueType::Int16}, {0, ce::ValueType::Byte}};
    for (const auto& p : order)
        if (candidates & (1u << p.bit)) return p.type;
    return ce::ValueType::Int32;
}

QWidget* MainWindow::buildHuntPage() {
    auto* page = new QWidget;
    auto* v = new QVBoxLayout(page);
    v->setContentsMargins(18, 14, 18, 14);
    v->setSpacing(10);
    auto* title = new QLabel(tr("Hunt a value"));
    title->setObjectName("pageTitle");
    auto* sub = new QLabel(tr("Type the number you see in the game and press Find. If the game shows a bar and no number, "
                              "press I Can't See a Number. Then change it in the game and say how it changed."));
    sub->setProperty("secondary", true);
    sub->setWordWrap(true);
    v->addWidget(title);
    v->addWidget(sub);

    auto* row = new QHBoxLayout;
    huntValue_ = new QLineEdit;
    huntValue_->setAccessibleName(tr("The number the game shows"));
    huntValue_->setPlaceholderText(tr("The number the game shows, e.g. 1520"));
    huntType_ = new QComboBox;
    // Indices into the Classic page's value type list. "Any number" is its
    // All type: whole numbers and decimals at once, so nobody has to know
    // how the game stores the value.
    huntType_->addItem(tr("Any number"), 10);
    huntType_->addItem(tr("Whole number (4 bytes)"), 2);
    huntType_->addItem(tr("Decimal (float)"), 4);
    huntType_->addItem(tr("Decimal (double)"), 5);
    huntType_->addItem(tr("Small number (2 bytes)"), 1);
    huntType_->addItem(tr("Byte"), 0);
    huntType_->addItem(tr("Big number (8 bytes)"), 3);
    huntType_->addItem(tr("Text"), 6);
    auto* find = new QPushButton(tr("Find"));
    find->setProperty("primary", true);
    connect(find, &QPushButton::clicked, this, [this]() { huntFirst(); });
    auto* unknown = new QPushButton(tr("I Can't See a Number"));
    unknown->setToolTip(tr("For a bar or a value the game does not show: every value is kept, "
                           "then you say how it changed."));
    connect(unknown, &QPushButton::clicked, this, [this]() { huntFirst(true); });
    connect(huntValue_, &QLineEdit::returnPressed, this, [this]() { huntStarted_ ? huntNext(0) : huntFirst(); });
    row->addWidget(huntValue_, 1);
    row->addWidget(huntType_);
    row->addWidget(find);
    row->addWidget(unknown);
    v->addLayout(row);

    huntSteps_ = new QLabel;
    huntSteps_->setProperty("secondary", true);
    v->addWidget(huntSteps_);
    auto* next = new QHBoxLayout;
    for (auto [text, kind] : {std::pair{tr("It went up"), 5}, {tr("It went down"), 6}, {tr("It changed"), 7},
                              {tr("It stayed the same"), 8}, {tr("It is now the value above"), 0}}) {
        auto* b = new QPushButton(text);
        const int k = kind;
        connect(b, &QPushButton::clicked, this, [this, k]() { huntNext(k); });
        huntNextButtons_.push_back(b);
        next->addWidget(b);
    }
    next->addStretch();
    v->addLayout(next);

    huntResults_ = new QGridLayout;
    huntResults_->setSpacing(8);
    v->addLayout(huntResults_);
    auto* bottom = new QHBoxLayout;
    auto* undo = new QPushButton(tr("Undo Last Answer"));
    undo->setToolTip(tr("Back to the places before your last answer, if you said the wrong thing."));
    connect(undo, &QPushButton::clicked, this, [this]() {
        if (!huntStarted_ || !undoScanBtn_ || !undoScanBtn_->isEnabled()) return;
        onUndoScan();
        refreshHuntResults();
    });
    huntUndo_ = undo;
    auto* restart = new QPushButton(tr("Start over"));
    connect(restart, &QPushButton::clicked, this, [this]() {
        if (firstScanBtn_->text() == tr("New Scan")) onFirstScan();   // resets the scan
        huntStarted_ = false;
        refreshHuntResults();
    });
    auto* advanced = new QPushButton(tr("Advanced options (table editor)"));
    connect(advanced, &QPushButton::clicked, this, [this]() { showPage("classic"); });
    bottom->addWidget(undo);
    bottom->addWidget(restart);
    bottom->addStretch();
    bottom->addWidget(advanced);
    v->addLayout(bottom);
    v->addStretch(1);
    refreshHuntResults();
    return page;
}

void MainWindow::huntFirst(bool unknown) {
    if (!process_) { statusBar()->showMessage(tr("Pick a game first (Start page or Ctrl+O)."), 5000); showPage("start"); return; }
    const QString value = unknown ? QString() : huntValue_->text().trimmed();
    if (!unknown && value.isEmpty()) {
        // An empty box no longer quietly means "every value": say what to do.
        huntSteps_->setText(tr("Type the number the game shows, or press I Can't See a Number for a bar."));
        huntValue_->setFocus();
        return;
    }
    if (firstScanBtn_->text() == tr("New Scan")) onFirstScan();   // a previous hunt: reset first
    int type = huntType_->currentData().toInt();
    // Every value of every number type is too many to keep: a bar is most
    // often a whole number (4 bytes); the step text says to try a decimal.
    huntUnknownFallback_ = unknown && type == 10;
    if (huntUnknownFallback_) type = 2;
    valueTypeCombo_->setCurrentIndex(type);
    scanTypeCombo_->setCurrentIndex(unknown ? 4 : 0);   // unknown initial value / exact
    scanValueEdit_->setText(value);
    onFirstScan();
    huntStarted_ = resultsModel_->resultCount() > 0 || firstScanBtn_->text() == tr("New Scan");
    huntUnknown_ = unknown;
    refreshHuntResults();
}

void MainWindow::huntNext(int scanType) {
    if (!huntStarted_) { huntFirst(); return; }
    const QString value = huntValue_->text().trimmed();
    if (scanType == 0 && value.isEmpty()) { statusBar()->showMessage(tr("Type the value you see first."), 5000); return; }
    scanTypeCombo_->setCurrentIndex(scanType);
    scanValueEdit_->setText(scanType == 0 ? value : QString());
    onNextScan();
    refreshHuntResults();
}

void MainWindow::refreshHuntResults() {
    if (!huntResults_) return;
    clearLayout(huntResults_);
    const size_t found = resultsModel_->resultCount();
    for (auto* b : huntNextButtons_) b->setEnabled(huntStarted_);
    if (huntUndo_) huntUndo_->setEnabled(huntStarted_ && undoScanBtn_ && undoScanBtn_->isEnabled());
    if (!huntStarted_) {
        huntSteps_->setText(tr("Step 1 of 3: type the number the game shows and press Find, "
                               "or press I Can't See a Number for a bar."));
        return;
    }
    QString step = found == 0
        ? (huntUnknownFallback_ ? tr("Nothing matches as a whole number. Start over, pick Decimal (float) and press I Can't See a Number.")
                                : tr("Nothing matches. Start over and try another value or type."))
        : found <= 6 ? tr("Step 3 of 3: %n left. Add the one that follows the game to your table.", nullptr, (int)found)
        : huntUnknown_
            ? tr("Step 2 of 3: %1 places kept. Make the bar change in the game (or keep it still), then say how it changed. "
                 "\"Before\" is the value at your last answer.").arg(QLocale().toString((qulonglong)found))
            : tr("Step 2 of 3: %1 found. Change the value in the game, then type the new number (or say how it changed).")
                  .arg(QLocale().toString((qulonglong)found));
    huntSteps_->setText(step);
    const int shown = (int)std::min<size_t>(found, 9);
    for (int i = 0; i < shown; ++i) {
        auto* c = card();
        auto* cv = new QVBoxLayout(c);
        cv->setContentsMargins(10, 8, 10, 8);
        auto* addr = new QLabel(resultsModel_->displayValueAt(i, 0));
        addr->setStyleSheet(QString("font-family: \"%1\";").arg(monospaceFont().family()));
        auto* val = new QLabel(resultsModel_->displayValueAt(i, 1) + "   " + tr("before: %1").arg(resultsModel_->displayValueAt(i, 2)));
        val->setToolTip(tr("Now, and the value at your last answer"));
        val->setProperty("cardTitle", true);
        cv->addWidget(addr);
        cv->addWidget(val);
        if (found <= 50) {
            auto* add = new QPushButton(tr("Add to table"));
            const uintptr_t a = resultsModel_->addressAt(i);
            // An Any number search knows which types fit each place: add it
            // as the first that fits (whole number, decimal, ...), not as bytes.
            ce::ValueType type = mainwindow_detail::mapValueType(valueTypeCombo_->currentIndex());
            if (type == ce::ValueType::All && lastResult_) type = huntTypeOfCandidates(lastResult_->allTypeCandidates(static_cast<size_t>(i)));
            connect(add, &QPushButton::clicked, this, [this, a, type]() {
                addressListModel_->addEntry(a, type, tr("Found value"));
                statusBar()->showMessage(tr("Added to the cheat table"), 4000);
            });
            cv->addWidget(add);
        }
        huntResults_->addWidget(c, i / 3, i % 3);
    }
    if (found > (size_t)shown) {
        auto* more = new QLabel(tr("+ %1 more").arg(QLocale().toString((qulonglong)(found - shown))));
        more->setProperty("secondary", true);
        huntResults_->addWidget(more, shown / 3 + 1, 0);
    }
}

// ── Pointers, Inspect, Lua studio ──
QWidget* MainWindow::buildToolPage(const QString& kind) {
    auto* page = new QWidget;
    auto* v = new QVBoxLayout(page);
    v->setContentsMargins(18, 14, 18, 14);
    v->setSpacing(10);
    struct Tool { QString title, text, command, icon; };
    std::vector<Tool> tools;
    QString heading, intro;
    if (kind == "pointers") {
        heading = tr("Pointers");
        intro = tr("Find a pointer path to a value so a cheat keeps working after the game restarts.");
        tools = {{tr("Pointer scan"), tr("Paths from static addresses to a value, with saved pointer maps to compare sessions."), "Pointer scan...", "route"},
                 {tr("Structure spider"), tr("Pointer paths near a value."), "Structure spider", "map"}};
    } else if (kind == "inspect") {
        heading = tr("Inspect");
        intro = tr("Look inside the game: memory, code and what changes a value.");
        tools = {{tr("Memory view"), tr("Hex view and disassembler."), "Memory View", "cpu"},
                 {tr("Debugger"), tr("Breakpoints, registers and stepping."), "Debugger", "eye"},
                 {tr("Memory regions"), tr("The game's memory map."), "Memory Regions", "layout"},
                 {tr("Mono dissector"), tr("Classes of Mono and Unity games."), "Mono dissector...", "game"},
                 {tr("Unreal Engine browser"), tr("Classes, properties and live objects of Unreal Engine 4 and 5 games."),
                  "Unreal Engine browser...", "game"},
                 {tr("Godot browser"), tr("Nodes and script variables of Godot 4 games."), "Godot browser...", "game"},
                 {tr("C++ classes"), tr("Classes by name and their live objects in games without a browser of their own: "
                                        "FromSoftware's games, The Witcher 3, Skyrim, Doom and most other C++ games."),
                  "C++ classes...", "game"}};
    } else {
        heading = tr("Lua studio");
        intro = tr("Run Lua with Cheat Engine's API. The table's own script is under Table > Show Cheat Table Lua Script.");
    }
    auto* title = new QLabel(heading);
    title->setObjectName("pageTitle");
    auto* sub = new QLabel(intro);
    sub->setProperty("secondary", true);
    sub->setWordWrap(true);
    v->addWidget(title);
    v->addWidget(sub);
    if (kind == "lua") {
        luaHost_ = new QVBoxLayout;
        v->addLayout(luaHost_, 1);
        return page;
    }
    auto* grid = new QGridLayout;
    grid->setSpacing(8);
    int i = 0;
    for (const auto& t : tools) {
        auto* c = card();
        auto* cv = new QVBoxLayout(c);
        auto* top = new QHBoxLayout;
        top->addWidget(iconLabel(t.icon, accent(), 18));
        auto* name = new QLabel(t.title);
        name->setProperty("cardTitle", true);
        top->addWidget(name, 1);
        cv->addLayout(top);
        auto* text = new QLabel(t.text);
        text->setProperty("secondary", true);
        text->setWordWrap(true);
        cv->addWidget(text);
        auto* open = new QPushButton(tr("Open"));
        const QString command = t.command;
        connect(open, &QPushButton::clicked, this, [this, command]() {
            if (!process_) { statusBar()->showMessage(tr("Pick a game first."), 4000); return; }
            if (command == "Debugger") { showDebugger(); return; }
            if (command == "Memory View") { if (auto* b = openMemoryView(0)) b->show(); return; }
            for (const auto& [label, action] : commandList())
                if (label.endsWith(command)) { action->trigger(); return; }
            openPanelByName(command);
        });
        cv->addWidget(open);
        grid->addWidget(c, i / 2, i % 2);
        ++i;
    }
    v->addLayout(grid);
    v->addStretch(1);
    return page;
}

void MainWindow::hostLuaConsole() {
    if (!luaHost_) return;
    luaEngine_.setProcess(process_.get());
    luaEngine_.setAddressList(addressListModel_);
    if (process_) { luaResolver_.loadProcess(*process_); luaEngine_.setResolver(&luaResolver_); }
    if (!luaConsole_) {
        auto* console = new LuaConsole(&luaEngine_, nullptr);
        console->setWindowFlags(Qt::Widget);
        luaConsole_ = console;
    }
    if (luaConsole_->parentWidget() != pages_->findChild<QWidget*>("page-lua")) {
        if (luaDock_) luaDock_->setWidget(nullptr);
        luaHost_->addWidget(luaConsole_);
    }
    luaConsole_->show();
}

// ── Pinned values ──
void MainWindow::updatePinned() {
    if (!pinnedBox_) return;
    std::vector<int> ids;
    for (int id : pinned_) if (addressListModel_->rowOfId(id) >= 0) ids.push_back(id);
    if (pinnedRows_.size() != ids.size()) {
        clearLayout(pinnedBox_);
        pinnedRows_.clear();
        for (int id : ids) {
            auto* l = new QLabel;
            l->setStyleSheet(QString("font-family: \"%1\";").arg(monospaceFont().family()));
            pinnedBox_->addWidget(l);
            pinnedRows_.push_back({id, l});
        }
    }
    for (auto& [id, label] : pinnedRows_) {
        const int r = addressListModel_->rowOfId(id);
        if (r < 0 || !label) continue;
        const auto& e = addressListModel_->entries()[r];
        const QString name = splitName(e.description).first;
        label->setText(QFontMetrics(label->font()).elidedText(name, Qt::ElideRight, 80) + "  " + e.currentValue);
    }
    // Nothing pinned: no title and no hint, the sidebar stays clean.
    pinnedHint_->setVisible(false);
    if (pinnedTitle_) pinnedTitle_->setVisible(!ids.empty());
}

} // namespace ce::gui
