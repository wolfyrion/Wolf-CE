#include "gui/overlay.hpp"

#include <QApplication>
#include <algorithm>
#include <QGuiApplication>
#include <QPainter>
#include <QScreen>
#include <QTimer>
#include <QWindow>

namespace ce::gui {

namespace {
// Above everything, for a game whose window cannot be found (the old way).
const Qt::WindowFlags kFloating = Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint |
                                  Qt::BypassWindowManagerHint | Qt::WindowTransparentForInput;
// A window of the game's: managed, so the window manager stacks it with the game.
const Qt::WindowFlags kAttached = Qt::Dialog | Qt::FramelessWindowHint | Qt::WindowTransparentForInput |
                                  Qt::WindowDoesNotAcceptFocus;
}

OverlayWindow::OverlayWindow(QWidget* parent) : QWidget(parent) {
    setWindowTitle(tr("Wolf CE Overlay"));
    setWindowFlags(kFloating);
    setAttribute(Qt::WA_TranslucentBackground);
    setAttribute(Qt::WA_NoSystemBackground);
    setAttribute(Qt::WA_TransparentForMouseEvents);
    setFocusPolicy(Qt::NoFocus);

    if (auto* screen = QGuiApplication::primaryScreen())
        setGeometry(screen->geometry());

    // No repaint loop: the setters repaint when something changes. Redrawing
    // a full-screen translucent window 60 times a second cost the game's
    // compositor for nothing, and its count was shown as the game's FPS.
}

OverlayWindow::~OverlayWindow() {
    if (windowHandle()) windowHandle()->setTransientParent(nullptr);
    delete attachedParent_;   // a handle to the game's window, not the window
}

void OverlayWindow::attachTo(unsigned long x11Window) {
    if (x11Window == attachedTo_) return;
    attachedTo_ = x11Window;
    const bool shown = isVisible();
    setWindowFlags(x11Window ? kAttached : kFloating);   // hides the window
    setAttribute(Qt::WA_ShowWithoutActivating);
    winId();
    QWindow* old = attachedParent_;
    attachedParent_ = x11Window ? QWindow::fromWinId(static_cast<WId>(x11Window)) : nullptr;
    if (windowHandle()) windowHandle()->setTransientParent(attachedParent_);
    delete old;
    if (shown) show();
}

void OverlayWindow::followNativeRect(const QRect& nativeRect) {
    QRect target;
    if (nativeRect.isValid()) {
        // X11 pixels to Qt's coordinates: a screen keeps its native corner
        // and divides sizes by its scale factor.
        for (QScreen* screen : QGuiApplication::screens()) {
            const qreal ratio = screen->devicePixelRatio();
            const QRect logical = screen->geometry();
            const QRect native(logical.topLeft(), logical.size() * ratio);
            if (!native.contains(nativeRect.center())) continue;
            target = QRect(logical.topLeft() + (nativeRect.topLeft() - native.topLeft()) / ratio, nativeRect.size() / ratio);
            break;
        }
    }
    if (!target.isValid())
        if (auto* screen = QGuiApplication::primaryScreen()) target = screen->geometry();
    if (!target.isValid()) return;
    if (attachedTo_) {
        // The window is as big as the box only (paintEvent places it): a
        // window over all of the game kept its title bar from being dragged.
        if (target != gameRect_) { gameRect_ = target; update(); }
        if (geometry().width() > target.width() / 2 && geometry().height() > target.height() / 2)
            setGeometry(QRect(target.topLeft(), QSize(64, 32)));   // still the size of the screen: shrink, the paint sets the rest
        return;
    }
    gameRect_ = QRect();
    if (target != geometry()) setGeometry(target);
}

void OverlayWindow::setStatusText(const QString& text) {
    statusText_ = text;
    update();
}

void OverlayWindow::setLines(const QStringList& lines) {
    if (lines == lines_) return;
    lines_ = lines;
    update();
}

void OverlayWindow::setOsdEnabled(bool enabled) {
    osdEnabled_ = enabled;
    update();
}

void OverlayWindow::setCrosshairEnabled(bool enabled) {
    crosshairEnabled_ = enabled;
    update();
}

void OverlayWindow::paintEvent(QPaintEvent*) {

    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);

    if (osdEnabled_) {
        // The Crimson look of the Vulkan layer's box (platform/overlay_raster.hpp),
        // with text that follows the screen and the size picked on the Game page.
        QStringList lines = lines_;
        if (lines.isEmpty()) lines << QStringLiteral("Wolf CE") << statusText_;
        QFont font = QApplication::font();
        // Attached, the window is only the box: sizes and the corner come
        // from the game's window, which the box is then drawn at the origin of.
        const QSize area = attachedTo_ && gameRect_.isValid() ? gameRect_.size() : size();
        font.setPointSizeF(std::clamp(10.0 * area.height() / 1440.0, 9.0, 22.0) * (sizeStep_ < 0 ? 0.8 : sizeStep_ > 0 ? 1.3 : 1.0));
        QFont titleFont = font;
        titleFont.setBold(true);
        const QFontMetrics metrics(font), titleMetrics(titleFont);
        int width = 0;
        // A leading '+' or '-' marks a hotkey cheat that is on or off.
        QList<int> state;
        for (int i = 0; i < lines.size(); ++i) {
            const bool mark = i > 0 && (lines[i].startsWith('+') || lines[i].startsWith('-'));
            state << (!mark ? 0 : lines[i].startsWith('+') ? 1 : -1);
            if (mark) lines[i].remove(0, 1);
        }
        for (int i = 0; i < lines.size(); ++i)
            width = std::max(width, (i == 0 ? titleMetrics : metrics).horizontalAdvance(lines[i]));
        const int pad = metrics.height() / 2;
        const int panelWidth = width + 2 * pad, panelHeight = metrics.height() * lines.size() + pad;
        const bool right = placement_.endsWith("right"), bottom = placement_.startsWith("bottom");
        const int px = placement_ == "top-center" ? (area.width() - panelWidth) / 2 : right ? area.width() - panelWidth - 18 : 18;
        QRect panel(std::max(0, px), bottom ? std::max(0, area.height() - panelHeight - 18) : 18, panelWidth, panelHeight);
        if (attachedTo_ && gameRect_.isValid()) {
            // One pixel around for the outline; the window follows the box.
            const QRect wanted(gameRect_.topLeft() + panel.topLeft() - QPoint(1, 1), panel.size() + QSize(2, 2));
            if (wanted != geometry()) {
                QMetaObject::invokeMethod(this, [this, wanted] { if (attachedTo_ && wanted != geometry()) setGeometry(wanted); },
                                          Qt::QueuedConnection);
            }
            panel.moveTo(1, 1);
        }
        painter.setPen(QColor(232, 64, 90, 160));
        painter.setBrush(QColor(21, 11, 15, 215));
        painter.drawRoundedRect(panel, 6, 6);
        int y = panel.top() + pad / 2 + metrics.ascent();
        for (int i = 0; i < lines.size(); ++i) {
            painter.setFont(i == 0 ? titleFont : font);
            painter.setPen(i == 0 ? QColor(232, 64, 90) : state[i] > 0 ? QColor(120, 220, 140) : state[i] < 0 ? QColor(150, 140, 143) : QColor(240, 232, 234));
            painter.drawText(panel.left() + pad, y, lines[i]);
            y += metrics.height();
        }
    }

    if (crosshairEnabled_) {
        const QPoint center(width() / 2, height() / 2);
        const int gap = 5;
        const int length = 18;

        QPen shadow(QColor(17, 17, 27, 180), 4, Qt::SolidLine, Qt::RoundCap);
        painter.setPen(shadow);
        painter.drawLine(center.x() - length, center.y(), center.x() - gap, center.y());
        painter.drawLine(center.x() + gap, center.y(), center.x() + length, center.y());
        painter.drawLine(center.x(), center.y() - length, center.x(), center.y() - gap);
        painter.drawLine(center.x(), center.y() + gap, center.x(), center.y() + length);

        QPen line(QColor(166, 227, 161), 2, Qt::SolidLine, Qt::RoundCap);
        painter.setPen(line);
        painter.drawLine(center.x() - length, center.y(), center.x() - gap, center.y());
        painter.drawLine(center.x() + gap, center.y(), center.x() + length, center.y());
        painter.drawLine(center.x(), center.y() - length, center.x(), center.y() - gap);
        painter.drawLine(center.x(), center.y() + gap, center.x(), center.y() + length);
    }
}

} // namespace ce::gui
