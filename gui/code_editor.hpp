#pragma once
/// A plain-text code editor with a line-number gutter and a soft highlight on
/// the cursor line, used by the Auto Assembler and Lua script editors. Colours
/// follow the active theme through editorPalette().

#include "gui/theme.hpp"
#include <QApplication>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QTextBlock>
#include <functional>
#include <set>

namespace ce::gui {

class CodeEditor : public QPlainTextEdit {
public:
    explicit CodeEditor(QWidget* parent = nullptr) : QPlainTextEdit(parent), gutter_(new Gutter(this)) {
        setLineWrapMode(QPlainTextEdit::NoWrap);
        setFont(monospaceFont());
        document()->setDocumentMargin(6);
        connect(this, &QPlainTextEdit::blockCountChanged, this, [this]() { updateGutterWidth(); });
        connect(this, &QPlainTextEdit::updateRequest, this, [this](const QRect& rect, int dy) {
            if (dy) gutter_->scroll(0, dy);
            else gutter_->update(0, rect.y(), gutter_->width(), rect.height());
        });
        connect(this, &QPlainTextEdit::cursorPositionChanged, this, [this]() { highlightCurrentLine(); });
        ce::gui::onApplicationPaletteChange(this, [this]() { highlightCurrentLine(); gutter_->update(); });
        updateGutterWidth();
        highlightCurrentLine();
    }

    int gutterWidth() const {
        int digits = QString::number(std::max(1, blockCount())).size();
        return 14 + markerWidth() + fontMetrics().horizontalAdvance(QLatin1Char('9')) * std::max(2, digits);
    }

    /// Breakpoints in the gutter (Lua Studio): a click on a line's number
    /// toggles one, shown as a dot; `onToggled` hears of each change.
    void setBreakpointsEnabled(bool on, std::function<void(int line, bool set)> onToggled = {}) {
        breakpointsEnabled_ = on;
        breakpointToggled_ = std::move(onToggled);
        updateGutterWidth();
        gutter_->update();
    }
    const std::set<int>& breakpointLines() const { return breakpoints_; }   // 1-based
    void setBreakpointLines(const std::set<int>& lines) { breakpoints_ = lines; gutter_->update(); }
    void toggleBreakpoint(int line) {
        if (line < 1 || line > blockCount()) return;
        const bool set = !breakpoints_.erase(line);
        if (set) breakpoints_.insert(line);
        if (breakpointToggled_) breakpointToggled_(line, set);
        gutter_->update();
    }
    /// The line a debugged script is stopped at (1-based), marked in the
    /// gutter and tinted; 0 clears it.
    void setExecutionLine(int line) {
        executionLine_ = line;
        if (line > 0) {
            QTextCursor cursor(document()->findBlockByNumber(line - 1));
            setTextCursor(cursor);
            ensureCursorVisible();
        }
        highlightCurrentLine();
        gutter_->update();
    }
    int executionLine() const { return executionLine_; }

protected:
    void resizeEvent(QResizeEvent* event) override {
        QPlainTextEdit::resizeEvent(event);
        const QRect area = contentsRect();
        gutter_->setGeometry(QRect(area.left(), area.top(), gutterWidth(), area.height()));
    }
    void changeEvent(QEvent* event) override {
        QPlainTextEdit::changeEvent(event);
        if (event->type() == QEvent::FontChange) updateGutterWidth();
    }

private:
    class Gutter : public QWidget {
    public:
        explicit Gutter(CodeEditor* editor) : QWidget(editor), editor_(editor) {}
        QSize sizeHint() const override { return {editor_->gutterWidth(), 0}; }
    protected:
        void paintEvent(QPaintEvent* event) override { editor_->paintGutter(event); }
        void mousePressEvent(QMouseEvent* event) override {
            if (!editor_->breakpointsEnabled_) return QWidget::mousePressEvent(event);
            QTextBlock block = editor_->firstVisibleBlock();
            int top = qRound(editor_->blockBoundingGeometry(block).translated(editor_->contentOffset()).top());
            while (block.isValid()) {
                const int bottom = top + qRound(editor_->blockBoundingRect(block).height());
                if (event->position().y() >= top && event->position().y() < bottom) {
                    editor_->toggleBreakpoint(block.blockNumber() + 1);
                    return;
                }
                block = block.next();
                top = bottom;
            }
        }
    private:
        CodeEditor* editor_;
    };

    void updateGutterWidth() { setViewportMargins(gutterWidth(), 0, 0, 0); }

    int markerWidth() const { return breakpointsEnabled_ ? fontMetrics().height() : 0; }

    void highlightCurrentLine() {
        QList<QTextEdit::ExtraSelection> selections;
        if (!isReadOnly()) {
            QTextEdit::ExtraSelection line;
            QColor tint = palette().color(QPalette::Highlight);
            tint.setAlpha(isDarkTheme() ? 70 : 90);
            line.format.setBackground(tint);
            line.format.setProperty(QTextFormat::FullWidthSelection, true);
            line.cursor = textCursor();
            line.cursor.clearSelection();
            selections.append(line);
        }
        if (executionLine_ > 0) {
            QTextEdit::ExtraSelection stopped;
            QColor amber(isDarkTheme() ? QColor(150, 120, 20) : QColor(255, 225, 120));
            amber.setAlpha(isDarkTheme() ? 150 : 200);
            stopped.format.setBackground(amber);
            stopped.format.setProperty(QTextFormat::FullWidthSelection, true);
            stopped.cursor = QTextCursor(document()->findBlockByNumber(executionLine_ - 1));
            selections.append(stopped);
        }
        setExtraSelections(selections);
    }

    void paintGutter(QPaintEvent* event) {
        QPainter painter(gutter_);
        const EditorPalette pal = editorPalette();
        QColor background = pal.background;
        background = isDarkTheme() ? background.darker(112) : background.darker(103);
        painter.fillRect(event->rect(), background);
        painter.setFont(font());
        const int current = textCursor().blockNumber();
        QTextBlock block = firstVisibleBlock();
        int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
        int bottom = top + qRound(blockBoundingRect(block).height());
        while (block.isValid() && top <= event->rect().bottom()) {
            if (block.isVisible() && bottom >= event->rect().top()) {
                const int line = block.blockNumber() + 1;
                const int size = markerWidth();
                if (size && breakpoints_.count(line)) {
                    painter.setRenderHint(QPainter::Antialiasing, true);
                    painter.setPen(Qt::NoPen);
                    painter.setBrush(pal.error);
                    painter.drawEllipse(QRectF(3, top + 2, size - 6, size - 6));
                }
                if (size && line == executionLine_) {
                    painter.setRenderHint(QPainter::Antialiasing, true);
                    painter.setPen(Qt::NoPen);
                    painter.setBrush(pal.label);
                    const qreal mid = top + size / 2.0 - 1;
                    const QPointF arrow[3] = {{3.0, mid - size / 3.0}, {size - 3.0, mid}, {3.0, mid + size / 3.0}};
                    painter.drawPolygon(arrow, 3);
                }
                painter.setPen(block.blockNumber() == current ? pal.text : pal.dim);
                painter.drawText(0, top, gutter_->width() - 8, fontMetrics().height(),
                                 Qt::AlignRight | Qt::AlignVCenter, QString::number(block.blockNumber() + 1));
            }
            block = block.next();
            top = bottom;
            bottom = top + qRound(blockBoundingRect(block).height());
        }
    }

    Gutter* gutter_;
    bool breakpointsEnabled_ = false;
    std::set<int> breakpoints_;
    int executionLine_ = 0;
    std::function<void(int, bool)> breakpointToggled_;
};

} // namespace ce::gui
