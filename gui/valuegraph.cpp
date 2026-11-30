#include "gui/valuegraph.hpp"

#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QTimer>

#include <algorithm>
#include <cmath>

namespace ce::gui {

ValueGraph::ValueGraph(QWidget* parent) : QWidget(parent), timer_(new QTimer(this)) {
    setMinimumSize(200, 120);
    timer_->setInterval(200);
    connect(timer_, &QTimer::timeout, this, &ValueGraph::sampleNow);
}

void ValueGraph::track(const QString& title, std::function<std::optional<double>()> sample) {
    title_ = title;
    sample_ = std::move(sample);
    samples_.clear();
    timer_->start();
    update();
}

void ValueGraph::clear() {
    timer_->stop();
    sample_ = nullptr;
    samples_.clear();
    title_.clear();
    update();
}

void ValueGraph::sampleNow() {
    if (!sample_) return;
    samples_.push_back(sample_());
    while (samples_.size() > kMaxSamples) samples_.pop_front();
    update();
}

static QString formatValue(double v) {
    if (std::fabs(v) >= 1e15 || (v != 0 && std::fabs(v) < 1e-4)) return QString::number(v, 'g', 6);
    if (v == std::floor(v)) return QString::number((long long)v);
    return QString::number(v, 'f', 3);
}

void ValueGraph::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QPalette pal = palette();
    p.fillRect(rect(), pal.color(QPalette::Base));
    const QColor text = pal.color(QPalette::Text);
    const QColor accent = pal.color(QPalette::Link);
    const QFontMetrics fm(font());
    const int pad = fm.height() / 2 + 2;
    if (!sample_) {
        p.setPen(pal.color(QPalette::PlaceholderText));
        p.drawText(rect().adjusted(pad, pad, -pad, -pad), Qt::AlignCenter | Qt::TextWordWrap,
                   tr("Right-click an entry in the address list and choose Graph Value."));
        return;
    }
    double lo = 0, hi = 0;
    bool any = false;
    for (const auto& s : samples_)
        if (s) { lo = any ? std::min(lo, *s) : *s; hi = any ? std::max(hi, *s) : *s; any = true; }
    const QRect plot = rect().adjusted(pad, fm.height() + pad, -pad, -fm.height() - pad);
    p.setPen(QPen(pal.color(QPalette::Mid), 1, Qt::DotLine));
    p.drawLine(plot.topLeft(), plot.topRight());
    p.drawLine(plot.bottomLeft(), plot.bottomRight());
    p.setPen(text);
    QString head = title_;
    if (any && samples_.back()) head += "   " + formatValue(*samples_.back());
    p.drawText(QRect(pad, 2, width() - 2 * pad, fm.height()), Qt::AlignLeft | Qt::AlignVCenter,
               fm.elidedText(head, Qt::ElideRight, width() - 2 * pad));
    if (!any) return;
    p.setPen(pal.color(QPalette::PlaceholderText));
    p.drawText(QRect(pad, height() - fm.height() - 2, width() - 2 * pad, fm.height()), Qt::AlignLeft,
               tr("min %1   max %2   last 60 s").arg(formatValue(lo), formatValue(hi)));
    const double span = hi > lo ? hi - lo : 1.0;
    const double step = samples_.size() > 1 ? double(plot.width()) / double(kMaxSamples - 1) : 0;
    const double x0 = plot.right() - step * double(samples_.size() - 1);
    QPainterPath path;
    bool penDown = false;
    for (size_t i = 0; i < samples_.size(); ++i) {
        if (!samples_[i]) { penDown = false; continue; }
        const double y = hi > lo ? plot.bottom() - (*samples_[i] - lo) / span * plot.height() : plot.center().y();
        const QPointF point(x0 + step * double(i), y);
        if (penDown) path.lineTo(point); else path.moveTo(point);
        penDown = true;
    }
    p.setPen(QPen(accent, 2));
    p.drawPath(path);
}

} // namespace ce::gui
