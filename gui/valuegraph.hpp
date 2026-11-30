#pragma once
// A live graph of one value over time (View > Value Graph, or "Graph Value"
// on an address list entry): the last minute of samples with its minimum,
// maximum and current value. The caller supplies the sampler, so the widget
// knows nothing about processes or tables.
#include <QWidget>

#include <deque>
#include <functional>
#include <optional>

class QTimer;

namespace ce::gui {

class ValueGraph : public QWidget {
    Q_OBJECT
public:
    explicit ValueGraph(QWidget* parent = nullptr);
    /// Start graphing: `sample` returns the current value, or nullopt when it
    /// cannot be read (a gap in the graph).
    void track(const QString& title, std::function<std::optional<double>()> sample);
    void clear();
    /// Samples held (tests).
    size_t sampleCount() const { return samples_.size(); }
    /// Take one sample now (tests; the timer does this every 200 ms).
    void sampleNow();
    QSize sizeHint() const override { return {360, 180}; }

protected:
    void paintEvent(QPaintEvent*) override;

private:
    QString title_;
    std::function<std::optional<double>()> sample_;
    std::deque<std::optional<double>> samples_;
    QTimer* timer_;
    static constexpr size_t kMaxSamples = 300;   // 60 s at 200 ms
};

} // namespace ce::gui
