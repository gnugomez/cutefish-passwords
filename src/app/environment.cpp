// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/environment.h"

#include "base/file_watcher.h"
#include "base/timer.h"

#include <ctime>

namespace passwords::app {

namespace {

class LoopTimer final : public Timer
{
public:
    LoopTimer()
    {
        m_timer.setSingleShot(true);
        m_timer.onTimeout = [this] {
            if (onTimeout)
                onTimeout();
        };
    }

    void start(std::chrono::milliseconds interval) override { m_timer.start(interval); }
    void stop() override { m_timer.stop(); }
    bool isActive() const override { return m_timer.isActive(); }

private:
    cutefish::base::Timer m_timer;
};

class InotifyWatch final : public Watch
{
public:
    explicit InotifyWatch(cutefish::base::FileWatch watch) : m_watch(std::move(watch)) {}

private:
    cutefish::base::FileWatch m_watch;
};

} // namespace

Clock systemClock()
{
    return [] { return model::Time(std::time(nullptr)); };
}

TimerFactory loopTimers()
{
    return []() -> std::unique_ptr<Timer> { return std::make_unique<LoopTimer>(); };
}

WatchFactory inotifyWatches()
{
    return [](const std::string& path, std::function<void()> changed) -> std::unique_ptr<Watch> {
        cutefish::base::FileWatch watch = cutefish::base::FileWatch::file(path, std::move(changed));
        if (!watch.isActive())
            return nullptr;
        return std::make_unique<InotifyWatch>(std::move(watch));
    };
}

} // namespace passwords::app
