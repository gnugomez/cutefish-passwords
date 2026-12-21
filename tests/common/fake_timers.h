// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <memory>
#include <vector>

namespace passwords::test {

// Fires only when a test says so.
class FakeTimer : public app::Timer
{
public:
    void start(std::chrono::milliseconds interval) override
    {
        m_interval = interval;
        m_active = true;
        ++starts;
    }
    void stop() override { m_active = false; }
    bool isActive() const override { return m_active; }

    std::chrono::milliseconds interval() const { return m_interval; }
    // Runs the timeout as the loop would; false when not running.
    bool fire()
    {
        if (!m_active)
            return false;
        m_active = false;
        if (onTimeout)
            onTimeout();
        return true;
    }

    int starts = 0;

private:
    std::chrono::milliseconds m_interval{0};
    bool m_active = false;
};

// Every timer made, in the order they were made. The timers belong to what
// made them: a test must not touch one after its owner is gone.
class FakeTimers
{
public:
    app::TimerFactory factory()
    {
        return [this]() -> std::unique_ptr<app::Timer> {
            auto timer = std::make_unique<Handle>(m_timers);
            m_timers->push_back(timer.get());
            return timer;
        };
    }

    FakeTimer& at(size_t index) { return *m_timers->at(index); }
    size_t size() const { return m_timers->size(); }
    // Forgets them, once what made them is gone.
    void clear() { m_timers->clear(); }

    // How many live timers run with this interval.
    size_t running(std::chrono::milliseconds interval) const
    {
        size_t count = 0;
        for (const FakeTimer* timer : *m_timers)
            count += timer && timer->isActive() && timer->interval() == interval;
        return count;
    }
    // Fires every live timer running with this interval, as if that time
    // had passed for them; how many fired.
    size_t fire(std::chrono::milliseconds interval)
    {
        std::vector<FakeTimer*> due;
        for (FakeTimer* timer : *m_timers) {
            if (timer && timer->isActive() && timer->interval() == interval)
                due.push_back(timer);
        }
        size_t fired = 0;
        for (FakeTimer* timer : due) {
            // One timeout may destroy another timer.
            if (std::find(m_timers->begin(), m_timers->end(), timer) != m_timers->end() && timer->fire())
                ++fired;
        }
        return fired;
    }
    // Lets `time` pass for every live timer: each running with an interval
    // of at most that fires, once; how many fired.
    size_t elapse(std::chrono::milliseconds time)
    {
        std::vector<FakeTimer*> due;
        for (FakeTimer* timer : *m_timers) {
            if (timer && timer->isActive() && timer->interval() <= time)
                due.push_back(timer);
        }
        size_t fired = 0;
        for (FakeTimer* timer : due) {
            if (std::find(m_timers->begin(), m_timers->end(), timer) != m_timers->end() && timer->fire())
                ++fired;
        }
        return fired;
    }

private:
    using List = std::vector<FakeTimer*>;

    // Leaves the list when its owner drops it, so fire() never reaches a
    // timer that is gone.
    struct Handle final : FakeTimer
    {
        explicit Handle(std::shared_ptr<List> list) : list(std::move(list)) {}
        ~Handle() override
        {
            for (FakeTimer*& timer : *list) {
                if (timer == this)
                    timer = nullptr;
            }
        }
        std::shared_ptr<List> list;
    };

    std::shared_ptr<List> m_timers = std::make_shared<List>();
};

} // namespace passwords::test
