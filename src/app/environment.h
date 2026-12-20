// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <chrono>
#include <functional>
#include <memory>
#include <string>

// What the session takes from the world, behind small interfaces so that a
// test gives it a clock, timers and file notifications it controls.
namespace passwords::app {

// Now, in seconds since the Unix epoch.
using Clock = std::function<model::Time()>;

// The system's real-time clock.
Clock systemClock();

// A single-shot timer on the event loop.
class Timer
{
public:
    virtual ~Timer() = default;

    // Starts, or restarts from now.
    virtual void start(std::chrono::milliseconds interval) = 0;
    virtual void stop() = 0;
    virtual bool isActive() const = 0;

    // Called on the loop once the interval has passed; may restart or
    // destroy the timer.
    std::function<void()> onTimeout;
};

using TimerFactory = std::function<std::unique_ptr<Timer>()>;

// Timers on the loop of the thread that creates them.
TimerFactory loopTimers();

// Following a file; it stops when this goes.
class Watch
{
public:
    virtual ~Watch() = default;
};

// Calls `changed` on the loop when the file at `path` is written, replaced
// by a rename, created or removed. May return null when the file cannot be
// followed; nothing then is noticed.
using WatchFactory = std::function<std::unique_ptr<Watch>(const std::string& path, std::function<void()> changed)>;

// Through inotify on the calling thread's loop: the file's directory is
// watched, so replacements by rename are followed without re-arming.
WatchFactory inotifyWatches();

} // namespace passwords::app
