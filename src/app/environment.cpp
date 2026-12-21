// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/environment.h"

#include "base/file_watcher.h"
#include "base/timer.h"

#include <ctime>
#include <filesystem>
#include <set>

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

class InotifyDirectoryWatch final : public Watch
{
public:
    explicit InotifyDirectoryWatch(std::vector<cutefish::base::FileWatch> watches) : m_watches(std::move(watches)) {}

private:
    std::vector<cutefish::base::FileWatch> m_watches;
};

} // namespace

Clock systemClock()
{
    return [] { return model::Time(std::time(nullptr)); };
}

ElapsedClock bootClock()
{
    return [] {
        timespec now{};
        ::clock_gettime(CLOCK_BOOTTIME, &now);
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(now.tv_sec)
                                                                     + std::chrono::nanoseconds(now.tv_nsec));
    };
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

namespace passwords::app {

DirectoryWatchFactory inotifyDirectoryWatches()
{
    return [](const std::vector<std::string>& directories, std::function<void()> changed) -> std::unique_ptr<Watch> {
        auto shared = std::make_shared<std::function<void()>>(std::move(changed));
        std::vector<cutefish::base::FileWatch> watches;
        for (const std::string& directory : directories) {
            // Only entries coming and going count: a device node is also
            // "written" each time a program that opened it closes it.
            auto entries = std::make_shared<std::set<std::string>>();
            std::error_code error;
            for (const auto& entry : std::filesystem::directory_iterator(directory, error))
                entries->insert(entry.path().filename().string());
            const auto onChange = [shared, entries, directory](const std::string& name) {
                std::error_code error;
                const bool exists = !name.empty() && std::filesystem::exists(directory + "/" + name, error);
                const bool known = entries->contains(name);
                if (exists == known && !name.empty())
                    return;
                if (exists)
                    entries->insert(name);
                else
                    entries->erase(name);
                (*shared)();
            };
            cutefish::base::FileWatch watch =
                cutefish::base::FileWatch::directory(directory, onChange, [shared] { (*shared)(); });
            if (watch.isActive())
                watches.push_back(std::move(watch));
        }
        if (watches.empty())
            return nullptr;
        return std::make_unique<InotifyDirectoryWatch>(std::move(watches));
    };
}

} // namespace passwords::app
