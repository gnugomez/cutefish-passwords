// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "shell/services.h"

#include "app/environment.h"
#include "filedialog/protocol.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::base {
class EventLoop;
}

namespace passwords::shell {

// The desktop's file dialog, each in a helper process of its own
// (filedialog/protocol.h): the portal refuses the application, which is
// not dumpable. One at a time: a new request, or cancel(), ends the dialog
// before, which then answers nothing. The helper's output is read on the
// loop as it comes; it is started in a process group of its own, with no
// shell, no descriptor but its output and the error stream, and is ended
// with SIGTERM, then SIGKILL after a grace.
class HelperFileDialogs final : public FileDialogs
{
public:
    using WindowExporter =
        std::function<void(cutefish::ui::Window* window, std::function<void(const std::string& handle)> done)>;

    struct Options
    {
        // The helper, by absolute path.
        std::string helperPath;
        // For the grace a helper told to end gets.
        app::TimerFactory timers = app::loopTimers();
        // The window's handle for another process's dialog to be kept over
        // and modal to; Window::exportHandle unless given.
        WindowExporter exportWindow;
    };

    explicit HelperFileDialogs(Options options);
    ~HelperFileDialogs() override;

    HelperFileDialogs(const HelperFileDialogs&) = delete;
    HelperFileDialogs& operator=(const HelperFileDialogs&) = delete;

    void choose(const Request& request, std::function<void(std::optional<std::string> path)> done) override;
    void cancel() override;

    // The helper's request and its whole answer: what choose() does with
    // every path chosen. A helper that fails to start, dies, or writes
    // anything else answers Failed. `parent` is exported first.
    void ask(filedialog::Request request, cutefish::ui::Window* parent,
             std::function<void(filedialog::Answer answer)> done);
    // Helpers started and not yet collected, those being ended included.
    size_t helpersRunning() const { return m_helpers.size(); }

    // What a helper may write at most before it is ended as broken.
    static constexpr size_t kMaxOutput = 4 * 1024 * 1024;

private:
    struct Helper;

    void start(const filedialog::Request& request, std::function<void(filedialog::Answer)> done);
    void read(Helper& helper);
    void exited(Helper& helper);
    void end(Helper& helper);

    Options m_options;
    cutefish::base::EventLoop* m_loop;
    std::vector<std::unique_ptr<Helper>> m_helpers;
    // Counts requests, so that a window handle arriving after a newer
    // request or a cancel starts nothing.
    uint64_t m_request = 0;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
};

// The helper's request for one of the application's dialogs, without the
// window.
filedialog::Request helperRequest(const FileDialogs::Request& request);

} // namespace passwords::shell
