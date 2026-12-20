// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/frame_client.h"

#include <functional>

namespace passwords::shell {

// Tells of the user's input in a window: every key press, pointer press and
// touchpad scroll, through the window's interruption of its frame clients.
// It never ticks, so it costs nothing between presses and one call at each.
class ActivityWatcher final : public cutefish::ui::FrameClient
{
public:
    ActivityWatcher(cutefish::ui::Window* window, std::function<void()> onActivity);

protected:
    void tick(uint64_t) override {}
    void interrupt(Interruption interruption) override;

private:
    std::function<void()> m_onActivity;
};

} // namespace passwords::shell
