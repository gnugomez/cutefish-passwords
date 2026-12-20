// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/activity.h"

namespace passwords::shell {

ActivityWatcher::ActivityWatcher(cutefish::ui::Window* window, std::function<void()> onActivity)
    : FrameClient(window)
    , m_onActivity(std::move(onActivity))
{
}

void ActivityWatcher::interrupt(Interruption interruption)
{
    if (interruption == Interruption::Input || interruption == Interruption::ScrollBegan)
        m_onActivity();
}

} // namespace passwords::shell
