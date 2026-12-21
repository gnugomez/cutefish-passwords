// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "filedialog/protocol.h"

#include <functional>
#include <memory>

namespace cutefish::base {
class EventLoop;
namespace dbus {
class Connection;
}
}

namespace passwords::filedialog {

// The desktop's file dialog, behind an interface so that a test runs the
// helper's lifetime without a portal.
class Portal
{
public:
    virtual ~Portal() = default;

    // Shows the dialog; `done` is called once, from the loop, unless close()
    // came first.
    virtual void open(const Request& request, std::function<void(Answer)> done) = 0;
    // Closes the dialog still shown.
    virtual void close() = 0;
};

// org.freedesktop.portal.FileChooser's OpenFile or SaveFile on the bus,
// answered by its Request object's Response signal. The parent window
// handle goes to the portal as it is.
std::unique_ptr<Portal> busPortal(cutefish::base::dbus::Connection* bus);

// One dialog from start to answer: the answer is written once, through
// `write`, when the portal answers, or as cancelled when `cancel` turns
// readable (a signalfd of the termination signals, which the parent's end
// sends too), closing the dialog. Runs the loop until then.
void runDialog(const Request& request, Portal& portal, cutefish::base::EventLoop& loop, int cancel,
               const std::function<void(const std::string& output)>& write);

} // namespace passwords::filedialog
