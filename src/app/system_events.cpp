// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/system_events.h"

#include <unistd.h>

namespace dbus = cutefish::base::dbus;

namespace passwords::app {

static constexpr const char* kScreenSaverService = "org.freedesktop.ScreenSaver";
static constexpr const char* kScreenSaverPath = "/ScreenSaver";
static constexpr const char* kLogindService = "org.freedesktop.login1";
static constexpr const char* kLogindPath = "/org/freedesktop/login1";
static constexpr const char* kLogindManager = "org.freedesktop.login1.Manager";
static constexpr const char* kLogindSession = "org.freedesktop.login1.Session";

BusSystemEvents::BusSystemEvents(dbus::Connection* sessionBus, dbus::Connection* systemBus)
    : m_systemBus(systemBus)
{
    if (sessionBus) {
        const dbus::Proxy screenSaver(sessionBus, kScreenSaverService, kScreenSaverPath, kScreenSaverService);
        m_screenSaver = screenSaver.onSignal("ActiveChanged", [this](const dbus::Message& message) {
            if (message.argument<bool>(0).value_or(false))
                screenLocked.emit();
        });
    }
    if (systemBus) {
        const dbus::Proxy manager(systemBus, kLogindService, kLogindPath, kLogindManager);
        m_sleep = manager.onSignal("PrepareForSleep", [this](const dbus::Message& message) {
            if (message.argument<bool>(0).value_or(false))
                aboutToSleep.emit();
        });
        m_findSession = manager.callAsync(
            "GetSessionByPID",
            [this](const dbus::Reply& reply) {
                const std::optional<dbus::ObjectPath> path = reply.value<dbus::ObjectPath>();
                if (!path)
                    return;
                const dbus::Proxy session(m_systemBus, kLogindService, path->path, kLogindSession);
                m_sessionLock = session.onSignal("Lock", [this](const dbus::Message&) { screenLocked.emit(); });
            },
            uint32_t(::getpid()));
    }
}

BusSystemEvents::~BusSystemEvents() = default;

} // namespace passwords::app
