// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/dbus.h"
#include "base/signal.h"

#include <functional>
#include <memory>
#include <string>

// When the desktop session locks and when the machine is about to sleep,
// the moments a password manager should lock with it.
namespace passwords::app {

// Emitted on the loop. A test emits them itself.
class SystemEvents
{
public:
    virtual ~SystemEvents() = default;

    cutefish::base::Signal<> screenLocked;
    cutefish::base::Signal<> aboutToSleep;
    // The machine woke up again: time passed that the loop's timers did
    // not count.
    cutefish::base::Signal<> resumed;
    // Asked at aboutToSleep: whether the sleep coming may write memory to
    // disk, as a hibernation, a hybrid sleep or a suspend that hibernates
    // later do. The system does not say which sleep comes, so this tells
    // whether this system can hibernate at all; null: it may.
    std::function<bool()> mayHibernate;
};

// Whether the system can hibernate now, from the kernel's list of sleep
// states (`powerStatePath`, /sys/power/state) and the active swap areas
// (`swapsPath`, /proc/swaps): only when the kernel offers "disk" and a swap
// area other than compressed memory (zram) is active, the only places a
// hibernation image can be written. Unreadable files count as possible.
bool hibernationPossible(const std::string& powerStatePath, const std::string& swapsPath);

// From the buses:
// - org.freedesktop.ScreenSaver's ActiveChanged(true) on the session bus,
//   sent by its owner (the compositor) at /ScreenSaver whenever the session
//   stops being active: locking, locked or at the greeter.
// - org.freedesktop.login1.Manager's PrepareForSleep(true) on the system
//   bus, before a suspend or hibernation, and PrepareForSleep(false) after
//   it. A delay inhibitor lock for sleep (Inhibit on the same manager) is
//   held from the start, so that the sleep waits for aboutToSleep's
//   handlers, at most the manager's InhibitDelayMaxUSec; it is released
//   once they have run and taken again on resume.
// - org.freedesktop.login1.Session's Lock on the system bus, for this
//   process's own session (found with GetSessionByPID), sent when a lock
//   of the session is requested from outside it.
// Either bus may be null; its events are then not heard.
class BusSystemEvents final : public SystemEvents
{
public:
    BusSystemEvents(cutefish::base::dbus::Connection* sessionBus, cutefish::base::dbus::Connection* systemBus);

    // A sleep delay lock is held now.
    bool holdsSleepDelay() const { return m_sleepDelay.isValid(); }
    ~BusSystemEvents() override;

    BusSystemEvents(const BusSystemEvents&) = delete;
    BusSystemEvents& operator=(const BusSystemEvents&) = delete;

private:
    void takeSleepDelay();

    cutefish::base::dbus::Connection* m_systemBus;
    cutefish::base::dbus::UnixFd m_sleepDelay;
    cutefish::base::dbus::PendingCall m_inhibit;
    cutefish::base::dbus::Match m_screenSaver;
    cutefish::base::dbus::Match m_sleep;
    cutefish::base::dbus::Match m_sessionLock;
    cutefish::base::dbus::PendingCall m_findSession;
};

} // namespace passwords::app
