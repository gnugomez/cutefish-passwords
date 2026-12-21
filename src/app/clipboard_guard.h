// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace passwords::app {

// The MIME type, and its value, that ask clipboard managers and history
// tools not to keep what is copied.
inline constexpr std::string_view kPasswordManagerHintType = "x-kde-passwordManagerHint";
inline constexpr std::string_view kPasswordManagerHintSecret = "secret";

// The session's clipboard as the guard needs it; a test passes a fake.
class ClipboardAccess
{
public:
    virtual ~ClipboardAccess() = default;

    // Sets text, and when `secret` also the hint type above with the
    // secret value.
    virtual void setText(const std::string& text, bool secret) = 0;
    // Whether this application set what the clipboard holds now.
    virtual bool ownsData() const = 0;
    virtual void clear() = 0;
};

// Copies text, and takes secrets off the clipboard again: after a time,
// on lock, on quit. It never clears what another application put there
// since.
class ClipboardGuard
{
public:
    // The time is counted on `elapsed`, sleep included.
    ClipboardGuard(ClipboardAccess& access, const TimerFactory& timers, ElapsedClock elapsed = bootClock());
    ~ClipboardGuard();

    ClipboardGuard(const ClipboardGuard&) = delete;
    ClipboardGuard& operator=(const ClipboardGuard&) = delete;

    // 0 never clears on a timer. Applies to the next copy.
    void setClearAfterSeconds(int seconds);
    int clearAfterSeconds() const { return m_clearAfterSeconds; }

    // Marked as a secret, and cleared after the configured time if this
    // application still owns the clipboard then. The argument is wiped.
    void copySecret(std::string text);
    // Not marked and not cleared; replaces a secret held.
    void copyPlain(const std::string& text);

    // Clears a secret copied here if the clipboard still holds it: call on
    // lock and on quit.
    void clearSecret();
    // After the machine slept, which the timer does not count: clears now
    // when the time has passed meanwhile.
    void resumed();

    // A secret copied here may still be on the clipboard.
    bool holdsSecret() const { return m_holdsSecret; }

private:
    ClipboardAccess& m_access;
    std::unique_ptr<Timer> m_timer;
    ElapsedClock m_elapsed;
    std::optional<std::chrono::milliseconds> m_deadline;
    int m_clearAfterSeconds = 30;
    bool m_holdsSecret = false;
};

} // namespace passwords::app
