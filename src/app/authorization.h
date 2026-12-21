// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <string>

namespace cutefish::base::dbus {
class Connection;
}

namespace passwords::app {

// What the system answered when asked whether the user may unlock.
enum class Authorization {
    Authorized,
    // The user did not authenticate: a wrong password, a fingerprint that
    // did not match.
    Denied,
    // The user dismissed the system's dialog.
    Cancelled,
    // Nobody could be asked: no authorization service, no authentication
    // agent in the session, or no answer in time.
    Unavailable,
};

// What the system's rules say of the unlock when nobody may be asked.
enum class AuthorizationPolicy {
    // Someone would have to authenticate: the user is asked.
    AsksTheUser,
    // Authorized without anyone being asked, as a rule that answers yes
    // to members of a group does.
    AsksNobody,
    // Refused, or no answer.
    Unknown,
};

// Asks the system to authorize this process to unlock the database, which
// makes the desktop's authentication agent ask the user for their login
// password, or a fingerprint where the system has a reader.
class SystemAuthorizer
{
public:
    virtual ~SystemAuthorizer() = default;

    // Whether the authorization service is there to be asked.
    virtual bool isAvailable() const = 0;
    // Asks; `done` is called once, on the loop, unless cancel() comes
    // first. One question at a time: false, with nothing asked, while one is
    // asked or when the service cannot be reached.
    virtual bool authorize(std::function<void(Authorization)> done) = 0;
    // Withdraws the question, and the agent's dialog with it; `done` is not
    // called.
    virtual void cancel() = 0;
    virtual bool isAsking() const = 0;
    // Asks the same question without letting anyone be asked, so that no
    // dialog ever shows; `done` is called once, on the loop, unless the
    // authorizer goes first. Any number may run, beside authorize().
    virtual void checkPolicy(std::function<void(AuthorizationPolicy)> done) = 0;

    // After isAvailable() changed.
    std::function<void()> availabilityChanged;
};

// The action the application asks for, as its policy file defines it.
inline constexpr const char* kUnlockAction = "org.cutefish.passwords.unlock";

// Over the system bus's authorization service (org.freedesktop.PolicyKit1),
// for this process, identified by a process descriptor and its start time.
// It is available while the service runs or can be started on `bus`. Past
// `timeout` the question is withdrawn and counts as Unavailable.
std::unique_ptr<SystemAuthorizer> busAuthorizer(cutefish::base::dbus::Connection* bus,
                                                std::string action = kUnlockAction,
                                                std::chrono::milliseconds timeout = std::chrono::minutes(5));

} // namespace passwords::app
