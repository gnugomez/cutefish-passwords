// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/authorization.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <map>
#include <sstream>
#include <tuple>
#include <vector>

namespace passwords::app {

namespace dbus = cutefish::base::dbus;

namespace {

constexpr const char* kService = "org.freedesktop.PolicyKit1";
constexpr const char* kPath = "/org/freedesktop/PolicyKit1/Authority";
constexpr const char* kInterface = "org.freedesktop.PolicyKit1.Authority";
constexpr const char* kCancelledError = "org.freedesktop.PolicyKit1.Error.Cancelled";
// CheckAuthorization's flags: the agent may ask the user.
constexpr uint32_t kAllowUserInteraction = 1;
// The service answers a question nobody is asked from its rules at once.
constexpr std::chrono::seconds kCheckTimeout{25};

// The service's Subject: a kind and its details.
using Subject = std::tuple<std::string, dbus::VariantMap>;
using Result = std::tuple<bool, bool, std::map<std::string, std::string>>;

// The process's start time in clock ticks since boot, field 22 of
// /proc/self/stat; 0 when unreadable.
uint64_t startTime()
{
    std::ifstream file("/proc/self/stat");
    std::string stat((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    // The command name, in parentheses, may hold spaces and parentheses.
    const size_t end = stat.rfind(')');
    if (end == std::string::npos)
        return 0;
    std::istringstream fields(stat.substr(end + 1));
    std::string field;
    // Fields 3 to 21, then the start time.
    for (int i = 3; i <= 21; ++i) {
        if (!(fields >> field))
            return 0;
    }
    uint64_t ticks = 0;
    fields >> ticks;
    return ticks;
}

// This process, as the service recommends naming it: a process descriptor,
// which cannot come to mean another process, beside the process ID and its
// start time for a service too old to read the descriptor. The service
// refuses a descriptor that comes without the user ID.
Subject thisProcess()
{
    dbus::VariantMap details;
    const int pidfd = int(::syscall(SYS_pidfd_open, ::getpid(), 0));
    if (pidfd >= 0) {
        details["pidfd"] = dbus::Variant(dbus::UnixFd::adopt(pidfd));
        details["uid"] = dbus::Variant(int32_t(::getuid()));
    }
    details["pid"] = dbus::Variant(uint32_t(::getpid()));
    details["start-time"] = dbus::Variant(startTime());
    return Subject{"unix-process", std::move(details)};
}

AuthorizationPolicy policyFor(const Result& result)
{
    const auto& [authorized, challenge, details] = result;
    if (authorized)
        return AuthorizationPolicy::AsksNobody;
    return challenge ? AuthorizationPolicy::AsksTheUser : AuthorizationPolicy::Unknown;
}

Authorization authorizationFor(const Result& result)
{
    const auto& [authorized, challenge, details] = result;
    if (authorized)
        return Authorization::Authorized;
    const auto dismissed = details.find("polkit.dismissed");
    if (dismissed != details.end() && dismissed->second == "true")
        return Authorization::Cancelled;
    // It could have been granted had an agent been there to ask.
    if (challenge)
        return Authorization::Unavailable;
    return Authorization::Denied;
}

class BusAuthorizer final : public SystemAuthorizer
{
public:
    BusAuthorizer(dbus::Connection* bus, std::string action, std::chrono::milliseconds timeout)
        : m_bus(bus)
        , m_action(std::move(action))
        , m_timeout(timeout)
    {
        if (!m_bus)
            return;
        m_owner = m_bus->watchName(kService, [this](const std::string& owner) {
            m_running = !owner.empty();
            changed();
        });
        // The service is usually started by the bus on the first call.
        const dbus::Proxy daemon(m_bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
        m_activatableCall = daemon.callAsync("ListActivatableNames", [this](const dbus::Reply& reply) {
            std::vector<std::string> names;
            if (reply.read(names))
                m_activatable = std::ranges::find(names, std::string(kService)) != names.end();
            changed();
        });
    }

    ~BusAuthorizer() override { cancel(); }

    bool isAvailable() const override { return m_bus && (m_running || m_activatable); }

    bool authorize(std::function<void(Authorization)> done) override
    {
        if (isAsking() || !m_bus)
            return false;
        static uint64_t counter = 0;
        m_cancellation = "cutefish-passwords-" + std::to_string(::getpid()) + "-" + std::to_string(++counter);
        dbus::Message check = m_bus->newMethodCall(kService, kPath, kInterface, "CheckAuthorization");
        check.append(thisProcess(), m_action, std::map<std::string, std::string>(), kAllowUserInteraction,
                     m_cancellation);
        m_done = std::move(done);
        m_pending = m_bus->callAsync(
            check, [this](const dbus::Reply& reply) { answered(reply); },
            std::chrono::duration_cast<std::chrono::microseconds>(m_timeout));
        return true;
    }

    void cancel() override
    {
        if (!isAsking())
            return;
        m_pending.reset();
        m_done = nullptr;
        withdraw();
    }

    bool isAsking() const override { return m_done != nullptr; }

    void checkPolicy(std::function<void(AuthorizationPolicy)> done) override
    {
        if (!m_bus) {
            done(AuthorizationPolicy::Unknown);
            return;
        }
        dbus::Message check = m_bus->newMethodCall(kService, kPath, kInterface, "CheckAuthorization");
        // No flags: the service answers from its rules alone, and an empty
        // cancellation ID names nothing to withdraw.
        check.append(thisProcess(), m_action, std::map<std::string, std::string>(), uint32_t(0), std::string());
        const uint64_t id = ++m_checkCounter;
        m_checks[id] = m_bus->callAsync(
            check,
            [this, id, done = std::move(done)](const dbus::Reply& reply) {
                Result result;
                const AuthorizationPolicy policy
                    = reply.read(result) ? policyFor(result) : AuthorizationPolicy::Unknown;
                // The call's slot goes once its callback has returned.
                std::shared_ptr<dbus::PendingCall> going
                    = std::make_shared<dbus::PendingCall>(std::move(m_checks[id]));
                m_checks.erase(id);
                if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
                    loop->post([going] {});
                done(policy);
            },
            std::chrono::duration_cast<std::chrono::microseconds>(kCheckTimeout));
    }

private:
    void changed()
    {
        if (availabilityChanged)
            availabilityChanged();
    }

    void withdraw()
    {
        dbus::Message cancel = m_bus->newMethodCall(kService, kPath, kInterface, "CancelCheckAuthorization");
        cancel.append(m_cancellation);
        m_bus->send(cancel);
    }

    void answered(const dbus::Reply& reply)
    {
        std::function<void(Authorization)> done = std::move(m_done);
        m_done = nullptr;
        Authorization answer = Authorization::Unavailable;
        Result result;
        if (reply.read(result)) {
            answer = authorizationFor(result);
        } else if (reply.error().name == kCancelledError) {
            answer = Authorization::Cancelled;
        } else {
            // No answer in time, or none at all: the agent's dialog, if any,
            // goes too.
            withdraw();
        }
        if (done)
            done(answer);
    }

    dbus::Connection* m_bus;
    std::string m_action;
    std::chrono::milliseconds m_timeout;
    bool m_running = false;
    bool m_activatable = false;
    dbus::NameWatch m_owner;
    dbus::PendingCall m_activatableCall;
    std::string m_cancellation;
    std::function<void(Authorization)> m_done;
    dbus::PendingCall m_pending;
    uint64_t m_checkCounter = 0;
    std::map<uint64_t, dbus::PendingCall> m_checks;
};

} // namespace

std::unique_ptr<SystemAuthorizer> busAuthorizer(dbus::Connection* bus, std::string action,
                                                std::chrono::milliseconds timeout)
{
    return std::make_unique<BusAuthorizer>(bus, std::move(action), timeout);
}

} // namespace passwords::app
