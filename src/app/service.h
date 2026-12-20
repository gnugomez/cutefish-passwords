// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/dbus.h"
#include "base/signal.h"

#include <chrono>
#include <memory>
#include <string>
#include <vector>

// The single instance on the session bus. Its methods carry no secret in
// either direction: they only raise the window, open the quick-access
// popup or lock.
namespace passwords::app {

class Service
{
public:
    static constexpr const char* kName = "org.cutefish.Passwords";
    static constexpr const char* kPath = "/org/cutefish/Passwords";
    static constexpr const char* kInterface = "org.cutefish.Passwords";

    // Under another bus name than kName, for a second, separate instance
    // such as a test run's; the path and interface stay.
    explicit Service(std::string name = kName);
    ~Service();

    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    // Exports the object, before claim(), so that a second launch that
    // finds the name always finds the object to call. False without a bus
    // or when the path is taken.
    bool publish(cutefish::base::dbus::Connection* bus);
    // Owns the name; false when another instance does.
    bool claim();
    const std::string& name() const { return m_name; }

    // open(as arguments, s activation_token): the arguments are another
    // launch's command line, kept for later use and ignored now.
    cutefish::base::Signal<const std::string&> activateRequested;
    // showQuickAccess(s activation_token).
    cutefish::base::Signal<const std::string&> quickAccessRequested;
    // lock().
    cutefish::base::Signal<> lockRequested;
    // quit(): ends the instance as its own Quit does, saving first.
    cutefish::base::Signal<> quitRequested;

private:
    std::string m_name;
    cutefish::base::dbus::Connection* m_bus = nullptr;
    std::unique_ptr<cutefish::base::dbus::Object> m_object;
    bool m_claimed = false;
};

// What a second launch asks of the running instance.
enum class Request {
    Activate,
    QuickAccess,
};

// Calls the running instance, waiting at most `timeout`. True when one
// answered and took over, so this launch can exit.
bool handOffToRunningInstance(cutefish::base::dbus::Connection* bus, Request request,
                              const std::vector<std::string>& arguments, const std::string& activationToken,
                              std::chrono::milliseconds timeout = std::chrono::seconds(3),
                              const std::string& name = Service::kName);

} // namespace passwords::app
