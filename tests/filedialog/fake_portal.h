// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/dbus.h"
#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <unistd.h>
#include <vector>

namespace passwords::filedialog::test {

namespace dbus = cutefish::base::dbus;

inline bool runUntil(cutefish::base::EventLoop& loop, const std::function<bool()>& condition,
                     std::chrono::milliseconds timeout = std::chrono::seconds(20))
{
    if (condition())
        return true;
    const int check = loop.startTimer(std::chrono::milliseconds(2), true, [&] {
        if (condition())
            loop.quit();
    });
    const int expire = loop.startTimer(timeout, false, [&] { loop.quit(); });
    loop.run();
    loop.stopTimer(check);
    loop.stopTimer(expire);
    return condition();
}

// The desktop portal's file chooser, faked on the tests' private bus: it
// records each call and answers when the test says. Nothing reaches the
// real portal.
class FakePortal
{
public:
    using PortalRule = std::tuple<uint32_t, std::string>;
    using PortalFilter = std::tuple<std::string, std::vector<PortalRule>>;

    struct Call
    {
        std::string method;
        std::string sender;
        std::string parentWindow;
        std::string title;
        dbus::VariantMap options;
        std::string requestPath;
        // What the real portal opens to tell a host program from a sandboxed
        // one: readable only while the caller is dumpable.
        bool callerRootReadable = false;
    };

    explicit FakePortal(cutefish::base::EventLoop& loop)
        : m_loop(loop)
    {
        m_bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        EXPECT_TRUE(m_bus);
        EXPECT_TRUE(m_bus->requestName("org.freedesktop.portal.Desktop"));
        m_chooser = std::make_unique<dbus::Object>(m_bus.get(), "/org/freedesktop/portal/desktop",
                                                   "org.freedesktop.portal.FileChooser");
        for (const char* method : {"OpenFile", "SaveFile"}) {
            m_chooser->addMethod(method, "ssa{sv}", "o", [this, method](dbus::MethodCall& call) {
                Call recorded;
                recorded.method = method;
                recorded.sender = call.message().sender();
                call.read(recorded.parentWindow, recorded.title, recorded.options);
                recorded.callerRootReadable = rootReadable(recorded.sender);
                std::string sender = recorded.sender.substr(1);
                std::replace(sender.begin(), sender.end(), '.', '_');
                const std::string token = recorded.options.count("handle_token")
                                              ? recorded.options["handle_token"].value<std::string>()
                                              : "none";
                recorded.requestPath = "/org/freedesktop/portal/desktop/request/" + sender + "/" + token;
                m_request = std::make_unique<dbus::Object>(m_bus.get(), recorded.requestPath,
                                                           "org.freedesktop.portal.Request");
                m_request->addMethod("Close", "", "", [this](dbus::MethodCall& close) {
                    ++closes;
                    close.reply();
                });
                EXPECT_TRUE(m_request->publish());
                calls.push_back(recorded);
                call.reply(dbus::ObjectPath{recorded.requestPath});
                if (answerAtOnce)
                    answer(answerAtOnce->first, answerAtOnce->second);
                if (onCall)
                    onCall();
            });
        }
        EXPECT_TRUE(m_chooser->publish());
    }

    // The Response of the last request.
    void answer(uint32_t response, const std::vector<std::string>& uris = {})
    {
        ASSERT_FALSE(calls.empty());
        dbus::VariantMap results;
        if (!uris.empty())
            results["uris"] = dbus::Variant(uris);
        m_bus->emitSignal(calls.back().requestPath, "org.freedesktop.portal.Request", "Response", response, results);
    }

    bool waitForCall(size_t count = 1)
    {
        return runUntil(m_loop, [this, count] { return calls.size() >= count; });
    }

    std::vector<Call> calls;
    int closes = 0;
    // Answered as soon as asked, with this response and these URIs.
    std::optional<std::pair<uint32_t, std::vector<std::string>>> answerAtOnce;
    // After each call is answered.
    std::function<void()> onCall;

private:
    bool rootReadable(const std::string& sender)
    {
        const dbus::Proxy daemon(m_bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
        const std::optional<uint32_t> pid = daemon.call("GetConnectionUnixProcessID", sender).value<uint32_t>();
        if (!pid)
            return false;
        char target[4096];
        return ::readlink(("/proc/" + std::to_string(*pid) + "/root").c_str(), target, sizeof target) > 0;
    }

    cutefish::base::EventLoop& m_loop;
    std::unique_ptr<dbus::Connection> m_bus;
    std::unique_ptr<dbus::Object> m_chooser;
    std::unique_ptr<dbus::Object> m_request;
};

} // namespace passwords::filedialog::test
