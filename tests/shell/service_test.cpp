// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/service.h"
#include "shell/services.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <memory>
#include <thread>

using namespace passwords;
namespace dbus = cutefish::base::dbus;

// On the private bus the launcher gives this test.
TEST(InstanceService, AnInstanceOfItsOwnAnswersUnderItsName)
{
    cutefish::base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    ASSERT_NE(bus, nullptr);
    const std::string name = shell::instanceServiceName("/tmp/test/passwords.conf");

    app::Service own(name);
    ASSERT_TRUE(own.publish(bus.get()));
    ASSERT_TRUE(own.claim());
    EXPECT_EQ(own.name(), name);

    int quits = 0;
    int quick = 0;
    auto a = own.quitRequested.connect([&quits] { ++quits; });
    auto b = own.quickAccessRequested.connect([&quick](const std::string&) { ++quick; });

    // The default instance's name is free: a test run never takes it.
    std::unique_ptr<dbus::Connection> other = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    app::Service user;
    ASSERT_TRUE(user.publish(other.get()));
    EXPECT_TRUE(user.claim());

    bool answered = false;
    std::thread caller([&] {
        cutefish::base::EventLoop callerLoop;
        std::unique_ptr<dbus::Connection> client = dbus::Connection::open(dbus::Connection::Bus::Session, &callerLoop);
        answered = app::handOffToRunningInstance(client.get(), app::Request::QuickAccess, {}, {},
                                                 std::chrono::seconds(5), name);
        dbus::Proxy proxy(client.get(), name, app::Service::kPath, app::Service::kInterface);
        proxy.setTimeout(std::chrono::seconds(5));
        answered = answered && !proxy.call("quit").isError();
        loop.post([&loop] { loop.quit(); });
    });
    loop.run();
    caller.join();
    EXPECT_TRUE(answered);
    EXPECT_EQ(quick, 1);
    EXPECT_EQ(quits, 1);
}
