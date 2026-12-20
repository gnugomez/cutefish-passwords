// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/service.h"

#include "base/dbus.h"

#include <atomic>
#include <future>
#include <mutex>
#include <thread>

using namespace passwords::app;
using namespace passwords::app::test;
namespace base = cutefish::base;
namespace dbus = cutefish::base::dbus;

namespace {

// The running instance, on a thread and loop of its own so that this
// thread's blocking calls can reach it. Every test runs on a private bus.
class RunningInstance
{
public:
    RunningInstance()
    {
        std::promise<bool> claimed;
        std::future<bool> result = claimed.get_future();
        m_thread = std::thread([this, &claimed] {
            base::EventLoop loop;
            std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
            Service service;
            const bool owned = bus && service.publish(bus.get()) && service.claim();
            auto activate = service.activateRequested.connect([this](const std::string& token) { record("open " + token); });
            auto quick = service.quickAccessRequested.connect([this](const std::string& token) { record("quick " + token); });
            auto lock = service.lockRequested.connect([this] { record("lock"); });
            m_loop = loop.handle();
            claimed.set_value(owned);
            if (owned)
                loop.run();
        });
        m_claimed = result.get();
    }

    ~RunningInstance()
    {
        if (m_claimed) {
            while (!m_loop.post([] { base::EventLoop::current()->quit(); }))
                std::this_thread::yield();
        }
        m_thread.join();
    }

    bool claimed() const { return m_claimed; }
    std::vector<std::string> calls()
    {
        std::lock_guard lock(m_mutex);
        return m_calls;
    }

private:
    void record(std::string call)
    {
        std::lock_guard lock(m_mutex);
        m_calls.push_back(std::move(call));
    }

    std::thread m_thread;
    base::LoopHandle m_loop;
    bool m_claimed = false;
    std::mutex m_mutex;
    std::vector<std::string> m_calls;
};

} // namespace

TEST(ServiceTest, OneInstanceOwnsTheName)
{
    RunningInstance running;
    ASSERT_TRUE(running.claimed());

    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    ASSERT_TRUE(bus);
    Service second;
    EXPECT_TRUE(second.publish(bus.get()));
    EXPECT_FALSE(second.claim());
}

TEST(ServiceTest, ASecondLaunchHandsOver)
{
    RunningInstance running;
    ASSERT_TRUE(running.claimed());

    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    ASSERT_TRUE(bus);
    EXPECT_TRUE(handOffToRunningInstance(bus.get(), Request::Activate, {"--some-argument"}, "token-1"));
    EXPECT_TRUE(handOffToRunningInstance(bus.get(), Request::QuickAccess, {}, "token-2"));
    const dbus::Proxy proxy(bus.get(), Service::kName, Service::kPath, Service::kInterface);
    EXPECT_FALSE(proxy.call("lock").isError());
    EXPECT_EQ(running.calls(), (std::vector<std::string>{"open token-1", "quick token-2", "lock"}));
}

TEST(ServiceTest, MethodsTakeOnlyTheirArguments)
{
    RunningInstance running;
    ASSERT_TRUE(running.claimed());

    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    const dbus::Proxy proxy(bus.get(), Service::kName, Service::kPath, Service::kInterface);
    EXPECT_TRUE(proxy.call("open", std::string("not a list")).isError());
    EXPECT_TRUE(proxy.call("showQuickAccess", uint32_t(1)).isError());
    EXPECT_TRUE(proxy.call("unlock", std::string("password")).isError());
    EXPECT_TRUE(running.calls().empty());
}

TEST(ServiceTest, WithoutAnInstanceNothingTakesOver)
{
    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    ASSERT_TRUE(bus);
    EXPECT_FALSE(handOffToRunningInstance(bus.get(), Request::Activate, {}, ""));
    EXPECT_FALSE(handOffToRunningInstance(nullptr, Request::Activate, {}, ""));

    Service first;
    ASSERT_TRUE(first.publish(bus.get()));
    EXPECT_TRUE(first.claim());
}
