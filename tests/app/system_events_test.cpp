// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/system_events.h"

#include "base/dbus.h"
#include "common/scratch_dir.h"

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <fstream>

using namespace passwords::app;
using namespace passwords::app::test;
namespace base = cutefish::base;
namespace dbus = cutefish::base::dbus;

namespace {

constexpr const char* kSessionPath = "/org/freedesktop/login1/session/_1";

// The compositor's screen saver and logind, faked on the private bus that
// stands in for both the session and the system bus.
class SystemEventsTest : public testing::Test
{
protected:
    void SetUp() override
    {
        listener = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        services = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(listener && services);

        screenSaver = std::make_unique<dbus::Object>(services.get(), "/ScreenSaver", "org.freedesktop.ScreenSaver");
        screenSaver->addSignal("ActiveChanged", "b");
        ASSERT_TRUE(screenSaver->publish());
        ASSERT_TRUE(services->requestName("org.freedesktop.ScreenSaver"));

        manager = std::make_unique<dbus::Object>(services.get(), "/org/freedesktop/login1",
                                                 "org.freedesktop.login1.Manager");
        manager->addMethod("GetSessionByPID", [this](uint32_t) {
            ++sessionLookups;
            return dbus::ObjectPath{kSessionPath};
        });
        manager->addSignal("PrepareForSleep", "b");
        manager->addMethod("Inhibit", [this](std::string what, std::string, std::string, std::string mode) {
            inhibits.push_back(what + ":" + mode);
            // The lock is the pipe's write end: the read end hangs up once
            // every copy of it is closed.
            int ends[2];
            if (::pipe2(ends, O_CLOEXEC) != 0)
                return dbus::UnixFd();
            if (lockEnd >= 0)
                ::close(lockEnd);
            lockEnd = ends[0];
            return dbus::UnixFd::adopt(ends[1]);
        });
        ASSERT_TRUE(manager->publish());
        logindSession = std::make_unique<dbus::Object>(services.get(), kSessionPath, "org.freedesktop.login1.Session");
        logindSession->addSignal("Lock", "");
        ASSERT_TRUE(logindSession->publish());
        ASSERT_TRUE(services->requestName("org.freedesktop.login1"));

        events = std::make_unique<BusSystemEvents>(listener.get(), listener.get());
        locks = events->screenLocked.connect([this] { ++screenLocks; });
        sleeps = events->aboutToSleep.connect([this] {
            ++sleepsComing;
            heldWhileSleeping = events->holdsSleepDelay();
        });
        resumes = events->resumed.connect([this] { ++resumed; });
        // The session lookup answered, its answer through the bus to the
        // listener and handled there, and every subscription the listener
        // asked for until then in place: the bus keeps each connection's
        // messages in order.
        ASSERT_TRUE(runUntil(loop, [this] { return sessionLookups == 1 && events->holdsSleepDelay(); }));
        ASSERT_TRUE(roundTrip(*services));
        ASSERT_TRUE(roundTrip(*listener));
        ASSERT_TRUE(roundTrip(*listener));
    }

    // A call to the bus itself, answered after everything the connection
    // sent before it.
    bool roundTrip(dbus::Connection& connection)
    {
        const dbus::Proxy bus(&connection, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
        bool answered = false;
        dbus::PendingCall call = bus.callAsync("GetId", [&answered](const dbus::Reply&) { answered = true; });
        return runUntil(loop, [&answered] { return answered; });
    }

    void TearDown() override
    {
        if (lockEnd >= 0)
            ::close(lockEnd);
    }

    // Every copy of the last lock handed out is closed.
    bool lockReleased() const
    {
        pollfd fd{lockEnd, POLLIN, 0};
        return ::poll(&fd, 1, 0) == 1 && (fd.revents & POLLHUP);
    }

    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> listener;
    std::unique_ptr<dbus::Connection> services;
    std::unique_ptr<dbus::Object> screenSaver;
    std::unique_ptr<dbus::Object> manager;
    std::unique_ptr<dbus::Object> logindSession;
    std::unique_ptr<BusSystemEvents> events;
    base::Subscription locks;
    base::Subscription sleeps;
    base::Subscription resumes;
    std::vector<std::string> inhibits;
    int lockEnd = -1;
    bool heldWhileSleeping = false;
    int resumed = 0;
    int screenLocks = 0;
    int sleepsComing = 0;
    int sessionLookups = 0;
};

} // namespace

TEST_F(SystemEventsTest, TheScreenSaverTurningActiveIsALock)
{
    ASSERT_TRUE(screenSaver->emitSignal("ActiveChanged", false));
    ASSERT_TRUE(screenSaver->emitSignal("ActiveChanged", true));
    EXPECT_TRUE(runUntil(loop, [this] { return screenLocks == 1; }));
    runUntil(loop, [] { return false; }, std::chrono::milliseconds(50));
    EXPECT_EQ(screenLocks, 1);
    EXPECT_EQ(sleepsComing, 0);
}

TEST_F(SystemEventsTest, PreparingForSleepIsHeard)
{
    ASSERT_TRUE(manager->emitSignal("PrepareForSleep", true));
    ASSERT_TRUE(manager->emitSignal("PrepareForSleep", false));
    EXPECT_TRUE(runUntil(loop, [this] { return sleepsComing == 1; }));
    runUntil(loop, [] { return false; }, std::chrono::milliseconds(50));
    EXPECT_EQ(sleepsComing, 1);
    EXPECT_EQ(screenLocks, 0);
}

TEST_F(SystemEventsTest, TheLoginSessionsLockIsALock)
{
    ASSERT_TRUE(logindSession->emitSignal("Lock"));
    EXPECT_TRUE(runUntil(loop, [this] { return screenLocks == 1; }));
}

TEST_F(SystemEventsTest, AnotherSendersSignalIsIgnored)
{
    std::unique_ptr<dbus::Connection> stranger = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    dbus::Object impostor(stranger.get(), "/ScreenSaver", "org.freedesktop.ScreenSaver");
    impostor.addSignal("ActiveChanged", "b");
    ASSERT_TRUE(impostor.publish());
    ASSERT_TRUE(impostor.emitSignal("ActiveChanged", true));
    runUntil(loop, [] { return false; }, std::chrono::milliseconds(100));
    EXPECT_EQ(screenLocks, 0);
}

TEST_F(SystemEventsTest, ASleepDelayIsHeldUntilTheLockAndTakenAgainOnResume)
{
    EXPECT_EQ(inhibits, std::vector<std::string>{"sleep:delay"});
    EXPECT_FALSE(lockReleased());

    ASSERT_TRUE(manager->emitSignal("PrepareForSleep", true));
    ASSERT_TRUE(runUntil(loop, [this] { return sleepsComing == 1; }));
    // Held while the handlers ran, released right after.
    EXPECT_TRUE(heldWhileSleeping);
    EXPECT_FALSE(events->holdsSleepDelay());
    EXPECT_TRUE(lockReleased());

    ASSERT_TRUE(manager->emitSignal("PrepareForSleep", false));
    ASSERT_TRUE(runUntil(loop, [this] { return resumed == 1 && events->holdsSleepDelay(); }));
    EXPECT_EQ(inhibits.size(), 2u);
    EXPECT_FALSE(lockReleased());
}

namespace {

std::string writeFile(const ScratchDir& scratch, const std::string& name, const std::string& contents)
{
    const std::string path = scratch.path() + "/" + name;
    std::ofstream(path) << contents;
    return path;
}

constexpr const char* kSwapsHeader = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

} // namespace

TEST(HibernationTest, OnlyADiskStateWithARealSwapAreaCanHibernate)
{
    ScratchDir scratch;
    const std::string withDisk = writeFile(scratch, "state-disk", "freeze mem disk\n");
    const std::string withoutDisk = writeFile(scratch, "state-mem", "freeze mem\n");
    const std::string partition = writeFile(
        scratch, "swaps-partition", std::string(kSwapsHeader) + "/dev/nvme0n1p3\tpartition\t8388604\t0\t-2\n");
    const std::string file
        = writeFile(scratch, "swaps-file", std::string(kSwapsHeader) + "/swap/swapfile\tfile\t8388604\t0\t-2\n");
    const std::string zram
        = writeFile(scratch, "swaps-zram", std::string(kSwapsHeader) + "/dev/zram0\tpartition\t8388604\t0\t100\n");
    const std::string none = writeFile(scratch, "swaps-none", kSwapsHeader);

    EXPECT_TRUE(hibernationPossible(withDisk, partition));
    EXPECT_TRUE(hibernationPossible(withDisk, file));
    EXPECT_FALSE(hibernationPossible(withDisk, zram));
    EXPECT_FALSE(hibernationPossible(withDisk, none));
    EXPECT_FALSE(hibernationPossible(withoutDisk, partition));
    // What cannot be read may be possible.
    EXPECT_TRUE(hibernationPossible(scratch.path() + "/missing", partition));
    EXPECT_TRUE(hibernationPossible(withDisk, scratch.path() + "/missing"));
}
