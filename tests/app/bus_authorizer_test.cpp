// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/authorization.h"

#include "base/dbus.h"

#include <unistd.h>

#include <fstream>
#include <map>
#include <optional>
#include <tuple>

using namespace passwords::app;
using namespace passwords::app::test;
namespace base = cutefish::base;
namespace dbus = cutefish::base::dbus;

namespace {

using Subject = std::tuple<std::string, dbus::VariantMap>;
using Details = std::map<std::string, std::string>;
using Result = std::tuple<bool, bool, Details>;

// The process a descriptor stands for, from its fdinfo; 0 when none.
int pidOf(int pidfd)
{
    std::ifstream info("/proc/self/fdinfo/" + std::to_string(pidfd));
    for (std::string line; std::getline(info, line);) {
        if (line.starts_with("Pid:"))
            return std::stoi(line.substr(4));
    }
    return 0;
}

// The system's authorization service, faked on the private bus that
// stands in for the system bus. Nothing reaches the real one.
class BusAuthorizerTest : public testing::Test
{
protected:
    void SetUp() override
    {
        client = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        service = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
        ASSERT_TRUE(client && service);
        authority = std::make_unique<dbus::Object>(service.get(), "/org/freedesktop/PolicyKit1/Authority",
                                                   "org.freedesktop.PolicyKit1.Authority");
        authority->addMethod("CheckAuthorization", "(sa{sv})sa{ss}us", "(bba{ss})", [this](dbus::MethodCall& call) {
            Details details;
            uint32_t flags = 0;
            std::string cancellation;
            ASSERT_TRUE(call.read(subject, action, details, flags, cancellation));
            this->flags = flags;
            this->cancellation = cancellation;
            // The descriptor arrives as a new one in this process.
            if (const auto pidfd = std::get<1>(subject).find("pidfd"); pidfd != std::get<1>(subject).end()) {
                const auto uid = std::get<1>(subject).find("uid");
                if (uid == std::get<1>(subject).end() || !uid->second.get<int32_t>()) {
                    call.replyError("org.freedesktop.PolicyKit1.Error.Failed", "'pidfd' specified without 'uid'");
                    return;
                }
                if (const std::optional<dbus::UnixFd> fd = pidfd->second.get<dbus::UnixFd>())
                    subjectPid = pidOf(fd->fd());
            }
            ++checks;
            if (answer)
                call.reply(*answer);
            else
                pending.emplace(call);
        });
        authority->addMethod("CancelCheckAuthorization", "s", "", [this](dbus::MethodCall& call) {
            std::string id;
            call.read(id);
            cancelled.push_back(id);
            if (pending && id == cancellation) {
                pending->replyError("org.freedesktop.PolicyKit1.Error.Cancelled", "Cancelled");
                pending.reset();
            }
            call.reply();
        });
        ASSERT_TRUE(authority->publish());
    }

    std::unique_ptr<SystemAuthorizer> makeAuthorizer(std::chrono::milliseconds timeout = std::chrono::minutes(5))
    {
        std::unique_ptr<SystemAuthorizer> made = busAuthorizer(client.get(), kUnlockAction, timeout);
        made->availabilityChanged = [this] { ++availabilityChanges; };
        // Its lookups answered: the activatable names, and the owner.
        EXPECT_TRUE(runUntil(loop, [this] { return availabilityChanges >= 2; }));
        return made;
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

    // Asks and waits for the answer.
    std::optional<Authorization> ask(SystemAuthorizer& authorizer)
    {
        std::optional<Authorization> result;
        EXPECT_TRUE(authorizer.authorize([&result](Authorization answer) { result = answer; }));
        EXPECT_TRUE(runUntil(loop, [&result] { return result.has_value(); }));
        return result;
    }

    base::EventLoop loop;
    std::unique_ptr<dbus::Connection> client;
    std::unique_ptr<dbus::Connection> service;
    std::unique_ptr<dbus::Object> authority;
    std::optional<Result> answer = Result{true, false, {}};
    std::optional<dbus::MethodCall> pending;
    Subject subject;
    std::string action;
    uint32_t flags = 0;
    std::string cancellation;
    int subjectPid = 0;
    int checks = 0;
    std::vector<std::string> cancelled;
    int availabilityChanges = 0;
};

} // namespace

TEST_F(BusAuthorizerTest, WithoutTheServiceItIsUnavailable)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    EXPECT_FALSE(authorizer->isAvailable());
    EXPECT_EQ(ask(*authorizer), Authorization::Unavailable);
    EXPECT_EQ(checks, 0);
}

TEST_F(BusAuthorizerTest, ItAsksForThisProcessAndLetsTheAgentAsk)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));
    ASSERT_TRUE(runUntil(loop, [&] { return authorizer->isAvailable(); }));

    EXPECT_EQ(ask(*authorizer), Authorization::Authorized);
    EXPECT_EQ(checks, 1);
    EXPECT_EQ(action, "org.cutefish.passwords.unlock");
    EXPECT_EQ(flags, 1u);
    EXPECT_FALSE(cancellation.empty());
    const auto& [kind, details] = subject;
    EXPECT_EQ(kind, "unix-process");
    EXPECT_EQ(details.at("pid").get<uint32_t>(), uint32_t(::getpid()));
    EXPECT_GT(details.at("start-time").value<uint64_t>(), 0u);
    EXPECT_EQ(details.at("uid").get<int32_t>(), int32_t(::getuid()));
    EXPECT_EQ(subjectPid, ::getpid());
    EXPECT_FALSE(authorizer->isAsking());
}

TEST_F(BusAuthorizerTest, EachAnswerMeansWhatTheServiceSays)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));

    answer = Result{false, false, {}};
    EXPECT_EQ(ask(*authorizer), Authorization::Denied);
    answer = Result{false, false, {{"polkit.dismissed", "true"}}};
    EXPECT_EQ(ask(*authorizer), Authorization::Cancelled);
    // No agent was there to ask.
    answer = Result{false, true, {}};
    EXPECT_EQ(ask(*authorizer), Authorization::Unavailable);
    answer = Result{true, false, {}};
    EXPECT_EQ(ask(*authorizer), Authorization::Authorized);
    EXPECT_EQ(checks, 4);
}

TEST_F(BusAuthorizerTest, OneQuestionAtATimeAndCancelWithdrawsIt)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));
    answer.reset();

    bool told = false;
    ASSERT_TRUE(authorizer->authorize([&told](Authorization) { told = true; }));
    EXPECT_FALSE(authorizer->authorize([](Authorization) {}));
    ASSERT_TRUE(runUntil(loop, [this] { return pending.has_value(); }));
    authorizer->cancel();
    EXPECT_FALSE(authorizer->isAsking());
    ASSERT_TRUE(runUntil(loop, [this] { return !cancelled.empty(); }));
    EXPECT_EQ(cancelled, std::vector<std::string>{cancellation});
    EXPECT_FALSE(pending.has_value());
    // The service's answer to the withdrawn question, through the bus
    // before a later one, tells nothing.
    ASSERT_TRUE(roundTrip(*service));
    ASSERT_TRUE(roundTrip(*client));
    EXPECT_FALSE(told);
}

TEST_F(BusAuthorizerTest, TheServiceCancellingIsACancel)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));
    answer.reset();

    std::optional<Authorization> result;
    ASSERT_TRUE(authorizer->authorize([&result](Authorization answer) { result = answer; }));
    ASSERT_TRUE(runUntil(loop, [this] { return pending.has_value(); }));
    pending->replyError("org.freedesktop.PolicyKit1.Error.Cancelled", "Cancelled by the agent");
    pending.reset();
    ASSERT_TRUE(runUntil(loop, [&result] { return result.has_value(); }));
    EXPECT_EQ(result, Authorization::Cancelled);
}

TEST_F(BusAuthorizerTest, NoAnswerInTimeIsUnavailableAndWithdrawn)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer(std::chrono::milliseconds(50));
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));
    answer.reset();

    EXPECT_EQ(ask(*authorizer), Authorization::Unavailable);
    ASSERT_TRUE(runUntil(loop, [this] { return !cancelled.empty(); }));
    EXPECT_EQ(cancelled, std::vector<std::string>{cancellation});
}

TEST_F(BusAuthorizerTest, ThePolicyCheckLetsNobodyBeAsked)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    ASSERT_TRUE(service->requestName("org.freedesktop.PolicyKit1"));
    ASSERT_TRUE(runUntil(loop, [&] { return authorizer->isAvailable(); }));

    const auto check = [&] {
        std::optional<AuthorizationPolicy> result;
        authorizer->checkPolicy([&result](AuthorizationPolicy policy) { result = policy; });
        EXPECT_TRUE(runUntil(loop, [&result] { return result.has_value(); }));
        return result;
    };
    // Authorized with nobody asked: a rule that says yes.
    answer = Result{true, false, {}};
    EXPECT_EQ(check(), AuthorizationPolicy::AsksNobody);
    // No interaction allowed, so no dialog, and the same subject.
    EXPECT_EQ(flags, 0u);
    EXPECT_EQ(action, "org.cutefish.passwords.unlock");
    EXPECT_EQ(std::get<0>(subject), "unix-process");
    EXPECT_EQ(subjectPid, ::getpid());
    EXPECT_TRUE(cancellation.empty());
    // Someone would have to authenticate.
    answer = Result{false, true, {}};
    EXPECT_EQ(check(), AuthorizationPolicy::AsksTheUser);
    // Refused outright.
    answer = Result{false, false, {}};
    EXPECT_EQ(check(), AuthorizationPolicy::Unknown);
    EXPECT_EQ(checks, 3);
}

TEST_F(BusAuthorizerTest, AFailedPolicyCheckIsUnknown)
{
    std::unique_ptr<SystemAuthorizer> authorizer = makeAuthorizer();
    std::optional<AuthorizationPolicy> result;
    authorizer->checkPolicy([&result](AuthorizationPolicy policy) { result = policy; });
    EXPECT_TRUE(runUntil(loop, [&result] { return result.has_value(); }));
    EXPECT_EQ(result, AuthorizationPolicy::Unknown);
}
