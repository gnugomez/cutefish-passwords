// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "quick_unlock_fakes.h"
#include "support.h"

#include <gtest/gtest.h>

#include <chrono>
#include <optional>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;
using namespace std::chrono_literals;

namespace {

constexpr uint32_t kSerial = 1111;
const std::string kSecret = "0123456789abcdefghij";

class QuickUnlockTest : public SessionTest
{
protected:
    QuickUnlockTest()
    {
        keptKeys = store;
        authorizer = system;
        elapsed = clock.clock();
        remake();
    }

    // A new session over the same fakes, as after a start of the program.
    void remake()
    {
        session.reset();
        timers.clear();
        session = makeSession();
        m_subscriptions.clear();
        m_subscriptions.push_back(session->quickUnlockFinished.connect(
            [this](QuickUnlockResult result) { results.push_back(result); }));
        m_subscriptions.push_back(session->keptKeyOutdated.connect([this] { ++outdated; }));
        m_subscriptions.push_back(session->quickUnlockChanged.connect([this] { ++quickChanges; }));
        session->setQuickUnlock(true, lifetime);
    }

    void lockAndWait()
    {
        session->lock();
        ASSERT_TRUE(waitUntilIdle());
    }

    // Asks, answers for the system, and waits for what follows.
    void quickUnlock(Authorization answer)
    {
        ASSERT_TRUE(session->quickUnlock());
        ASSERT_TRUE(session->isAuthorizing());
        ASSERT_TRUE(system->answer(answer));
        ASSERT_TRUE(runUntil(loop, [this] { return session->state() != State::Unlocking; }));
        ASSERT_TRUE(waitUntilIdle());
    }

    // Made on the first unlock with the password, after the session's own.
    FakeTimer& expiryTimer() { return timers.at(4); }

    std::shared_ptr<FakeKeptKeyStore> store = std::make_shared<FakeKeptKeyStore>();
    std::shared_ptr<FakeAuthorizer> system = std::make_shared<FakeAuthorizer>();
    FakeElapsed clock;
    QuickUnlockLifetime lifetime = 24h;
    std::vector<QuickUnlockResult> results;
    int outdated = 0;
    int quickChanges = 0;

private:
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace

TEST_F(QuickUnlockTest, ALockKeepsTheKeyAndAuthorizationUnlocksWithoutThePassword)
{
    createUnlocked();
    EXPECT_FALSE(store->holdsSecret());
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    // The hashes of the parts, never the password typed.
    EXPECT_EQ(store->secret()->find("password"), std::string::npos);
    EXPECT_TRUE(session->canQuickUnlock());

    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Unlocking});
    EXPECT_EQ(system->asked, 1);
    // While unlocked the session holds the key itself.
    EXPECT_FALSE(store->holdsSecret());

    // And again after the next lock.
    lockAndWait();
    EXPECT_TRUE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, NothingIsKeptWhenItIsOff)
{
    session->setQuickUnlock(false, lifetime);
    createUnlocked();
    lockAndWait();
    EXPECT_EQ(store->kept, 0);
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_FALSE(session->quickUnlock());
    EXPECT_EQ(system->asked, 0);
}

TEST_F(QuickUnlockTest, TheFirstUnlockAfterAStartIsWithThePassword)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    remake();
    EXPECT_FALSE(store->holdsSecret());
    session->setDatabasePath(path);
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_FALSE(session->quickUnlock());
}

TEST_F(QuickUnlockTest, ADenialForgetsTheKey)
{
    createUnlocked();
    lockAndWait();
    quickUnlock(Authorization::Denied);
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Denied});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_EQ(quickChanges, 1);

    // The password it is, and from then on a lock keeps the key again.
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    lockAndWait();
    EXPECT_TRUE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, ACancelKeepsTheKey)
{
    createUnlocked();
    lockAndWait();
    quickUnlock(Authorization::Cancelled);
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Cancelled});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_TRUE(session->canQuickUnlock());
    EXPECT_TRUE(session->quickUnlock());
}

TEST_F(QuickUnlockTest, ASystemThatCannotAskKeepsTheKey)
{
    createUnlocked();
    lockAndWait();
    quickUnlock(Authorization::Unavailable);
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Unavailable});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_TRUE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AWithdrawnQuestionTellsNothingAndKeeps)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(session->quickUnlock());
    EXPECT_FALSE(session->quickUnlock());
    session->cancelQuickUnlock();
    EXPECT_EQ(system->cancelled, 1);
    EXPECT_FALSE(session->isAuthorizing());
    EXPECT_TRUE(results.empty());
    EXPECT_TRUE(session->canQuickUnlock());
}

class QuickUnlockExpiryTest : public QuickUnlockTest, public testing::WithParamInterface<int>
{
};

TEST_P(QuickUnlockExpiryTest, TheKeptKeyGoesWhenItsTimeHasPassedEvenWhileLocked)
{
    lifetime = std::chrono::minutes(GetParam());
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    EXPECT_TRUE(expiryTimer().isActive());
    EXPECT_EQ(expiryTimer().interval(), *lifetime);
    lockAndWait();

    clock.now += *lifetime - 1ms;
    EXPECT_TRUE(session->canQuickUnlock());
    clock.now += 1ms;
    // The machine slept through it: the elapsed clock tells, the loop's
    // timer has not fired yet.
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_TRUE(store->holdsSecret());
    ASSERT_TRUE(expiryTimer().fire());
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->quickUnlock());
    EXPECT_EQ(system->asked, 0);
}

INSTANTIATE_TEST_SUITE_P(EachChoice, QuickUnlockExpiryTest, testing::Values(60, 4 * 60, 24 * 60, 7 * 24 * 60));

TEST_F(QuickUnlockTest, UntilTheApplicationQuitsHasNoEnd)
{
    lifetime = std::nullopt;
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    lockAndWait();
    EXPECT_EQ(timers.size(), 4u);
    clock.now += std::chrono::hours(24 * 365);
    EXPECT_TRUE(session->canQuickUnlock());

    // Quitting forgets it.
    bool done = false;
    session->shutdown([&done] { done = true; });
    ASSERT_TRUE(runUntil(loop, [&done] { return done; }));
    EXPECT_FALSE(store->holdsSecret());
}

TEST_F(QuickUnlockTest, ExpiryCountsFromTheLastUnlockWithThePassword)
{
    lifetime = 1h;
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    lockAndWait();
    clock.now += 40min;
    quickUnlock(Authorization::Authorized);
    ASSERT_EQ(session->state(), State::Unlocked);
    lockAndWait();
    clock.now += 20min;
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_FALSE(session->quickUnlock());
    EXPECT_FALSE(store->holdsSecret());
}

TEST_F(QuickUnlockTest, ExpiredWhileUnlockedTheLockKeepsNothing)
{
    lifetime = 1h;
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    clock.now += 2h;
    ASSERT_TRUE(expiryTimer().fire());
    lockAndWait();
    EXPECT_EQ(store->kept, 0);
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AnAnswerAfterTheTimeHasPassedUnlocksNothing)
{
    lifetime = 1h;
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(session->quickUnlock());
    clock.now += 2h;
    ASSERT_TRUE(system->answer(Authorization::Authorized));
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Unavailable});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(store->holdsSecret());
}

TEST_F(QuickUnlockTest, AShorterTimeThatHasPassedForgets)
{
    createUnlocked();
    lockAndWait();
    clock.now += 2h;
    session->setQuickUnlock(true, 4h);
    EXPECT_TRUE(store->holdsSecret());
    EXPECT_EQ(expiryTimer().interval(), 2h);
    session->setQuickUnlock(true, 1h);
    EXPECT_FALSE(store->holdsSecret());
}

TEST_F(QuickUnlockTest, TurningItOffForgets)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    session->setQuickUnlock(false, lifetime);
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_EQ(quickChanges, 1);
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, ANewPasswordForgets)
{
    createUnlocked();
    lockAndWait();
    quickUnlock(Authorization::Authorized);
    ASSERT_EQ(session->state(), State::Unlocked);

    KeyChange change;
    change.currentPassword = "password";
    change.replacesPassword = true;
    change.password = "new password";
    std::optional<KeyChangeResult> outcome;
    ASSERT_TRUE(session->changeKey(std::move(change), [&outcome](const KeyChangeResult& result) { outcome = result; }));
    ASSERT_TRUE(runUntil(loop, [&outcome] { return outcome.has_value(); }));
    ASSERT_TRUE(outcome->saved);
    ASSERT_TRUE(waitUntilIdle());

    lockAndWait();
    EXPECT_EQ(store->kept, 1);
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AnotherDatabaseForgets)
{
    createUnlocked();
    lockAndWait();
    // The same file again, as the preferences apply it, keeps it.
    session->setDatabasePath(path);
    EXPECT_TRUE(store->holdsSecret());

    const std::string other = scratch.file("other.kdbx");
    writeRaw(other, contents(path));
    session->setDatabasePath(other);
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, ANewDatabaseForgets)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(session->createDatabase(scratch.file("new.kdbx"), "New", Credentials(std::string("other"), {})));
    EXPECT_FALSE(store->holdsSecret());
    ASSERT_TRUE(waitForState(State::Unlocked));
    // Made with its password: its lock keeps its key.
    lockAndWait();
    EXPECT_TRUE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AFileRekeyedElsewhereFallsBackAndForgets)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(OtherProgram(path, "password").rekey("changed elsewhere"));
    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(outdated, 1);
    EXPECT_TRUE(unlockErrors.empty());
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AKeyChangedElsewhereWhileUnlockedKeepsNothing)
{
    createUnlocked();
    ASSERT_TRUE(OtherProgram(path, "password").rekey("changed elsewhere"));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitForState(State::Locked));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(keyChanges, 1);
    EXPECT_EQ(store->kept, 0);
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, AStoreThatCannotBeReadForgets)
{
    createUnlocked();
    lockAndWait();
    store->unreadable = true;
    ASSERT_TRUE(session->quickUnlock());
    ASSERT_TRUE(system->answer(Authorization::Authorized));
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Unavailable});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(store->holdsSecret());
}

TEST_F(QuickUnlockTest, WithoutAStoreOrAuthorizationNothingIsKept)
{
    store->available = false;
    EXPECT_FALSE(session->keptKeysAvailable());
    createUnlocked();
    lockAndWait();
    EXPECT_FALSE(session->canQuickUnlock());

    store->available = true;
    system->setAvailable(false);
    EXPECT_EQ(quickChanges, 1);
    EXPECT_FALSE(session->systemAuthorizationAvailable());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    lockAndWait();
    EXPECT_EQ(store->kept, 0);
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, EveryWayOutWipesTheStore)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    ASSERT_TRUE(session->quickUnlock());
    session.reset();
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(system->isAsking());
}

// The hardware key ----------------------------------------------------------

namespace {

class QuickUnlockHardwareTest : public QuickUnlockTest
{
protected:
    QuickUnlockHardwareTest()
    {
        hardwareKeys = keys;
        remake();
    }

    void createWithKey()
    {
        path = scratch.file("db.kdbx");
        keys->plug(key());
        Credentials credentials(std::string("password"), {});
        credentials.hardwareKey = hardware::KeySlot{kSerial, 2};
        ASSERT_TRUE(session->createDatabase(path, "Test", std::move(credentials)));
        ASSERT_TRUE(waitForState(State::Unlocked));
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("first")));
        saveNow();
    }

    static hardware::SoftwareKeys::Key key() { return {kSerial, 2, kSecret, true, false}; }

    std::shared_ptr<hardware::SoftwareKeys> keys = std::make_shared<hardware::SoftwareKeys>();
};

} // namespace

TEST_F(QuickUnlockHardwareTest, TheHardwareKeyIsStillAsked)
{
    createWithKey();
    lockAndWait();
    ASSERT_TRUE(session->canQuickUnlock());
    const int before = keys->challenges();
    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_GT(keys->challenges(), before);
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));
}

TEST_F(QuickUnlockHardwareTest, WithoutTheHardwareKeyItStaysLockedAndKept)
{
    createWithKey();
    lockAndWait();
    keys->unplug(kSerial);
    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::HardwareKeyMissing});
    EXPECT_EQ(outdated, 0);
    EXPECT_TRUE(session->canQuickUnlock());

    keys->plug(key());
    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Unlocked);
}

TEST_F(QuickUnlockHardwareTest, ADatabaseWithoutAHardwareKeyAsksNone)
{
    keys->plug(key());
    createUnlocked();
    lockAndWait();
    const int before = keys->challenges();
    quickUnlock(Authorization::Authorized);
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(keys->challenges(), before);
    EXPECT_EQ(session->hardwareKey(), std::nullopt);
}

TEST_F(QuickUnlockTest, RulesThatAskNobodyMakeItUnavailable)
{
    // A rule that answers yes without a question, from the start.
    system->policy = AuthorizationPolicy::AsksNobody;
    remake();
    EXPECT_TRUE(session->quickUnlockAsksNobody());
    createUnlocked();
    lockAndWait();
    EXPECT_EQ(store->kept, 0);
    EXPECT_FALSE(session->canQuickUnlock());
    EXPECT_FALSE(session->quickUnlock());
    EXPECT_EQ(system->asked, 0);
}

TEST_F(QuickUnlockTest, ItIsCheckedWhenTurnedOnWithoutADialog)
{
    session->setQuickUnlock(false, lifetime);
    const int before = system->policyChecks;
    session->setQuickUnlock(true, lifetime);
    EXPECT_EQ(system->policyChecks, before + 1);
    // Changing only the time checks nothing more.
    session->setQuickUnlock(true, 1h);
    EXPECT_EQ(system->policyChecks, before + 1);
    EXPECT_EQ(system->asked, 0);
}

TEST_F(QuickUnlockTest, ARuleThatChangedIsCaughtBeforeTheQuestion)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    system->policy = AuthorizationPolicy::AsksNobody;
    const int before = quickChanges;
    ASSERT_TRUE(session->quickUnlock());
    // Nobody would have been asked: no question, and the key is gone.
    EXPECT_EQ(system->asked, 0);
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_TRUE(session->quickUnlockAsksNobody());
    EXPECT_EQ(results, std::vector<QuickUnlockResult>{QuickUnlockResult::Unavailable});
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_GT(quickChanges, before);

    // Back to asking: the next unlock with the password keeps it again.
    system->policy = AuthorizationPolicy::AsksTheUser;
    session->setQuickUnlock(false, lifetime);
    session->setQuickUnlock(true, lifetime);
    EXPECT_FALSE(session->quickUnlockAsksNobody());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    lockAndWait();
    EXPECT_TRUE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, TheQuestionWaitsForTheRulesAndAWithdrawalStopsIt)
{
    createUnlocked();
    lockAndWait();
    system->holdPolicyChecks = true;
    ASSERT_TRUE(session->quickUnlock());
    EXPECT_TRUE(session->isAuthorizing());
    EXPECT_EQ(system->asked, 0);
    session->cancelQuickUnlock();
    EXPECT_FALSE(session->isAuthorizing());
    ASSERT_TRUE(system->answerPolicy());
    EXPECT_EQ(system->asked, 0);
    EXPECT_TRUE(results.empty());

    // Answered, the question follows.
    ASSERT_TRUE(session->quickUnlock());
    ASSERT_TRUE(system->answerPolicy());
    EXPECT_EQ(system->asked, 1);
    EXPECT_TRUE(session->isAuthorizing());
}

TEST_F(QuickUnlockTest, ASleepThatMayHibernateForgetsTheKey)
{
    createUnlocked();
    lockAndWait();
    ASSERT_TRUE(store->holdsSecret());
    systemEvents.mayHibernate = [] { return false; };
    systemEvents.aboutToSleep.emit();
    // This system cannot write memory to disk: kept.
    EXPECT_TRUE(store->holdsSecret());
    systemEvents.mayHibernate = [] { return true; };
    systemEvents.aboutToSleep.emit();
    EXPECT_FALSE(store->holdsSecret());
    EXPECT_FALSE(session->canQuickUnlock());
}

TEST_F(QuickUnlockTest, ASleepWhileUnlockedLocksAndForgets)
{
    createUnlocked();
    systemEvents.mayHibernate = [] { return true; };
    systemEvents.aboutToSleep.emit();
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(store->holdsSecret());
    ASSERT_TRUE(waitUntilIdle());
}

TEST_F(QuickUnlockTest, ExpiryIsCheckedAgainOnResume)
{
    systemEvents.mayHibernate = [] { return false; };
    lifetime = 1h;
    session->setQuickUnlock(true, lifetime);
    createUnlocked();
    lockAndWait();
    systemEvents.aboutToSleep.emit();
    ASSERT_TRUE(store->holdsSecret());
    // Asleep past the end: the loop's timer has not fired.
    clock.now += 2h;
    systemEvents.resumed.emit();
    EXPECT_FALSE(store->holdsSecret());

    // A sleep that ends before the time leaves the rest of it.
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    lockAndWait();
    clock.now += 20min;
    systemEvents.resumed.emit();
    EXPECT_TRUE(store->holdsSecret());
    EXPECT_TRUE(expiryTimer().isActive());
    EXPECT_EQ(expiryTimer().interval(), 40min);
}

TEST_F(QuickUnlockTest, TheAutoLockCountsTimeAsleep)
{
    session->setLockOnSystemEvents(false);
    session->setAutoLockMinutes(5);
    createUnlocked();
    systemEvents.aboutToSleep.emit();
    ASSERT_EQ(session->state(), State::Unlocked);
    clock.now += 3min;
    systemEvents.resumed.emit();
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(idleTimer().interval(), 2min);
    clock.now += 3min;
    systemEvents.resumed.emit();
    EXPECT_EQ(session->state(), State::Locked);
    ASSERT_TRUE(waitUntilIdle());
}
