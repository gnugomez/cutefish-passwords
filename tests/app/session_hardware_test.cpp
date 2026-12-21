// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include <botan/hash.h>

#include <gtest/gtest.h>

#include <filesystem>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace {

constexpr uint32_t kSerial = 1111;
constexpr uint32_t kBackupSerial = 2222;
constexpr uint32_t kStrangerSerial = 3333;
const std::string kSecret = "0123456789abcdefghij";

hardware::SoftwareKeys::Key softwareKey(uint32_t serial, bool touch = false, const std::string& secret = kSecret)
{
    return {serial, 2, secret, true, touch};
}

// The KDF seed in a file's header: what a hardware key is asked.
std::string seedOf(const std::string& path)
{
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(contents(path));
    return parameters ? parameters.value->seed : std::string();
}

std::string sha256(std::string_view bytes)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    const Botan::secure_vector<uint8_t> digest = hash->final();
    return std::string(reinterpret_cast<const char*>(digest.data()), digest.size());
}

// Opens the file as another program does with the hardware key: the
// slot's answer to the file's seed joins the password.
std::optional<model::Database> openWithKey(const std::string& path, const std::string& password,
                                           const std::string& secret = kSecret)
{
    const std::string file = contents(path);
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file);
    if (!parameters)
        return std::nullopt;
    kdbx::CompositeKey key = passwordKey(password);
    key.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(0, false, secret), parameters.value->seed));
    kdbx::Result<kdbx::Opened> opened = kdbx::read(file, key);
    if (!opened)
        return std::nullopt;
    return std::move(opened.value->database);
}

// Writes the file as another program with the hardware key does on every
// save: a new seed, and the key's answer to it.
bool changeWithKey(const std::string& path, const std::string& password,
                   const std::function<void(model::Database&)>& edit)
{
    std::optional<model::Database> database = openWithKey(path, password);
    if (!database)
        return false;
    edit(*database);
    const kdbx::KdfParameters parameters = fastKdf();
    kdbx::CompositeKey key = passwordKey(password);
    key.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(0), parameters.seed));
    const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(key, parameters);
    return derived && vault::saveDatabase(path, *database, *derived.value);
}

class HardwareSessionTest : public SessionTest
{
protected:
    HardwareSessionTest()
    {
        hardwareKeys = keys;
        session.reset();
        timers.clear();
        session = makeSession();
        m_touched = session->touchChanged.connect([this](bool waiting) { touches.push_back(waiting); });
        m_waited = session->keyWaitChanged.connect([this](KeyWait wait) { waits.push_back(wait); });
    }

    Credentials withKey(const std::string& password, uint32_t serial = kSerial)
    {
        Credentials credentials(password, {});
        credentials.hardwareKey = hardware::KeySlot{serial, 2};
        return credentials;
    }

    void createWithKey()
    {
        path = scratch.file("db.kdbx");
        ASSERT_TRUE(session->createDatabase(path, "Test", withKey("password")));
        ASSERT_TRUE(waitForState(State::Unlocked));
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("first")));
        saveNow();
    }

    void lockAndWait()
    {
        session->lock();
        ASSERT_TRUE(waitUntilIdle());
    }

    bool waitForTouch()
    {
        return runUntil(loop, [this] { return session->isWaitingForTouch(); });
    }

    // A key comes or goes, and the session's settling delay passes.
    void devicesChanged()
    {
        ASSERT_TRUE(deviceWatches.notify());
        ASSERT_TRUE(deviceTimer().fire());
    }

    std::shared_ptr<hardware::SoftwareKeys> keys = std::make_shared<hardware::SoftwareKeys>();
    std::vector<bool> touches;
    std::vector<KeyWait> waits;

private:
    cutefish::base::Subscription m_touched;
    cutefish::base::Subscription m_waited;
};

} // namespace

TEST_F(HardwareSessionTest, CreatedDatabaseOpensOnlyWithTheKey)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));

    EXPECT_TRUE(openWithKey(path, "password"));
    EXPECT_FALSE(OtherProgram(path, "password").open());
    EXPECT_FALSE(openWithKey(path, "password", "another secret......"));

    // The answer's hash in the key file's place opens it too: the
    // response comes after the password, as other programs put it.
    kdbx::CompositeKey stand = passwordKey("password");
    ASSERT_TRUE(stand.setKeyFile(sha256(hardware::SoftwareKeys::respond(softwareKey(0), seedOf(path)))));
    EXPECT_TRUE(kdbx::read(contents(path), stand));
}

TEST_F(HardwareSessionTest, UnlockNeedsPasswordAndKey)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    lockAndWait();

    ASSERT_TRUE(session->unlock(withKey("wrong")));
    ASSERT_TRUE(waitForState(State::Locked));
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Locked));
    ASSERT_TRUE(waitUntilIdle());
    // A wrong password and a missing key fail alike.
    EXPECT_EQ(unlockErrors, (std::vector<UnlockError>{UnlockError::WrongKey, UnlockError::WrongKey}));

    ASSERT_TRUE(session->unlock(withKey("password")));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});
}

TEST_F(HardwareSessionTest, AnotherKeyFailsLikeAWrongPassword)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    lockAndWait();
    keys->unplug(kSerial);
    keys->plug(softwareKey(kStrangerSerial, false, "a stranger's secret."));

    ASSERT_TRUE(session->unlock(withKey("password")));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::WrongKey});
}

TEST_F(HardwareSessionTest, MissingKeySaysSo)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    lockAndWait();
    keys->unplug(kSerial);

    ASSERT_TRUE(session->unlock(withKey("password")));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::HardwareKeyMissing});
}

TEST_F(HardwareSessionTest, BackupKeyWithTheSameSecretOpensAndSaves)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    lockAndWait();
    keys->unplug(kSerial);
    keys->plug(softwareKey(kBackupSerial));

    ASSERT_TRUE(session->unlock(withKey("password")));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kBackupSerial, 2}));
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    ASSERT_TRUE(openWithKey(path, "password"));
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"first", "second"}));
}

TEST_F(HardwareSessionTest, EachSaveTakesANewSeedAndNothingElseDoes)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    const std::string first = seedOf(path);
    const std::string bytes = contents(path);

    // A file event without a change neither saves nor asks the key.
    const int asked = keys->challenges();
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(contents(path), bytes);
    EXPECT_EQ(keys->challenges(), asked);

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    const std::string second = seedOf(path);
    EXPECT_NE(second, first);
    // A key that answers without a touch is asked twice for the new seed.
    EXPECT_EQ(keys->challenges(), asked + 2);
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"first", "second"}));
}

TEST_F(HardwareSessionTest, SaveWithoutTheKeyKeepsTheEditsUntilItIsPluggedIn)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    const std::string before = contents(path);
    keys->unplug(kSerial);

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_EQ(session->saveFailure().keyFailure, UnlockError::HardwareKeyMissing);
    EXPECT_EQ(session->keyWait(), KeyWait::Save);
    EXPECT_EQ(contents(path), before);
    EXPECT_TRUE(session->hasUnsavedEdits());

    // Another device event without the key changes nothing.
    devicesChanged();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Failed);

    keys->plug(softwareKey(kSerial));
    devicesChanged();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(session->keyWait(), KeyWait::None);
    EXPECT_FALSE(session->hasUnsavedEdits());
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"first", "second"}));
}

TEST_F(HardwareSessionTest, AStrangeKeyIsNeverWrittenWith)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    const std::string before = contents(path);
    keys->unplug(kSerial);
    keys->plug(softwareKey(kStrangerSerial, false, "a stranger's secret."));

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_EQ(session->saveFailure().keyFailure, UnlockError::HardwareKeyOther);
    EXPECT_EQ(contents(path), before);
}

// A key that carries the serial number of the one in use, with another
// secret: its answer to a new seed would lock the file under a secret the
// backup keys don't hold, so it is asked the current seed first.
TEST_F(HardwareSessionTest, AKeyWithTheSameSerialAndAnotherSecretIsNeverWrittenWith)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    const std::string before = contents(path);
    keys->unplug(kSerial);
    keys->plug(softwareKey(kSerial, false, "a stranger's secret."));
    // Seen at once, before the settling delay ends.
    ASSERT_TRUE(deviceWatches.notify());
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_EQ(session->saveFailure().keyFailure, UnlockError::HardwareKeyOther);
    EXPECT_EQ(contents(path), before);
    EXPECT_TRUE(openWithKey(path, "password"));
    ASSERT_TRUE(deviceTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(contents(path), before);

    // The right key back: the edits are saved under it.
    keys->unplug(kSerial);
    keys->plug(softwareKey(kSerial));
    devicesChanged();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"first", "second"}));
}

TEST_F(HardwareSessionTest, ChangesWithANewSeedWaitForTheKey)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    ASSERT_TRUE(changeWithKey(path, "password", [](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("elsewhere"), 1'800'000'100);
    }));
    keys->unplug(kSerial);

    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(session->keyWait(), KeyWait::Changes);
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});

    // A save meanwhile meets the other version and waits the same way.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("here")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);

    keys->plug(softwareKey(kSerial));
    devicesChanged();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->keyWait(), KeyWait::None);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"elsewhere", "first", "here"}));
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"elsewhere", "first", "here"}));
}

TEST_F(HardwareSessionTest, EditsMadeWhileTheKeyWaitsForATouchGoIntoOneSave)
{
    keys->plug(softwareKey(kSerial, true));
    path = scratch.file("db.kdbx");
    ASSERT_TRUE(session->createDatabase(path, "Test", withKey("password")));
    ASSERT_TRUE(waitForTouch());
    keys->touch();
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(keys->touchesAsked(), 1);

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("one")));
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(waitForTouch());
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("two")));
    keys->touch();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_FALSE(session->isWaitingForTouch());
    EXPECT_EQ(keys->touchesAsked(), 2);
    EXPECT_FALSE(session->hasUnsavedEdits());
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"one", "two"}));
    EXPECT_EQ(touches, (std::vector<bool>{true, false, true, false}));
}

TEST_F(HardwareSessionTest, UnplugWhileWaitingForATouchKeepsTheEdits)
{
    keys->plug(softwareKey(kSerial, true));
    path = scratch.file("db.kdbx");
    ASSERT_TRUE(session->createDatabase(path, "Test", withKey("password")));
    ASSERT_TRUE(waitForTouch());
    keys->touch();
    ASSERT_TRUE(waitForState(State::Unlocked));
    const std::string before = contents(path);

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("one")));
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(waitForTouch());
    keys->unplug(kSerial);
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_EQ(session->keyWait(), KeyWait::Save);
    EXPECT_EQ(contents(path), before);
    EXPECT_TRUE(session->hasUnsavedEdits());
}

TEST_F(HardwareSessionTest, CancellingTheTouchAtUnlock)
{
    keys->plug(softwareKey(kSerial, true));
    path = scratch.file("db.kdbx");
    ASSERT_TRUE(session->createDatabase(path, "Test", withKey("password")));
    ASSERT_TRUE(waitForTouch());
    keys->touch();
    ASSERT_TRUE(waitForState(State::Unlocked));
    lockAndWait();

    ASSERT_TRUE(session->unlock(withKey("password")));
    ASSERT_TRUE(waitForTouch());
    session->cancelHardwareKey();
    ASSERT_TRUE(waitForState(State::Locked));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::HardwareKeyCancelled});
    EXPECT_FALSE(session->isWaitingForTouch());
}

TEST_F(HardwareSessionTest, LockDropsTheKeysAndALastSaveDoesNotWaitForATouch)
{
    keys->plug(softwareKey(kSerial, true));
    path = scratch.file("db.kdbx");
    ASSERT_TRUE(session->createDatabase(path, "Test", withKey("password")));
    ASSERT_TRUE(waitForTouch());
    keys->touch();
    ASSERT_TRUE(waitForState(State::Unlocked));
    const std::string before = contents(path);

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("unsaved")));
    lockAndWait();
    EXPECT_FALSE(session->hardwareKey());
    EXPECT_TRUE(session->database().root.entries.empty());
    // Nobody is there to touch the key: the edits go to a copy beside the
    // file, under the seed it already had, and the file stays.
    EXPECT_EQ(contents(path), before);
    ASSERT_EQ(conflictCopies.size(), 1u);
    EXPECT_EQ(titles(*openWithKey(conflictCopies[0], "password")), std::vector<std::string>{"unsaved"});
}

TEST_F(HardwareSessionTest, LockWithAPassiveKeySavesTheFile)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    lockAndWait();
    EXPECT_TRUE(conflictCopies.empty());
    EXPECT_EQ(titles(*openWithKey(path, "password")), (std::vector<std::string>{"first", "second"}));
}

TEST_F(HardwareSessionTest, AddingAndRemovingTheKey)
{
    keys->plug(softwareKey(kSerial));
    createUnlocked();
    EXPECT_FALSE(session->hardwareKey());

    ASSERT_TRUE(session->changeHardwareKey(hardware::KeySlot{kSerial, 2}, "password"));
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(runUntil(loop, [this] { return !session->hasUnsavedEdits() && !session->isBusy(); }));
    EXPECT_EQ(credentialResults, std::vector<bool>{true});
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));
    EXPECT_FALSE(OtherProgram(path, "password").open());
    EXPECT_TRUE(openWithKey(path, "password"));

    // Taking it off needs it there.
    keys->unplug(kSerial);
    ASSERT_TRUE(session->changeHardwareKey(std::nullopt, "password"));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(credentialResults, (std::vector<bool>{true, false}));
    EXPECT_EQ(session->credentialFailure(), UnlockError::HardwareKeyMissing);

    keys->plug(softwareKey(kSerial));
    ASSERT_TRUE(session->changeHardwareKey(std::nullopt, "password"));
    ASSERT_TRUE(runUntil(loop, [this] { return credentialResults.size() == 3 && !session->isBusy(); }));
    ASSERT_TRUE(runUntil(loop, [this] { return !session->hasUnsavedEdits() && !session->isBusy(); }));
    EXPECT_FALSE(session->hardwareKey());
    EXPECT_TRUE(OtherProgram(path, "password").open());
}

TEST_F(HardwareSessionTest, ChangingThePasswordKeepsTheKey)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    ASSERT_TRUE(session->changeCredentials(withKey("new password")));
    ASSERT_TRUE(runUntil(loop, [this] { return !credentialResults.empty() && !session->isBusy(); }));
    ASSERT_TRUE(runUntil(loop, [this] { return !session->hasUnsavedEdits() && !session->isBusy(); }));
    EXPECT_EQ(credentialResults, std::vector<bool>{true});
    EXPECT_TRUE(openWithKey(path, "new password"));
    EXPECT_FALSE(openWithKey(path, "password"));
}

// A new password through changeKey() keeps the key on the database, which
// must answer first: without it nothing changes.
TEST_F(HardwareSessionTest, ANewPasswordKeepsTheKeyAndNeedsIt)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    keys->unplug(kSerial);
    KeyChange change;
    change.currentPassword = "password";
    change.replacesPassword = true;
    change.password = "new password";
    std::optional<KeyChangeResult> outcome;
    ASSERT_TRUE(session->changeKey(std::move(change), [&outcome](const KeyChangeResult& result) { outcome = result; }));
    ASSERT_TRUE(runUntil(loop, [&outcome] { return outcome.has_value(); }));
    EXPECT_FALSE(outcome->saved);
    EXPECT_EQ(outcome->keyError, UnlockError::HardwareKeyMissing);
    EXPECT_FALSE(session->hasUnsavedCredentials());
    EXPECT_TRUE(session->checkPassword("password"));
    EXPECT_TRUE(openWithKey(path, "password"));

    keys->plug(softwareKey(kSerial));
    KeyChange again;
    again.currentPassword = "password";
    again.replacesPassword = true;
    again.password = "new password";
    outcome.reset();
    ASSERT_TRUE(session->changeKey(std::move(again), [&outcome](const KeyChangeResult& result) { outcome = result; }));
    ASSERT_TRUE(runUntil(loop, [&outcome] { return outcome.has_value(); }));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(outcome->saved);
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));
    EXPECT_TRUE(openWithKey(path, "new password"));
    EXPECT_FALSE(openWithKey(path, "password"));
    EXPECT_FALSE(OtherProgram(path, "new password").open());

    lockAndWait();
    ASSERT_TRUE(session->unlock(withKey("new password")));
    EXPECT_TRUE(waitForState(State::Unlocked));
}

TEST_F(HardwareSessionTest, CopiesUnderAnotherSeedAskTheKey)
{
    keys->plug(softwareKey(kSerial));
    createWithKey();
    const std::string copy = scratch.file("db.unmerged-1.kdbx");
    std::filesystem::copy_file(path, copy);
    ASSERT_TRUE(changeWithKey(copy, "password", [](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("in the copy"), 1'800'000'100);
    }));
    std::vector<std::string> merged;
    ASSERT_TRUE(session->mergeCopies({copy}, [&](std::vector<std::string> done, std::vector<std::string>) {
        merged = std::move(done);
    }));
    ASSERT_TRUE(runUntil(loop, [&] { return !merged.empty(); }));
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "in the copy"}));
}

TEST(HardwareSessionUnsupported, UnlockSaysTheBuildCannot)
{
    cutefish::base::EventLoop loop;
    cutefish::base::ThreadPool pool(1);
    ScratchDir scratch;
    const std::string path = scratch.file("db.kdbx");
    {
        const kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(passwordKey("password"), fastKdf());
        ASSERT_TRUE(vault::saveDatabase(path, vault::createDatabase("Test", 1), *key.value));
    }
    SessionEnvironment environment;
    environment.pool = &pool;
    environment.hardwareKeys = std::make_shared<hardware::UnsupportedKeys>();
    Session session(std::move(environment));
    std::vector<UnlockError> errors;
    auto subscription = session.unlockFailed.connect([&](UnlockError error) { errors.push_back(error); });
    ASSERT_TRUE(session.setDatabasePath(path));
    Credentials credentials(std::string("password"), {});
    credentials.hardwareKey = hardware::KeySlot{1, 2};
    ASSERT_TRUE(session.unlock(std::move(credentials)));
    ASSERT_TRUE(runUntil(loop, [&] { return !errors.empty(); }));
    EXPECT_EQ(errors, std::vector<UnlockError>{UnlockError::HardwareKeyUnsupported});
    EXPECT_FALSE(session.hardwareKeysSupported());
}
