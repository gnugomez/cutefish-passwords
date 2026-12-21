// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/compat.h"
#include "secrets/protocol.h"
#include "secrets/server.h"
#include "secrets/session_store.h"

#include "app/session.h"

#include "base/thread_pool.h"

#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::secrets;
using namespace passwords::secrets::test;
using namespace std::chrono_literals;

namespace {

kdbx::KdfParameters fastKdf()
{
    kdbx::KdfParameters parameters = kdbx::KdfParameters::createDefault();
    parameters.iterations = 1;
    parameters.memoryBytes = 64 * 1024;
    parameters.parallelism = 1;
    return parameters;
}

model::Entry titled(const std::string& title)
{
    model::Entry entry;
    entry.setValue(model::fields::Title, title);
    entry.setValue(model::fields::Password, "secret of " + title, true);
    return entry;
}

class SessionStoreTest : public testing::Test
{
protected:
    void SetUp() override
    {
        app::SessionEnvironment environment;
        environment.pool = &pool;
        environment.saveDelay = 1ms;
        environment.newKdfParameters = fastKdf;
        environment.watches = [](const std::string&, std::function<void()>) { return nullptr; };
        session = std::make_unique<app::Session>(std::move(environment));
        ASSERT_TRUE(session->createDatabase(scratch.file("db.kdbx"), "Test",
                                            app::Credentials(std::string("password"), {})));
        ASSERT_TRUE(runUntil(loop, [this] { return session->state() == app::State::Unlocked; }));
        root = session->database().root.uuid;
    }

    void TearDown() override
    {
        store.reset();
        bool done = false;
        session->shutdown([&done] { done = true; });
        runUntil(loop, [&done] { return done; });
        session.reset();
    }

    SessionStore& makeStore(GroupChoice choice = {})
    {
        store = std::make_unique<SessionStore>(*session, std::move(choice));
        return *store;
    }

    std::vector<std::string> servedTitles() const
    {
        std::vector<std::string> titles;
        for (const StoredEntry& stored : store->entries())
            titles.push_back(stored.groupPath + "/" + std::string(stored.entry->value(model::fields::Title)));
        std::sort(titles.begin(), titles.end());
        return titles;
    }

    const std::string* setting() const
    {
        for (const model::CustomDataItem& item : session->database().meta.customData) {
            if (item.key == compat::ExposedGroupKey)
                return &item.value;
        }
        return nullptr;
    }

    cutefish::base::EventLoop loop;
    cutefish::base::ThreadPool pool{1};
    ScratchDir scratch;
    std::unique_ptr<app::Session> session;
    std::unique_ptr<SessionStore> store;
    model::Uuid root;
};

TEST_F(SessionStoreTest, TheGroupIsMadeOnTheFirstWriteAndNamedForTheOtherProgram)
{
    session->addEntry(root, titled("Website"));
    SessionStore& store = makeStore();
    EXPECT_TRUE(store.entries().empty());
    EXPECT_FALSE(store.servedGroup());
    EXPECT_EQ(store.collection().label, "Keyring");

    const std::optional<model::Uuid> added = store.addEntry(titled("Token"));
    ASSERT_TRUE(added);
    const model::Group* group = store.servedGroup();
    ASSERT_TRUE(group);
    EXPECT_EQ(group->name, "Keyring");
    ASSERT_TRUE(setting());
    EXPECT_EQ(*setting(), protocol::uuidToBraced(group->uuid));
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/Token"});
    // The second write goes to the same group.
    store.addEntry(titled("Other"));
    EXPECT_EQ(session->database().root.groups.size(), 1u);
}

TEST_F(SessionStoreTest, NothingOutsideTheGroupIsReachable)
{
    const model::Uuid website = *session->addEntry(root, titled("Website"));
    SessionStore& store = makeStore();
    store.addEntry(titled("Token"));
    EXPECT_FALSE(store.entry(website));
    model::Entry edited = *session->findEntry(website);
    edited.setValue("x", "y");
    EXPECT_FALSE(store.updateEntry(website, edited));
    EXPECT_FALSE(store.removeEntry(website));
    EXPECT_EQ(session->findEntry(website)->value("x"), "");
    EXPECT_FALSE(session->isInRecycleBin(website));
}

TEST_F(SessionStoreTest, SubgroupsAreServedAndTheRecycleBinIsNot)
{
    SessionStore& store = makeStore();
    const model::Uuid token = *store.addEntry(titled("Token"));
    const model::Uuid group = store.servedGroup()->uuid;
    model::Group subDraft;
    subDraft.name = "Sub";
    const model::Uuid sub = *session->addGroup(group, subDraft);
    session->addEntry(sub, titled("Nested"));
    EXPECT_EQ(servedTitles(), (std::vector<std::string>{"/Sub/Nested", "/Token"}));

    ASSERT_TRUE(store.removeEntry(token));
    EXPECT_TRUE(session->isInRecycleBin(token));
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/Sub/Nested"});

    // A bin moved into the served group stays out.
    const model::Uuid bin = session->database().meta.recycleBinUuid;
    ASSERT_TRUE(session->moveGroup(bin, group));
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/Sub/Nested"});
}

TEST_F(SessionStoreTest, FollowsTheOtherProgramsSetting)
{
    model::Group draft;
    draft.name = "Chosen elsewhere";
    const model::Uuid chosen = *session->addGroup(root, draft);
    session->addEntry(chosen, titled("There"));
    session->setCustomData(std::string(compat::ExposedGroupKey), protocol::uuidToBraced(chosen));
    SessionStore& store = makeStore();
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/There"});
    EXPECT_EQ(store.collection().label, "Chosen elsewhere");
    store.addEntry(titled("New"));
    EXPECT_EQ(servedTitles(), (std::vector<std::string>{"/New", "/There"}));

    // Without braces too.
    session->setCustomData(std::string(compat::ExposedGroupKey),
                           protocol::uuidToBraced(chosen).substr(1, 36));
    EXPECT_EQ(servedTitles().size(), 2u);
}

TEST_F(SessionStoreTest, NeverServesTheRoot)
{
    session->addEntry(root, titled("Website"));
    session->setCustomData(std::string(compat::ExposedGroupKey), protocol::uuidToBraced(root));
    SessionStore& store = makeStore();
    EXPECT_TRUE(store.entries().empty());
    store.addEntry(titled("Token"));
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/Token"});
    // The setting stays the other program's.
    EXPECT_EQ(*setting(), protocol::uuidToBraced(root));
}

TEST_F(SessionStoreTest, AStaleSettingIsReplaced)
{
    model::Group draft;
    draft.name = "Old";
    const model::Uuid old = *session->addGroup(root, draft);
    session->setCustomData(std::string(compat::ExposedGroupKey), protocol::uuidToBraced(old));
    session->recycleGroup(old);
    SessionStore& store = makeStore();
    EXPECT_FALSE(store.servedGroup());
    store.addEntry(titled("Token"));
    EXPECT_EQ(*setting(), protocol::uuidToBraced(store.servedGroup()->uuid));
    EXPECT_NE(store.servedGroup()->uuid, old);
}

TEST_F(SessionStoreTest, WithoutTheSettingByNameOnly)
{
    model::Group draft;
    draft.name = "Chosen elsewhere";
    const model::Uuid chosen = *session->addGroup(root, draft);
    session->setCustomData(std::string(compat::ExposedGroupKey), protocol::uuidToBraced(chosen));
    SessionStore& store = makeStore(GroupChoice{"Secrets", false});
    store.addEntry(titled("Token"));
    EXPECT_EQ(store.servedGroup()->name, "Secrets");
    EXPECT_EQ(*setting(), protocol::uuidToBraced(chosen));
}

TEST_F(SessionStoreTest, LockStateChangesAndWriteState)
{
    SessionStore& store = makeStore();
    std::vector<bool> states;
    int changes = 0;
    int writeChanges = 0;
    auto a = store.lockStateChanged.connect([&states](bool unlocked) { states.push_back(unlocked); });
    auto b = store.changed.connect([&changes] { ++changes; });
    auto c = store.writeStateChanged.connect([&writeChanges] { ++writeChanges; });

    store.addEntry(titled("Token"));
    EXPECT_GE(changes, 1);
    EXPECT_EQ(store.writeState().kind, WriteState::Kind::Pending);
    ASSERT_TRUE(runUntil(loop, [&store] { return store.writeState().kind == WriteState::Kind::Saved; }));
    EXPECT_GE(writeChanges, 1);

    store.lock();
    EXPECT_EQ(states, std::vector<bool>{false});
    EXPECT_FALSE(store.isUnlocked());
    EXPECT_TRUE(store.entries().empty());
    EXPECT_FALSE(store.addEntry(titled("Refused")));
    EXPECT_FALSE(store.servedGroup());
}

TEST_F(SessionStoreTest, FollowsTheGroupTheUserRenamed)
{
    SessionStore& store = makeStore();
    store.addEntry(titled("Token"));
    ASSERT_TRUE(store.servedGroup());
    ASSERT_TRUE(session->renameGroup(store.servedGroup()->uuid, "Desktop secrets"));
    EXPECT_EQ(store.collection().label, "Desktop secrets");
    // Found again by the setting, though no longer by name.
    EXPECT_EQ(servedTitles(), std::vector<std::string>{"/Token"});
}

// Unlocks the session as the unlock card would, with the password.
class SessionPrompter final : public Prompter
{
public:
    explicit SessionPrompter(app::Session& session) : m_session(session) {}

    PromptHandle unlock(const UnlockRequest&, std::function<void(bool)> done) override
    {
        ++asked;
        m_done = std::move(done);
        m_state = m_session.stateChanged.connect([this](app::State state) {
            if (state == app::State::Unlocked && m_done)
                std::exchange(m_done, nullptr)(true);
        });
        m_session.unlock(app::Credentials(std::string("password"), {}));
        return {};
    }

    PromptHandle access(const AccessRequest&, std::function<void(AccessDecision)> done) override
    {
        done(AccessDecision::Deny);
        return {};
    }

    int asked = 0;

private:
    app::Session& m_session;
    std::function<void(bool)> m_done;
    cutefish::base::Subscription m_state;
};

TEST_F(SessionStoreTest, ServedOverTheBusWithRealSavesAndUnlock)
{
    const std::string problem = privateBusProblem();
    ASSERT_TRUE(problem.empty()) << problem;
    const model::Uuid website = *session->addEntry(root, titled("Website"));
    SessionStore& store = makeStore();
    SessionPrompter prompter(*session);
    auto bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    Server server(store, prompter, bus.get(), {}, &loop);
    ASSERT_TRUE(server.publish());
    ASSERT_EQ(server.claim(), Server::Claim::Owned);

    Client client(loop);
    const std::string sessionPath = client.openEncrypted();
    const dbus::VariantMap properties{{protocol::ItemLabelProperty, dbus::Variant(std::string("Token"))},
                                      {protocol::ItemAttributesProperty,
                                       dbus::Variant(protocol::Attributes{{"service", "x"}})}};
    const dbus::Reply created = client.call(std::string(protocol::AliasPrefix) + "default",
                                            protocol::CollectionInterface, "CreateItem", properties,
                                            client.secret(sessionPath, "on disk"), true);
    dbus::ObjectPath item;
    dbus::ObjectPath prompt;
    ASSERT_TRUE(created.read(item, prompt)) << created.error().message;
    // The reply came once the file was written.
    EXPECT_FALSE(session->hasUnsavedEdits());
    EXPECT_EQ(session->saveState(), app::SaveState::Idle);

    // The website is not reachable by any path or search.
    const dbus::Reply all = client.call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                        protocol::Attributes{});
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(all.read(unlocked, locked));
    EXPECT_EQ(unlocked, protocol::Paths{item});
    const std::string websitePath = server.collectionPath() + "/" + protocol::uuidToHex(website);
    EXPECT_TRUE(client.call(websitePath, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{sessionPath}).isError());
    const dbus::Reply direct = client.call(protocol::ServicePath, protocol::ServiceInterface, "GetSecrets",
                                           protocol::Paths{dbus::ObjectPath{websitePath}},
                                           dbus::ObjectPath{sessionPath});
    std::map<dbus::ObjectPath, protocol::Secret> secrets;
    ASSERT_TRUE(direct.read(secrets));
    EXPECT_TRUE(secrets.empty());

    // Locked, a search waits for the unlock the prompter makes.
    session->lock();
    ASSERT_TRUE(runUntil(loop, [this] { return !session->isBusy(); }));
    const dbus::Reply found = client.call(protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{{"service", "x"}});
    ASSERT_TRUE(found.read(unlocked, locked)) << found.error().message;
    EXPECT_EQ(unlocked, protocol::Paths{item});
    EXPECT_EQ(prompter.asked, 1);
    const dbus::Reply secret = client.call(item.path, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{sessionPath});
    protocol::Secret value;
    ASSERT_TRUE(secret.read(value));
    EXPECT_EQ(client.reveal(value), "on disk");
}

} // namespace
