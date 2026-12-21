// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "client_fixture.h"

namespace {

// The keyring's group, where any program with keyring access may write a
// URL and a user name, named here as the groups the browser saves into so
// that a lookup by name would find it.
class ExcludedGroupTest : public ClientTest
{
protected:
    model::Uuid addExcluded(const std::string& name)
    {
        model::Group group;
        group.name = name;
        excluded = *vault::addGroup(store.data, store.data.root.uuid, group, store.clock);
        policy.excludedGroup = [this] { return excluded; };
        return excluded;
    }

    std::vector<const model::Group*> rootGroupsNamed(const std::string& name) const
    {
        std::vector<const model::Group*> found;
        for (const model::Group& child : store.data.root.groups) {
            if (child.name == name)
                found.push_back(&child);
        }
        return found;
    }

    model::Uuid excluded;
};

} // namespace

TEST_F(ExcludedGroupTest, ItsEntriesAreNeverOfferedAsLogins)
{
    const model::Uuid keyring = addExcluded("Keyring");
    model::Group nested;
    nested.name = "Nested";
    const model::Uuid inner = *vault::addGroup(store.data, keyring, nested, store.clock);
    store.add(login("Planted", "https://example.com"), keyring);
    store.add(login("Deeper", "https://example.com"), inner);
    associate();
    prompter.autoAccess = true;
    EXPECT_FALSE(call(actions::GetLogins, loginRequest("https://example.com/")));
    EXPECT_EQ(errorCode(last), int(Error::NoLoginsFound));
    EXPECT_TRUE(prompter.accessRequests.empty());

    // A keyring that is off, or serves no group, excludes nothing.
    excluded = {};
    const std::optional<Value> answer = call(actions::GetLogins, loginRequest("https://example.com/"));
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_EQ((*answer)["entries"].size(), 2u);
}

TEST_F(ExcludedGroupTest, NothingIsSavedIntoIt)
{
    const model::Uuid keyring = addExcluded("KeePassXC-Browser Passwords");
    const model::Uuid planted = store.add(login("Planted", "https://example.com"), keyring);
    associate();
    prompter.autoSave = true;

    // Not the default group, not named by the request, not updated by UUID.
    Value inner = loginRequest("https://example.com/signup");
    inner.insert("login", "alice");
    inner.insert("password", "s3cret");
    inner.insert("groupUuid", uuidToHex(keyring));
    std::optional<Value> answer = call(actions::SetLogin, inner);
    ASSERT_TRUE(answer) << last.serialize();
    inner.insert("uuid", uuidToHex(planted));
    answer = call(actions::SetLogin, inner);
    ASSERT_TRUE(answer) << last.serialize();
    ASSERT_EQ(prompter.saves.size(), 2u);
    EXPECT_FALSE(prompter.saves[1].existing);
    EXPECT_EQ(vault::findGroup(store.data, keyring).item->entries.size(), 1u);
    EXPECT_EQ(vault::findEntry(store.data, planted).item->value(model::fields::Password), "hunter2");
    const std::vector<const model::Group*> named = rootGroupsNamed("KeePassXC-Browser Passwords");
    ASSERT_EQ(named.size(), 2u);
    EXPECT_EQ(named[1]->entries.size(), 2u);

    // Not listed, and no group is made in it.
    answer = call(actions::GetDatabaseGroups, withKeys(Value::object()));
    ASSERT_TRUE(answer);
    const std::string listed = (*answer)["groups"].serialize();
    EXPECT_EQ(listed.find(uuidToHex(keyring)), std::string::npos);
    EXPECT_NE(listed.find(uuidToHex(named[1]->uuid)), std::string::npos);
    Value group = withKeys(Value::object());
    group.insert("groupName", "KeePassXC-Browser Passwords/Inside");
    prompter.autoGroup = true;
    EXPECT_FALSE(call(actions::CreateNewGroup, group));
    EXPECT_EQ(errorCode(last), int(Error::CannotCreateNewGroup));
    EXPECT_TRUE(prompter.groups.empty());
    EXPECT_TRUE(vault::findGroup(store.data, keyring).item->groups.empty());
}

TEST_F(ExcludedGroupTest, ItsPasskeysAreNeitherOfferedNorWrittenTo)
{
    associate();
    prompter.autoRegister = true;
    Value inner = withKeys(Value::object());
    inner.insert("origin", "https://www.example.com");
    inner.insert("publicKey", browser::test::parse(R"({"challenge":"dGhpcyBpcyBhIGNoYWxsZW5nZSE",
        "rp":{"id":"example.com","name":"Example"},
        "user":{"id":"dXNlci0xMjM","name":"alice","displayName":"Alice"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}]})"));
    ASSERT_TRUE(call(actions::PasskeysRegister, inner)) << last.serialize();
    // The group it went to becomes the keyring's, as a program with keyring
    // access could have made it.
    std::vector<const model::Group*> named = rootGroupsNamed("KeePassXC-Browser Passkeys");
    ASSERT_EQ(named.size(), 1u);
    excluded = named[0]->uuid;
    policy.excludedGroup = [this] { return excluded; };

    prompter.autoUse = true;
    Value get = withKeys(Value::object());
    get.insert("origin", "https://www.example.com");
    get.insert("publicKey", browser::test::parse(R"({"challenge":"YW5vdGhlciBjaGFsbGVuZ2U","rpId":"example.com"})"));
    const std::optional<Value> answer = call(actions::PasskeysGet, get);
    ASSERT_TRUE(answer) << last.serialize();
    EXPECT_EQ((*answer)["response"]["errorCode"].toInt(), int(Error::NoLoginsFound));
    EXPECT_TRUE(prompter.assertions.empty());

    // A new one goes to a group of its own.
    ASSERT_TRUE(call(actions::PasskeysRegister, inner)) << last.serialize();
    EXPECT_EQ(vault::findGroup(store.data, excluded).item->entries.size(), 1u);
    named = rootGroupsNamed("KeePassXC-Browser Passkeys");
    ASSERT_EQ(named.size(), 2u);
    EXPECT_EQ(named[1]->entries.size(), 1u);
}
