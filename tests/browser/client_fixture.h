// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/client.h"
#include "browser/entry_access.h"
#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"
#include "vault/search.h"

#include "../app/support.h"
#include "browser_support.h"
#include "psl_fixture.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::browser;
using namespace passwords::browser::test;
using protocol::Error;
namespace actions = protocol::actions;

namespace {

class ClientTest : public testing::Test
{
protected:
    ClientTest()
    {
        policy.suffixes = &list;
        policy.timers = timers.factory();
        policy.generator.length = 24;
        context = std::make_unique<ClientContext>(ClientContext{store, prompter, policy, [this] { ++unlocks; }, 0, false, {}, {}, {}});
        session = makeSession();
    }

    std::unique_ptr<ClientSession> makeSession(std::vector<Value>* into = nullptr)
    {
        std::vector<Value>* target = into ? into : &replies;
        return std::make_unique<ClientSession>(*context, [target](const Value& reply) { target->push_back(reply); });
    }

    Value send(const Value& message)
    {
        const size_t before = replies.size();
        session->handle(message);
        EXPECT_EQ(replies.size(), before + 1) << message.serialize();
        return replies.size() > before ? replies.back() : Value();
    }

    void exchangeKeys()
    {
        ASSERT_TRUE(client.acceptKeys(send(client.changePublicKeys())));
    }

    // A request and its decrypted answer; nullopt for an error.
    std::optional<Value> call(std::string_view action, Value inner = Value::object())
    {
        last = send(client.request(action, std::move(inner)));
        return client.open(last);
    }

    void associate(const std::string& name = "Laptop")
    {
        exchangeKeys();
        prompter.autoAssociate = AssociationDecision{true, name, false};
        Value inner = Value::object();
        inner.insert("key", envelope::toBase64(client.keys.publicKey));
        inner.insert("idKey", envelope::toBase64(client.idKeys.publicKey));
        const std::optional<Value> answer = call(actions::Associate, inner);
        ASSERT_TRUE(answer) << last.serialize();
        EXPECT_EQ((*answer)["id"].toString(), name);
        prompter.autoAssociate.reset();
        associationName = name;
    }

    Value withKeys(Value inner)
    {
        inner.insert("keys", client.keysMember(associationName));
        return inner;
    }

    Value loginRequest(const std::string& url)
    {
        Value inner = Value::object();
        inner.insert("url", url);
        inner.insert("id", associationName);
        return withKeys(inner);
    }

    PublicSuffixList list = PublicSuffixList::parse(kSuffixFixture);
    FakeStore store;
    FakePrompter prompter;
    app::test::FakeTimers timers;
    ClientPolicy policy;
    std::unique_ptr<ClientContext> context;
    std::vector<Value> replies;
    std::unique_ptr<ClientSession> session;
    TestClient client;
    Value last;
    std::string associationName;
    int unlocks = 0;
};

} // namespace

