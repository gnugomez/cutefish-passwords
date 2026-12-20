// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/codec.h"
#include "browser/envelope.h"
#include "browser/prompter.h"
#include "browser/protocol.h"
#include "browser/store.h"
#include "vault/editing.h"

#include "base/json.h"

#include <gtest/gtest.h>

#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::browser::test {

using cutefish::base::json::Value;

inline Value parse(const std::string& text)
{
    std::optional<Value> value = Value::parse(text);
    EXPECT_TRUE(value.has_value()) << text;
    return value.value_or(Value());
}

// A database in memory, edited the way the session would.
class FakeStore final : public Store
{
public:
    FakeStore() : data(vault::createDatabase("Test", 1'800'000'000)) {}

    bool isUnlocked() const override { return unlocked; }
    const model::Database* database() const override { return unlocked ? &data : nullptr; }
    model::Time now() const override { return clock; }

    std::optional<model::Uuid> addEntry(const model::Uuid& group, model::Entry draft) override
    {
        ++edits;
        return unlocked ? vault::addEntry(data, group, std::move(draft), clock) : std::nullopt;
    }
    bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) override
    {
        ++edits;
        return unlocked && vault::updateEntry(data, uuid, edited, clock);
    }
    std::optional<model::Uuid> addGroup(const model::Uuid& parent, model::Group draft) override
    {
        ++edits;
        return unlocked ? vault::addGroup(data, parent, std::move(draft), clock) : std::nullopt;
    }
    bool setCustomData(const std::string& key, const std::optional<std::string>& value) override
    {
        if (!unlocked || refuseCustomData)
            return false;
        std::erase_if(data.meta.customData, [&](const model::CustomDataItem& item) { return item.key == key; });
        if (value)
            data.meta.customData.push_back({key, *value, clock});
        return true;
    }
    bool setEntryCustomData(const model::Uuid& entry, const std::string& key,
                            const std::optional<std::string>& value) override
    {
        ++edits;
        return unlocked && vault::setEntryCustomData(data, entry, key, value, clock);
    }
    void lock() override { setUnlocked(false); }

    void setUnlocked(bool value)
    {
        if (unlocked == value)
            return;
        unlocked = value;
        lockStateChanged.emit(value);
    }
    std::string customData(const std::string& key) const
    {
        for (const model::CustomDataItem& item : data.meta.customData) {
            if (item.key == key)
                return item.value;
        }
        return {};
    }
    model::Uuid add(model::Entry entry, std::optional<model::Uuid> group = std::nullopt)
    {
        return *vault::addEntry(data, group.value_or(data.root.uuid), std::move(entry), clock);
    }

    model::Database data;
    bool unlocked = true;
    bool refuseCustomData = false;
    model::Time clock = 1'800'000'000;
    int edits = 0;
};

inline model::Entry login(const std::string& title, const std::string& url, const std::string& user = "user",
                          const std::string& password = "hunter2")
{
    model::Entry entry;
    entry.setValue(model::fields::Title, title);
    entry.setValue(model::fields::UserName, user);
    entry.setValue(model::fields::Password, password, true);
    entry.setValue(model::fields::Url, url);
    return entry;
}

// Questions queue up until the test answers them, or are answered at once
// with what the test set.
class FakePrompter final : public Prompter
{
public:
    struct Question
    {
        std::string kind;
        std::function<void(const Value&)> answer;
        std::shared_ptr<bool> live;
    };

    PromptHandle associate(const AssociationRequest& request, std::function<void(AssociationDecision)> done) override
    {
        associations.push_back(request);
        if (autoAssociate) {
            done(*autoAssociate);
            return {};
        }
        return queue("associate", [done](const Value& v) {
            done({v["accepted"].toBool(), v["name"].toString(), v["replace"].toBool()});
        });
    }
    PromptHandle allowAccess(const AccessRequest& request, std::function<void(AccessDecision)> done) override
    {
        accessRequests.push_back(request);
        if (autoAccess) {
            AccessDecision decision;
            decision.remember = autoRemember;
            if (*autoAccess) {
                for (const EntrySummary& entry : request.entries)
                    decision.allowed.push_back(entry.uuid);
            }
            done(decision);
            return {};
        }
        std::vector<model::Uuid> all;
        for (const EntrySummary& entry : request.entries)
            all.push_back(entry.uuid);
        return queue("access", [done, all](const Value& v) {
            AccessDecision decision;
            decision.remember = v["remember"].toBool();
            if (v["allow"].toBool())
                decision.allowed = all;
            done(decision);
        });
    }
    PromptHandle saveLogin(const SaveRequest& request, std::function<void(bool)> done) override
    {
        saves.push_back(request);
        if (autoSave) {
            done(*autoSave);
            return {};
        }
        return queue("save", [done](const Value& v) { done(v.toBool()); });
    }
    PromptHandle createGroup(const GroupRequest& request, std::function<void(bool)> done) override
    {
        groups.push_back(request);
        if (autoGroup) {
            done(*autoGroup);
            return {};
        }
        return queue("group", [done](const Value& v) { done(v.toBool()); });
    }
    PromptHandle registerPasskey(const PasskeyRegistrationRequest& request,
                                 std::function<void(PasskeyRegistrationDecision)> done) override
    {
        registrations.push_back(request);
        if (autoRegister) {
            done({*autoRegister, std::nullopt});
            return {};
        }
        return queue("register", [done](const Value& v) { done({v.toBool(), std::nullopt}); });
    }
    PromptHandle usePasskey(const PasskeyAssertionRequest& request,
                            std::function<void(std::optional<model::Uuid>)> done) override
    {
        assertions.push_back(request);
        if (autoUse) {
            if (*autoUse && !request.candidates.empty())
                done(request.candidates.front().uuid);
            else
                done(std::nullopt);
            return {};
        }
        std::optional<model::Uuid> first;
        if (!request.candidates.empty())
            first = request.candidates.front().uuid;
        return queue("use", [done, first](const Value& v) { done(v.toBool() ? first : std::nullopt); });
    }

    // Answers the oldest question still asked; false when there is none.
    bool answer(const Value& value)
    {
        while (!questions.empty() && !*questions.front().live)
            questions.pop_front();
        if (questions.empty())
            return false;
        Question question = std::move(questions.front());
        questions.pop_front();
        *question.live = false;
        question.answer(value);
        return true;
    }
    size_t openQuestions() const
    {
        size_t count = 0;
        for (const Question& question : questions)
            count += *question.live ? 1 : 0;
        return count;
    }
    int withdrawn = 0;

    std::optional<AssociationDecision> autoAssociate;
    std::optional<bool> autoAccess;
    bool autoRemember = false;
    std::optional<bool> autoSave;
    std::optional<bool> autoGroup;
    std::optional<bool> autoRegister;
    std::optional<bool> autoUse;

    std::vector<AssociationRequest> associations;
    std::vector<AccessRequest> accessRequests;
    std::vector<SaveRequest> saves;
    std::vector<GroupRequest> groups;
    std::vector<PasskeyRegistrationRequest> registrations;
    std::vector<PasskeyAssertionRequest> assertions;
    std::deque<Question> questions;

private:
    PromptHandle queue(std::string kind, std::function<void(const Value&)> answer)
    {
        auto live = std::make_shared<bool>(true);
        questions.push_back({std::move(kind), std::move(answer), live});
        return PromptHandle([this, live] {
            if (*live)
                ++withdrawn;
            *live = false;
        });
    }
};

// The extension's side of the protocol.
class TestClient
{
public:
    explicit TestClient(std::string clientId = "client-1") : id(std::move(clientId)), keys(envelope::generateKeyPair())
    {
        idKeys = envelope::generateKeyPair();
    }

    Value changePublicKeys()
    {
        lastNonce = freshNonce();
        Value message = Value::object();
        message.insert("action", std::string(protocol::actions::ChangePublicKeys));
        message.insert("publicKey", envelope::toBase64(keys.publicKey));
        message.insert("nonce", envelope::toBase64(lastNonce));
        message.insert("clientID", id);
        return message;
    }
    // True when the reply is a good answer to changePublicKeys().
    bool acceptKeys(const Value& reply)
    {
        const std::optional<envelope::PublicKey> key = envelope::publicKeyFromBase64(reply["publicKey"].toString());
        if (!key || reply["success"].toString() != "true"
            || reply["nonce"].toString() != envelope::toBase64(envelope::increment(lastNonce)))
            return false;
        serverKey = *key;
        return true;
    }

    // An encrypted request; `inner` gets the action and nonce added.
    Value request(std::string_view action, Value inner = Value::object(), std::optional<envelope::Nonce> nonce = {})
    {
        lastNonce = nonce.value_or(freshNonce());
        inner.insert("action", std::string(action));
        inner.insert("nonce", envelope::toBase64(lastNonce));
        inner.insert("clientID", id);
        return wrap(action, inner.serialize(), lastNonce);
    }
    Value wrap(std::string_view action, const std::string& plaintext, const envelope::Nonce& nonce)
    {
        Value message = Value::object();
        message.insert("action", std::string(action));
        message.insert("message", encodeBase64(envelope::seal(plaintext, nonce, serverKey, keys.secretKey)));
        message.insert("nonce", envelope::toBase64(nonce));
        message.insert("clientID", id);
        return message;
    }

    // The decrypted answer to the last request, checked like the
    // extension checks it; nullopt when it is not one.
    std::optional<Value> open(const Value& reply) const
    {
        const std::string nonceText = reply["nonce"].toString();
        const std::string expected = envelope::toBase64(envelope::increment(lastNonce));
        if (nonceText != expected || reply.contains("error"))
            return std::nullopt;
        const std::optional<std::string> box = decodeBase64(reply["message"].toString());
        if (!box)
            return std::nullopt;
        const std::optional<std::string> plaintext =
                envelope::open(*box, envelope::increment(lastNonce), serverKey, keys.secretKey);
        if (!plaintext)
            return std::nullopt;
        std::optional<Value> inner = Value::parse(*plaintext);
        if (!inner || (*inner)["nonce"].toString() != expected || (*inner)["success"].toString() != "true")
            return std::nullopt;
        return inner;
    }

    Value keysMember(const std::string& name) const
    {
        Value pair = Value::object();
        pair.insert("id", name);
        pair.insert("key", envelope::toBase64(idKeys.publicKey));
        return Value(Value::Array{pair});
    }

    static envelope::Nonce freshNonce()
    {
        static int counter = 0;
        envelope::Nonce nonce{};
        const envelope::KeyPair random = envelope::generateKeyPair();
        std::copy_n(random.publicKey.begin(), nonce.size(), nonce.begin());
        nonce[0] = uint8_t(++counter);
        return nonce;
    }

    std::string id;
    envelope::KeyPair keys;
    envelope::KeyPair idKeys;
    envelope::PublicKey serverKey{};
    envelope::Nonce lastNonce{};
};

inline int errorCode(const Value& reply)
{
    const std::string code = reply["errorCode"].toString();
    return code.empty() ? 0 : std::stoi(code);
}

} // namespace passwords::browser::test
