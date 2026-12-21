// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server_impl.h"

#include "app/wipe.h"

#include <algorithm>
#include <botan/mem_ops.h>

namespace passwords::secrets {

namespace {

constexpr const char* kAliases[] = {"default", "login"};

bool isServedAlias(const std::string& name)
{
    return std::find(std::begin(kAliases), std::end(kAliases), name) != std::end(kAliases);
}

} // namespace

Server::Impl::Session::~Session()
{
    Botan::secure_scrub_memory(key.data(), key.size());
}

bool Server::Impl::publishService()
{
    serviceObject = std::make_unique<dbus::Object>(bus, protocol::ServicePath, protocol::ServiceInterface);
    dbus::Object& object = *serviceObject;
    object.addMethod("OpenSession", "sv", "vo", [this](dbus::MethodCall& call) { openSession(call); },
                     dbus::ArgumentNames{{"algorithm", "input"}, {"output", "result"}});
    object.addMethod(
        "CreateCollection", "a{sv}s", "oo",
        [this](dbus::MethodCall& call) {
            dbus::VariantMap properties;
            std::string alias;
            if (!call.read(properties, alias)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected properties and an alias");
                return;
            }
            const auto label = properties.find(protocol::CollectionLabelProperty);
            const bool sameLabel = label != properties.end()
                                && label->second.get<std::string>() == store.collection().label;
            if (!isServedAlias(alias) && !sameLabel) {
                call.replyError(protocol::errors::NotSupported, "This provider serves one collection");
                return;
            }
            call.reply(dbus::ObjectPath{collectionObjects.front()->path()}, dbus::ObjectPath{protocol::NoObject});
        },
        dbus::ArgumentNames{{"properties", "alias"}, {"collection", "prompt"}});
    object.addMethod("SearchItems", "a{ss}", "aoao", [this](dbus::MethodCall& call) { searchItems(call); },
                     dbus::ArgumentNames{{"attributes"}, {"unlocked", "locked"}});
    object.addMethod("Unlock", "ao", "aoo", [this](dbus::MethodCall& call) { unlock(call); },
                     dbus::ArgumentNames{{"objects"}, {"unlocked", "prompt"}});
    object.addMethod("Lock", "ao", "aoo", [this](dbus::MethodCall& call) { lock(call); },
                     dbus::ArgumentNames{{"objects"}, {"locked", "Prompt"}});
    object.addMethod("GetSecrets", "aoo", "a{o(oayays)}", [this](dbus::MethodCall& call) { getSecrets(call); },
                     dbus::ArgumentNames{{"items", "session"}, {"secrets"}});
    object.addMethod(
        "ReadAlias", "s", "o",
        [this](dbus::MethodCall& call) {
            std::string name;
            if (!call.read(name)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected an alias");
                return;
            }
            call.reply(dbus::ObjectPath{isServedAlias(name) ? collectionObjects.front()->path()
                                                            : std::string(protocol::NoObject)});
        },
        dbus::ArgumentNames{{"name"}, {"collection"}});
    object.addMethod(
        "SetAlias", "so", "",
        [this](dbus::MethodCall& call) {
            std::string name;
            dbus::ObjectPath path;
            if (!call.read(name, path)) {
                call.replyError(protocol::errors::InvalidArgs, "Expected an alias and a collection");
                return;
            }
            if (!isServedAlias(name) || !isCollectionPath(path.path)) {
                call.replyError(protocol::errors::NotSupported, "The aliases of the one collection are fixed");
                return;
            }
            call.reply();
        },
        dbus::ArgumentNames{{"name", "collection"}, {}});
    object.addProperty("Collections", [this] {
        return protocol::Paths{dbus::ObjectPath{protocol::CollectionPrefix + options.collectionId}};
    });
    object.addSignal("CollectionCreated", "o", {"collection"});
    object.addSignal("CollectionDeleted", "o", {"collection"});
    object.addSignal("CollectionChanged", "o", {"collection"});
    return object.publish();
}

void Server::Impl::openSession(dbus::MethodCall& call)
{
    std::string algorithm;
    dbus::Variant input;
    if (!call.read(algorithm, input)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected an algorithm and its input");
        return;
    }
    const std::string owner = call.message().sender();
    size_t owned = 0;
    for (const auto& session : sessions)
        owned += session.second.owner == owner;
    if (owned >= options.maxSessions) {
        call.replyError(protocol::errors::Failed, "Too many sessions");
        return;
    }

    Session session;
    session.owner = owner;
    dbus::Variant output;
    if (algorithm == protocol::PlainAlgorithm) {
        output = dbus::Variant(std::string());
    } else if (algorithm == protocol::DhAlgorithm) {
        const std::optional<std::vector<uint8_t>> peer = input.get<std::vector<uint8_t>>();
        if (!peer) {
            call.replyError(protocol::errors::InvalidArgs, "Expected the client's public value as bytes");
            return;
        }
        const crypto::DhKeyPair pair = crypto::DhKeyPair::generate();
        std::optional<crypto::Bytes> key = pair.deriveKey(*peer);
        if (!key) {
            call.replyError(protocol::errors::InvalidArgs, "The client's public value is not in the group");
            return;
        }
        session.encrypted = true;
        session.key = std::move(*key);
        output = dbus::Variant(pair.publicValue());
    } else {
        call.replyError(protocol::errors::NotSupported, "Algorithm not supported: " + algorithm);
        return;
    }

    if (!trackClient(owner)) {
        call.replyError(protocol::errors::Failed, "Unknown caller");
        return;
    }
    const std::string path = protocol::SessionPrefix + std::to_string(nextSession++);
    session.object = std::make_unique<dbus::Object>(bus, path, protocol::SessionInterface);
    session.object->addMethod("Close", "", "", [this, path](dbus::MethodCall& close) {
        const auto found = sessions.find(path);
        if (found == sessions.end() || found->second.owner != close.message().sender()) {
            close.replyError(protocol::errors::NoSession, "No such session");
            return;
        }
        close.reply();
        closeSession(path);
    });
    if (!session.object->publish()) {
        call.replyError(protocol::errors::Failed, "Could not export the session");
        return;
    }
    ++(session.encrypted ? encryptedOpened : plainOpened);
    sessions[path] = std::move(session);
    call.reply(output, dbus::ObjectPath{path});
}

void Server::Impl::closeSession(const std::string& path)
{
    sessions.erase(path);
}

bool Server::Impl::decodeSecret(const std::string& sender, const protocol::Secret& secret, SecretValue& out,
                                std::string& errorName, std::string& errorText) const
{
    const auto& [sessionPath, parameters, value, contentType] = secret;
    const auto found = sessions.find(sessionPath.path);
    if (found == sessions.end() || found->second.owner != sender) {
        errorName = protocol::errors::NoSession;
        errorText = "No such session";
        return false;
    }
    // Checked before anything is decrypted; the padding adds a block at most.
    if (value.size() > kMaxSecretSize + crypto::kIvSize || contentType.size() > kMaxLabelSize) {
        errorName = protocol::errors::InvalidArgs;
        errorText = "The secret is too large";
        return false;
    }
    out.contentType = contentType;
    if (!found->second.encrypted) {
        out.value.assign(value.begin(), value.end());
        return true;
    }
    std::optional<std::string> plain = crypto::decrypt(found->second.key, parameters, value);
    if (!plain) {
        errorName = protocol::errors::InvalidArgs;
        errorText = "The secret does not decrypt with the session's key";
        return false;
    }
    out.value = std::move(*plain);
    return true;
}

std::optional<protocol::Secret> Server::Impl::encodeSecret(const std::string& sender, const std::string& sessionPath,
                                                           const SecretValue& secret) const
{
    const auto found = sessions.find(sessionPath);
    if (found == sessions.end() || found->second.owner != sender)
        return std::nullopt;
    if (!found->second.encrypted) {
        return protocol::Secret{dbus::ObjectPath{sessionPath}, {},
                                std::vector<uint8_t>(secret.value.begin(), secret.value.end()), secret.contentType};
    }
    crypto::Bytes iv = crypto::randomBytes(crypto::kIvSize);
    std::optional<crypto::Bytes> encrypted = crypto::encrypt(found->second.key, iv, secret.value);
    if (!encrypted)
        return std::nullopt;
    return protocol::Secret{dbus::ObjectPath{sessionPath}, std::move(iv), std::move(*encrypted), secret.contentType};
}

std::string Server::Impl::newPrompt(const std::string& owner, PromptAction action, dbus::Variant dismissedResult)
{
    size_t owned = 0;
    for (const auto& prompt : prompts)
        owned += prompt.second.owner == owner;
    if (owned >= options.maxPrompts || !trackClient(owner))
        return {};
    const std::string path = protocol::PromptPrefix + std::to_string(nextPrompt++);
    Prompt prompt;
    prompt.owner = owner;
    prompt.action = std::move(action);
    prompt.dismissedResult = std::move(dismissedResult);
    prompt.object = std::make_unique<dbus::Object>(bus, path, protocol::PromptInterface);
    prompt.object->addMethod("Prompt", "s", "", [this, path](dbus::MethodCall& call) { runPrompt(path, call); },
                             // The bus library refuses the specification's "window-id".
                             dbus::ArgumentNames{{"window_id"}, {}});
    prompt.object->addMethod("Dismiss", "", "", [this, path](dbus::MethodCall& call) { dismissPrompt(path, call); });
    prompt.object->addSignal("Completed", "bv", {"dismissed", "result"});
    if (!prompt.object->publish())
        return {};
    prompts[path] = std::move(prompt);
    return path;
}

void Server::Impl::runPrompt(const std::string& path, dbus::MethodCall& call)
{
    const auto found = prompts.find(path);
    if (found == prompts.end() || found->second.owner != call.message().sender()) {
        call.replyError(protocol::errors::NoSuchObject, "No such prompt");
        return;
    }
    if (found->second.started) {
        call.reply();
        return;
    }
    found->second.started = true;
    call.reply();
    // After the reply, so Completed never comes before it.
    post([this, path] {
        const auto prompt = prompts.find(path);
        if (prompt == prompts.end())
            return;
        const uint64_t waiter = requestUnlock(prompt->second.owner, [this, path](bool unlocked) {
            const auto current = prompts.find(path);
            if (current == prompts.end())
                return;
            current->second.waiter = 0;
            if (!unlocked) {
                completePrompt(path, true, current->second.dismissedResult);
                return;
            }
            PromptAction action = current->second.action;
            std::weak_ptr<bool> token = alive;
            action([this, token, path](bool dismissed, dbus::Variant result) {
                if (!token.expired())
                    completePrompt(path, dismissed, result);
            });
        });
        const auto current = prompts.find(path);
        if (current != prompts.end() && waiter != 0)
            current->second.waiter = waiter;
    });
}

void Server::Impl::dismissPrompt(const std::string& path, dbus::MethodCall& call)
{
    const auto found = prompts.find(path);
    if (found == prompts.end() || found->second.owner != call.message().sender()) {
        call.replyError(protocol::errors::NoSuchObject, "No such prompt");
        return;
    }
    call.reply();
    cancelWaiter(found->second.waiter);
    completePrompt(path, true, found->second.dismissedResult);
}

void Server::Impl::completePrompt(const std::string& path, bool dismissed, const dbus::Variant& result)
{
    const auto found = prompts.find(path);
    if (found == prompts.end())
        return;
    found->second.object->emitSignal("Completed", dismissed, result);
    // Its own handler may be on the stack: the object goes on the next turn.
    auto object = std::make_shared<std::unique_ptr<dbus::Object>>(std::move(found->second.object));
    prompts.erase(found);
    post([object] { object->reset(); });
}

void Server::Impl::searchItems(dbus::MethodCall& call)
{
    protocol::Attributes query;
    if (!call.read(query)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected attributes");
        return;
    }
    if (store.isUnlocked()) {
        replySearch(std::make_shared<dbus::MethodCall>(call), query);
        return;
    }
    waitForUnlock(call, [this, query](dbus::MethodCall& held) {
        replySearch(std::make_shared<dbus::MethodCall>(held), query);
    });
}

void Server::Impl::unlock(dbus::MethodCall& call)
{
    protocol::Paths objects;
    if (!call.read(objects)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected object paths");
        return;
    }
    const std::string owner = call.message().sender();
    auto served = [this](const protocol::Paths& paths) {
        protocol::Paths result;
        for (const dbus::ObjectPath& path : paths) {
            if (isCollectionPath(path.path) || items.contains(uuidOfItemPath(path.path).value_or(model::Uuid())))
                result.push_back(path);
        }
        return result;
    };
    // The served objects the owner may use now, and the items to ask about.
    auto split = [this, owner](const protocol::Paths& paths, protocol::Paths& open, std::vector<model::Uuid>& ask) {
        for (const dbus::ObjectPath& path : paths) {
            const std::optional<model::Uuid> uuid = uuidOfItemPath(path.path);
            if (uuid && !mayUse(owner, *uuid))
                ask.push_back(*uuid);
            else
                open.push_back(path);
        }
    };
    // Completes with what is open and what the user allows of the rest.
    auto askThenComplete = [this, owner](protocol::Paths open, std::vector<model::Uuid> ask,
                                         std::function<void(bool, dbus::Variant)> complete) {
        requestAccess(owner, Purpose::Read, ask, [this, owner, open, ask, complete] {
            protocol::Paths result = open;
            for (const model::Uuid& uuid : ask) {
                if (mayUse(owner, uuid))
                    result.push_back(dbus::ObjectPath{itemPathFor(uuid)});
            }
            complete(result.empty(), dbus::Variant(result));
        });
    };

    if (store.isUnlocked()) {
        if (!options.askBeforeAccess) {
            call.reply(served(objects), dbus::ObjectPath{protocol::NoObject});
            return;
        }
        auto held = std::make_shared<dbus::MethodCall>(call);
        withCaller(owner, [this, held, owner, objects, served, split, askThenComplete](const Caller&) {
            protocol::Paths open;
            std::vector<model::Uuid> ask;
            split(served(objects), open, ask);
            if (ask.empty()) {
                held->reply(open, dbus::ObjectPath{protocol::NoObject});
                return;
            }
            const std::string prompt = newPrompt(
                owner,
                [askThenComplete, ask](std::function<void(bool, dbus::Variant)> complete) {
                    askThenComplete({}, ask, std::move(complete));
                },
                dbus::Variant(protocol::Paths{}));
            if (prompt.empty()) {
                held->replyError(protocol::errors::Failed, "No prompt could be made (too many open)");
                return;
            }
            held->reply(open, dbus::ObjectPath{prompt});
        });
        return;
    }
    const bool anyOurs = std::any_of(objects.begin(), objects.end(), [this](const dbus::ObjectPath& path) {
        return isCollectionPath(path.path) || uuidOfItemPath(path.path).has_value();
    });
    if (!anyOurs) {
        call.reply(protocol::Paths{}, dbus::ObjectPath{protocol::NoObject});
        return;
    }
    const std::string prompt = newPrompt(
        owner,
        [this, owner, served, split, askThenComplete, objects](std::function<void(bool, dbus::Variant)> complete) {
            if (!options.askBeforeAccess) {
                complete(false, dbus::Variant(served(objects)));
                return;
            }
            withCaller(owner, [served, split, askThenComplete, objects, complete](const Caller&) {
                protocol::Paths open;
                std::vector<model::Uuid> ask;
                split(served(objects), open, ask);
                if (ask.empty())
                    complete(false, dbus::Variant(open));
                else
                    askThenComplete(open, ask, complete);
            });
        },
        dbus::Variant(protocol::Paths{}));
    if (prompt.empty()) {
        call.replyError(protocol::errors::Failed, "No prompt could be made (too many open)");
        return;
    }
    call.reply(protocol::Paths{}, dbus::ObjectPath{prompt});
}

void Server::Impl::lock(dbus::MethodCall& call)
{
    protocol::Paths objects;
    if (!call.read(objects)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected object paths");
        return;
    }
    const bool anyOurs = std::any_of(objects.begin(), objects.end(), [this](const dbus::ObjectPath& path) {
        return isCollectionPath(path.path) || uuidOfItemPath(path.path).has_value();
    });
    if (!anyOurs || !options.allowLock) {
        call.reply(protocol::Paths{}, dbus::ObjectPath{protocol::NoObject});
        return;
    }
    protocol::Paths locked;
    for (const dbus::ObjectPath& path : objects) {
        if (isCollectionPath(path.path) || uuidOfItemPath(path.path))
            locked.push_back(path);
    }
    // Replies first: locking drops the item objects.
    call.reply(locked, dbus::ObjectPath{protocol::NoObject});
    if (store.isUnlocked())
        store.lock();
}

void Server::Impl::getSecrets(dbus::MethodCall& call)
{
    protocol::Paths paths;
    dbus::ObjectPath sessionPath;
    if (!call.read(paths, sessionPath)) {
        call.replyError(protocol::errors::InvalidArgs, "Expected items and a session");
        return;
    }
    const std::string sender = call.message().sender();
    const auto session = sessions.find(sessionPath.path);
    if (session == sessions.end() || session->second.owner != sender) {
        call.replyError(protocol::errors::NoSession, "No such session");
        return;
    }
    if (!store.isUnlocked()) {
        call.replyError(protocol::errors::IsLocked, "The database is locked");
        return;
    }
    // Items the caller may not use are left out, as locked ones are.
    auto answer = [this, sender, sessionPath, paths](dbus::MethodCall& held) {
        std::map<dbus::ObjectPath, protocol::Secret> secrets;
        for (const dbus::ObjectPath& path : paths) {
            const std::optional<model::Uuid> uuid = uuidOfItemPath(path.path);
            const std::optional<StoredEntry> stored = uuid && mayUse(sender, *uuid) ? store.entry(*uuid) : std::nullopt;
            if (!stored)
                continue;
            SecretValue value = secretOf(*stored->entry);
            std::optional<protocol::Secret> encoded = encodeSecret(sender, sessionPath.path, value);
            app::wipe(value.value);
            if (encoded)
                secrets[path] = std::move(*encoded);
        }
        held.reply(secrets);
    };
    if (!options.askBeforeAccess) {
        answer(call);
        return;
    }
    auto held = std::make_shared<dbus::MethodCall>(call);
    withCaller(sender, [this, held, sender, paths, answer](const Caller&) {
        std::vector<model::Uuid> uuids;
        for (const dbus::ObjectPath& path : paths) {
            if (const std::optional<model::Uuid> uuid = uuidOfItemPath(path.path))
                uuids.push_back(*uuid);
        }
        if (lacking(sender, uuids).empty())
            answer(*held);
        else
            holdForAccess(*held, Purpose::Read, uuids, answer, answer);
    });
}

} // namespace passwords::secrets
