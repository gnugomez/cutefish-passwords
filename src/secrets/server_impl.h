// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/crypto.h"
#include "secrets/mapping.h"
#include "secrets/protocol.h"
#include "secrets/server.h"
#include "secrets/store.h"

#include "base/dbus.h"
#include "base/event_loop.h"
#include "base/signal.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// The server's state, shared by server.cpp (clients, the shared unlock,
// waiting calls), server_service.cpp (the service, sessions and prompts)
// and server_collection.cpp (the collection and its items).
namespace passwords::secrets {

namespace dbus = cutefish::base::dbus;

struct Server::Impl
{
    struct Client
    {
        dbus::NameWatch watch;
    };

    struct Session
    {
        std::string owner;
        bool encrypted = false;
        crypto::Bytes key;
        std::unique_ptr<dbus::Object> object;
    };

    // What a prompt does once the database is unlocked. It calls
    // `complete` once, now or later, with its outcome.
    using PromptAction = std::function<void(std::function<void(bool dismissed, dbus::Variant result)> complete)>;

    struct Prompt
    {
        std::string owner;
        PromptAction action;
        // The result of a dismissal, of the operation's type.
        dbus::Variant dismissedResult;
        bool started = false;
        uint64_t waiter = 0;
        std::unique_ptr<dbus::Object> object;
    };

    struct Waiter
    {
        uint64_t id = 0;
        std::string owner;
        std::function<void(bool unlocked)> done;
        // The sandboxed app the portal asks for.
        std::string appId;
    };

    // A portal RetrieveSecret holding its reply.
    struct PortalRequest
    {
        uint64_t id = 0;
        std::string owner;
        std::string appId;
        uint64_t waiter = 0;
        std::shared_ptr<dbus::MethodCall> call;
        dbus::UnixFd fd;
        std::unique_ptr<dbus::Object> object;
    };

    // A call whose reply waits: for an unlock or for the save.
    struct WaitingCall
    {
        uint64_t id = 0;
        std::string owner;
        uint64_t waiter = 0;
        std::unique_ptr<app::Timer> timer;
        // Saved, or failed with a reason.
        std::function<void(const std::optional<std::string>& failure)> finish;
        bool forSave = false;
    };

    struct ItemSnapshot
    {
        std::string label;
        protocol::Attributes attributes;
        model::Time created = 0;
        model::Time modified = 0;

        bool operator==(const ItemSnapshot&) const = default;
    };

    struct Item
    {
        std::string path;
        ItemSnapshot snapshot;
        std::unique_ptr<dbus::Object> object;
    };

    Impl(Store& store, Prompter& prompter, dbus::Connection* bus, ServerOptions options,
         cutefish::base::EventLoop* loop);
    ~Impl();

    // server.cpp
    bool trackClient(const std::string& name);
    void clientGone(const std::string& name);
    size_t countOwned(const std::string& owner) const;
    // Calls `done(true)` once unlocked (at once when it is), `done(false)`
    // when the user dismissed or nothing may ask now. Returns a waiter id
    // for cancelWaiter(), 0 when answered already.
    uint64_t requestUnlock(const std::string& owner, std::function<void(bool)> done, std::string appId = {});
    void cancelWaiter(uint64_t id);
    void showUnlock();
    void unlockAnswered(bool unlocked);
    void resolveWaiters(bool unlocked);
    void lockStateChanged(bool unlocked);
    // Holds `call` until an unlock; `answer` runs once unlocked, and the
    // call fails with IsLocked otherwise.
    bool waitForUnlock(dbus::MethodCall& call, std::function<void(dbus::MethodCall&)> answer);
    // After a change: replies through `success` once saved, or with an
    // error saying why not.
    void afterWrite(dbus::MethodCall& call, std::function<void(dbus::MethodCall&)> success);
    void afterWrite(const std::string& owner, std::function<void(const std::optional<std::string>&)> finish);
    void writeStateChanged();
    void finishWaiting(uint64_t id, const std::optional<std::string>& failure);
    void post(std::function<void()> task);

    // server_service.cpp
    bool publishService();
    void openSession(dbus::MethodCall& call);
    void closeSession(const std::string& path);
    // The secret in the clear, or an error name and message.
    bool decodeSecret(const std::string& sender, const protocol::Secret& secret, SecretValue& out,
                      std::string& errorName, std::string& errorText) const;
    std::optional<protocol::Secret> encodeSecret(const std::string& sender, const std::string& sessionPath,
                                                 const SecretValue& secret) const;
    std::string newPrompt(const std::string& owner, PromptAction action, dbus::Variant dismissedResult);
    void runPrompt(const std::string& path, dbus::MethodCall& call);
    void dismissPrompt(const std::string& path, dbus::MethodCall& call);
    void completePrompt(const std::string& path, bool dismissed, const dbus::Variant& result);
    void searchItems(dbus::MethodCall& call);
    void unlock(dbus::MethodCall& call);
    void lock(dbus::MethodCall& call);
    void getSecrets(dbus::MethodCall& call);

    // server_portal.cpp
    bool publishPortal();
    void retrieveSecret(dbus::MethodCall& call);
    void answerPortal(uint64_t id);
    // Replies and forgets the request: 0 done, 1 cancelled, 2 failed.
    void finishPortal(uint64_t id, uint32_t response);
    void dropPortalRequests(const std::string& owner);

    // server_collection.cpp
    bool publishCollection();
    bool isCollectionPath(const std::string& path) const;
    std::string itemPathFor(const model::Uuid& uuid) const;
    std::optional<model::Uuid> uuidOfItemPath(const std::string& path) const;
    protocol::Paths itemPaths() const;
    protocol::Paths search(const protocol::Attributes& query) const;
    void collectionSearch(dbus::MethodCall& call);
    void createItem(dbus::MethodCall& call);
    // Creates or replaces an item now; the item's path, or an error.
    bool storeItem(const std::optional<std::string>& label,
                   const std::optional<protocol::Attributes>& attributes, const SecretValue& secret, bool replace,
                   std::string& path, std::string& error);
    // Brings the item objects in line with the store; `announce` sends
    // ItemCreated and ItemDeleted, which an unlock does not.
    void rescan(bool announce = true);
    void dropItems();
    std::unique_ptr<dbus::Object> makeItemObject(const model::Uuid& uuid, const std::string& path);
    ItemSnapshot snapshotOf(const StoredEntry& stored) const;
    void emitCollectionProperties(const std::vector<std::string>& names);

    Store& store;
    Prompter& prompter;
    dbus::Connection* bus;
    ServerOptions options;
    cutefish::base::EventLoop* loop;
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

    std::string ownedName;
    std::unique_ptr<dbus::Object> serviceObject;
    // The real path first, then the aliases.
    std::vector<std::unique_ptr<dbus::Object>> collectionObjects;
    std::map<model::Uuid, Item> items;
    bool published = false;
    bool knownUnlocked = false;
    CollectionInfo lastCollection;

    std::map<std::string, Client> clients;
    std::map<std::string, Session> sessions;
    std::map<std::string, Prompt> prompts;
    uint64_t nextSession = 1;
    size_t plainOpened = 0;
    size_t encryptedOpened = 0;
    uint64_t nextPrompt = 1;

    std::vector<Waiter> waiters;
    uint64_t nextWaiter = 1;
    PromptHandle unlockPrompt;
    dbus::PendingCall identifying;
    bool asking = false;
    bool quiet = false;
    std::unique_ptr<app::Timer> quietTimer;

    std::vector<WaitingCall> waiting;
    uint64_t nextWaiting = 1;

    std::unique_ptr<dbus::Object> portalObject;
    std::vector<PortalRequest> portalRequests;
    uint64_t nextPortalRequest = 1;

    std::vector<cutefish::base::Subscription> subscriptions;
};

} // namespace passwords::secrets
