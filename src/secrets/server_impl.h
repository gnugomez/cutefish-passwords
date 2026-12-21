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

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

// The server's state, shared by server.cpp (clients, the shared unlock,
// waiting calls), server_service.cpp (the service, sessions and prompts)
// and server_collection.cpp (the collection and its items).
namespace passwords::secrets {

namespace dbus = cutefish::base::dbus;

class CallerIdentifier;

struct Server::Impl
{
    struct Client
    {
        dbus::NameWatch watch;
    };

    struct Session
    {
        Session() = default;
        Session(Session&&) = default;
        Session& operator=(Session&&) = default;
        // The key is zeroed however the session ends: closed, its client
        // gone, or the provider stopping.
        ~Session();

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

    // A connection's caller, found once.
    struct Identity
    {
        bool ready = false;
        Caller caller;
        dbus::PendingCall call;
        // Until it is found or taken for unknown (identifyWait).
        std::unique_ptr<app::Timer> timer;
        std::vector<std::function<void(const Caller&)>> waiting;
    };

    // One access card, shown or waiting: one program, one purpose, the
    // items of every request of that program that joined it.
    struct AccessAsk
    {
        uint64_t id = 0;
        // The program's key, or the connection for an unknown program.
        std::string who;
        Caller caller;
        AccessRequest::Purpose purpose = AccessRequest::Purpose::Read;
        std::vector<model::Uuid> items;
        std::set<std::string> owners;
        // Each checks again what its caller may use now.
        std::vector<std::function<void()>> done;
        bool showing = false;
    };

    // A call holding its reply for an access card.
    struct AccessWait
    {
        uint64_t id = 0;
        std::string owner;
        std::unique_ptr<app::Timer> timer;
        // True once answered, false when the time is up or the provider
        // stops.
        std::function<void(bool answered)> finish;
    };

    using Clock = std::chrono::steady_clock;
    using Purpose = AccessRequest::Purpose;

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
    // After a waiter went without an answer: when none is left, the card
    // goes too.
    void withdrawUnlockIfUnwanted();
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
    // The portal's owner changed (empty: none); calls held until it was
    // known are answered.
    void portalOwnerChanged(const std::string& owner);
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
    // The item CreateItem with replace would replace, if any.
    std::optional<model::Uuid> replaceTarget(const std::optional<protocol::Attributes>& attributes, bool replace) const;
    // Creates or replaces an item now; the item's path, or an error. A new
    // item is the creator's: on its access list when it is known, else
    // allowed to `owner` for a while. With `approved`, the user allowed
    // replacing that item: nothing is written when the item that would be
    // replaced now is another, or none.
    bool storeItem(const std::optional<std::string>& label,
                   const std::optional<protocol::Attributes>& attributes, const SecretValue& secret, bool replace,
                   const std::string& owner, std::string& path, std::string& error,
                   const std::optional<model::Uuid>& approved = std::nullopt);
    // CreateItem's work once unlocked: asks first when it replaces another
    // program's item, holding `held` (when given) at most accessWait.
    // `finish` gets the path, or an error name and text.
    void createNow(const std::string& owner, const std::optional<std::string>& label,
                   const std::optional<protocol::Attributes>& attributes, std::shared_ptr<SecretValue> value,
                   bool replace, std::shared_ptr<dbus::MethodCall> held,
                   std::function<void(const std::string& path, const std::string& errorName,
                                      const std::string& errorText)> finish);
    // Brings the item objects in line with the store; `announce` sends
    // ItemCreated and ItemDeleted, which an unlock does not.
    void rescan(bool announce = true);
    void dropItems();
    std::unique_ptr<dbus::Object> makeItemObject(const model::Uuid& uuid, const std::string& path);
    ItemSnapshot snapshotOf(const StoredEntry& stored) const;
    void emitCollectionProperties(const std::vector<std::string>& names);

    // server_access.cpp
    // `then` once the caller is known, checked again first (recheck()).
    void withCaller(const std::string& owner, std::function<void(const Caller&)> then);
    const Caller* knownCaller(const std::string& owner) const;
    // A known caller whose process no longer runs what it ran when it was
    // found (secrets/caller.h) is an unknown program from then on.
    void recheck(const std::string& owner);
    // The sender of the message being handled, for property handlers.
    std::string currentSender() const;
    // Whether the owner may do what `purpose` says with the item now.
    bool mayUse(const std::string& owner, const model::Uuid& uuid, Purpose purpose = Purpose::Read) const;
    std::vector<model::Uuid> lacking(const std::string& owner, const std::vector<model::Uuid>& uuids,
                                     Purpose purpose = Purpose::Read) const;
    // Asks about the items the owner may not use; `done` once the user
    // answered, or the question went: it checks mayUse() again itself.
    void requestAccess(const std::string& owner, Purpose purpose, const std::vector<model::Uuid>& uuids,
                       std::function<void()> done);
    // requestAccess() for a method call, whose reply waits at most
    // accessWait: `answer` once answered, `unanswered` when the time is up.
    void holdForAccess(dbus::MethodCall& call, Purpose purpose, const std::vector<model::Uuid>& uuids,
                       std::function<void(dbus::MethodCall&)> answer,
                       std::function<void(dbus::MethodCall&)> unanswered);
    void finishAccessWait(uint64_t id, bool answered);
    void showNextAccess();
    void accessAnswered(uint64_t id, AccessDecision decision);
    std::string whoIs(const std::string& owner, const Caller& caller) const;
    bool recentlyDenied(const std::string& who, const model::Uuid& uuid) const;
    void forgetConnection(const std::string& owner);
    // On lock and when asking is turned off: every question goes, every
    // waiting call is told.
    void endAccessQuestions();
    // The service's SearchItems, the items the caller may not use locked.
    void replySearch(std::shared_ptr<dbus::MethodCall> call, const protocol::Attributes& query);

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
    // Each showUnlock() is a round; an answer about an earlier round's
    // caller is not used.
    uint64_t unlockRound = 0;
    // The round whose card is up.
    uint64_t shownRound = 0;
    bool asking = false;
    bool quiet = false;
    std::unique_ptr<app::Timer> quietTimer;

    std::vector<WaitingCall> waiting;
    uint64_t nextWaiting = 1;

    // The default `identify`'s.
    std::unique_ptr<CallerIdentifier> identifier;
    std::map<std::string, Identity> identities;
    std::deque<AccessAsk> accessAsks;
    uint64_t nextAccessAsk = 1;
    PromptHandle accessPrompt;
    std::vector<AccessWait> accessWaits;
    uint64_t nextAccessWait = 1;
    // Allow Once, by connection and item, until when and for what (a
    // change allows reading too); Deny, by program and item.
    struct Grant
    {
        Clock::time_point until;
        Purpose purpose = Purpose::Read;
    };
    std::map<std::pair<std::string, model::Uuid>, Grant> grants;
    std::map<std::pair<std::string, model::Uuid>, Clock::time_point> denials;

    std::unique_ptr<dbus::Object> portalObject;
    // The connection that owns the portal's name, once the bus said.
    std::optional<std::string> portalOwner;
    dbus::NameWatch portalWatch;
    // RetrieveSecret calls that came before the bus said who the portal is.
    std::vector<std::shared_ptr<dbus::MethodCall>> unverifiedPortalCalls;
    std::vector<PortalRequest> portalRequests;
    uint64_t nextPortalRequest = 1;

    std::vector<cutefish::base::Subscription> subscriptions;
};

} // namespace passwords::secrets
