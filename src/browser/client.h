// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "browser/envelope.h"
#include "browser/entry_access.h"
#include "browser/known_database.h"
#include "browser/prompter.h"
#include "browser/protocol.h"
#include "browser/store.h"
#include "model/model.h"
#include "vault/generator.h"

#include "base/json.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

// One browser client of the protocol: its key exchange, its association
// with the database and the requests it makes.
namespace passwords::browser {

class PublicSuffixList;

struct ClientPolicy
{
    const PublicSuffixList* suffixes = nullptr;
    vault::GeneratorOptions generator;
    // Passkeys for http://localhost and names under "localhost".
    bool allowLocalhostPasskeys = false;
    // Offer entries past their expiry date.
    bool allowExpiredEntries = false;
    // How long a question waits for the user before it is withdrawn;
    // passkey questions wait as long as the page said, within 15 s-2 min.
    std::chrono::milliseconds promptTimeout{120000};
    // After an unlock or a pairing question ends without a yes (dismissed,
    // denied, unanswered, or withdrawn by the browser), nothing asks it
    // again for any browser for the first time, and for the second for
    // every connection of the program that asked (the same user and
    // executable, so that connecting again does not get round it):
    // requests meanwhile are answered at once, so that no client can bring
    // a question back in a loop.
    std::chrono::milliseconds quietAfterDismiss{10000};
    std::chrono::milliseconds connectionQuietAfterDismiss{60000};
    // Questions waiting for the user at once, across all clients, and for
    // the clients of one peer process.
    size_t maxPendingPrompts = 4;
    size_t maxPendingPromptsPerPeer = 2;
    // The server's loop's timers when unset.
    app::TimerFactory timers;
    // The group the browser never sees nor saves into
    // (Visibility::excludedGroup), asked at each request; null, or a null
    // UUID: none.
    std::function<model::Uuid()> excludedGroup;
};

// The quiet times of one program connected to the server, which the
// clients of all its connections share
// (ClientPolicy::connectionQuietAfterDismiss).
struct ConnectionQuiet
{
    std::unique_ptr<app::Timer> unlock;
    std::unique_ptr<app::Timer> associate;
};

// The process at the other end of a connection, as its pairing question
// names it, and what the clients of its connections share.
struct ConnectionPeer
{
    // The executable's path and its parent's name; empty when unknown.
    // They name who asks and prove nothing.
    std::string executable;
    std::string parentName;
    // The executable is the host relay the manifests name.
    bool isHostRelay = false;
    // Shared with every connection of the same user and executable.
    std::shared_ptr<ConnectionQuiet> quiet = std::make_shared<ConnectionQuiet>();
    // Questions waiting for the clients of this process's connections.
    std::shared_ptr<size_t> pendingPrompts = std::make_shared<size_t>(0);
};

// What the clients of one server share.
struct ClientContext
{
    Store& store;
    Prompter& prompter;
    const ClientPolicy& policy;
    // Raised at most once while the database stays locked.
    std::function<void()> requestUnlock;
    size_t pendingPrompts = 0;
    bool unlockRequested = false;
    // The quiet times for every connection (ClientPolicy::quietAfterDismiss).
    ConnectionQuiet quiet;
    // The quiet times of the program whose request asked for the unlock.
    std::weak_ptr<ConnectionQuiet> unlockAsker;
    // What is known of the database while it is locked; null, or a null
    // result: nothing, and every request is told it is not open.
    std::function<const KnownDatabase*()> knownDatabase;

    // The unlock that was asked for was dismissed by the user.
    void unlockDismissed();
    // Starts a quiet time of `timer` (made with the policy's timers).
    void startQuiet(std::unique_ptr<app::Timer>& timer, std::chrono::milliseconds interval);
};

bool isQuiet(const std::unique_ptr<app::Timer>& timer);

// The hex SHA-256 of the root group's UUID in hex: what the protocol calls
// the database hash. Empty when locked.
std::string databaseHash(const Store& store);

// The custom data keys of an association named `name`.
std::string associationKey(std::string_view name);
std::string associationCreatedKey(std::string_view name);
// The names of the associations the database keeps, sorted.
std::vector<std::string> associationNames(const model::Database& database);

class ClientSession
{
public:
    using Send = std::function<void(const cutefish::base::json::Value&)>;

    // `peer` is the connection's; null: one of this client's own, unknown.
    ClientSession(ClientContext& context, Send send, std::shared_ptr<const ConnectionPeer> peer = nullptr);
    // Withdraws a question still waiting; its request is not answered.
    ~ClientSession();

    ClientSession(const ClientSession&) = delete;
    ClientSession& operator=(const ClientSession&) = delete;

    // One message from the browser; every one gets exactly one reply
    // through `send`, now or once the user has answered.
    void handle(const cutefish::base::json::Value& message);

    // The database locked: the association must be tested again, and a
    // waiting question is withdrawn and its request refused.
    void databaseLocked();
    // The database unlocked: the requests held for it go on as if they had
    // come now. True when any did, for the database the client was told of.
    bool databaseUnlocked();
    // The unlock the held requests wait for was dismissed: each is answered
    // as the user declining it.
    void unlockDeclined();

    bool hasKeys() const { return m_keys != nullptr; }
    bool isWaiting() const { return m_pending != nullptr; }
    size_t heldRequests() const { return m_held.size(); }

private:
    struct Association
    {
        std::string name;
        std::string key;
        std::string databaseHash;
    };

    struct Request
    {
        std::string action;
        envelope::Nonce replyNonce{};
        std::string requestId;
        cutefish::base::json::Value body;
    };

    struct Pending;

    void changePublicKeys(const cutefish::base::json::Value& message);
    std::optional<Request> open(const cutefish::base::json::Value& message, std::string_view action);
    void dispatch(const Request& request);
    // Raises the context's requestUnlock unless one is asked for already or
    // a dismissal keeps it quiet; whether an unlock is asked for now.
    bool askUnlock();

    void reply(const cutefish::base::json::Value& message);
    void replyError(const std::string& action, protocol::Error error, const std::string& requestId = {});
    void replyError(const Request& request, protocol::Error error);
    // An encrypted success: version, success and nonce plus `params`.
    void respond(const Request& request, cutefish::base::json::Value params);

    bool isAssociated() const;
    // The association's name, as the prompts show the browser asking.
    std::string clientName() const;
    // The names of the associations among the request's "keys" that this
    // database holds.
    std::vector<std::string> provenAssociations(const cutefish::base::json::Value& keys) const;
    Visibility visibility(std::vector<std::string> associations) const;
    // ClientPolicy::excludedGroup now.
    model::Uuid excludedGroup() const;

    // Asks the user, unless another question of this client is waiting or
    // too many are; false then, and nothing is asked.
    template<typename Decision, typename Start>
    bool ask(const Request& request, std::chrono::milliseconds timeout, Start start,
             std::function<void(Decision)> decided, std::function<void()> abandoned);
    // `unanswered`: the question went without the user's answer, by a
    // timeout or by this client (a new key exchange, or going away).
    void finishPending(bool unanswered = false);
    void abandonPending();

    void getDatabaseHash(const Request& request);
    void associate(const Request& request);
    // The user did not say yes to pairing: quiet for a while.
    void associationTurnedDown();
    void testAssociate(const Request& request);
    void generatePassword(const Request& request);
    void lockDatabase(const Request& request);

    // client_veiled.cpp: locked, with the database known.
    void handleVeiled(const cutefish::base::json::Value& message, const std::string& action,
                      const KnownDatabase& known);
    bool isVeilAssociated(const KnownDatabase& known) const;
    void testVeiledAssociation(const Request& request, const KnownDatabase& known);
    void hold(const Request& request);
    // The answer to a held request whose unlock did not come.
    void decline(const Request& request);
    void declineHeld();

    // client_logins.cpp
    void getLogins(const Request& request);
    void finishGetLogins(const Request& request, const std::vector<model::Uuid>& allowed);
    void setLogin(const Request& request);
    void saveNewLogin(const Request& request);
    void getDatabaseGroups(const Request& request);
    void createNewGroup(const Request& request);
    void getTotp(const Request& request);

    // client_passkeys.cpp
    void passkeysRegister(const Request& request);
    void passkeysGet(const Request& request);
    void respondPasskeyError(const Request& request, protocol::Error error);

    ClientContext& m_context;
    Send m_send;
    std::unique_ptr<envelope::KeyPair> m_keys;
    envelope::PublicKey m_clientKey{};
    // Every nonce this key pair has been used with, either way: a request
    // repeating one, or whose answer would, is refused.
    std::set<envelope::Nonce> m_usedNonces;
    std::optional<Association> m_association;
    // Entries this client was given by get-logins since it associated.
    std::set<model::Uuid> m_released;
    std::unique_ptr<Pending> m_pending;
    // Requests waiting for the database to unlock, oldest first.
    std::vector<Request> m_held;
    std::unique_ptr<app::Timer> m_heldTimer;
    // A get-databasehash with triggerUnlock came before the pairing was
    // tested: the unlock is asked once a test passes.
    bool m_unlockWanted = false;
    std::shared_ptr<const ConnectionPeer> m_peer;
    std::shared_ptr<ConnectionQuiet> m_quiet;
    uint64_t m_promptGeneration = 0;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

} // namespace passwords::browser
