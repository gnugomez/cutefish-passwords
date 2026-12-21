// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"

#include "browser/client_pending.h"
#include "browser/codec.h"
#include "app/display_text.h"
#include "browser/framing.h"

#include <algorithm>
#include <ctime>

using cutefish::base::json::Value;

namespace passwords::browser {

using protocol::Error;
namespace actions = protocol::actions;

static constexpr std::string_view kAssociationPrefix = "KPXC_BROWSER_";
static constexpr std::string_view kCreatedPrefix = "_CREATED_";
// Messages one key pair may carry; then the client must exchange keys again.
static constexpr size_t kMaxNoncesPerKey = 65536;
static constexpr size_t kMaxAssociationName = 256;
static constexpr size_t kMaxRequestId = 64;

std::string databaseHash(const Store& store)
{
    const model::Database* database = store.database();
    if (!database)
        return {};
    return encodeHex(sha256Bytes(uuidToHex(database->root.uuid)));
}

std::string associationKey(std::string_view name)
{
    return std::string(kAssociationPrefix) + std::string(name);
}

std::string associationCreatedKey(std::string_view name)
{
    return std::string(kCreatedPrefix) + std::string(name);
}

std::vector<std::string> associationNames(const model::Database& database)
{
    std::vector<std::string> names;
    for (const model::CustomDataItem& item : database.meta.customData) {
        if (item.key.starts_with(kAssociationPrefix) && item.key.size() > kAssociationPrefix.size())
            names.push_back(item.key.substr(kAssociationPrefix.size()));
    }
    std::sort(names.begin(), names.end());
    return names;
}

static const std::string* metaCustomData(const model::Database& database, std::string_view key)
{
    for (const model::CustomDataItem& item : database.meta.customData) {
        if (item.key == key)
            return &item.value;
    }
    return nullptr;
}

bool isQuiet(const std::unique_ptr<app::Timer>& timer)
{
    return timer && timer->isActive();
}

void ClientContext::startQuiet(std::unique_ptr<app::Timer>& timer, std::chrono::milliseconds interval)
{
    if (interval <= std::chrono::milliseconds(0) || !policy.timers)
        return;
    if (!timer)
        timer = policy.timers();
    timer->start(interval);
}

void ClientContext::unlockDismissed()
{
    // A prompt another part of the application opened is not a browser's.
    if (!unlockRequested)
        return;
    unlockRequested = false;
    startQuiet(quiet.unlock, policy.quietAfterDismiss);
    if (const std::shared_ptr<ConnectionQuiet> asker = unlockAsker.lock())
        startQuiet(asker->unlock, policy.connectionQuietAfterDismiss);
    unlockAsker.reset();
}

ClientSession::ClientSession(ClientContext& context, Send send, std::shared_ptr<const ConnectionPeer> peer)
    : m_context(context)
    , m_send(std::move(send))
    , m_peer(peer ? std::move(peer) : std::make_shared<const ConnectionPeer>())
    , m_quiet(m_peer->quiet)
{
}

ClientSession::~ClientSession()
{
    *m_alive = false;
    if (m_pending)
        finishPending(true);
}

void ClientSession::reply(const Value& message)
{
    m_send(message);
}

void ClientSession::replyError(const std::string& action, Error error, const std::string& requestId)
{
    reply(protocol::errorReply(action, error, requestId));
}

void ClientSession::replyError(const Request& request, Error error)
{
    replyError(request.action, error, request.requestId);
}

void ClientSession::respond(const Request& request, Value params)
{
    if (!m_keys) {
        replyError(request, Error::CannotEncryptMessage);
        return;
    }
    const std::string nonce = envelope::toBase64(request.replyNonce);
    Value inner = Value::object();
    inner.insert("version", std::string(protocol::kVersion));
    inner.insert("success", "true");
    inner.insert("nonce", nonce);
    for (const Value::Member& member : params.toObject())
        inner.insert(member.first, member.second);

    const std::string box = envelope::seal(inner.serialize(), request.replyNonce, m_clientKey, m_keys->secretKey);
    Value outer = Value::object();
    outer.insert("action", request.action);
    outer.insert("message", encodeBase64(box));
    outer.insert("nonce", nonce);
    if (outer.serialize().size() > kMaxMessageBytes) {
        replyError(request, Error::CannotEncryptMessage);
        return;
    }
    reply(outer);
}

void ClientSession::handle(const Value& message)
{
    const std::string action = protocol::stringMember(message, "action");
    if (action == actions::ChangePublicKeys) {
        changePublicKeys(message);
        return;
    }
    std::string requestId = protocol::stringMember(message, "requestID");
    if (requestId.size() > kMaxRequestId)
        requestId.clear();
    if (!m_keys) {
        replyError(action, Error::ClientPublicKeyNotReceived, requestId);
        return;
    }
    if (!m_context.store.isUnlocked()) {
        if (const KnownDatabase* known = m_context.knownDatabase ? m_context.knownDatabase() : nullptr) {
            handleVeiled(message, action, *known);
            return;
        }
        // Locked and unknown, nothing but the key exchange is answered,
        // and without opening the message: there is nothing it could be
        // used for. With no pairing to check, a gesture's unlock is asked
        // for any client, as the application's bus name opens the window
        // for any process of the user.
        if (protocol::stringMember(message, "triggerUnlock") == "true")
            askUnlock();
        replyError(action, Error::DatabaseNotOpened, requestId);
        return;
    }

    std::optional<Request> request = open(message, action);
    if (!request)
        return;
    dispatch(*request);
}

bool ClientSession::askUnlock()
{
    if (m_context.unlockRequested || isQuiet(m_context.quiet.unlock) || isQuiet(m_quiet->unlock))
        return false;
    m_context.unlockRequested = true;
    m_context.unlockAsker = m_quiet;
    if (m_context.requestUnlock)
        m_context.requestUnlock();
    return true;
}

void ClientSession::dispatch(const Request& request)
{
    const std::string& action = request.action;
    if (action == actions::GetDatabaseHash)
        getDatabaseHash(request);
    else if (action == actions::Associate)
        associate(request);
    else if (action == actions::TestAssociate)
        testAssociate(request);
    else if (action == actions::GetLogins)
        getLogins(request);
    else if (action == actions::SetLogin)
        setLogin(request);
    else if (action == actions::GeneratePassword)
        generatePassword(request);
    else if (action == actions::LockDatabase)
        lockDatabase(request);
    else if (action == actions::GetDatabaseGroups)
        getDatabaseGroups(request);
    else if (action == actions::CreateNewGroup)
        createNewGroup(request);
    else if (action == actions::GetTotp)
        getTotp(request);
    else if (action == actions::PasskeysRegister)
        passkeysRegister(request);
    else if (action == actions::PasskeysGet)
        passkeysGet(request);
    else if (action == actions::GetDatabaseEntries)
        replyError(request, Error::AccessToAllEntriesDenied);
    else
        replyError(request, Error::IncorrectAction);
}

void ClientSession::changePublicKeys(const Value& message)
{
    const std::string action(actions::ChangePublicKeys);
    const std::optional<envelope::PublicKey> clientKey =
            envelope::publicKeyFromBase64(protocol::stringMember(message, "publicKey"));
    const std::optional<envelope::Nonce> nonce = envelope::nonceFromBase64(protocol::stringMember(message, "nonce"));
    if (!clientKey || !nonce) {
        replyError(action, Error::ClientPublicKeyNotReceived);
        return;
    }
    if (m_pending)
        abandonPending();
    // Their answers would be sealed for keys the client no longer has.
    declineHeld();

    m_keys = std::make_unique<envelope::KeyPair>(envelope::generateKeyPair());
    m_clientKey = *clientKey;
    m_usedNonces.clear();
    m_association.reset();
    m_released.clear();
    m_unlockWanted = false;

    Value response = Value::object();
    response.insert("action", action);
    response.insert("version", std::string(protocol::kVersion));
    response.insert("publicKey", envelope::toBase64(m_keys->publicKey));
    response.insert("success", "true");
    response.insert("nonce", envelope::toBase64(envelope::increment(*nonce)));
    reply(response);
}

std::optional<ClientSession::Request> ClientSession::open(const Value& message, std::string_view action)
{
    Request request;
    request.action = std::string(action);
    request.requestId = protocol::stringMember(message, "requestID");
    if (request.requestId.size() > kMaxRequestId)
        request.requestId.clear();

    const std::optional<envelope::Nonce> nonce = envelope::nonceFromBase64(protocol::stringMember(message, "nonce"));
    const std::optional<std::string> box = decodeBase64(protocol::stringMember(message, "message"));
    if (!nonce || !box) {
        replyError(request, Error::CannotDecryptMessage);
        return std::nullopt;
    }
    request.replyNonce = envelope::increment(*nonce);
    if (m_usedNonces.contains(*nonce) || m_usedNonces.contains(request.replyNonce)) {
        replyError(request, Error::CannotDecryptMessage);
        return std::nullopt;
    }
    if (m_usedNonces.size() + 2 > kMaxNoncesPerKey) {
        m_keys.reset();
        replyError(request, Error::EncryptionKeyUnrecognized);
        return std::nullopt;
    }

    const std::optional<std::string> plaintext = envelope::open(*box, *nonce, m_clientKey, m_keys->secretKey);
    std::optional<Value> body = plaintext ? protocol::parseObject(*plaintext) : std::nullopt;
    if (!body) {
        replyError(request, Error::CannotDecryptMessage);
        return std::nullopt;
    }
    // Only an authentic message spends its nonces, so that a forged one
    // cannot use up a nonce the real client is about to send.
    m_usedNonces.insert(*nonce);
    m_usedNonces.insert(request.replyNonce);

    if (protocol::stringMember(*body, "action") != action) {
        replyError(request, Error::IncorrectAction);
        return std::nullopt;
    }
    request.body = std::move(*body);
    return request;
}

bool ClientSession::isAssociated() const
{
    if (!m_association)
        return false;
    const model::Database* database = m_context.store.database();
    if (!database || databaseHash(m_context.store) != m_association->databaseHash)
        return false;
    const std::string* stored = metaCustomData(*database, associationKey(m_association->name));
    return stored && constantTimeEquals(*stored, m_association->key);
}

std::string ClientSession::clientName() const
{
    return m_association ? m_association->name : std::string();
}

std::vector<std::string> ClientSession::provenAssociations(const Value& keys) const
{
    std::vector<std::string> names;
    const model::Database* database = m_context.store.database();
    if (!database || !keys.isArray())
        return names;
    for (const Value& pair : keys.toArray()) {
        const std::string name = pair["id"].toString();
        const std::string key = pair["key"].toString();
        if (name.empty() || key.empty() || name.size() > kMaxAssociationName)
            continue;
        const std::string* stored = metaCustomData(*database, associationKey(name));
        if (stored && constantTimeEquals(*stored, key))
            names.push_back(name);
        if (names.size() >= 64)
            break;
    }
    return names;
}

Visibility ClientSession::visibility(std::vector<std::string> associations) const
{
    Visibility visibility;
    visibility.associations = std::move(associations);
    visibility.now = m_context.store.now();
    visibility.includeExpired = m_context.policy.allowExpiredEntries;
    visibility.excludedGroup = excludedGroup();
    return visibility;
}

model::Uuid ClientSession::excludedGroup() const
{
    return m_context.policy.excludedGroup ? m_context.policy.excludedGroup() : model::Uuid();
}

void ClientSession::finishPending(bool unanswered)
{
    std::unique_ptr<Pending> pending = std::move(m_pending);
    --m_context.pendingPrompts;
    --*m_peer->pendingPrompts;
    if (unanswered && pending->unanswered)
        pending->unanswered();
    // The handle goes last: withdrawing a question already answered is a
    // no-op for the prompter.
    pending->timer.reset();
    pending->handle.reset();
}

void ClientSession::abandonPending()
{
    if (!m_pending)
        return;
    std::function<void()> abandoned = std::move(m_pending->abandoned);
    finishPending(true);
    if (abandoned)
        abandoned();
}

void ClientSession::databaseLocked()
{
    m_association.reset();
    m_released.clear();
    m_unlockWanted = false;
    if (!m_pending)
        return;
    const std::string action = m_pending->action;
    const std::string requestId = m_pending->requestId;
    finishPending();
    replyError(action, Error::DatabaseNotOpened, requestId);
}

void ClientSession::getDatabaseHash(const Request& request)
{
    const std::string hash = databaseHash(m_context.store);
    if (hash.empty()) {
        replyError(request, Error::DatabaseHashNotReceived);
        return;
    }
    Value params = Value::object();
    params.insert("hash", hash);
    respond(request, std::move(params));
}

static bool isAcceptableName(std::string_view name)
{
    if (name.empty() || name.size() > kMaxAssociationName)
        return false;
    for (char c : name) {
        if (uint8_t(c) < 0x20 || uint8_t(c) == 0x7f)
            return false;
    }
    return true;
}

static std::string currentTimeText(model::Time now)
{
    const std::time_t time = std::time_t(now);
    std::tm parts{};
    gmtime_r(&time, &parts);
    char text[32];
    std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M", &parts);
    return text;
}

void ClientSession::associate(const Request& request)
{
    // A pairing the user just turned down is not asked about again yet.
    if (isQuiet(m_context.quiet.associate) || isQuiet(m_quiet->associate)) {
        replyError(request, Error::ActionCancelledOrDenied);
        return;
    }
    // The key in the message must be the one this client exchanged: only
    // the holder of its secret half could have sealed it.
    const std::optional<envelope::PublicKey> key =
            envelope::publicKeyFromBase64(protocol::stringMember(request.body, "key"));
    if (!key || *key != m_clientKey) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    std::string idKey = protocol::stringMember(request.body, "idKey");
    if (idKey.empty())
        idKey = envelope::toBase64(*key);
    if (!envelope::publicKeyFromBase64(idKey)) {
        replyError(request, Error::AssociationFailed);
        return;
    }

    const model::Database* database = m_context.store.database();
    AssociationRequest question;
    question.databaseName = database->meta.databaseName;
    question.program = m_peer->executable;
    question.parentName = m_peer->parentName;
    question.isHostRelay = m_peer->isHostRelay;
    for (const model::CustomDataItem& item : database->meta.customData) {
        if (item.key.starts_with(kAssociationPrefix))
            question.existingNames.push_back(item.key.substr(kAssociationPrefix.size()));
    }
    const std::string hash = databaseHash(m_context.store);

    const bool asked = ask<AssociationDecision>(
            request, m_context.policy.promptTimeout,
            [this, question](std::function<void(AssociationDecision)> done) {
                return m_context.prompter.associate(question, std::move(done));
            },
            [this, request, idKey, hash](AssociationDecision decision) {
                if (!decision.accepted)
                    associationTurnedDown();
                // Shown in later prompts as the browser asking.
                decision.name = app::displayText(decision.name, kMaxAssociationName);
                const model::Database* current = m_context.store.database();
                if (!decision.accepted || !current || databaseHash(m_context.store) != hash
                    || !isAcceptableName(decision.name)) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                const std::string key = associationKey(decision.name);
                if (metaCustomData(*current, key) && !decision.replaceExisting) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                if (!m_context.store.setCustomData(key, idKey)) {
                    replyError(request, Error::ActionCancelledOrDenied);
                    return;
                }
                m_context.store.setCustomData(associationCreatedKey(decision.name),
                                              currentTimeText(m_context.store.now()));
                m_association = Association{decision.name, idKey, hash};
                m_released.clear();
                Value params = Value::object();
                params.insert("hash", hash);
                params.insert("id", decision.name);
                respond(request, std::move(params));
            },
            [this, request] { replyError(request, Error::ActionCancelledOrDenied); });
    if (!asked) {
        replyError(request, Error::ActionCancelledOrDenied);
        return;
    }
    if (m_pending && m_pending->action == request.action)
        m_pending->unanswered = [this] { associationTurnedDown(); };
}

void ClientSession::associationTurnedDown()
{
    m_context.startQuiet(m_context.quiet.associate, m_context.policy.quietAfterDismiss);
    m_context.startQuiet(m_quiet->associate, m_context.policy.connectionQuietAfterDismiss);
}

void ClientSession::testAssociate(const Request& request)
{
    const std::string name = protocol::stringMember(request.body, "id");
    const std::string key = protocol::stringMember(request.body, "key");
    const model::Database* database = m_context.store.database();
    const std::string* stored = name.size() <= kMaxAssociationName ? metaCustomData(*database, associationKey(name))
                                                                  : nullptr;
    if (name.empty() || key.empty() || !stored || !constantTimeEquals(*stored, key)) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::string hash = databaseHash(m_context.store);
    if (!m_association || m_association->name != name)
        m_released.clear();
    m_association = Association{name, key, hash};
    Value params = Value::object();
    params.insert("hash", hash);
    params.insert("id", name);
    respond(request, std::move(params));
}

void ClientSession::generatePassword(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const std::string password = vault::generatePassword(m_context.policy.generator);
    if (password.empty()) {
        replyError(request, Error::ActionCancelledOrDenied);
        return;
    }
    Value params = Value::object();
    params.insert("password", password);
    respond(request, std::move(params));
}

void ClientSession::lockDatabase(const Request& request)
{
    // Only a paired client may lock: any process of the user can reach the
    // socket. The answer goes before the database-locked the lock pushes.
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    respond(request, Value::object());
    m_context.store.lock();
}

} // namespace passwords::browser
