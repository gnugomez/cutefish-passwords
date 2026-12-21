// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"

#include "vault/generator.h"

#include <utility>

using cutefish::base::json::Value;

// A locked database the integration knows: to the extension it stays open
// and paired, and what needs its contents waits for the unlock it asks for.
namespace passwords::browser {

using protocol::Error;
namespace actions = protocol::actions;

static constexpr size_t kMaxHeldRequests = 8;
static constexpr size_t kMaxAssociationName = 256;

static bool needsContents(std::string_view action)
{
    return action == actions::GetLogins || action == actions::SetLogin
           || action == actions::GetDatabaseGroups || action == actions::CreateNewGroup
           || action == actions::PasskeysGet || action == actions::PasskeysRegister;
}

void ClientSession::handleVeiled(const Value& message, const std::string& action, const KnownDatabase& known)
{
    std::optional<Request> request = open(message, action);
    if (!request)
        return;
    // The extension sets it on a gesture in the page, on the get-databasehash
    // before the request it is about; never on a page load. It is outside
    // the sealed message, so only a client that proved its pairing may ask
    // for the unlock; one whose test comes next asks once it passes.
    if (protocol::stringMember(message, "triggerUnlock") == "true") {
        if (isVeilAssociated(known))
            askUnlock();
        else
            m_unlockWanted = true;
    }

    if (action == actions::GetDatabaseHash) {
        Value params = Value::object();
        params.insert("hash", known.hash);
        respond(*request, std::move(params));
        return;
    }
    if (action == actions::TestAssociate) {
        testVeiledAssociation(*request, known);
        return;
    }
    if (action == actions::GetDatabaseEntries) {
        replyError(*request, Error::AccessToAllEntriesDenied);
        return;
    }
    // Pairing asks for nothing while locked, not even the unlock: else any
    // process of the user could have the pairing question follow the
    // user's own unlock.
    if (action == actions::Associate) {
        replyError(*request, Error::DatabaseNotOpened);
        return;
    }
    if (!isVeilAssociated(known)) {
        replyError(*request, Error::AssociationFailed);
        return;
    }
    if (action == actions::GeneratePassword) {
        const std::string password = vault::generatePassword(m_context.policy.generator);
        if (password.empty()) {
            replyError(*request, Error::ActionCancelledOrDenied);
            return;
        }
        Value params = Value::object();
        params.insert("password", password);
        respond(*request, std::move(params));
        return;
    }
    if (action == actions::LockDatabase) {
        respond(*request, Value::object());
        return;
    }
    // Nothing was released since the lock.
    if (action == actions::GetTotp) {
        replyError(*request, Error::ActionCancelledOrDenied);
        return;
    }
    if (!needsContents(action)) {
        replyError(*request, Error::IncorrectAction);
        return;
    }
    // The extension asks for a page's logins by itself as the page loads:
    // that asks for no unlock. Every other request here comes from the
    // user, as does a get-logins after a gesture, which asked above.
    const bool asked = action != actions::GetLogins && askUnlock();
    if (asked || m_context.unlockRequested)
        hold(*request);
    else
        decline(*request);
}

bool ClientSession::isVeilAssociated(const KnownDatabase& known) const
{
    return m_association && m_association->databaseHash == known.hash
           && known.proves(m_association->name, m_association->key);
}

void ClientSession::testVeiledAssociation(const Request& request, const KnownDatabase& known)
{
    const std::string name = protocol::stringMember(request.body, "id");
    const std::string key = protocol::stringMember(request.body, "key");
    if (name.size() > kMaxAssociationName || !known.proves(name, key)) {
        m_unlockWanted = false;
        replyError(request, Error::AssociationFailed);
        return;
    }
    if (!m_association || m_association->name != name)
        m_released.clear();
    m_association = Association{name, key, known.hash};
    Value params = Value::object();
    params.insert("hash", known.hash);
    params.insert("id", name);
    respond(request, std::move(params));
    if (std::exchange(m_unlockWanted, false))
        askUnlock();
}

void ClientSession::hold(const Request& request)
{
    if (m_held.size() >= kMaxHeldRequests) {
        decline(request);
        return;
    }
    m_held.push_back(request);
    if (!m_heldTimer && m_context.policy.timers) {
        m_heldTimer = m_context.policy.timers();
        m_heldTimer->onTimeout = [this] { declineHeld(); };
    }
    if (m_heldTimer && !m_heldTimer->isActive())
        m_heldTimer->start(m_context.policy.promptTimeout);
}

void ClientSession::decline(const Request& request)
{
    // What the extension takes as the user saying no, never as a closed
    // database: an empty list for logins, a cancel for a passkey.
    if (request.action == actions::GetLogins)
        replyError(request, Error::NoLoginsFound);
    else if (request.action == actions::PasskeysGet || request.action == actions::PasskeysRegister)
        respondPasskeyError(request, Error::PasskeysRequestCanceled);
    else
        replyError(request, Error::ActionCancelledOrDenied);
}

void ClientSession::declineHeld()
{
    if (m_heldTimer)
        m_heldTimer->stop();
    const std::vector<Request> held = std::move(m_held);
    m_held.clear();
    for (const Request& request : held)
        decline(request);
}

void ClientSession::unlockDeclined()
{
    declineHeld();
}

bool ClientSession::databaseUnlocked()
{
    m_unlockWanted = false;
    if (m_held.empty())
        return false;
    if (m_heldTimer)
        m_heldTimer->stop();
    const std::vector<Request> held = std::move(m_held);
    m_held.clear();
    const bool sameDatabase = m_association && m_association->databaseHash == databaseHash(m_context.store);
    const std::weak_ptr<bool> alive = m_alive;
    for (const Request& request : held) {
        if (alive.expired())
            return false;
        dispatch(request);
    }
    return sameDatabase;
}

} // namespace passwords::browser
