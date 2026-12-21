// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/client.h"

#include "browser/client_pending.h"
#include "browser/passkey.h"
#include "browser/passkey_entry.h"
#include "vault/search.h"

#include <algorithm>

using cutefish::base::json::Value;

namespace passwords::browser {

using protocol::Error;

static constexpr std::string_view kPasskeyGroupName = "KeePassXC-Browser Passkeys";
static constexpr int kPasskeyIcon = 13;
static constexpr size_t kMaxGroupNameBytes = 256;

static EntrySummary passkeySummary(const Candidate& candidate)
{
    EntrySummary out;
    out.uuid = candidate.entry->uuid;
    out.title = candidate.entry->value(model::fields::Title);
    out.userName = passkeyUserName(*candidate.entry);
    if (out.userName.empty())
        out.userName = candidate.entry->value(model::fields::UserName);
    out.group = candidate.group ? candidate.group->name : std::string();
    out.hasPasskey = true;
    return out;
}

void ClientSession::respondPasskeyError(const Request& request, Error error)
{
    Value inner = Value::object();
    inner.insert("errorCode", int(error));
    Value params = Value::object();
    params.insert("response", std::move(inner));
    respond(request, std::move(params));
}

// The checks both passkey requests share; the parsed options' errors go
// inside the response, these are refusals of the request itself.
static std::optional<Error> refusal(const Value& body, const passkey::OriginRules& rules)
{
    const Value& publicKey = body["publicKey"];
    if (!publicKey.isObject() || publicKey.size() == 0)
        return Error::PasskeysEmptyPublicKey;
    if (!passkey::isOriginAllowed(body["origin"].toString(), rules))
        return Error::PasskeysInvalidUrlProvided;
    return std::nullopt;
}

static bool containsId(const std::vector<std::string>& ids, std::string_view credentialId)
{
    const std::optional<std::string> decoded = passkey::decodedCredentialId(credentialId);
    return decoded && std::find(ids.begin(), ids.end(), *decoded) != ids.end();
}

void ClientSession::passkeysRegister(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const passkey::OriginRules rules{m_context.policy.suffixes, m_context.policy.allowLocalhostPasskeys};
    if (const std::optional<Error> error = refusal(request.body, rules)) {
        replyError(request, *error);
        return;
    }
    const std::vector<std::string> associations = provenAssociations(request.body["keys"]);
    if (associations.empty()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const passkey::Parsed<passkey::CreationOptions> parsed =
            passkey::parseCreationOptions(request.body["publicKey"], request.body["origin"].toString(), rules);
    if (!parsed.value) {
        respondPasskeyError(request, parsed.error);
        return;
    }
    const passkey::CreationOptions& options = *parsed.value;

    std::string groupName = protocol::stringMember(request.body, "groupName");
    if (groupName.empty() || groupName.size() > kMaxGroupNameBytes || groupName.find('/') != std::string::npos)
        groupName = kPasskeyGroupName;

    Visibility seen = visibility(associations);
    seen.includeExpired = true;
    const std::vector<Candidate> existing = passkeyCandidates(*m_context.store.database(), options.rpId, seen);
    PasskeyRegistrationRequest question;
    question.client = clientName();
    question.origin = options.origin;
    question.rpId = options.rpId;
    question.rpName = options.rpName;
    question.userName = options.userName;
    question.userDisplayName = options.userDisplayName;
    for (const Candidate& candidate : existing) {
        if (containsId(options.excludeCredentials, passkeyCredentialId(*candidate.entry)))
            question.excluded = true;
        if (candidate.entry->value(passkey_fields::UserHandle) == options.userId)
            question.sameUser.push_back(passkeySummary(candidate));
    }
    // An excluded credential is told only after the user has seen the
    // question, as WebAuthn asks of an authenticator, so that a page cannot
    // find out unseen which credentials the database holds.
    if (question.excluded) {
        question.sameUser.clear();
        const bool asked = ask<PasskeyRegistrationDecision>(
                request, options.timeout,
                [this, question](std::function<void(PasskeyRegistrationDecision)> done) {
                    return m_context.prompter.registerPasskey(question, std::move(done));
                },
                [this, request](PasskeyRegistrationDecision decision) {
                    respondPasskeyError(request, decision.accepted ? Error::PasskeysCredentialIsExcluded
                                                                   : Error::PasskeysRequestCanceled);
                },
                [this, request] { respondPasskeyError(request, Error::PasskeysRequestCanceled); });
        if (!asked)
            respondPasskeyError(request, Error::PasskeysRequestCanceled);
        return;
    }

    const bool asked = ask<PasskeyRegistrationDecision>(
            request, options.timeout,
            [this, question](std::function<void(PasskeyRegistrationDecision)> done) {
                return m_context.prompter.registerPasskey(question, std::move(done));
            },
            [this, request, options, groupName](PasskeyRegistrationDecision decision) {
                if (!decision.accepted) {
                    respondPasskeyError(request, Error::PasskeysRequestCanceled);
                    return;
                }
                if (!isAssociated()) {
                    replyError(request, Error::AssociationFailed);
                    return;
                }
                std::optional<passkey::Registration> registration = passkey::createCredential(options);
                if (!registration) {
                    respondPasskeyError(request, Error::PasskeysUnknownError);
                    return;
                }
                const model::Database& database = *m_context.store.database();
                const model::Uuid excluded = excludedGroup();
                bool stored = false;
                if (decision.into) {
                    const vault::ConstEntryLocation target = vault::findEntry(database, *decision.into);
                    if (target && !vault::isInRecycleBin(database, *decision.into)
                        && !isExcluded(database, *decision.into, excluded)) {
                        model::Entry edited = *target.item;
                        writePasskey(edited, registration->credential);
                        stored = m_context.store.updateEntry(*decision.into, edited);
                    }
                } else {
                    std::optional<model::Uuid> group;
                    for (const model::Group& child : database.root.groups) {
                        if (child.name == groupName && child.uuid != database.meta.recycleBinUuid
                            && (excluded.isNull() || child.uuid != excluded)) {
                            group = child.uuid;
                            break;
                        }
                    }
                    if (!group) {
                        model::Group draft;
                        draft.name = groupName;
                        draft.iconId = kPasskeyIcon;
                        draft.customData.push_back({std::string(options::HideEntry), "false", m_context.store.now()});
                        group = m_context.store.addGroup(database.root.uuid, std::move(draft));
                    }
                    model::Entry entry = newPasskeyEntry(registration->credential, options.rpName, options.origin);
                    stored = group && m_context.store.addEntry(*group, std::move(entry));
                }
                // The relying party must never hold a credential this
                // database does not.
                if (!stored) {
                    respondPasskeyError(request, Error::PasskeysUnknownError);
                    return;
                }
                Value params = Value::object();
                params.insert("response", std::move(registration->response));
                respond(request, std::move(params));
            },
            [this, request] { respondPasskeyError(request, Error::PasskeysRequestCanceled); });
    if (!asked)
        respondPasskeyError(request, Error::PasskeysRequestCanceled);
}

// The candidates the request may use: those named by the page, or with no
// list every discoverable one (with a user handle).
static std::vector<Candidate> usableCandidates(const model::Database& database, const passkey::RequestOptions& options,
                                               const Visibility& visibility)
{
    std::vector<Candidate> usable;
    for (const Candidate& candidate : passkeyCandidates(database, options.rpId, visibility)) {
        const bool named = containsId(options.allowCredentials, passkeyCredentialId(*candidate.entry));
        const bool discoverable = !candidate.entry->value(passkey_fields::UserHandle).empty();
        if (options.allowListGiven ? named : discoverable)
            usable.push_back(candidate);
    }
    return usable;
}

void ClientSession::passkeysGet(const Request& request)
{
    if (!isAssociated()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const passkey::OriginRules rules{m_context.policy.suffixes, m_context.policy.allowLocalhostPasskeys};
    if (const std::optional<Error> error = refusal(request.body, rules)) {
        replyError(request, *error);
        return;
    }
    const std::vector<std::string> associations = provenAssociations(request.body["keys"]);
    if (associations.empty()) {
        replyError(request, Error::AssociationFailed);
        return;
    }
    const passkey::Parsed<passkey::RequestOptions> parsed =
            passkey::parseRequestOptions(request.body["publicKey"], request.body["origin"].toString(), rules);
    if (!parsed.value) {
        respondPasskeyError(request, parsed.error);
        return;
    }
    const passkey::RequestOptions& options = *parsed.value;

    Visibility seen = visibility(associations);
    seen.includeExpired = true;
    const std::vector<Candidate> usable = usableCandidates(*m_context.store.database(), options, seen);
    // Answered at once, unlike an excluded credential: the extension falls
    // back to the browser's own passkeys on any error, so a question here
    // would come before every passkey kept elsewhere.
    if (usable.empty()) {
        respondPasskeyError(request, Error::NoLoginsFound);
        return;
    }
    PasskeyAssertionRequest question;
    question.client = clientName();
    question.origin = options.origin;
    question.rpId = options.rpId;
    for (const Candidate& candidate : usable)
        question.candidates.push_back(passkeySummary(candidate));

    const bool asked = ask<std::optional<model::Uuid>>(
            request, options.timeout,
            [this, question](std::function<void(std::optional<model::Uuid>)> done) {
                return m_context.prompter.usePasskey(question, std::move(done));
            },
            [this, request, options, seen](std::optional<model::Uuid> chosen) {
                if (!chosen) {
                    respondPasskeyError(request, Error::PasskeysRequestCanceled);
                    return;
                }
                if (!isAssociated()) {
                    replyError(request, Error::AssociationFailed);
                    return;
                }
                // The choice must still be one the request may use.
                for (const Candidate& candidate : usableCandidates(*m_context.store.database(), options, seen)) {
                    if (candidate.entry->uuid != *chosen)
                        continue;
                    const std::optional<passkey::Credential> credential = readPasskey(*candidate.entry);
                    const std::optional<Value> assertion =
                            credential ? passkey::getAssertion(options, *credential) : std::nullopt;
                    if (!assertion) {
                        respondPasskeyError(request, Error::PasskeysUnknownError);
                        return;
                    }
                    Value params = Value::object();
                    params.insert("response", *assertion);
                    respond(request, std::move(params));
                    return;
                }
                respondPasskeyError(request, Error::PasskeysRequestCanceled);
            },
            [this, request] { respondPasskeyError(request, Error::PasskeysRequestCanceled); });
    if (!asked)
        respondPasskeyError(request, Error::PasskeysRequestCanceled);
}

} // namespace passwords::browser
