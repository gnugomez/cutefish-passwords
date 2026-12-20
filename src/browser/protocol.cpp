// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/protocol.h"

#include <algorithm>
#include <unordered_set>
#include <vector>

using cutefish::base::json::Value;

namespace passwords::browser::protocol {

std::string_view errorMessage(Error error)
{
    switch (error) {
    case Error::DatabaseNotOpened:
        return "Database not opened";
    case Error::DatabaseHashNotReceived:
        return "Database hash not available";
    case Error::ClientPublicKeyNotReceived:
        return "Client public key not received";
    case Error::CannotDecryptMessage:
        return "Cannot decrypt message";
    case Error::TimeoutOrNotConnected:
        return "Timeout or not connected";
    case Error::ActionCancelledOrDenied:
        return "Action cancelled or denied";
    case Error::CannotEncryptMessage:
        return "Message encryption failed";
    case Error::AssociationFailed:
        return "Association failed, try again";
    case Error::KeyChangeFailed:
        return "Key change was not successful";
    case Error::EncryptionKeyUnrecognized:
        return "Encryption key is not recognized";
    case Error::NoSavedDatabasesFound:
        return "No saved databases found";
    case Error::IncorrectAction:
        return "Incorrect action";
    case Error::EmptyMessageReceived:
        return "Empty message received";
    case Error::NoUrlProvided:
        return "No URL provided";
    case Error::NoLoginsFound:
        return "No logins found";
    case Error::NoGroupsFound:
        return "No groups found";
    case Error::CannotCreateNewGroup:
        return "Cannot create new group";
    case Error::NoValidUuidProvided:
        return "No valid UUID provided";
    case Error::AccessToAllEntriesDenied:
        return "Access to all entries is denied";
    case Error::PasskeysAttestationNotSupported:
        return "Attestation not supported";
    case Error::PasskeysCredentialIsExcluded:
        return "Credential is excluded";
    case Error::PasskeysRequestCanceled:
        return "Passkeys request canceled";
    case Error::PasskeysInvalidUserVerification:
        return "Invalid user verification";
    case Error::PasskeysEmptyPublicKey:
        return "Empty public key";
    case Error::PasskeysInvalidUrlProvided:
        return "Invalid URL provided";
    case Error::PasskeysOriginNotAllowed:
        return "Origin is empty or not allowed";
    case Error::PasskeysDomainIsNotValid:
        return "Effective domain is not a valid domain";
    case Error::PasskeysDomainRpIdMismatch:
        return "Origin and RP ID do not match";
    case Error::PasskeysNoSupportedAlgorithms:
        return "No supported algorithms were provided";
    case Error::PasskeysWaitForLifetimer:
        return "Wait for timer to expire";
    case Error::PasskeysUnknownError:
        return "Unknown passkeys error";
    case Error::PasskeysInvalidChallenge:
        return "Challenge is shorter than required minimum length";
    case Error::PasskeysInvalidUserId:
        return "user.id does not match the required length";
    case Error::CannotUseReferences:
        return "Username or password cannot contain references";
    }
    return "Unknown error";
}

Value errorReply(std::string_view action, Error error, std::string_view requestId)
{
    Value reply = Value::object();
    reply.insert("action", std::string(action));
    reply.insert("errorCode", std::to_string(int(error)));
    reply.insert("error", std::string(errorMessage(error)));
    if (!requestId.empty())
        reply.insert("requestID", std::string(requestId));
    return reply;
}

Value notification(std::string_view action)
{
    Value message = Value::object();
    message.insert("action", std::string(action));
    return message;
}

// Whether the text nests objects and arrays at most `maxDepth` deep and
// repeats no member name within an object. Done on the text, before the
// recursive parser sees it and before it folds repeated names into one.
static bool isAcceptableShape(std::string_view text, int maxDepth)
{
    struct Level
    {
        bool isObject = false;
        bool expectsName = false;
        std::unordered_set<std::string> names;
    };
    std::vector<Level> levels;
    bool sawContainer = false;
    size_t i = 0;
    while (i < text.size()) {
        const char c = text[i];
        if (c == '"') {
            const size_t start = i++;
            bool escaped = false;
            while (i < text.size() && (escaped || text[i] != '"')) {
                escaped = !escaped && text[i] == '\\';
                ++i;
            }
            if (i >= text.size())
                return false;
            ++i;
            if (!levels.empty() && levels.back().isObject && levels.back().expectsName) {
                const std::optional<Value> name = Value::parse(text.substr(start, i - start));
                if (!name || !name->isString() || !levels.back().names.insert(name->toString()).second)
                    return false;
                levels.back().expectsName = false;
            }
            continue;
        }
        if (c == '{' || c == '[') {
            if (int(levels.size()) >= maxDepth)
                return false;
            levels.push_back({c == '{', c == '{', {}});
            sawContainer = true;
        } else if (c == '}' || c == ']') {
            if (levels.empty() || levels.back().isObject != (c == '}'))
                return false;
            levels.pop_back();
        } else if (c == ',' && !levels.empty() && levels.back().isObject) {
            levels.back().expectsName = true;
        }
        ++i;
    }
    return levels.empty() && sawContainer;
}

std::optional<Value> parseObject(std::string_view text, int maxDepth)
{
    if (!isAcceptableShape(text, maxDepth))
        return std::nullopt;
    std::optional<Value> value = Value::parse(text);
    if (!value || !value->isObject())
        return std::nullopt;
    return value;
}

std::string stringMember(const Value& object, std::string_view key)
{
    return object[key].toString();
}

} // namespace passwords::browser::protocol
