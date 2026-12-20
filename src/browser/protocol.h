// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/json.h"

#include <optional>
#include <string>
#include <string_view>

// The message set of the KeePassXC-Browser native messaging protocol:
// action names, error codes and the shape of replies.
namespace passwords::browser::protocol {

// The desktop program version this implementation answers as. The
// extension enables features by it (passkeys from 2.7.7, a passkey group
// from 2.7.10), so it names the release whose message set this follows.
inline constexpr std::string_view kVersion = "2.8.0";

// The host name browsers look the manifest up by.
inline constexpr std::string_view kHostName = "org.keepassxc.keepassxc_browser";

namespace actions {
inline constexpr std::string_view Associate = "associate";
inline constexpr std::string_view ChangePublicKeys = "change-public-keys";
inline constexpr std::string_view CreateNewGroup = "create-new-group";
inline constexpr std::string_view DatabaseLocked = "database-locked";
inline constexpr std::string_view DatabaseUnlocked = "database-unlocked";
inline constexpr std::string_view DeleteEntry = "delete-entry";
inline constexpr std::string_view GeneratePassword = "generate-password";
inline constexpr std::string_view GetDatabaseEntries = "get-database-entries";
inline constexpr std::string_view GetDatabaseGroups = "get-database-groups";
inline constexpr std::string_view GetDatabaseHash = "get-databasehash";
inline constexpr std::string_view GetLogins = "get-logins";
inline constexpr std::string_view GetTotp = "get-totp";
inline constexpr std::string_view LockDatabase = "lock-database";
inline constexpr std::string_view PasskeysGet = "passkeys-get";
inline constexpr std::string_view PasskeysRegister = "passkeys-register";
inline constexpr std::string_view RequestAutotype = "request-autotype";
inline constexpr std::string_view SetLogin = "set-login";
inline constexpr std::string_view TestAssociate = "test-associate";
} // namespace actions

enum class Error {
    DatabaseNotOpened = 1,
    DatabaseHashNotReceived = 2,
    ClientPublicKeyNotReceived = 3,
    CannotDecryptMessage = 4,
    TimeoutOrNotConnected = 5,
    ActionCancelledOrDenied = 6,
    CannotEncryptMessage = 7,
    AssociationFailed = 8,
    KeyChangeFailed = 9,
    EncryptionKeyUnrecognized = 10,
    NoSavedDatabasesFound = 11,
    IncorrectAction = 12,
    EmptyMessageReceived = 13,
    NoUrlProvided = 14,
    NoLoginsFound = 15,
    NoGroupsFound = 16,
    CannotCreateNewGroup = 17,
    NoValidUuidProvided = 18,
    AccessToAllEntriesDenied = 19,
    PasskeysAttestationNotSupported = 20,
    PasskeysCredentialIsExcluded = 21,
    PasskeysRequestCanceled = 22,
    PasskeysInvalidUserVerification = 23,
    PasskeysEmptyPublicKey = 24,
    PasskeysInvalidUrlProvided = 25,
    PasskeysOriginNotAllowed = 26,
    PasskeysDomainIsNotValid = 27,
    PasskeysDomainRpIdMismatch = 28,
    PasskeysNoSupportedAlgorithms = 29,
    PasskeysWaitForLifetimer = 30,
    PasskeysUnknownError = 31,
    PasskeysInvalidChallenge = 32,
    PasskeysInvalidUserId = 33,
    CannotUseReferences = 34,
};

// In English, as the extension shows it when it has no text of its own.
std::string_view errorMessage(Error error);

// {"action", "errorCode": "<n>", "error"}, plus "requestID" when given.
// Sent unencrypted: it carries nothing but the code.
cutefish::base::json::Value errorReply(std::string_view action, Error error, std::string_view requestId = {});

// A pushed notification: {"action": <action>}.
cutefish::base::json::Value notification(std::string_view action);

// Parses one message: an object, at most `maxDepth` levels deep, without a
// member named twice at any level. Nullopt otherwise.
std::optional<cutefish::base::json::Value> parseObject(std::string_view text, int maxDepth = 16);

// The member as a string; empty when it is missing or not a string.
std::string stringMember(const cutefish::base::json::Value& object, std::string_view key);

} // namespace passwords::browser::protocol
