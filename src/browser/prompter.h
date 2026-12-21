// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include "base/signal.h"

#include <functional>
#include <optional>
#include <string>
#include <vector>

// The questions the browser integration asks the user. The server never
// releases a secret or changes the database on its own: each of these is
// the user's decision, and the application answers them with its dialogs.
// Every string in a request may come from a browser, a page or the
// database: shown, it goes through displayText() (app/display_text.h).
//
// Every question is asynchronous. `done` is called at most once, on the
// event loop's thread, and may be called before the method returns. The
// handle a method returns withdraws the question when it is reset or
// destroyed: the dialog closes and `done` is not called any more.
namespace passwords::browser {

using PromptHandle = cutefish::base::Subscription;

struct EntrySummary
{
    model::Uuid uuid;
    std::string title;
    std::string userName;
    std::string group;
    bool hasPasskey = false;
};

struct AssociationRequest
{
    std::string databaseName;
    // Names already in use: choosing one of them replaces that browser.
    std::vector<std::string> existingNames;
    // The program connected to the socket, its executable's path, and its
    // parent's name (for the host relay, the browser); empty when unknown.
    // They say who asks, not that it is a browser.
    std::string program;
    std::string parentName;
    // The program is the host relay the manifests name.
    bool isHostRelay = false;
};

struct AssociationDecision
{
    bool accepted = false;
    // What the user calls this browser, unique in the database.
    std::string name;
    // The user confirmed replacing the browser of the same name.
    bool replaceExisting = false;
};

struct AccessRequest
{
    // The name the asking browser was connected under.
    std::string client;
    std::string pageUrl;
    std::string pageHost;
    // The host the form sends to, when it is not the page's.
    std::string formHost;
    bool httpAuth = false;
    std::vector<EntrySummary> entries;
};

struct AccessDecision
{
    // The entries the page may have; the others are refused.
    std::vector<model::Uuid> allowed;
    // Remember the choice for each entry: allowed ones for these hosts,
    // refused ones refused for them.
    bool remember = false;
};

struct SaveRequest
{
    // The name the asking browser was connected under.
    std::string client;
    std::string pageUrl;
    std::string pageHost;
    std::string userName;
    // The entry to change; nullopt for a new entry.
    std::optional<EntrySummary> existing;
    // The group a new entry goes to.
    std::string groupName;
};

struct GroupRequest
{
    // The name the asking browser was connected under.
    std::string client;
    // "Parent/Child": the groups of the path that do not exist yet are made.
    std::string path;
};

struct PasskeyRegistrationRequest
{
    // The name the asking browser was connected under.
    std::string client;
    std::string origin;
    std::string rpId;
    std::string rpName;
    std::string userName;
    std::string userDisplayName;
    // Entries holding a passkey for the same site and user.
    std::vector<EntrySummary> sameUser;
    // The database holds one of the credentials the page excludes: nothing
    // is saved, and the page is told so only once the user has seen this.
    bool excluded = false;
};

struct PasskeyRegistrationDecision
{
    bool accepted = false;
    // An existing entry to hold the passkey, replacing any it has (the
    // user confirmed that); nullopt for a new entry.
    std::optional<model::Uuid> into;
};

struct PasskeyAssertionRequest
{
    // The name the asking browser was connected under.
    std::string client;
    std::string origin;
    std::string rpId;
    std::vector<EntrySummary> candidates;
};

class Prompter
{
public:
    virtual ~Prompter() = default;

    // A browser asks to be connected to the open database.
    virtual PromptHandle associate(const AssociationRequest& request, std::function<void(AssociationDecision)> done) = 0;
    // A page asks for logins the user has not decided about yet.
    virtual PromptHandle allowAccess(const AccessRequest& request, std::function<void(AccessDecision)> done) = 0;
    // A page asks to save a new login or to change an entry's.
    virtual PromptHandle saveLogin(const SaveRequest& request, std::function<void(bool)> done) = 0;
    virtual PromptHandle createGroup(const GroupRequest& request, std::function<void(bool)> done) = 0;
    virtual PromptHandle registerPasskey(const PasskeyRegistrationRequest& request,
                                         std::function<void(PasskeyRegistrationDecision)> done) = 0;
    // The chosen candidate, or nullopt when the user declines.
    virtual PromptHandle usePasskey(const PasskeyAssertionRequest& request,
                                    std::function<void(std::optional<model::Uuid>)> done) = 0;
};

} // namespace passwords::browser
