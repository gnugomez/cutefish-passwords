// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server_impl.h"

#include "secrets/access.h"

#include <algorithm>
#include <set>
#include <systemd/sd-bus.h>

namespace passwords::secrets {

void Server::Impl::withCaller(const std::string& owner, std::function<void(const Caller&)> then)
{
    if (const auto found = identities.find(owner); found != identities.end()) {
        if (found->second.ready) {
            then(found->second.caller);
            return;
        }
        found->second.waiting.push_back(std::move(then));
        return;
    }
    trackClient(owner);
    Identity& identity = identities[owner];
    identity.waiting.push_back(std::move(then));
    std::weak_ptr<bool> token = alive;
    dbus::PendingCall call = options.identify(owner, [this, token, owner](Caller caller) {
        if (token.expired())
            return;
        // identify() may answer before it returns: the rest on the next turn.
        post([this, owner, caller = std::move(caller)] {
            const auto found = identities.find(owner);
            if (found == identities.end() || found->second.ready)
                return;
            found->second.ready = true;
            found->second.caller = caller;
            std::vector<std::function<void(const Caller&)>> waiting = std::move(found->second.waiting);
            found->second.waiting.clear();
            for (const auto& then : waiting)
                then(caller);
        });
    });
    if (const auto found = identities.find(owner); found != identities.end() && !found->second.ready)
        found->second.call = std::move(call);
}

const Caller* Server::Impl::knownCaller(const std::string& owner) const
{
    const auto found = identities.find(owner);
    return found != identities.end() && found->second.ready ? &found->second.caller : nullptr;
}

std::string Server::Impl::currentSender() const
{
    if (!bus || !bus->bus())
        return {};
    sd_bus_message* message = sd_bus_get_current_message(bus->bus());
    const char* sender = message ? sd_bus_message_get_sender(message) : nullptr;
    return sender ? std::string(sender) : std::string();
}

std::string Server::Impl::whoIs(const std::string& owner, const Caller& caller) const
{
    const std::string key = programKey(caller.program);
    return key.empty() ? "connection " + owner : key;
}

bool Server::Impl::mayUse(const std::string& owner, const model::Uuid& uuid) const
{
    const std::optional<StoredEntry> stored = store.entry(uuid);
    if (!stored)
        return false;
    if (!options.askBeforeAccess)
        return true;
    if (const auto grant = grants.find({owner, uuid}); grant != grants.end() && grant->second > options.clock())
        return true;
    const Caller* caller = knownCaller(owner);
    return caller && isAllowed(*stored->entry, caller->program);
}

std::vector<model::Uuid> Server::Impl::lacking(const std::string& owner, const std::vector<model::Uuid>& uuids) const
{
    std::vector<model::Uuid> result;
    for (const model::Uuid& uuid : uuids) {
        if (store.entry(uuid) && !mayUse(owner, uuid) && std::find(result.begin(), result.end(), uuid) == result.end())
            result.push_back(uuid);
    }
    return result;
}

bool Server::Impl::recentlyDenied(const std::string& who, const model::Uuid& uuid) const
{
    const auto found = denials.find({who, uuid});
    return found != denials.end() && found->second > options.clock();
}

void Server::Impl::requestAccess(const std::string& owner, Purpose purpose, const std::vector<model::Uuid>& uuids,
                                 std::function<void()> done)
{
    const Caller* caller = knownCaller(owner);
    std::vector<model::Uuid> wanted = lacking(owner, uuids);
    if (caller) {
        const std::string who = whoIs(owner, *caller);
        std::erase_if(wanted, [this, &who](const model::Uuid& uuid) { return recentlyDenied(who, uuid); });
    }
    if (!caller || wanted.empty() || !store.isUnlocked()) {
        done();
        return;
    }
    const std::string who = whoIs(owner, *caller);
    for (AccessAsk& ask : accessAsks) {
        if (ask.who != who || ask.purpose != purpose)
            continue;
        const bool covered = std::all_of(wanted.begin(), wanted.end(), [&ask](const model::Uuid& uuid) {
            return std::find(ask.items.begin(), ask.items.end(), uuid) != ask.items.end();
        });
        if (ask.showing && !covered)
            continue;
        for (const model::Uuid& uuid : wanted) {
            if (std::find(ask.items.begin(), ask.items.end(), uuid) == ask.items.end())
                ask.items.push_back(uuid);
        }
        ask.owners.insert(owner);
        ask.done.push_back(std::move(done));
        return;
    }
    AccessAsk ask;
    ask.id = nextAccessAsk++;
    ask.who = who;
    ask.caller = *caller;
    ask.purpose = purpose;
    ask.items = std::move(wanted);
    ask.owners.insert(owner);
    ask.done.push_back(std::move(done));
    accessAsks.push_back(std::move(ask));
    showNextAccess();
}

void Server::Impl::showNextAccess()
{
    while (!accessAsks.empty() && !accessAsks.front().showing) {
        if (!store.isUnlocked())
            return;
        AccessAsk& ask = accessAsks.front();
        // Others may have answered meanwhile: ask only about what is left.
        std::vector<model::Uuid> left;
        for (const model::Uuid& uuid : ask.items) {
            const bool needed = std::any_of(ask.owners.begin(), ask.owners.end(), [this, &uuid](const std::string& owner) {
                return store.entry(uuid) && !mayUse(owner, uuid);
            });
            if (needed && !recentlyDenied(ask.who, uuid))
                left.push_back(uuid);
        }
        if (left.empty()) {
            std::vector<std::function<void()>> done = std::move(ask.done);
            accessAsks.pop_front();
            for (const auto& callback : done)
                callback();
            continue;
        }
        ask.items = left;
        ask.showing = true;
        AccessRequest request;
        request.caller = ask.caller;
        request.purpose = ask.purpose;
        for (const model::Uuid& uuid : left) {
            const std::optional<StoredEntry> stored = store.entry(uuid);
            request.items.push_back(AccessRequest::Item{uuid, stored ? labelOf(*stored->entry) : std::string()});
        }
        const uint64_t id = ask.id;
        std::weak_ptr<bool> token = alive;
        PromptHandle handle = prompter.access(request, [this, token, id](AccessDecision decision) {
            if (token.expired())
                return;
            // Answered from within access() itself when it returns at once.
            post([this, id, decision] { accessAnswered(id, decision); });
        });
        if (!accessAsks.empty() && accessAsks.front().id == id && accessAsks.front().showing)
            accessPrompt = std::move(handle);
        return;
    }
}

void Server::Impl::accessAnswered(uint64_t id, AccessDecision decision)
{
    if (accessAsks.empty() || accessAsks.front().id != id || !accessAsks.front().showing)
        return;
    AccessAsk ask = std::move(accessAsks.front());
    accessAsks.pop_front();
    accessPrompt.reset();
    const Clock::time_point now = options.clock();
    const bool known = !programKey(ask.caller.program).empty();
    // Kept in the list: no grace besides, so taking it out of the list
    // takes effect at once.
    std::set<model::Uuid> listed;
    if (decision == AccessDecision::AlwaysAllow && known) {
        for (const model::Uuid& uuid : ask.items) {
            const std::optional<StoredEntry> stored = store.entry(uuid);
            if (!stored)
                continue;
            const auto change = accessWith(*stored->entry, ask.caller.program);
            if (change ? store.setEntryCustomData(uuid, AccessKey, *change)
                       : isAllowed(*stored->entry, ask.caller.program))
                listed.insert(uuid);
        }
    }
    if (decision != AccessDecision::Deny) {
        // What an unreadable list or an unknown program cannot keep.
        for (const std::string& owner : ask.owners) {
            for (const model::Uuid& uuid : ask.items) {
                if (!listed.contains(uuid))
                    grants[{owner, uuid}] = now + options.allowOnceGrace;
            }
        }
    } else {
        for (const model::Uuid& uuid : ask.items)
            denials[{ask.who, uuid}] = now + options.quietAfterDeny;
    }
    std::erase_if(grants, [now](const auto& grant) { return grant.second <= now; });
    std::erase_if(denials, [now](const auto& denial) { return denial.second <= now; });
    for (const auto& callback : ask.done)
        callback();
    post([this] { showNextAccess(); });
}

void Server::Impl::holdForAccess(dbus::MethodCall& call, Purpose purpose, const std::vector<model::Uuid>& uuids,
                                 std::function<void(dbus::MethodCall&)> answer,
                                 std::function<void(dbus::MethodCall&)> unanswered)
{
    const std::string owner = call.message().sender();
    size_t owned = 0;
    for (const AccessWait& wait : accessWaits)
        owned += wait.owner == owner;
    if (owned >= options.maxWaitingCalls) {
        call.replyError(protocol::errors::Failed, "Too many calls waiting");
        return;
    }
    auto held = std::make_shared<dbus::MethodCall>(call);
    const uint64_t id = nextAccessWait++;
    AccessWait wait;
    wait.id = id;
    wait.owner = owner;
    wait.finish = [held, answer = std::move(answer), unanswered = std::move(unanswered)](bool answered) {
        if (answered)
            answer(*held);
        else
            unanswered(*held);
    };
    wait.timer = options.timers();
    wait.timer->onTimeout = [this, id] { finishAccessWait(id, false); };
    wait.timer->start(options.accessWait);
    accessWaits.push_back(std::move(wait));
    requestAccess(owner, purpose, uuids, [this, id] { finishAccessWait(id, true); });
}

void Server::Impl::finishAccessWait(uint64_t id, bool answered)
{
    const auto found = std::find_if(accessWaits.begin(), accessWaits.end(),
                                    [id](const AccessWait& wait) { return wait.id == id; });
    if (found == accessWaits.end())
        return;
    AccessWait wait = std::move(*found);
    accessWaits.erase(found);
    if (wait.timer)
        wait.timer->stop();
    wait.finish(answered);
}

void Server::Impl::forgetConnection(const std::string& owner)
{
    identities.erase(owner);
    std::erase_if(grants, [&owner](const auto& grant) { return grant.first.first == owner; });
    std::erase_if(accessWaits, [&owner](const AccessWait& wait) { return wait.owner == owner; });
    bool withdrawn = false;
    for (auto it = accessAsks.begin(); it != accessAsks.end();) {
        it->owners.erase(owner);
        // A known program's card stays for its next call; an unknown one's
        // answer could never count again.
        const bool unknown = programKey(it->caller.program).empty();
        if (it->owners.empty() && (!it->showing || unknown)) {
            withdrawn = withdrawn || it->showing;
            it = accessAsks.erase(it);
        } else {
            ++it;
        }
    }
    if (withdrawn) {
        accessPrompt.reset();
        post([this] { showNextAccess(); });
    }
}

void Server::Impl::endAccessQuestions()
{
    accessPrompt.reset();
    std::deque<AccessAsk> asks = std::move(accessAsks);
    accessAsks.clear();
    for (const AccessAsk& ask : asks) {
        for (const auto& callback : ask.done)
            callback();
    }
}

void Server::Impl::replySearch(std::shared_ptr<dbus::MethodCall> call, const protocol::Attributes& query)
{
    if (!options.askBeforeAccess) {
        call->reply(search(query), protocol::Paths{});
        return;
    }
    const std::string owner = call->message().sender();
    withCaller(owner, [this, call, query, owner](const Caller&) {
        protocol::Paths unlocked;
        protocol::Paths locked;
        for (const dbus::ObjectPath& path : search(query)) {
            const std::optional<model::Uuid> uuid = uuidOfItemPath(path.path);
            (uuid && mayUse(owner, *uuid) ? unlocked : locked).push_back(path);
        }
        call->reply(unlocked, locked);
    });
}

void Server::setAskBeforeAccess(bool ask)
{
    if (d->options.askBeforeAccess == ask)
        return;
    d->options.askBeforeAccess = ask;
    if (!ask)
        d->endAccessQuestions();
}

bool Server::isAskingForAccess() const
{
    return !d->accessAsks.empty() && d->accessAsks.front().showing;
}

size_t Server::accessQueueLength() const
{
    return d->accessAsks.size();
}

} // namespace passwords::secrets
