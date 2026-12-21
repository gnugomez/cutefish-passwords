// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server.h"

#include "secrets/caller.h"
#include "secrets/server_impl.h"

#include <algorithm>
#include <utility>

namespace passwords::secrets {

namespace {

constexpr const char* kLockedText = "The database is locked";

std::string savedLaterText(const std::string& reason)
{
    return "The change was not saved: " + reason + ". It is kept and written with the next save.";
}

} // namespace

Server::Impl::Impl(Store& store, Prompter& prompter, dbus::Connection* bus, ServerOptions options,
                   cutefish::base::EventLoop* loop)
    : store(store)
    , prompter(prompter)
    , bus(bus)
    , options(std::move(options))
    , loop(loop ? loop : cutefish::base::EventLoop::current())
    , knownUnlocked(store.isUnlocked())
{
    if (!this->options.identify) {
        identifier = std::make_unique<CallerIdentifier>(bus, this->options.programRules, this->loop);
        this->options.identify = [identifier = identifier.get()](const std::string& name,
                                                                 std::function<void(Caller)> done) {
            identifier->identify(name, std::move(done));
            return dbus::PendingCall{};
        };
    }
    subscriptions.push_back(store.lockStateChanged.connect([this](bool unlocked) { lockStateChanged(unlocked); }));
    subscriptions.push_back(store.changed.connect([this] {
        if (published)
            rescan();
    }));
    subscriptions.push_back(store.writeStateChanged.connect([this] { writeStateChanged(); }));
}

Server::Impl::~Impl()
{
    *alive = false;
    subscriptions.clear();
    unlockPrompt.reset();
    accessPrompt.reset();
    accessAsks.clear();
    identifier.reset();
    identities.clear();
    std::vector<AccessWait> accessCalls = std::move(accessWaits);
    accessWaits.clear();
    for (AccessWait& call : accessCalls)
        call.finish(false);
    std::vector<WaitingCall> calls = std::move(waiting);
    waiting.clear();
    for (WaitingCall& call : calls) {
        if (call.finish)
            call.finish(std::string("The provider stopped"));
    }
    std::vector<PortalRequest> requests = std::move(portalRequests);
    portalRequests.clear();
    for (PortalRequest& request : requests)
        request.call->reply(uint32_t(2), dbus::VariantMap{});
    portalWatch = {};
    std::vector<std::shared_ptr<dbus::MethodCall>> unverified = std::move(unverifiedPortalCalls);
    unverifiedPortalCalls.clear();
    for (const std::shared_ptr<dbus::MethodCall>& call : unverified)
        call->replyError(protocol::errors::Failed, "The provider stopped");
    portalObject.reset();
    prompts.clear();
    sessions.clear();
    items.clear();
    collectionObjects.clear();
    serviceObject.reset();
    if (bus && !ownedName.empty())
        bus->releaseName(ownedName);
}

void Server::Impl::post(std::function<void()> task)
{
    std::weak_ptr<bool> token = alive;
    loop->post([token, task = std::move(task)] {
        if (!token.expired())
            task();
    });
}

bool Server::Impl::trackClient(const std::string& name)
{
    if (name.empty())
        return false;
    if (clients.contains(name))
        return true;
    clients[name];
    std::weak_ptr<bool> token = alive;
    dbus::NameWatch watch = bus->watchName(name, [this, token, name](const std::string& owner) {
        if (!owner.empty() || token.expired())
            return;
        // Not from within the watch's own callback, which may come while
        // the client is still being added.
        post([this, name] { clientGone(name); });
    });
    const auto found = clients.find(name);
    if (found != clients.end())
        found->second.watch = std::move(watch);
    return true;
}

void Server::Impl::clientGone(const std::string& name)
{
    if (!clients.erase(name))
        return;
    std::erase_if(sessions, [&name](const auto& session) { return session.second.owner == name; });
    for (auto it = prompts.begin(); it != prompts.end();) {
        if (it->second.owner == name) {
            cancelWaiter(it->second.waiter);
            it = prompts.erase(it);
        } else {
            ++it;
        }
    }
    std::vector<WaitingCall> dropped;
    for (auto it = waiting.begin(); it != waiting.end();) {
        if (it->owner == name) {
            cancelWaiter(it->waiter);
            dropped.push_back(std::move(*it));
            it = waiting.erase(it);
        } else {
            ++it;
        }
    }
    std::erase_if(waiters, [&name](const Waiter& waiter) { return waiter.owner == name; });
    dropPortalRequests(name);
    forgetConnection(name);
    withdrawUnlockIfUnwanted();
    // The card was waiting to name the program that went: the next one.
    if (asking && shownRound != unlockRound)
        showUnlock();
}

size_t Server::Impl::countOwned(const std::string& owner) const
{
    size_t count = 0;
    for (const WaitingCall& call : waiting)
        count += call.owner == owner;
    return count;
}

uint64_t Server::Impl::requestUnlock(const std::string& owner, std::function<void(bool)> done, std::string appId)
{
    if (store.isUnlocked()) {
        done(true);
        return 0;
    }
    if (quiet) {
        done(false);
        return 0;
    }
    const uint64_t id = nextWaiter++;
    waiters.push_back(Waiter{id, owner, std::move(done), std::move(appId)});
    if (!asking)
        showUnlock();
    return id;
}

void Server::Impl::cancelWaiter(uint64_t id)
{
    if (id != 0)
        std::erase_if(waiters, [id](const Waiter& waiter) { return waiter.id == id; });
}

void Server::Impl::showUnlock()
{
    if (waiters.empty())
        return;
    asking = true;
    const uint64_t round = ++unlockRound;
    const std::string first = waiters.front().owner;
    const std::string appId = waiters.front().appId;
    withCaller(first, [this, appId, round](const Caller& caller) {
        if (round != unlockRound || !asking || store.isUnlocked())
            return;
        shownRound = round;
        std::weak_ptr<bool> token = alive;
        PromptHandle handle = prompter.unlock(UnlockRequest{caller, appId}, [this, token](bool unlocked) {
            if (token.expired())
                return;
            // Answered from within unlock() itself when it returns at once.
            post([this, unlocked] { unlockAnswered(unlocked); });
        });
        if (asking && round == unlockRound)
            unlockPrompt = std::move(handle);
    });
}

void Server::Impl::withdrawUnlockIfUnwanted()
{
    if (!asking || !waiters.empty())
        return;
    // Nobody to answer: no quiet time, as the user dismissed nothing.
    asking = false;
    ++unlockRound;
    unlockPrompt.reset();
}

void Server::Impl::unlockAnswered(bool unlocked)
{
    if (!asking)
        return;
    asking = false;
    ++unlockRound;
    unlockPrompt.reset();
    if (unlocked && store.isUnlocked()) {
        resolveWaiters(true);
        return;
    }
    quiet = true;
    quietTimer = options.timers();
    quietTimer->onTimeout = [this] { quiet = false; };
    quietTimer->start(options.quietAfterDismiss);
    resolveWaiters(false);
}

void Server::Impl::resolveWaiters(bool unlocked)
{
    std::vector<Waiter> answered = std::move(waiters);
    waiters.clear();
    for (Waiter& waiter : answered)
        waiter.done(unlocked);
}

void Server::Impl::lockStateChanged(bool unlocked)
{
    if (unlocked == knownUnlocked)
        return;
    knownUnlocked = unlocked;
    if (published) {
        if (unlocked)
            rescan(false);
        else
            dropItems();
        emitCollectionProperties({"Locked", "Items"});
        if (serviceObject && !collectionObjects.empty())
            serviceObject->emitSignal("CollectionChanged", dbus::ObjectPath{collectionObjects.front()->path()});
    }
    if (!unlocked) {
        grants.clear();
        endAccessQuestions();
    }
    if (unlocked) {
        quiet = false;
        quietTimer.reset();
        if (asking) {
            asking = false;
            ++unlockRound;
            unlockPrompt.reset();
        }
        resolveWaiters(true);
    }
}

bool Server::Impl::waitForUnlock(dbus::MethodCall& call, std::function<void(dbus::MethodCall&)> answer)
{
    const std::string owner = call.message().sender();
    if (countOwned(owner) >= options.maxWaitingCalls) {
        call.replyError(protocol::errors::Failed, "Too many calls waiting");
        return false;
    }
    trackClient(owner);
    const uint64_t id = nextWaiting++;
    auto held = std::make_shared<dbus::MethodCall>(call);
    WaitingCall entry;
    entry.id = id;
    entry.owner = owner;
    entry.finish = [held, answer = std::move(answer)](const std::optional<std::string>& failure) {
        if (failure)
            held->replyError(protocol::errors::IsLocked, *failure);
        else
            answer(*held);
    };
    entry.timer = options.timers();
    entry.timer->onTimeout = [this, id] { finishWaiting(id, std::string(kLockedText)); };
    entry.timer->start(options.lookupWait);
    waiting.push_back(std::move(entry));

    const uint64_t waiter = requestUnlock(owner, [this, id](bool unlocked) {
        finishWaiting(id, unlocked ? std::nullopt : std::optional<std::string>(kLockedText));
    });
    for (WaitingCall& existing : waiting) {
        if (existing.id == id)
            existing.waiter = waiter;
    }
    return true;
}

void Server::Impl::afterWrite(dbus::MethodCall& call, std::function<void(dbus::MethodCall&)> success)
{
    auto held = std::make_shared<dbus::MethodCall>(call);
    afterWrite(call.message().sender(), [held, success = std::move(success)](const std::optional<std::string>& failure) {
        if (failure)
            held->replyError(protocol::errors::Failed, savedLaterText(*failure));
        else
            success(*held);
    });
}

void Server::Impl::afterWrite(const std::string& owner, std::function<void(const std::optional<std::string>&)> finish)
{
    const WriteState state = store.writeState();
    if (!options.waitForSave || state.kind == WriteState::Kind::Saved) {
        finish(std::nullopt);
        return;
    }
    const uint64_t id = nextWaiting++;
    WaitingCall entry;
    entry.id = id;
    entry.owner = owner;
    entry.forSave = true;
    entry.finish = std::move(finish);
    entry.timer = options.timers();
    entry.timer->onTimeout = [this, id] { finishWaiting(id, std::string("the file was not written in time")); };
    entry.timer->start(options.saveWait);
    waiting.push_back(std::move(entry));
    if (state.kind == WriteState::Kind::Failed)
        store.retryWrite();
}

void Server::Impl::writeStateChanged()
{
    const WriteState state = store.writeState();
    if (state.kind == WriteState::Kind::Pending)
        return;
    std::vector<uint64_t> ids;
    for (const WaitingCall& call : waiting) {
        if (call.forSave)
            ids.push_back(call.id);
    }
    const std::optional<std::string> failure = state.kind == WriteState::Kind::Failed
                                                   ? std::optional<std::string>(state.detail.empty() ? "saving failed"
                                                                                                     : state.detail)
                                                   : std::nullopt;
    for (const uint64_t id : ids)
        finishWaiting(id, failure);
}

void Server::Impl::finishWaiting(uint64_t id, const std::optional<std::string>& failure)
{
    const auto found = std::find_if(waiting.begin(), waiting.end(), [id](const WaitingCall& call) { return call.id == id; });
    if (found == waiting.end())
        return;
    WaitingCall call = std::move(*found);
    waiting.erase(found);
    cancelWaiter(call.waiter);
    if (call.timer)
        call.timer->stop();
    if (call.finish)
        call.finish(failure);
}

Server::Server(Store& store, Prompter& prompter, dbus::Connection* bus, ServerOptions options,
               cutefish::base::EventLoop* loop)
    : d(std::make_unique<Impl>(store, prompter, bus, std::move(options), loop))
{
}

Server::~Server() = default;

bool Server::publish()
{
    if (!d->bus)
        return false;
    if (d->published)
        return true;
    if (!d->publishService() || !d->publishCollection() || (d->options.servePortal && !d->publishPortal())) {
        d->portalWatch = {};
        d->portalObject.reset();
        d->collectionObjects.clear();
        d->serviceObject.reset();
        return false;
    }
    d->published = true;
    d->knownUnlocked = d->store.isUnlocked();
    if (d->knownUnlocked)
        d->rescan(false);
    return true;
}

Server::Claim Server::claim(const std::string& name, bool replace)
{
    if (!d->bus || !d->published)
        return Claim::Failed;
    const std::string wanted = name.empty() ? std::string(protocol::BusName) : name;
    uint32_t flags = dbus::Connection::DoNotQueue;
    if (replace)
        flags |= dbus::Connection::ReplaceExisting;
    if (!d->bus->requestName(wanted, flags))
        return Claim::Taken;
    d->ownedName = wanted;
    return Claim::Owned;
}

std::string Server::nameOwner(const std::string& name) const
{
    if (!d->bus)
        return {};
    dbus::Message call = d->bus->newMethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                               "GetNameOwner");
    call.append(name.empty() ? std::string(protocol::BusName) : name);
    return d->bus->call(call).value<std::string>().value_or(std::string());
}

void Server::release()
{
    if (d->bus && !d->ownedName.empty())
        d->bus->releaseName(d->ownedName);
    d->ownedName.clear();
}

std::string Server::collectionPath() const
{
    return protocol::CollectionPrefix + d->options.collectionId;
}

size_t Server::clientCount() const
{
    return d->clients.size();
}

size_t Server::sessionCount() const
{
    return d->sessions.size();
}

size_t Server::sessionsOpened(bool encrypted) const
{
    return encrypted ? d->encryptedOpened : d->plainOpened;
}

size_t Server::promptCount() const
{
    return d->prompts.size();
}

size_t Server::waitingCallCount() const
{
    return d->waiting.size() + d->accessWaits.size();
}

bool Server::isAskingToUnlock() const
{
    return d->asking;
}

size_t Server::portalRequestCount() const
{
    return d->portalRequests.size();
}

} // namespace passwords::secrets
