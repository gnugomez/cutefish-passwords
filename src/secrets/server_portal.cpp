// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/server_impl.h"

#include "app/wipe.h"

#include "base/file.h"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace passwords::secrets {

namespace {

constexpr uint32_t kDone = 0;
constexpr uint32_t kCancelled = 1;
constexpr uint32_t kFailed = 2;
constexpr size_t kSecretSize = 64;
constexpr uint32_t kPortalVersion = 1;

// Writes what fits now; a full pipe or socket (EAGAIN) is a failure, as
// is a reader that went (EPIPE, never a signal).
bool writeNow(int fd, const std::string& bytes, bool socket)
{
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t count =
            socket ? ::send(fd, bytes.data() + written, bytes.size() - written, MSG_DONTWAIT | MSG_NOSIGNAL)
                   : cutefish::base::file::writeWithoutSigpipe(fd, bytes.data() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        written += size_t(count);
    }
    return true;
}

// The app's descriptor is "writable" and nothing more (the portal's
// specification); the app chose it, so writing must not wait on it: a
// sandboxed app could otherwise stop the event loop with a pipe it never
// reads.
bool writeSecret(int fd, const std::string& bytes)
{
    if (fd < 0 || bytes.size() > kMaxSecretSize)
        return false;
    struct stat status{};
    if (::fstat(fd, &status) != 0)
        return false;
    if (S_ISSOCK(status.st_mode))
        return writeNow(fd, bytes, true);
    if (S_ISFIFO(status.st_mode)) {
        // A description of our own, non-blocking without touching the
        // app's.
        const std::string self = "/proc/self/fd/" + std::to_string(fd);
        const int own = ::open(self.c_str(), O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (own < 0)
            return false;
        const bool written = writeNow(own, bytes, false);
        ::close(own);
        return written;
    }
    // Anything else shares its file status flags with the app: non-blocking
    // for the write, then as it was. A regular file ignores the flag.
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return false;
    const bool written = writeNow(fd, bytes, false);
    ::fcntl(fd, F_SETFL, flags);
    return written;
}

} // namespace

bool Server::Impl::publishPortal()
{
    portalObject = std::make_unique<dbus::Object>(bus, protocol::PortalPath, protocol::PortalSecretInterface);
    portalObject->addMethod("RetrieveSecret", "osha{sv}", "ua{sv}",
                            [this](dbus::MethodCall& call) { retrieveSecret(call); },
                            dbus::ArgumentNames{{"handle", "app_id", "fd", "options"}, {"response", "results"}});
    portalObject->addProperty("version", [] { return kPortalVersion; });
    if (!portalObject->publish())
        return false;
    std::weak_ptr<bool> token = alive;
    portalWatch = bus->watchName(protocol::PortalFrontendName, [this, token](const std::string& owner) {
        if (token.expired())
            return;
        // At once, so that a call the new owner sends next is checked
        // against it; held calls are answered on the next turn.
        portalOwner = owner;
        post([this] { portalOwnerChanged(*portalOwner); });
    });
    return true;
}

void Server::Impl::portalOwnerChanged(const std::string&)
{
    std::vector<std::shared_ptr<dbus::MethodCall>> held = std::move(unverifiedPortalCalls);
    unverifiedPortalCalls.clear();
    for (const std::shared_ptr<dbus::MethodCall>& call : held)
        retrieveSecret(*call);
}

void Server::Impl::retrieveSecret(dbus::MethodCall& call)
{
    // Any process on the bus can call here; only the desktop portal knows
    // which sandboxed app is asking, so only its answer counts. Refused
    // before anything is asked or made.
    const std::string sender = call.message().sender();
    if (!portalOwner) {
        if (unverifiedPortalCalls.size() >= options.maxWaitingCalls) {
            call.replyError(protocol::errors::Failed, "Too many calls waiting");
            return;
        }
        unverifiedPortalCalls.push_back(std::make_shared<dbus::MethodCall>(call));
        return;
    }
    if (sender.empty() || sender != *portalOwner) {
        call.replyError(protocol::errors::AccessDenied, "Only the desktop portal may ask for an app's secret");
        return;
    }
    dbus::ObjectPath handle;
    std::string appId;
    dbus::UnixFd fd;
    dbus::VariantMap portalOptions;
    if (!call.read(handle, appId, fd, portalOptions) || !fd.isValid()) {
        call.replyError(protocol::errors::InvalidArgs, "Expected a request, an app id, a descriptor and options");
        return;
    }
    if (appId.empty()) {
        call.reply(kFailed, dbus::VariantMap{});
        return;
    }
    const std::string& owner = sender;
    size_t owned = 0;
    for (const PortalRequest& request : portalRequests)
        owned += request.owner == owner;
    if (owned >= options.maxWaitingCalls) {
        call.reply(kFailed, dbus::VariantMap{});
        return;
    }
    trackClient(owner);

    const uint64_t id = nextPortalRequest++;
    PortalRequest request;
    request.id = id;
    request.owner = owner;
    request.appId = appId;
    request.call = std::make_shared<dbus::MethodCall>(call);
    request.fd = fd;
    // The portal closes the request when the app goes away; a handle
    // outside the portal's own namespace is not exported, as it could
    // shadow one of the provider's objects.
    if (handle.path.starts_with(protocol::PortalRequestPrefix)) {
        request.object = std::make_unique<dbus::Object>(bus, handle.path, protocol::PortalRequestInterface);
        request.object->addMethod("Close", "", "", [this, id](dbus::MethodCall& close) {
            close.reply();
            post([this, id] {
                finishPortal(id, kCancelled);
                // The app went: a card naming it goes too, unless others wait.
                withdrawUnlockIfUnwanted();
            });
        });
        request.object->publish();
    }
    portalRequests.push_back(std::move(request));

    const uint64_t waiter = requestUnlock(
        owner,
        [this, id](bool unlocked) {
            if (unlocked)
                answerPortal(id);
            else
                finishPortal(id, kCancelled);
        },
        appId);
    for (PortalRequest& existing : portalRequests) {
        if (existing.id == id)
            existing.waiter = waiter;
    }
}

void Server::Impl::answerPortal(uint64_t id)
{
    const auto found = std::find_if(portalRequests.begin(), portalRequests.end(),
                                    [id](const PortalRequest& request) { return request.id == id; });
    if (found == portalRequests.end())
        return;
    found->waiter = 0;
    if (!store.isUnlocked()) {
        finishPortal(id, kCancelled);
        return;
    }
    // The app's own item, by its app_id (secrets/access.h): never asked about.
    const protocol::Attributes query{{protocol::PortalAppIdAttribute, found->appId}};
    for (const StoredEntry& stored : store.entries()) {
        if (!matches(attributesOf(*stored.entry, stored.groupPath), query))
            continue;
        SecretValue secret = secretOf(*stored.entry);
        const bool written = !secret.value.empty() && writeSecret(found->fd.fd(), secret.value);
        app::wipe(secret.value);
        finishPortal(id, written ? kDone : kFailed);
        return;
    }

    const crypto::Bytes random = crypto::randomBytes(kSecretSize);
    SecretValue secret{std::string(random.begin(), random.end()), "application/octet-stream"};
    const protocol::Attributes attributes{{protocol::PortalAppIdAttribute, found->appId},
                                          {protocol::SchemaAttribute, protocol::PortalSchema}};
    std::string path;
    std::string error;
    // Made for the app, which its app_id names: the portal is not its creator.
    if (!storeItem("Application key for " + found->appId, attributes, secret, false, {}, path, error)) {
        app::wipe(secret.value);
        finishPortal(id, kFailed);
        return;
    }
    // Handed out only once it is on disk: an app encrypts its data with it.
    auto held = std::make_shared<std::string>(std::move(secret.value));
    afterWrite(found->owner, [this, id, held](const std::optional<std::string>& failure) {
        const auto request = std::find_if(portalRequests.begin(), portalRequests.end(),
                                          [id](const PortalRequest& item) { return item.id == id; });
        if (request != portalRequests.end()) {
            const bool written = !failure && writeSecret(request->fd.fd(), *held);
            finishPortal(id, written ? kDone : kFailed);
        }
        app::wipe(*held);
    });
}

void Server::Impl::finishPortal(uint64_t id, uint32_t response)
{
    const auto found = std::find_if(portalRequests.begin(), portalRequests.end(),
                                    [id](const PortalRequest& request) { return request.id == id; });
    if (found == portalRequests.end())
        return;
    PortalRequest request = std::move(*found);
    portalRequests.erase(found);
    cancelWaiter(request.waiter);
    request.call->reply(response, dbus::VariantMap{});
}

void Server::Impl::dropPortalRequests(const std::string& owner)
{
    for (auto it = portalRequests.begin(); it != portalRequests.end();) {
        if (it->owner == owner) {
            cancelWaiter(it->waiter);
            it = portalRequests.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace passwords::secrets
