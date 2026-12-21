// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/server.h"

#include "browser/framing.h"
#include "browser/prompter.h"
#include "browser/protocol.h"
#include "browser/store.h"

#include "base/event_loop.h"
#include "base/local_socket.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

using cutefish::base::json::Value;

namespace passwords::browser {

using protocol::Error;
namespace actions = protocol::actions;

static constexpr size_t kMaxClientIdBytes = 128;

bool isSameUser(int fd)
{
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 || size != sizeof(credentials))
        return false;
    return credentials.uid == ::geteuid();
}

class Server::Connection
{
public:
    Connection(Server& server, int fd, uint32_t processId, std::shared_ptr<const ConnectionPeer> peer)
        : m_server(server)
        , m_socket(server.m_loop)
        , m_processId(processId)
        , m_peer(std::move(peer))
    {
        m_socket.adopt(fd);
        m_socket.onReadyRead = [this] { readable(); };
        m_socket.onDisconnected = [this] { close(); };
        m_socket.onError = [this] { close(); };
    }

    ~Connection()
    {
        *m_alive = false;
        // Sessions go first: withdrawing their questions must not write.
        m_clients.clear();
        m_socket.abort();
    }

    void send(const Value& message)
    {
        if (m_closed)
            return;
        const std::string bytes = frame(message.serialize());
        if (bytes.empty() || !m_socket.write(bytes) || m_socket.bytesToWrite() > m_server.m_options.maxQueuedOutput)
            close();
    }

    void databaseLocked()
    {
        for (auto& client : m_clients)
            client.second->databaseLocked();
    }

    // True when a client's held requests were answered for the database
    // it was told of.
    bool databaseUnlocked()
    {
        const std::weak_ptr<bool> alive = m_alive;
        bool served = false;
        for (size_t i = 0; i < m_clients.size() && !alive.expired(); ++i)
            served = m_clients[i].second->databaseUnlocked() || served;
        return served;
    }

    void unlockDeclined()
    {
        const std::weak_ptr<bool> alive = m_alive;
        for (size_t i = 0; i < m_clients.size() && !alive.expired(); ++i)
            m_clients[i].second->unlockDeclined();
    }

    bool isClosed() const { return m_closed; }
    uint32_t processId() const { return m_processId; }

private:
    void close()
    {
        if (m_closed)
            return;
        m_closed = true;
        m_socket.abort();
        // Removed from the loop, never from within this connection's own
        // call stack.
        const std::weak_ptr<bool> alive = m_alive;
        Server* server = &m_server;
        m_server.m_loop->post([alive, server, this] {
            if (!alive.expired())
                server->remove(this);
        });
    }

    void readable()
    {
        const std::weak_ptr<bool> alive = m_alive;
        m_reader.append(m_socket.readAll());
        while (!alive.expired() && !m_closed) {
            if (m_reader.failed()) {
                close();
                return;
            }
            const std::optional<std::string> message = m_reader.next();
            if (!message)
                break;
            handle(*message);
        }
    }

    ClientSession* client(const std::string& id)
    {
        for (auto& client : m_clients) {
            if (client.first == id)
                return client.second.get();
        }
        return nullptr;
    }

    void handle(const std::string& text)
    {
        const std::optional<Value> message = protocol::parseObject(text);
        if (!message) {
            send(protocol::errorReply("", Error::EmptyMessageReceived));
            return;
        }
        const std::string action = protocol::stringMember(*message, "action");
        const std::string requestId = protocol::stringMember(*message, "requestID").substr(0, 64);
        if (action.empty() || action.size() > 64) {
            send(protocol::errorReply("", Error::IncorrectAction));
            return;
        }
        const std::string id = protocol::stringMember(*message, "clientID");
        if (id.empty() || id.size() > kMaxClientIdBytes) {
            send(protocol::errorReply(action, Error::ClientPublicKeyNotReceived, requestId));
            return;
        }
        // This application has no auto-type to start.
        if (action == actions::RequestAutotype) {
            send(protocol::errorReply(action, Error::IncorrectAction, requestId));
            return;
        }

        ClientSession* session = client(id);
        if (!session) {
            if (action != actions::ChangePublicKeys) {
                send(protocol::errorReply(action, Error::ClientPublicKeyNotReceived, requestId));
                return;
            }
            if (m_clients.size() >= m_server.m_options.maxClientsPerConnection)
                m_clients.erase(m_clients.begin());
            const std::weak_ptr<bool> alive = m_alive;
            auto created = std::make_unique<ClientSession>(
                m_server.m_context,
                [this, alive](const Value& reply) {
                    if (const std::shared_ptr<bool> live = alive.lock(); live && *live)
                        send(reply);
                },
                m_peer);
            session = created.get();
            m_clients.emplace_back(id, std::move(created));
        }
        session->handle(*message);
    }

    Server& m_server;
    cutefish::base::LocalSocket m_socket;
    FrameReader m_reader;
    // Oldest first.
    std::vector<std::pair<std::string, std::unique_ptr<ClientSession>>> m_clients;
    uint32_t m_processId;
    std::shared_ptr<const ConnectionPeer> m_peer;
    bool m_closed = false;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

Server::Server(Store& store, Prompter& prompter, ServerOptions options, cutefish::base::EventLoop* loop)
    : m_store(store)
    , m_prompter(prompter)
    , m_options(std::move(options))
    , m_loop(loop ? loop : cutefish::base::EventLoop::current())
    , m_context{store, prompter, m_options.policy, {}, 0, false, {}, {}, {}}
{
    if (!m_options.policy.timers)
        m_options.policy.timers = app::loopTimers();
    m_context.requestUnlock = [this] { unlockRequested.emit(); };
    m_context.knownDatabase = m_options.knownDatabase;
    m_lockState = m_store.lockStateChanged.connect([this](bool unlocked) { lockStateChanged(unlocked); });
}

Server::~Server()
{
    *m_alive = false;
    stop();
}

static bool isPrivateDirectory(const std::string& path, std::string& error)
{
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        error = std::strerror(errno);
        return false;
    }
    if (!S_ISDIR(status.st_mode) || status.st_uid != ::geteuid() || (status.st_mode & 077) != 0) {
        error = "The socket directory is not a private directory of this user";
        return false;
    }
    return true;
}

bool Server::start()
{
    if (isListening())
        return true;
    m_error.clear();
    const size_t slash = m_options.socketPath.rfind('/');
    if (slash == std::string::npos || slash == 0) {
        m_error = "Invalid socket path";
        return false;
    }
    const std::string directory = m_options.socketPath.substr(0, slash);
    if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST) {
        m_error = std::strerror(errno);
        return false;
    }
    if (!isPrivateDirectory(directory, m_error))
        return false;

    m_listener = std::make_unique<cutefish::base::LocalServer>(m_loop);
    m_listener->onNewConnection = [this](int fd) { accept(fd); };
    if (!m_listener->listen(m_options.socketPath)) {
        m_error = m_listener->errorText();
        m_listener.reset();
        return false;
    }
    ::chmod(m_options.socketPath.c_str(), 0600);
    return true;
}

void Server::stop()
{
    m_connections.clear();
    m_listener.reset();
}

bool Server::isListening() const
{
    return m_listener && m_listener->isListening();
}

void Server::accept(int fd)
{
    const bool allowed = m_options.acceptPeer ? m_options.acceptPeer(fd) : isSameUser(fd);
    if (!allowed || m_connections.size() >= m_options.maxConnections) {
        ::close(fd);
        return;
    }
    const PeerProcess process = m_options.identifyPeer ? m_options.identifyPeer(fd) : peerOfSocket(fd);
    const size_t fromProcess = size_t(std::ranges::count_if(m_connections, [&](const auto& connection) {
        return connection->processId() == process.processId;
    }));
    if (fromProcess >= m_options.maxConnectionsPerProcess) {
        ::close(fd);
        return;
    }
    auto peer = std::make_shared<ConnectionPeer>();
    peer->executable = process.executable;
    peer->parentName = process.parentName;
    peer->isHostRelay = !process.executable.empty() && process.executable == m_options.hostRelayPath;
    peer->quiet = quietFor(process);
    m_connections.push_back(std::make_unique<Connection>(*this, fd, process.processId, std::move(peer)));
}

std::shared_ptr<ConnectionQuiet> Server::quietFor(const PeerProcess& process)
{
    std::erase_if(m_quiets, [](const auto& item) {
        return item.second.use_count() == 1 && !isQuiet(item.second->unlock) && !isQuiet(item.second->associate);
    });
    std::shared_ptr<ConnectionQuiet>& quiet = m_quiets[std::to_string(process.userId) + ":" + process.executable];
    if (!quiet)
        quiet = std::make_shared<ConnectionQuiet>();
    return quiet;
}

void Server::remove(Connection* connection)
{
    std::erase_if(m_connections, [connection](const std::unique_ptr<Connection>& owned) { return owned.get() == connection; });
}

void Server::unlockDismissed()
{
    m_context.unlockDismissed();
    std::vector<Connection*> connections;
    for (const auto& connection : m_connections)
        connections.push_back(connection.get());
    const std::weak_ptr<bool> alive = m_alive;
    for (Connection* connection : connections) {
        if (alive.expired())
            return;
        connection->unlockDeclined();
    }
}

void Server::unlockNotShown()
{
    m_context.unlockRequested = false;
    m_context.unlockAsker.reset();
}

void Server::lockStateChanged(bool unlocked)
{
    m_context.unlockRequested = false;
    m_context.unlockAsker.reset();
    if (m_context.quiet.unlock)
        m_context.quiet.unlock->stop();
    // Unlocked or locked again: an unlock dismissed before is no reason to
    // stay quiet.
    for (const auto& quiet : m_quiets) {
        if (quiet.second->unlock)
            quiet.second->unlock->stop();
    }
    const Value message =
            protocol::notification(unlocked ? actions::DatabaseUnlocked : actions::DatabaseLocked);
    // Sessions may answer waiting requests, and a write may close a
    // connection, while this runs: iterate over a snapshot.
    std::vector<Connection*> connections;
    for (const auto& connection : m_connections)
        connections.push_back(connection.get());
    const std::weak_ptr<bool> alive = m_alive;
    for (Connection* connection : connections) {
        if (alive.expired())
            return;
        if (!unlocked)
            connection->databaseLocked();
        // The held requests' answers went to the page that asked, which a
        // database-unlocked would clear again; the extension took the
        // database as open all along.
        else if (connection->databaseUnlocked())
            continue;
        connection->send(message);
    }
}

} // namespace passwords::browser
