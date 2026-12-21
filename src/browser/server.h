// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/client.h"
#include "browser/peer_process.h"

#include "base/signal.h"

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace cutefish::base {
class EventLoop;
class LocalServer;
}

// The browser integration inside the application: a Unix socket the
// native messaging host connects to, one protocol session per browser
// client on it, all on the event loop's thread.
namespace passwords::browser {

class Prompter;
class Store;

struct ServerOptions
{
    // See socket_location.h. Its directory is created owner-only when
    // missing, and must be a directory of this user's with no access for
    // anyone else.
    std::string socketPath;
    ClientPolicy policy;
    size_t maxConnections = 16;
    // Connections of one peer process, so that one cannot take them all.
    size_t maxConnectionsPerProcess = 4;
    // Browser clients on one connection; the oldest goes when another comes.
    size_t maxClientsPerConnection = 4;
    // A peer that reads nothing while this much waits for it is dropped.
    size_t maxQueuedOutput = 4 * 1024 * 1024;
    // Who may connect. Null: processes of this user, by SO_PEERCRED.
    std::function<bool(int fd)> acceptPeer;
    // Who is connected, read once as the connection comes. Null:
    // peerOfSocket().
    std::function<PeerProcess(int fd)> identifyPeer;
    // The host relay the manifests name: a pairing question asked through
    // another program says so. Empty: none is.
    std::string hostRelayPath;
    // What is known of the database while it is locked
    // (ClientContext::knownDatabase).
    std::function<const KnownDatabase*()> knownDatabase;
};

// True when the process at the other end of the connected Unix socket runs
// as this process's effective user.
bool isSameUser(int fd);

class Server
{
public:
    // The loop is the calling thread's when none is given.
    Server(Store& store, Prompter& prompter, ServerOptions options, cutefish::base::EventLoop* loop = nullptr);
    // Closes every connection, withdrawing their questions, and removes the
    // socket.
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // False, with errorText(), when the directory is unsafe or another
    // server listens at the path.
    bool start();
    void stop();
    bool isListening() const;
    const std::string& errorText() const { return m_error; }
    size_t connectionCount() const { return m_connections.size(); }

    // A browser asked for the database while it is locked and wants the
    // user to unlock it. Raised at most once until the database locks or
    // unlocks again, or the question ends.
    cutefish::base::Signal<> unlockRequested;
    // The user dismissed the unlock that was asked for: nothing asks again
    // for the policy's quiet times (ClientPolicy::quietAfterDismiss), and
    // the requests held for it are answered as declined.
    void unlockDismissed();
    // The unlock was not shown (the main window is in front, where the
    // form is): the next request to unlock asks again.
    void unlockNotShown();

private:
    class Connection;

    void accept(int fd);
    void remove(Connection* connection);
    // The quiet times shared by the connections of one user and executable.
    std::shared_ptr<ConnectionQuiet> quietFor(const PeerProcess& process);
    void lockStateChanged(bool unlocked);

    Store& m_store;
    Prompter& m_prompter;
    ServerOptions m_options;
    cutefish::base::EventLoop* m_loop;
    ClientContext m_context;
    std::unique_ptr<cutefish::base::LocalServer> m_listener;
    std::vector<std::unique_ptr<Connection>> m_connections;
    // Kept while a connection uses them or they run, so that connecting
    // again finds them.
    std::map<std::string, std::shared_ptr<ConnectionQuiet>> m_quiets;
    std::string m_error;
    cutefish::base::Subscription m_lockState;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

} // namespace passwords::browser
