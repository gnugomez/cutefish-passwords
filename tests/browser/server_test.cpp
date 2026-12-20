// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/framing.h"
#include "browser/host.h"
#include "browser/server.h"
#include "browser/session_store.h"
#include "browser/socket_location.h"
#include "vault/search.h"

#include "../app/support.h"
#include "browser_support.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstring>
#include <future>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace passwords;
using namespace passwords::browser;
using namespace passwords::browser::test;
using passwords::app::test::runUntil;
using protocol::Error;
namespace actions = protocol::actions;

namespace {

int connectTo(const std::string& path)
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// One end of a framed byte stream, read without blocking while the loop
// runs.
class Peer
{
public:
    explicit Peer(int fd) : m_fd(fd) {}
    ~Peer()
    {
        if (m_fd >= 0)
            ::close(m_fd);
    }

    bool isValid() const { return m_fd >= 0; }
    int fd() const { return m_fd; }
    void close()
    {
        ::close(m_fd);
        m_fd = -1;
    }

    void sendRaw(const std::string& bytes)
    {
        size_t written = 0;
        while (written < bytes.size()) {
            const ssize_t n = ::send(m_fd, bytes.data() + written, bytes.size() - written, MSG_NOSIGNAL);
            if (n <= 0)
                return;
            written += size_t(n);
        }
    }
    void send(const Value& message) { sendRaw(frame(message.serialize())); }

    // Reads what is there; true when the other end closed.
    bool pump()
    {
        char buffer[65536];
        while (true) {
            const ssize_t n = ::recv(m_fd, buffer, sizeof(buffer), MSG_DONTWAIT);
            if (n > 0) {
                m_reader.append(std::string_view(buffer, size_t(n)));
                continue;
            }
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                m_closed = true;
            break;
        }
        while (std::optional<std::string> message = m_reader.next())
            m_messages.push_back(*message);
        return m_closed;
    }

    std::optional<Value> receive(cutefish::base::EventLoop& loop,
                                 std::chrono::milliseconds timeout = std::chrono::seconds(5))
    {
        runUntil(loop, [this] { pump(); return !m_messages.empty() || m_closed; }, timeout);
        if (m_messages.empty())
            return std::nullopt;
        const std::string text = m_messages.front();
        m_messages.erase(m_messages.begin());
        return Value::parse(text);
    }
    std::optional<Value> take()
    {
        pump();
        if (m_messages.empty())
            return std::nullopt;
        const std::string text = m_messages.front();
        m_messages.erase(m_messages.begin());
        return Value::parse(text);
    }
    bool closedByOtherEnd(cutefish::base::EventLoop& loop)
    {
        return runUntil(loop, [this] { return pump(); }, std::chrono::seconds(5));
    }

private:
    int m_fd;
    FrameReader m_reader;
    std::vector<std::string> m_messages;
    bool m_closed = false;
};

class ServerTest : public app::test::SessionTest
{
protected:
    void SetUp() override
    {
        createUnlocked();
        // The browser's association, made earlier by another program.
        session->lock();
        ASSERT_TRUE(waitUntilIdle());
        ASSERT_TRUE(app::test::OtherProgram(path, "password").change([this](model::Database& database) {
            database.meta.customData.push_back(
                    {"KPXC_BROWSER_Phone", envelope::toBase64(client.idKeys.publicKey), std::nullopt});
            model::Entry entry = login("Example", "https://example.com", "alice", "pw");
            vault::addEntry(database, database.root.uuid, entry, now);
        }));
        ASSERT_TRUE(session->unlock(app::Credentials(std::string("password"), {})));
        ASSERT_TRUE(waitForState(app::State::Unlocked));

        socketPath = scratch.file("run/browser.socket");
        store = std::make_unique<SessionStore>(*session, [this] { return now; });
        startServer();
    }

    void TearDown() override
    {
        server.reset();
        store.reset();
    }

    void startServer(std::function<void(ServerOptions&)> adjust = {})
    {
        ServerOptions options;
        options.socketPath = socketPath;
        options.policy.timers = timers.factory();
        if (adjust)
            adjust(options);
        server = std::make_unique<Server>(*store, prompter, options, &loop);
        unlockSubscription = server->unlockRequested.connect([this] { ++unlockRequests; });
        ASSERT_TRUE(server->start()) << server->errorText();
    }

    std::unique_ptr<Peer> connect()
    {
        auto peer = std::make_unique<Peer>(connectTo(socketPath));
        EXPECT_TRUE(peer->isValid());
        runUntil(loop, [this] { return server->connectionCount() > 0; }, std::chrono::milliseconds(500));
        return peer;
    }

    std::optional<Value> exchange(Peer& peer, const Value& message)
    {
        peer.send(message);
        return peer.receive(loop);
    }

    // Key exchange and test-associate; true when both went through.
    bool handshake(Peer& peer, TestClient& browser)
    {
        const std::optional<Value> keys = exchange(peer, browser.changePublicKeys());
        if (!keys || !browser.acceptKeys(*keys))
            return false;
        Value test = Value::object();
        test.insert("id", "Phone");
        test.insert("key", envelope::toBase64(browser.idKeys.publicKey));
        const std::optional<Value> reply = exchange(peer, browser.request(actions::TestAssociate, test));
        return reply && browser.open(*reply);
    }

    Value loginRequest(TestClient& browser, const std::string& url)
    {
        Value inner = Value::object();
        inner.insert("url", url);
        inner.insert("keys", browser.keysMember("Phone"));
        return browser.request(actions::GetLogins, inner);
    }

    TestClient client;
    std::string socketPath;
    std::unique_ptr<SessionStore> store;
    FakePrompter prompter;
    std::unique_ptr<Server> server;
    cutefish::base::Subscription unlockSubscription;
    int unlockRequests = 0;
};

} // namespace

TEST_F(ServerTest, ListensPrivately)
{
    struct stat status{};
    ASSERT_EQ(::stat(socketPath.c_str(), &status), 0);
    EXPECT_TRUE(S_ISSOCK(status.st_mode));
    EXPECT_EQ(status.st_mode & 0777, 0600u);
    ASSERT_EQ(::stat(scratch.file("run").c_str(), &status), 0);
    EXPECT_EQ(status.st_mode & 0777, 0700u);

    ServerOptions same;
    same.socketPath = socketPath;
    Server second(*store, prompter, same, &loop);
    EXPECT_FALSE(second.start());
    EXPECT_TRUE(server->isListening());

    ::mkdir(scratch.file("open").c_str(), 0755);
    ServerOptions open;
    open.socketPath = scratch.file("open/browser.socket");
    Server exposed(*store, prompter, open, &loop);
    EXPECT_FALSE(exposed.start());
    EXPECT_FALSE(exposed.errorText().empty());

    EXPECT_EQ(browser::socketPath("/run/user/1000"), "/run/user/1000/cutefish-passwords/browser.socket");
}

TEST_F(ServerTest, AConversationWithARealSession)
{
    std::unique_ptr<Peer> peer = connect();
    ASSERT_TRUE(handshake(*peer, client));

    prompter.autoAccess = true;
    prompter.autoRemember = true;
    std::optional<Value> reply = exchange(*peer, loginRequest(client, "https://example.com/login"));
    ASSERT_TRUE(reply);
    std::optional<Value> logins = client.open(*reply);
    ASSERT_TRUE(logins) << reply->serialize();
    ASSERT_EQ((*logins)["entries"].size(), 1u);
    EXPECT_EQ((*logins)["entries"][0]["login"].toString(), "alice");
    EXPECT_EQ((*logins)["entries"][0]["password"].toString(), "pw");
    const model::Uuid uuid = *uuidFromHex((*logins)["entries"][0]["uuid"].toString());
    const model::Entry* entry = session->findEntry(uuid);
    ASSERT_TRUE(entry);
    ASSERT_TRUE(sitePermissions(*entry));
    EXPECT_EQ(sitePermissions(*entry)->allowed, (std::vector<std::string>{"example.com"}));

    prompter.autoSave = true;
    Value save = Value::object();
    save.insert("url", "https://shop.example.net/signup");
    save.insert("login", "bob");
    save.insert("password", "new-secret");
    save.insert("keys", client.keysMember("Phone"));
    reply = exchange(*peer, client.request(actions::SetLogin, save));
    ASSERT_TRUE(reply);
    ASSERT_TRUE(client.open(*reply)) << reply->serialize();
    EXPECT_EQ((*client.open(*reply))["error"].toString(), "success");
    EXPECT_EQ(app::test::titles(session->database()), (std::vector<std::string>{"Example", "first", "shop.example.net"}));

    // The edits reach the file.
    saveNow();
    const std::optional<model::Database> onDisk = app::test::OtherProgram(path, "password").open();
    ASSERT_TRUE(onDisk);
    EXPECT_EQ(app::test::titles(*onDisk), (std::vector<std::string>{"Example", "first", "shop.example.net"}));

    // Locking is pushed, and nothing more is answered.
    session->lock();
    std::optional<Value> pushed = peer->receive(loop);
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-locked");
    Value hash = client.request(actions::GetDatabaseHash);
    hash.insert("triggerUnlock", "true");
    reply = exchange(*peer, hash);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::DatabaseNotOpened));
    hash = client.request(actions::GetDatabaseHash);
    hash.insert("triggerUnlock", "true");
    reply = exchange(*peer, hash);
    EXPECT_EQ(unlockRequests, 1);

    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(app::Credentials(std::string("password"), {})));
    pushed = peer->receive(loop);
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-unlocked");
    // The association is tested again after a lock, as the extension does.
    reply = exchange(*peer, loginRequest(client, "https://example.com/login"));
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::AssociationFailed));
}

TEST_F(ServerTest, AssociatingStoresTheKeyInTheDatabase)
{
    std::unique_ptr<Peer> peer = connect();
    const std::optional<Value> keys = exchange(*peer, client.changePublicKeys());
    ASSERT_TRUE(keys && client.acceptKeys(*keys));
    prompter.autoAssociate = AssociationDecision{true, "Desktop", false};
    Value inner = Value::object();
    inner.insert("key", envelope::toBase64(client.keys.publicKey));
    const std::optional<Value> reply = exchange(*peer, client.request(actions::Associate, inner));
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), 0);
    bool stored = false;
    for (const model::CustomDataItem& item : session->database().meta.customData)
        stored = stored || (item.key == "KPXC_BROWSER_Desktop" && item.value == envelope::toBase64(client.keys.publicKey));
    EXPECT_TRUE(stored);
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    const std::optional<model::Database> disk = app::test::OtherProgram(path, "password").open();
    ASSERT_TRUE(disk);
    bool onDisk = false;
    for (const model::CustomDataItem& item : disk->meta.customData)
        onDisk = onDisk || item.key == "KPXC_BROWSER_Desktop";
    EXPECT_TRUE(onDisk);
}

TEST_F(ServerTest, ClientsShareAConnectionButNotTheirKeys)
{
    std::unique_ptr<Peer> peer = connect();
    TestClient second("client-2");
    second.idKeys = envelope::keyPairFromSecret(client.idKeys.secretKey);
    ASSERT_TRUE(handshake(*peer, client));
    ASSERT_TRUE(handshake(*peer, second));
    // A message sealed for one client, sent under the other's ID.
    Value crossed = client.request(actions::GetDatabaseHash);
    crossed.insert("clientID", "client-2");
    const std::optional<Value> reply = exchange(*peer, crossed);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::CannotDecryptMessage));
}

TEST_F(ServerTest, RefusesPeersItDoesNotTrust)
{
    server.reset();
    std::atomic<int> checked = 0;
    startServer([&checked](ServerOptions& options) {
        options.acceptPeer = [&checked](int fd) {
            ++checked;
            EXPECT_TRUE(isSameUser(fd));
            return false;
        };
    });
    Peer peer(connectTo(socketPath));
    ASSERT_TRUE(peer.isValid());
    EXPECT_TRUE(peer.closedByOtherEnd(loop));
    EXPECT_EQ(checked, 1);
    EXPECT_EQ(server->connectionCount(), 0u);
}

TEST_F(ServerTest, DropsBrokenFraming)
{
    {
        std::unique_ptr<Peer> peer = connect();
        const uint32_t huge = uint32_t(kMaxMessageBytes + 1);
        peer->sendRaw(std::string(reinterpret_cast<const char*>(&huge), 4));
        EXPECT_TRUE(peer->closedByOtherEnd(loop));
    }
    {
        std::unique_ptr<Peer> peer = connect();
        peer->sendRaw(std::string(4, '\0'));
        EXPECT_TRUE(peer->closedByOtherEnd(loop));
    }
    std::unique_ptr<Peer> peer = connect();
    peer->sendRaw(frame("not json"));
    std::optional<Value> reply = peer->receive(loop);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::EmptyMessageReceived));
    peer->sendRaw(frame(R"({"action":"get-databasehash"})"));
    reply = peer->receive(loop);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::ClientPublicKeyNotReceived));
    peer->sendRaw(frame(R"({"action":"request-autotype","clientID":"x"})"));
    reply = peer->receive(loop);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::IncorrectAction));
    peer->sendRaw(frame(std::string(1000, '[') + std::string(1000, ']')));
    reply = peer->receive(loop);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::EmptyMessageReceived));
    peer->sendRaw(frame(R"({"action":"x","action":"y","clientID":"z"})"));
    reply = peer->receive(loop);
    ASSERT_TRUE(reply);
    EXPECT_EQ(errorCode(*reply), int(Error::EmptyMessageReceived));
    EXPECT_EQ(server->connectionCount(), 1u);
}

TEST_F(ServerTest, SurvivesFloods)
{
    std::unique_ptr<Peer> peer = connect();
    std::string burst;
    for (int i = 0; i < 2000; ++i) {
        TestClient browser("flood-" + std::to_string(i));
        burst += frame(browser.changePublicKeys().serialize());
    }
    std::thread writer([&] { peer->sendRaw(burst); });
    int answered = 0;
    runUntil(loop, [&] {
        while (peer->take())
            ++answered;
        return answered == 2000;
    }, std::chrono::seconds(30));
    writer.join();
    EXPECT_EQ(answered, 2000);
    EXPECT_EQ(server->connectionCount(), 1u);

    std::vector<std::unique_ptr<Peer>> peers;
    for (int i = 0; i < 20; ++i)
        peers.push_back(std::make_unique<Peer>(connectTo(socketPath)));
    runUntil(loop, [&] { return false; }, std::chrono::milliseconds(200));
    EXPECT_EQ(server->connectionCount(), 16u);
}

TEST_F(ServerTest, DropsAPeerThatDoesNotRead)
{
    server.reset();
    startServer([](ServerOptions& options) { options.maxQueuedOutput = 64 * 1024; });
    std::unique_ptr<Peer> peer = connect();
    int size = 4096;
    ::setsockopt(peer->fd(), SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    std::string burst;
    for (int i = 0; i < 3000; ++i)
        burst += frame(TestClient("c" + std::to_string(i)).changePublicKeys().serialize());
    std::thread writer([&] { peer->sendRaw(burst); });
    runUntil(loop, [&] { return server->connectionCount() == 0; }, std::chrono::seconds(20));
    writer.join();
    EXPECT_EQ(server->connectionCount(), 0u);
}

TEST_F(ServerTest, HostRelaysBothWays)
{
    int browser[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, browser), 0);
    std::future<int> host = std::async(std::launch::async, [&] { return runHost(browser[1], browser[1], socketPath); });
    Peer side(browser[0]);
    ASSERT_TRUE(handshake(side, client));
    session->lock();
    std::optional<Value> pushed = side.receive(loop);
    ASSERT_TRUE(pushed);
    EXPECT_EQ((*pushed)["action"].toString(), "database-locked");

    side.close();
    ASSERT_EQ(host.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    EXPECT_EQ(host.get(), 0);
    ::close(browser[1]);
}

TEST_F(ServerTest, HostEndsWhenTheApplicationGoes)
{
    int browser[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, browser), 0);
    std::future<int> host = std::async(std::launch::async, [&] { return runHost(browser[1], browser[1], socketPath); });
    Peer side(browser[0]);
    const std::optional<Value> keys = exchange(side, client.changePublicKeys());
    ASSERT_TRUE(keys);
    server.reset();
    ASSERT_EQ(host.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    EXPECT_EQ(host.get(), 0);
    ::close(browser[1]);
}

TEST_F(ServerTest, HostWithoutTheApplicationStaysQuietAndRefusesOversizedInput)
{
    server.reset();
    int browser[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, browser), 0);
    std::future<int> host = std::async(std::launch::async, [&] { return runHost(browser[1], browser[1], socketPath); });
    Peer side(browser[0]);
    side.send(client.changePublicKeys());
    EXPECT_FALSE(side.receive(loop, std::chrono::milliseconds(300)));
    EXPECT_EQ(host.wait_for(std::chrono::milliseconds(0)), std::future_status::timeout);

    // The application starts: the next message reaches it.
    startServer();
    const std::optional<Value> keys = exchange(side, client.changePublicKeys());
    ASSERT_TRUE(keys);
    EXPECT_TRUE(client.acceptKeys(*keys));

    const uint32_t huge = uint32_t(kMaxMessageBytes + 1);
    side.sendRaw(std::string(reinterpret_cast<const char*>(&huge), 4));
    ASSERT_EQ(host.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    EXPECT_EQ(host.get(), 1);
    ::close(browser[1]);
}
