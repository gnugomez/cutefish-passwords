// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "filedialog/portal.h"

#include "base/dbus.h"
#include "base/event_loop.h"
#include "base/url.h"

#include <sys/epoll.h>

#include <algorithm>
#include <cstdint>
#include <random>
#include <tuple>

namespace dbus = cutefish::base::dbus;

namespace passwords::filedialog {

namespace {

constexpr const char* kPortalService = "org.freedesktop.portal.Desktop";
constexpr const char* kPortalPath = "/org/freedesktop/portal/desktop";
constexpr const char* kFileChooserInterface = "org.freedesktop.portal.FileChooser";
constexpr const char* kRequestInterface = "org.freedesktop.portal.Request";

// (us): 0 a glob pattern.
using PortalRule = std::tuple<uint32_t, std::string>;
using PortalFilter = std::tuple<std::string, std::vector<PortalRule>>;

// The portal takes paths as NUL-terminated bytes.
std::vector<uint8_t> portalPath(const std::string& path)
{
    std::vector<uint8_t> bytes(path.begin(), path.end());
    bytes.push_back(0);
    return bytes;
}

dbus::VariantMap portalOptions(const Request& request, const std::string& token)
{
    dbus::VariantMap options;
    options["handle_token"] = dbus::Variant(token);
    options["modal"] = dbus::Variant(true);
    if (request.mode != Mode::SaveFile) {
        options["multiple"] = dbus::Variant(request.mode == Mode::OpenFiles);
        options["directory"] = dbus::Variant(request.mode == Mode::OpenFolder);
    }
    if (!request.acceptLabel.empty())
        options["accept_label"] = dbus::Variant(request.acceptLabel);
    if (!request.filters.empty()) {
        std::vector<PortalFilter> filters;
        for (const Filter& filter : request.filters) {
            std::vector<PortalRule> rules;
            for (const std::string& pattern : filter.patterns)
                rules.emplace_back(0, pattern);
            filters.emplace_back(filter.name, std::move(rules));
        }
        options["filters"] = dbus::Variant(filters);
    }
    if (!request.currentFolder.empty())
        options["current_folder"] = dbus::Variant(portalPath(request.currentFolder));
    if (request.mode == Mode::SaveFile && !request.currentName.empty())
        options["current_name"] = dbus::Variant(request.currentName);
    return options;
}

Answer answerOf(uint32_t response, const dbus::VariantMap& results)
{
    Answer answer;
    if (response == 1)
        return answer;
    if (response != 0) {
        answer.kind = Answer::Kind::Failed;
        answer.detail = "the dialog ended without an answer";
        return answer;
    }
    if (const auto uris = results.find("uris"); uris != results.end()) {
        for (const std::string& uri : uris->second.value<std::vector<std::string>>({})) {
            if (std::optional<std::string> path = cutefish::base::url::toLocalFile(uri); path && !path->empty())
                answer.paths.push_back(std::move(*path));
        }
    }
    if (answer.paths.empty()) {
        answer.kind = Answer::Kind::Failed;
        answer.detail = "no local file was chosen";
        return answer;
    }
    answer.kind = Answer::Kind::Chosen;
    return answer;
}

class BusPortal final : public Portal
{
public:
    explicit BusPortal(dbus::Connection* bus)
        : m_bus(bus)
    {
    }

    ~BusPortal() override { close(); }

    void open(const Request& request, std::function<void(Answer)> done) override
    {
        m_done = std::move(done);
        std::random_device random;
        const std::string token = "cutefish" + std::to_string(random());
        // The request's path follows from the token, so its answer is
        // listened for before the call: a portal that answers at once is
        // not missed.
        std::string sender = m_bus->uniqueName();
        if (sender.starts_with(':'))
            sender.erase(0, 1);
        std::replace(sender.begin(), sender.end(), '.', '_');
        listen(std::string(kPortalPath) + "/request/" + sender + "/" + token);

        dbus::Message message = m_bus->newMethodCall(kPortalService, kPortalPath, kFileChooserInterface,
                                                     request.mode == Mode::SaveFile ? "SaveFile" : "OpenFile");
        message.append(request.parentWindow, request.title, portalOptions(request, token));
        m_call = m_bus->callAsync(message, [this](const dbus::Reply& reply) {
            if (reply.isError()) {
                Answer failed;
                failed.kind = Answer::Kind::Failed;
                failed.detail = reply.error().name + ": " + reply.error().message;
                finish(std::move(failed));
                return;
            }
            // An older portal ignores the token and picks the path itself.
            const std::string path = reply.value<dbus::ObjectPath>(0).value_or(dbus::ObjectPath{}).path;
            if (!path.empty() && path != m_path)
                listen(path);
        });
    }

    void close() override
    {
        if (!m_done)
            return;
        m_done = nullptr;
        if (!m_path.empty())
            m_bus->send(m_bus->newMethodCall(kPortalService, m_path, kRequestInterface, "Close"));
        m_response.reset();
        m_call.reset();
    }

private:
    void listen(const std::string& path)
    {
        m_path = path;
        dbus::MatchRule rule;
        rule.sender = kPortalService;
        rule.path = path;
        rule.interface = kRequestInterface;
        rule.member = "Response";
        m_response = m_bus->subscribe(rule, [this](const dbus::Message& message) {
            uint32_t response = 2;
            dbus::VariantMap results;
            message.read(response, results);
            finish(answerOf(response, results));
        });
    }

    void finish(Answer answer)
    {
        std::function<void(Answer)> done = std::move(m_done);
        m_done = nullptr;
        if (done)
            done(std::move(answer));
    }

    dbus::Connection* m_bus;
    std::function<void(Answer)> m_done;
    std::string m_path;
    dbus::Match m_response;
    dbus::PendingCall m_call;
};

} // namespace

std::unique_ptr<Portal> busPortal(dbus::Connection* bus)
{
    return std::make_unique<BusPortal>(bus);
}

void runDialog(const Request& request, Portal& portal, cutefish::base::EventLoop& loop, int cancel,
               const std::function<void(const std::string& output)>& write)
{
    bool answered = false;
    const auto answer = [&](const Answer& result) {
        if (answered)
            return;
        answered = true;
        write(encodeAnswer(result));
        loop.quit();
    };
    const int watch = loop.watch(cancel, EPOLLIN, [&](uint32_t) {
        portal.close();
        answer(Answer{});
    });
    portal.open(request, [&](Answer result) { answer(result); });
    if (!answered)
        loop.run();
    loop.unwatch(watch);
}

} // namespace passwords::filedialog
