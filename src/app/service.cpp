// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/service.h"

namespace dbus = cutefish::base::dbus;

namespace passwords::app {

Service::Service() = default;

Service::~Service()
{
    if (m_claimed)
        m_bus->releaseName(kName);
}

bool Service::publish(dbus::Connection* bus)
{
    if (!bus)
        return false;
    m_bus = bus;
    m_object = std::make_unique<dbus::Object>(bus, kPath, kInterface);
    m_object->addMethod(
        "open",
        [this](const std::vector<std::string>&, const std::string& activationToken) {
            activateRequested.emit(activationToken);
        },
        dbus::ArgumentNames{{"arguments", "activation_token"}, {}});
    m_object->addMethod(
        "showQuickAccess", [this](const std::string& activationToken) { quickAccessRequested.emit(activationToken); },
        dbus::ArgumentNames{{"activation_token"}, {}});
    m_object->addMethod("lock", [this] { lockRequested.emit(); });
    if (!m_object->publish()) {
        m_object.reset();
        return false;
    }
    return true;
}

bool Service::claim()
{
    m_claimed = m_bus && m_object && m_bus->requestName(kName);
    return m_claimed;
}

bool handOffToRunningInstance(dbus::Connection* bus, Request request, const std::vector<std::string>& arguments,
                              const std::string& activationToken, std::chrono::milliseconds timeout)
{
    if (!bus)
        return false;
    dbus::Proxy running(bus, Service::kName, Service::kPath, Service::kInterface);
    running.setTimeout(timeout);
    const dbus::Reply reply = request == Request::QuickAccess ? running.call("showQuickAccess", activationToken)
                                                              : running.call("open", arguments, activationToken);
    return !reply.isError();
}

} // namespace passwords::app
