// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/software_keys.h"

#include "hardware/otp_protocol.h"

#include <botan/mac.h>

#include <algorithm>
#include <chrono>

namespace passwords::hardware {

// How long a software key waits for a touch, as a real one does by default.
static constexpr auto kTouchTimeout = std::chrono::seconds(15);
static constexpr auto kPollInterval = std::chrono::milliseconds(5);

SoftwareKeys::~SoftwareKeys() = default;

void SoftwareKeys::plug(Key key)
{
    std::lock_guard lock(m_mutex);
    m_keys.push_back(std::move(key));
    ++m_generation;
    m_changed.notify_all();
}

void SoftwareKeys::unplug(uint32_t serial)
{
    std::lock_guard lock(m_mutex);
    std::erase_if(m_keys, [serial](const Key& key) { return key.serial == serial; });
    ++m_generation;
    m_changed.notify_all();
}

void SoftwareKeys::touch()
{
    std::lock_guard lock(m_mutex);
    ++m_touches;
    m_changed.notify_all();
}

int SoftwareKeys::touchesAsked() const
{
    std::lock_guard lock(m_mutex);
    return m_touchesAsked;
}

int SoftwareKeys::challenges() const
{
    std::lock_guard lock(m_mutex);
    return m_challenges;
}

std::vector<KeyInfo> SoftwareKeys::list()
{
    std::lock_guard lock(m_mutex);
    std::vector<KeyInfo> keys;
    for (const Key& key : m_keys) {
        auto found = std::find_if(keys.begin(), keys.end(), [&](const KeyInfo& info) { return info.serial == key.serial; });
        if (found == keys.end()) {
            KeyInfo info;
            info.serial = key.serial;
            info.versionMajor = 5;
            info.versionMinor = 4;
            info.versionBuild = 3;
            keys.push_back(info);
            found = keys.end() - 1;
        }
        SlotInfo& slot = found->slots[size_t(key.slot - 1)];
        slot.challengeResponse = true;
        slot.needsTouch = key.needsTouch;
    }
    return keys;
}

const SoftwareKeys::Key* SoftwareKeys::find(const KeySlot& wanted) const
{
    for (const Key& key : m_keys) {
        if (key.slot == wanted.slot && (wanted.serial == 0 || key.serial == wanted.serial))
            return &key;
    }
    return nullptr;
}

std::string SoftwareKeys::respond(const Key& key, std::string_view challenge)
{
    std::string message = otp::paddedChallenge(challenge);
    if (key.variableLength) {
        const char last = message.back();
        while (!message.empty() && message.back() == last)
            message.pop_back();
    }
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-1)");
    mac->set_key(reinterpret_cast<const uint8_t*>(key.secret.data()), key.secret.size());
    mac->update(reinterpret_cast<const uint8_t*>(message.data()), message.size());
    const Botan::secure_vector<uint8_t> digest = mac->final();
    return std::string(reinterpret_cast<const char*>(digest.data()), digest.size());
}

Response SoftwareKeys::challenge(const KeySlot& wanted, std::string_view challenge, const Interaction& interaction)
{
    Response response;
    std::unique_lock lock(m_mutex);
    ++m_challenges;
    const Key* key = find(wanted);
    if (!key) {
        const bool anyKey = std::any_of(m_keys.begin(), m_keys.end(), [&](const Key& each) {
            return wanted.serial == 0 || each.serial == wanted.serial;
        });
        response.error = anyKey ? Error::NotConfigured : Error::NoKey;
        return response;
    }
    if (challenge.size() > kMaxChallenge) {
        response.error = Error::Failed;
        return response;
    }
    Key copy = *key;
    if (copy.needsTouch) {
        if (!interaction.mayBlock) {
            response.error = Error::WouldBlock;
            return response;
        }
        ++m_touchesAsked;
        response.touched = true;
        const uint64_t generation = m_generation;
        if (interaction.touchNeeded) {
            lock.unlock();
            interaction.touchNeeded();
            lock.lock();
        }
        const auto deadline = std::chrono::steady_clock::now() + kTouchTimeout;
        for (;;) {
            if (m_touches > 0) {
                --m_touches;
                break;
            }
            if (m_generation != generation && !find(wanted)) {
                response.error = Error::Failed;
                response.detail = "Unplugged while waiting";
                return response;
            }
            if (interaction.cancelled && interaction.cancelled->load()) {
                response.error = Error::Cancelled;
                return response;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                response.error = Error::TouchTimeout;
                return response;
            }
            m_changed.wait_for(lock, kPollInterval);
        }
    }
    response.bytes = respond(copy, challenge);
    response.serial = copy.serial;
    return response;
}

} // namespace passwords::hardware
