// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace passwords::hardware {

// Keys made of software, which compute what a real key's slot computes
// from a secret they are given: for tests, which plug them in, pull them
// out and touch them from any thread.
class SoftwareKeys final : public HardwareKeys
{
public:
    struct Key
    {
        uint32_t serial = 0;
        int slot = 2;
        // The HMAC-SHA1 secret, up to 20 bytes as in a real slot.
        std::string secret;
        // The slot's setting for challenges shorter than 64 bytes, on by
        // default in the keys' management tools: trailing bytes equal to
        // the last one are dropped before the HMAC.
        bool variableLength = true;
        bool needsTouch = false;
    };

    SoftwareKeys() = default;
    ~SoftwareKeys() override;

    void plug(Key key);
    // Pulls out every key of that serial number; a challenge waiting on
    // one fails.
    void unplug(uint32_t serial);
    // Answers the challenge waiting for a touch, or the next one to wait.
    void touch();
    // How many challenges have waited for a touch so far.
    int touchesAsked() const;
    // Challenges answered or refused so far.
    int challenges() const;

    std::vector<KeyInfo> list() override;
    Response challenge(const KeySlot& key, std::string_view challenge, const Interaction& interaction) override;

    // HMAC-SHA1 of the padded challenge as such a slot computes it.
    static std::string respond(const Key& key, std::string_view challenge);

private:
    const Key* find(const KeySlot& key) const;

    mutable std::mutex m_mutex;
    std::condition_variable m_changed;
    std::vector<Key> m_keys;
    int m_touches = 0;
    int m_touchesAsked = 0;
    int m_challenges = 0;
    uint64_t m_generation = 0;
};

} // namespace passwords::hardware
