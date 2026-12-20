// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Hardware keys that answer an HMAC-SHA1 challenge from one of their two
// slots, as other KDBX programs use them to protect a database. The secret
// never leaves the key: only its answers come out. Nothing here programs a
// slot. Every call blocks on the device, so call it off the event loop.
namespace passwords::hardware {

// Which key and slot protect a database, as remembered beside it. Not a
// secret.
struct KeySlot
{
    bool operator==(const KeySlot&) const = default;

    // The key's factory serial number; 0 for any key with the slot set up.
    uint32_t serial = 0;
    // 1 or 2.
    int slot = 2;
};

struct SlotInfo
{
    bool operator==(const SlotInfo&) const = default;

    int number = 1;
    // Holds an HMAC-SHA1 challenge-response configuration.
    bool challengeResponse = false;
    // Answers only after a touch of the key.
    bool needsTouch = false;
};

struct KeyInfo
{
    bool operator==(const KeyInfo&) const = default;

    // 0 when the key does not tell its serial number.
    uint32_t serial = 0;
    int versionMajor = 0;
    int versionMinor = 0;
    int versionBuild = 0;
    std::array<SlotInfo, 2> slots{SlotInfo{1}, SlotInfo{2}};

    bool hasChallengeResponse() const { return slots[0].challengeResponse || slots[1].challengeResponse; }
};

enum class Error {
    None,
    // No key is plugged in, or not the one asked for.
    NoKey,
    // The key has no challenge-response configuration in that slot.
    NotConfigured,
    // The key waited for a touch that did not come.
    TouchTimeout,
    // Asked to stop while the key waited for a touch.
    Cancelled,
    // The slot needs a touch and the caller would not wait for one.
    WouldBlock,
    // A key is there but this user may not open it.
    AccessDenied,
    // Unplugged during the exchange, or the exchange went wrong.
    Failed,
    // Built without hardware key support.
    Unsupported,
};

// A key's answer: 20 bytes, wiped when this goes.
struct Response
{
    Response() = default;
    Response(Response&& other) noexcept;
    Response& operator=(Response&& other) noexcept;
    Response(const Response&) = delete;
    Response& operator=(const Response&) = delete;
    ~Response();

    explicit operator bool() const { return error == Error::None; }

    Error error = Error::None;
    std::string bytes;
    // The key that answered.
    uint32_t serial = 0;
    // The key waited for a touch before answering.
    bool touched = false;
    // For a log, in English.
    std::string detail;
};

// Shared between the thread waiting on a key and whoever may stop it.
using CancelFlag = std::shared_ptr<std::atomic<bool>>;

inline CancelFlag makeCancelFlag()
{
    return std::make_shared<std::atomic<bool>>(false);
}

struct Interaction
{
    // Set from any thread: a wait for a touch ends with Cancelled.
    CancelFlag cancelled;
    // Called on the calling thread, once, when the key starts waiting for
    // a touch.
    std::function<void()> touchNeeded;
    // False: a slot that needs a touch answers WouldBlock at once.
    bool mayBlock = true;
};

// The most a key takes as a challenge.
inline constexpr size_t kMaxChallenge = 64;
inline constexpr size_t kResponseSize = 20;

// The keys plugged into this computer. Safe to call from several threads:
// exchanges with the devices take turns.
class HardwareKeys
{
public:
    virtual ~HardwareKeys() = default;

    // False when this build cannot talk to keys at all.
    virtual bool isSupported() const { return true; }
    // The keys plugged in now and their slots. A slot that needs a touch is
    // found out by a challenge the key is told to drop, which may flash its
    // light for a moment.
    virtual std::vector<KeyInfo> list() = 0;
    // HMAC-SHA1 of `challenge` (at most kMaxChallenge bytes) from the slot
    // of the key with the serial number, or of the first key with that slot
    // set up when the serial is 0. Waits for a touch when the slot needs one.
    virtual Response challenge(const KeySlot& key, std::string_view challenge, const Interaction& interaction) = 0;
    // Directories whose entries come and go as keys are plugged in and
    // pulled out, to follow instead of asking again and again.
    virtual std::vector<std::string> deviceDirectories() const { return {}; }
};

// The keys of this computer, or, in a build without support, a set that
// is never supported and has no keys.
std::unique_ptr<HardwareKeys> systemKeys();

// Always unsupported, without keys: what a build without support uses.
class UnsupportedKeys final : public HardwareKeys
{
public:
    bool isSupported() const override { return false; }
    std::vector<KeyInfo> list() override { return {}; }
    Response challenge(const KeySlot& key, std::string_view challenge, const Interaction& interaction) override;
};

// "1:2" style text for a preferences file, and back; nullopt for text that
// is not one.
std::string toText(const KeySlot& key);
std::optional<KeySlot> keySlotFromText(std::string_view text);

} // namespace passwords::hardware
