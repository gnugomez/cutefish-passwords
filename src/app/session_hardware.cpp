// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session_work.h"

#include "app/wipe.h"

#include <botan/mem_ops.h>

#include <algorithm>

namespace passwords::app {

bool isHardwareKeyError(UnlockError error)
{
    switch (error) {
    case UnlockError::HardwareKeyMissing:
    case UnlockError::HardwareKeyNotSetUp:
    case UnlockError::HardwareKeyNotTouched:
    case UnlockError::HardwareKeyCancelled:
    case UnlockError::HardwareKeyDenied:
    case UnlockError::HardwareKeyFailed:
    case UnlockError::HardwareKeyUnsupported:
    case UnlockError::HardwareKeyOther:
        return true;
    case UnlockError::WrongKey:
    case UnlockError::UnreadableFile:
    case UnlockError::UnreadableKeyFile:
    case UnlockError::UnsupportedFormat:
    case UnlockError::OlderVersion:
    case UnlockError::Corrupted:
    case UnlockError::HeavierCopy:
        break;
    }
    return false;
}

UnlockError unlockErrorFor(hardware::Error error)
{
    switch (error) {
    case hardware::Error::NoKey:
        return UnlockError::HardwareKeyMissing;
    case hardware::Error::NotConfigured:
        return UnlockError::HardwareKeyNotSetUp;
    case hardware::Error::TouchTimeout:
    case hardware::Error::WouldBlock:
        return UnlockError::HardwareKeyNotTouched;
    case hardware::Error::Cancelled:
        return UnlockError::HardwareKeyCancelled;
    case hardware::Error::AccessDenied:
        return UnlockError::HardwareKeyDenied;
    case hardware::Error::Unsupported:
        return UnlockError::HardwareKeyUnsupported;
    case hardware::Error::None:
    case hardware::Error::Failed:
        break;
    }
    return UnlockError::HardwareKeyFailed;
}

namespace work {

namespace {

bool supported(const KeyAccess* access)
{
    return access && access->keys && access->keys->isSupported();
}

bool sameBytes(const std::string& a, const std::string& b)
{
    return a.size() == b.size()
           && Botan::constant_time_compare(reinterpret_cast<const uint8_t*>(a.data()),
                                           reinterpret_cast<const uint8_t*>(b.data()), a.size());
}

// The precise reason no key answered, from a challenge to any key with the
// slot: missing, refused, not set up.
UnlockError whyNoKey(const KeyAccess& access, int slot, std::string_view challenge)
{
    hardware::Interaction quick = access.interaction;
    quick.mayBlock = false;
    const hardware::Response response = access.keys->challenge({0, slot}, challenge, quick);
    if (response || response.error == hardware::Error::WouldBlock)
        return UnlockError::HardwareKeyOther;
    return unlockErrorFor(response.error);
}

// A key that answered without a touch is asked again: two equal answers
// rule out one garbled on the way, which would derive a key nothing opens.
KeyFailure confirm(const KeyAccess& access, const hardware::KeySlot& key, std::string_view challenge,
                   const hardware::Response& first)
{
    if (first.touched)
        return std::nullopt;
    const hardware::Response second = access.keys->challenge({first.serial, key.slot}, challenge, access.interaction);
    if (!second)
        return unlockErrorFor(second.error);
    if (!sameBytes(first.bytes, second.bytes))
        return UnlockError::HardwareKeyFailed;
    return std::nullopt;
}

kdbx::Result<kdbx::TransformedKey> deriveWith(const kdbx::CompositeKey& base, const std::string& response,
                                              const kdbx::KdfParameters& parameters)
{
    kdbx::CompositeKey composite = base;
    composite.setChallengeResponse(response);
    kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(composite, parameters);
    composite.clear();
    return derived;
}

struct Asked
{
    hardware::Response response;
    KeyFailure failure;
};

// The answer of the key that answered last, or of one identifyKey() finds.
Asked askIdentified(const Keys& current, const KeyAccess& access, std::string_view challenge)
{
    Asked asked;
    const hardware::KeySlot slot = *current.hardware;
    if (slot.serial != 0) {
        asked.response = access.keys->challenge(slot, challenge, access.interaction);
        if (asked.response.error != hardware::Error::NoKey) {
            if (!asked.response)
                asked.failure = unlockErrorFor(asked.response.error);
            return asked;
        }
    }
    const Identified identified = identifyKey(current, access);
    if (!identified.key) {
        asked.failure = identified.failure;
        return asked;
    }
    asked.response = access.keys->challenge(*identified.key, challenge, access.interaction);
    if (!asked.response)
        asked.failure = unlockErrorFor(asked.response.error);
    return asked;
}

} // namespace

Identified identifyKey(const Keys& current, const KeyAccess& access)
{
    Identified result;
    if (!current.hardware || !current.composite) {
        result.failure = UnlockError::HardwareKeyFailed;
        return result;
    }
    if (!supported(&access)) {
        result.failure = UnlockError::HardwareKeyUnsupported;
        return result;
    }
    const int slot = current.hardware->slot;
    const std::string& seed = kdbx::hardwareChallenge(current.transformed.kdf);
    std::vector<hardware::KeyInfo> keys = access.keys->list();
    std::stable_partition(keys.begin(), keys.end(),
                          [&](const hardware::KeyInfo& info) { return info.serial == current.hardware->serial; });
    bool other = false;
    KeyFailure last;
    for (const hardware::KeyInfo& info : keys) {
        if (!info.slots[size_t(slot - 1)].challengeResponse)
            continue;
        const hardware::Response response = access.keys->challenge({info.serial, slot}, seed, access.interaction);
        if (!response) {
            last = unlockErrorFor(response.error);
            if (response.error == hardware::Error::Cancelled)
                break;
            continue;
        }
        kdbx::Result<kdbx::TransformedKey> derived = deriveWith(*current.composite, response.bytes, current.transformed.kdf);
        const bool same = derived
                          && Botan::constant_time_compare(derived.value->key.data(), current.transformed.key.data(),
                                                          current.transformed.key.size());
        if (derived)
            wipe(*derived.value);
        if (same) {
            result.key = hardware::KeySlot{response.serial, slot};
            return result;
        }
        other = true;
    }
    if (other)
        result.failure = UnlockError::HardwareKeyOther;
    else if (last)
        result.failure = last;
    else
        result.failure = whyNoKey(access, slot, seed);
    if (result.failure == UnlockError::HardwareKeyOther && !other)
        result.failure = UnlockError::HardwareKeyMissing;
    return result;
}

kdbx::Result<kdbx::TransformedKey> deriveFor(const Keys& keys, const kdbx::KdfParameters& parameters,
                                             const KeyAccess* access, KeyFailure& failure, uint32_t* serial)
{
    failure.reset();
    if (!keys.composite)
        return {std::nullopt, {kdbx::ErrorCode::WrongKey, "No composite key"}};
    if (!keys.hardware)
        return kdbx::deriveKey(*keys.composite, parameters);
    if (!supported(access)) {
        failure = UnlockError::HardwareKeyUnsupported;
        return {};
    }
    Asked asked = askIdentified(keys, *access, kdbx::hardwareChallenge(parameters));
    if (asked.failure) {
        failure = asked.failure;
        return {};
    }
    if (serial)
        *serial = asked.response.serial;
    return deriveWith(*keys.composite, asked.response.bytes, parameters);
}

PreparedKeys prepareKeys(const Keys& current, const KeyAccess& access)
{
    PreparedKeys prepared;
    if (!current.hardware || !current.composite) {
        prepared.failure = UnlockError::HardwareKeyFailed;
        return prepared;
    }
    if (!supported(&access)) {
        prepared.failure = UnlockError::HardwareKeyUnsupported;
        return prepared;
    }
    const kdbx::KdfParameters parameters = current.transformed.kdf.withNewSeed();
    const std::string& seed = kdbx::hardwareChallenge(parameters);
    Asked asked;
    if (current.verified) {
        asked = askIdentified(current, access, seed);
    } else {
        // Only a key whose answer derives the current keys again is asked.
        const Identified identified = identifyKey(current, access);
        if (!identified.key) {
            prepared.failure = identified.failure;
            return prepared;
        }
        asked.response = access.keys->challenge(*identified.key, seed, access.interaction);
        if (!asked.response)
            asked.failure = unlockErrorFor(asked.response.error);
    }
    if (!asked.failure)
        asked.failure = confirm(access, *current.hardware, seed, asked.response);
    if (asked.failure) {
        prepared.failure = asked.failure;
        prepared.detail = asked.response.detail;
        return prepared;
    }
    kdbx::Result<kdbx::TransformedKey> derived = deriveWith(*current.composite, asked.response.bytes, parameters);
    if (!derived) {
        prepared.failure = UnlockError::UnsupportedFormat;
        prepared.detail = derived.error.detail;
        return prepared;
    }
    prepared.keys = Keys();
    prepared.keys->transformed = *derived.value;
    prepared.keys->composite = current.composite;
    prepared.keys->hardware = hardware::KeySlot{asked.response.serial, current.hardware->slot};
    prepared.keys->verified = true;
    wipe(*derived.value);
    return prepared;
}

KeyResult rekey(const Keys& current, std::optional<hardware::KeySlot> hardwareKey,
                const kdbx::KdfParameters& parameters, const KeyAccess* access,
                std::shared_ptr<const kdbx::CompositeKey> replacement)
{
    KeyResult result;
    if (!current.composite) {
        result.error = UnlockError::WrongKey;
        return result;
    }
    if ((current.hardware || hardwareKey) && !supported(access)) {
        result.error = UnlockError::HardwareKeyUnsupported;
        return result;
    }
    // Whoever changes what opens the database holds the key on it now.
    if (current.hardware) {
        const Identified identified = identifyKey(current, *access);
        if (!identified.key) {
            result.error = identified.failure;
            return result;
        }
        if (hardwareKey && *hardwareKey == *current.hardware)
            hardwareKey = identified.key;
    }
    const std::shared_ptr<const kdbx::CompositeKey> base = replacement ? replacement : current.composite;
    kdbx::CompositeKey composite = *base;
    if (hardwareKey) {
        const std::string& seed = kdbx::hardwareChallenge(parameters);
        const hardware::Response response = access->keys->challenge(*hardwareKey, seed, access->interaction);
        KeyFailure failure = response ? confirm(*access, *hardwareKey, seed, response)
                                      : KeyFailure(unlockErrorFor(response.error));
        if (failure) {
            result.error = failure;
            result.detail = response.detail;
            return result;
        }
        composite.setChallengeResponse(response.bytes);
        hardwareKey->serial = response.serial;
    }
    kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(composite, parameters);
    composite.clear();
    if (!derived) {
        result.error = UnlockError::UnsupportedFormat;
        result.detail = derived.error.detail;
        return result;
    }
    result.keys = Keys();
    result.keys->transformed = *derived.value;
    result.keys->composite = base;
    result.keys->hardware = hardwareKey;
    result.keys->verified = true;
    wipe(*derived.value);
    return result;
}

} // namespace work

} // namespace passwords::app
