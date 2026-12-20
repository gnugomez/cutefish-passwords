// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/keys.h"

#include <botan/mem_ops.h>

#include <charconv>
#include <utility>

namespace passwords::hardware {

static void scrub(std::string& bytes)
{
    Botan::secure_scrub_memory(bytes.data(), bytes.size());
    bytes.clear();
}

Response::Response(Response&& other) noexcept
    : error(other.error)
    , bytes(std::move(other.bytes))
    , serial(other.serial)
    , touched(other.touched)
    , detail(std::move(other.detail))
{
    other.bytes.clear();
}

Response& Response::operator=(Response&& other) noexcept
{
    if (this != &other) {
        scrub(bytes);
        error = other.error;
        bytes = std::move(other.bytes);
        other.bytes.clear();
        serial = other.serial;
        touched = other.touched;
        detail = std::move(other.detail);
    }
    return *this;
}

Response::~Response()
{
    scrub(bytes);
}

Response UnsupportedKeys::challenge(const KeySlot&, std::string_view, const Interaction&)
{
    Response response;
    response.error = Error::Unsupported;
    response.detail = "Built without hardware key support";
    return response;
}

std::string toText(const KeySlot& key)
{
    return std::to_string(key.serial) + ":" + std::to_string(key.slot);
}

std::optional<KeySlot> keySlotFromText(std::string_view text)
{
    const size_t colon = text.find(':');
    if (colon == std::string_view::npos)
        return std::nullopt;
    KeySlot key;
    const std::string_view serial = text.substr(0, colon);
    const std::string_view slot = text.substr(colon + 1);
    const auto parsedSerial = std::from_chars(serial.data(), serial.data() + serial.size(), key.serial);
    const auto parsedSlot = std::from_chars(slot.data(), slot.data() + slot.size(), key.slot);
    if (parsedSerial.ec != std::errc() || parsedSerial.ptr != serial.data() + serial.size()
        || parsedSlot.ec != std::errc() || parsedSlot.ptr != slot.data() + slot.size() || serial.empty()
        || (key.slot != 1 && key.slot != 2))
        return std::nullopt;
    return key;
}

} // namespace passwords::hardware
