// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// The keys' one-time-password interface, as their vendor's own libraries
// speak it: 8-byte HID feature reports, 7 bytes of data each and a status
// byte last. A command goes out as a 70-byte frame (64 bytes of payload,
// the command, a CRC-16 of the payload, 3 bytes of filler) cut into ten
// reports; the answer comes back in reports until the key resets its
// sequence number.
namespace passwords::hardware::otp {

inline constexpr size_t kReportSize = 8;
using Report = std::array<uint8_t, kReportSize>;

inline constexpr uint8_t kCommandSerial = 0x10;
inline constexpr uint8_t kCommandHmacSlot1 = 0x30;
inline constexpr uint8_t kCommandHmacSlot2 = 0x38;

// In the status byte, the last of each report.
inline constexpr uint8_t kWriteFlag = 0x80;
inline constexpr uint8_t kResponsePending = 0x40;
inline constexpr uint8_t kTouchWait = 0x20;
inline constexpr uint8_t kSequenceMask = 0x1f;
// A report that only makes the key drop what it was doing.
inline constexpr uint8_t kDummyReport = 0x8f;

// What CRC-16 over data and its stored CRC leaves.
inline constexpr uint16_t kCrcResidual = 0xf0b8;

// Bits of the status's touch level.
inline constexpr uint16_t kSlot1Valid = 0x01;
inline constexpr uint16_t kSlot2Valid = 0x02;

// One device's feature reports.
class ReportTransport
{
public:
    virtual ~ReportTransport() = default;

    // False when the device is gone or refused.
    virtual bool readReport(Report& report) = 0;
    virtual bool writeReport(const Report& report) = 0;
    virtual void sleep(std::chrono::milliseconds duration) = 0;
};

// CRC-16 as the keys compute it (reflected 0x8408, from 0xffff, not
// inverted).
uint16_t crc16(const uint8_t* data, size_t size);

// The challenge as every program that shares a database sends it: padded
// to 64 bytes, each pad byte the pad's length (PKCS#7). A slot set up for
// shorter challenges drops the trailing bytes equal to the last one.
std::string paddedChallenge(std::string_view challenge);

struct Status
{
    int versionMajor = 0;
    int versionMinor = 0;
    int versionBuild = 0;
    int programmingSequence = 0;
    uint16_t touchLevel = 0;

    // Holds a configuration of any kind; only a challenge tells whether it
    // is a challenge-response one.
    bool slotValid(int slot) const { return touchLevel & (slot == 1 ? kSlot1Valid : kSlot2Valid); }
};

// The 70-byte frame for a command, CRC included.
std::array<uint8_t, 70> frame(uint8_t command, std::string_view payload);

std::optional<Status> readStatus(ReportTransport& transport);
// Writes the frame as the keys take it: the first and last report always,
// the ones of zeros in between skipped, each after the key cleared the
// write flag of the one before.
bool writeFrame(ReportTransport& transport, uint8_t command, std::string_view payload);
// Nullopt with the error set when the key does not tell.
std::optional<uint32_t> readSerial(ReportTransport& transport, Error& error);
// The slot's HMAC-SHA1 of the padded challenge.
Response challengeHmac(ReportTransport& transport, int slot, std::string_view challenge,
                       const Interaction& interaction);

} // namespace passwords::hardware::otp
