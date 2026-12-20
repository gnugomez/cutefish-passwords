// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/otp_protocol.h"

#include <botan/mem_ops.h>

#include <algorithm>
#include <cstring>

namespace passwords::hardware::otp {

namespace {

constexpr size_t kDataPerReport = kReportSize - 1;
constexpr size_t kFrameSize = 70;
constexpr size_t kPayloadSize = 64;
// What the libraries give the key, in milliseconds of polling.
constexpr int kWriteWait = 1150;
constexpr int kResponseWait = 1000;
// The time added once the key says it waits for a touch.
constexpr int kTouchWaitExtension = 256 * 1000;
constexpr int kMaxPollInterval = 500;
// The answer is read into a buffer of this size, as the libraries do.
constexpr size_t kResponseBuffer = 64;

class Scrubbed
{
public:
    Scrubbed(void* data, size_t size) : m_data(data), m_size(size) {}
    ~Scrubbed() { Botan::secure_scrub_memory(m_data, m_size); }

    Scrubbed(const Scrubbed&) = delete;
    Scrubbed& operator=(const Scrubbed&) = delete;

private:
    void* m_data;
    size_t m_size;
};

bool forceUpdate(ReportTransport& transport)
{
    Report report{};
    report[kReportSize - 1] = kDummyReport;
    return transport.writeReport(report);
}

bool isCancelled(const Interaction& interaction)
{
    return interaction.cancelled && interaction.cancelled->load();
}

// Polls the status byte until the bits of `mask` are set (`set`) or clear,
// backing off from 1 ms to 500 ms. A key waiting for a touch gets 256
// seconds more when the caller may wait, and is told to drop the request
// otherwise.
Error waitForStatus(ReportTransport& transport, bool set, uint8_t mask, int maxMilliseconds,
                    const Interaction& interaction, bool mayBlock, Report* last, bool* touched,
                    Error timedOut = Error::Failed)
{
    int interval = 1;
    int slept = 0;
    bool blocking = false;
    while (slept < maxMilliseconds) {
        transport.sleep(std::chrono::milliseconds(interval));
        slept += interval;
        interval = std::min(interval * 2, kMaxPollInterval);
        if (blocking && isCancelled(interaction)) {
            forceUpdate(transport);
            return Error::Cancelled;
        }

        Report report{};
        if (!transport.readReport(report))
            return Error::Failed;
        if (last)
            *last = report;
        const uint8_t status = report[kReportSize - 1];
        if (set ? (status & mask) == mask : (status & mask) == 0)
            return Error::None;

        if ((status & kTouchWait) == kTouchWait) {
            if (!mayBlock) {
                forceUpdate(transport);
                return Error::WouldBlock;
            }
            if (!blocking) {
                blocking = true;
                maxMilliseconds += kTouchWaitExtension;
                if (touched)
                    *touched = true;
                if (interaction.touchNeeded)
                    interaction.touchNeeded();
            }
        } else if (blocking) {
            // The key stopped waiting: its own touch timeout ran out.
            return Error::TouchTimeout;
        }
    }
    return blocking ? Error::TouchTimeout : timedOut;
}

// Reads an answer of `expected` bytes (and its CRC) into `out`.
Error readResponse(ReportTransport& transport, size_t expected, const Interaction& interaction, bool mayBlock,
                   std::string& out, bool* touched, Error timedOut = Error::Failed)
{
    std::array<uint8_t, kResponseBuffer> buffer{};
    Scrubbed scrubbedBuffer(buffer.data(), buffer.size());
    Report report{};
    Scrubbed scrubbedReport(report.data(), report.size());
    size_t read = 0;

    const Error waited = waitForStatus(transport, true, kResponsePending, kResponseWait, interaction, mayBlock,
                                       &report, touched, timedOut);
    if (waited != Error::None)
        return waited;
    std::memcpy(buffer.data() + read, report.data(), kDataPerReport);
    read += kDataPerReport;

    while (read + kReportSize <= buffer.size()) {
        report.fill(0);
        if (!transport.readReport(report))
            return Error::Failed;
        const uint8_t status = report[kReportSize - 1];
        if (!(status & kResponsePending)) {
            forceUpdate(transport);
            return Error::Failed;
        }
        if ((status & kSequenceMask) == 0) {
            const size_t withCrc = expected + 2;
            if (crc16(buffer.data(), withCrc) != kCrcResidual)
                return Error::Failed;
            const size_t rounded = (withCrc + kDataPerReport - 1) / kDataPerReport * kDataPerReport;
            if (read != rounded)
                return Error::Failed;
            forceUpdate(transport);
            out.assign(reinterpret_cast<const char*>(buffer.data()), expected);
            return Error::None;
        }
        std::memcpy(buffer.data() + read, report.data(), kDataPerReport);
        read += kDataPerReport;
    }
    forceUpdate(transport);
    return Error::Failed;
}

} // namespace

uint16_t crc16(const uint8_t* data, size_t size)
{
    uint16_t crc = 0xffff;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            const bool low = crc & 1;
            crc >>= 1;
            if (low)
                crc ^= 0x8408;
        }
    }
    return crc;
}

std::string paddedChallenge(std::string_view challenge)
{
    std::string padded(challenge);
    if (padded.size() < kMaxChallenge) {
        const size_t pad = kMaxChallenge - padded.size();
        padded.append(pad, char(pad));
    }
    return padded;
}

std::array<uint8_t, 70> frame(uint8_t command, std::string_view payload)
{
    std::array<uint8_t, kFrameSize> bytes{};
    std::memcpy(bytes.data(), payload.data(), std::min(payload.size(), kPayloadSize));
    bytes[kPayloadSize] = command;
    const uint16_t crc = crc16(bytes.data(), kPayloadSize);
    bytes[kPayloadSize + 1] = uint8_t(crc & 0xff);
    bytes[kPayloadSize + 2] = uint8_t(crc >> 8);
    return bytes;
}

std::optional<Status> readStatus(ReportTransport& transport)
{
    Report report{};
    if (!transport.readReport(report))
        return std::nullopt;
    Status status;
    status.versionMajor = report[1];
    status.versionMinor = report[2];
    status.versionBuild = report[3];
    status.programmingSequence = report[4];
    status.touchLevel = uint16_t(report[5] | (report[6] << 8));
    return status;
}

bool writeFrame(ReportTransport& transport, uint8_t command, std::string_view payload)
{
    if (payload.size() > kPayloadSize)
        return false;
    std::array<uint8_t, kFrameSize> bytes = frame(command, payload);
    Scrubbed scrubbedFrame(bytes.data(), bytes.size());
    Report report{};
    Scrubbed scrubbedReport(report.data(), report.size());
    const Interaction none;

    size_t offset = 0;
    for (uint8_t sequence = 0; offset < bytes.size(); ++sequence) {
        bool zeros = true;
        for (size_t i = 0; i < kDataPerReport; ++i) {
            report[i] = bytes[offset++];
            if (report[i])
                zeros = false;
        }
        if (zeros && sequence > 0 && offset < bytes.size())
            continue;
        report[kReportSize - 1] = uint8_t(sequence | kWriteFlag);
        if (waitForStatus(transport, false, kWriteFlag, kWriteWait, none, false, nullptr, nullptr) != Error::None)
            return false;
        if (!transport.writeReport(report))
            return false;
    }
    return true;
}

std::optional<uint32_t> readSerial(ReportTransport& transport, Error& error)
{
    error = Error::None;
    if (!writeFrame(transport, kCommandSerial, {})) {
        error = Error::Failed;
        return std::nullopt;
    }
    std::string answer;
    error = readResponse(transport, 4, Interaction(), false, answer, nullptr);
    if (error != Error::None)
        return std::nullopt;
    // Big-endian, unlike the rest of the protocol.
    const auto byte = [&](size_t i) { return uint32_t(uint8_t(answer[i])); };
    return byte(0) << 24 | byte(1) << 16 | byte(2) << 8 | byte(3);
}

Response challengeHmac(ReportTransport& transport, int slot, std::string_view challenge,
                       const Interaction& interaction)
{
    Response response;
    if ((slot != 1 && slot != 2) || challenge.size() > kMaxChallenge) {
        response.error = Error::Failed;
        response.detail = "Invalid slot or challenge";
        return response;
    }
    const std::optional<Status> status = readStatus(transport);
    if (!status) {
        response.error = Error::Failed;
        response.detail = "The key's status could not be read";
        return response;
    }
    if (!status->slotValid(slot)) {
        response.error = Error::NotConfigured;
        response.detail = "The slot is empty";
        return response;
    }
    std::string padded = paddedChallenge(challenge);
    const bool written = writeFrame(transport, slot == 1 ? kCommandHmacSlot1 : kCommandHmacSlot2, padded);
    Botan::secure_scrub_memory(padded.data(), padded.size());
    if (!written) {
        response.error = Error::Failed;
        response.detail = "The challenge could not be written";
        return response;
    }
    // A slot with another kind of configuration never answers.
    response.error = readResponse(transport, kResponseSize, interaction, interaction.mayBlock, response.bytes,
                                  &response.touched, Error::NotConfigured);
    if (response.error != Error::None)
        response.detail = "The challenge was not answered";
    return response;
}

} // namespace passwords::hardware::otp
